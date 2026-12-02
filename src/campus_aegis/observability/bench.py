"""单机容量基线（设计方案 §7.4 容量预算的**本机参考测量**）。

诚实边界：
- 本模块只测量**单机、本地进程、内存/SQLite 后端**下的延迟与吞吐；
- 不测量多节点集群、网络分区、三副本持久化、TLS、真实采集流量；
- 结果可用于发现回归与量级判断，**不构成 §7.4 / M15–M17 验收**。

测量套件：
- ``graph_write``：节点/边写入吞吐（memory 与 sqlite 后端）；
- ``graph_read``：种子图上 N 跳子图查询延迟分位（对照 3 跳 P95 ≤300ms 预算）；
- ``api``：真实 uvicorn HTTP 服务（随机端口）上的健康/资产列表/子图查询延迟；
- ``jobs``：持久化作业队列 submit→claim→finish 吞吐；
- ``ingest``：采集管道（脱敏 stub → ECS → 质量稽核 → 总线）事件吞吐。
"""

from __future__ import annotations

import platform
import statistics
import sys
import threading
import time
from pathlib import Path
from typing import Any

from campus_aegis.core.config import Settings
from campus_aegis.core.logging import get_logger
from campus_aegis.version import __version__

logger = get_logger(__name__)


def percentile(samples: list[float], p: float) -> float:
    """最近秩百分位（0<p<=100）；空列表返回 0。"""

    if not samples:
        return 0.0
    import math

    ordered = sorted(samples)
    rank = max(1, math.ceil((p / 100.0) * len(ordered)))  # 最近秩法
    return ordered[min(rank, len(ordered)) - 1]


def summarize(samples: list[float]) -> dict[str, float]:
    """毫秒样本 → 统计摘要。"""

    if not samples:
        return {"count": 0, "mean_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0}
    return {
        "count": len(samples),
        "mean_ms": round(statistics.fmean(samples), 3),
        "p50_ms": round(percentile(samples, 50), 3),
        "p95_ms": round(percentile(samples, 95), 3),
        "p99_ms": round(percentile(samples, 99), 3),
        "max_ms": round(max(samples), 3),
    }


# -- 图谱 -------------------------------------------------------------------------------
def _seed_graph(store, nodes: int, edges_per_node: int, prefix: str = "bench") -> int:
    from campus_aegis.models.graph import GraphEdge, GraphNode, NodeLabel, RelationType

    created = 0
    for i in range(nodes):
        store.upsert_node(GraphNode(node_id=f"{prefix}-n{i}", label=NodeLabel.ASSET, props={"device_uuid": f"{prefix}-n{i}"}))
        for j in range(edges_per_node):
            dst = f"{prefix}-n{(i + j + 1) % nodes}"
            store.upsert_edge(GraphEdge(
                edge_id=f"{prefix}-e{i}-{j}", rel_type=RelationType.CONNECTS_VIA,
                src_label=NodeLabel.ASSET, src_id=f"{prefix}-n{i}",
                dst_label=NodeLabel.SWITCH_PORT, dst_id=dst, confidence=0.9,
            ))
            created += 1
    return created


def bench_graph_write(settings: Settings, *, nodes: int = 500, edges_per_node: int = 2, threads: int = 1) -> dict[str, Any]:
    """节点/边写入吞吐（指定后端，单线程或并发）。"""

    from campus_aegis.graph.store import build_graph_store
    from campus_aegis.models.graph import GraphEdge, GraphNode, NodeLabel, RelationType

    store = build_graph_store(settings)
    latencies: list[float] = []
    lock = threading.Lock()

    def worker(worker_id: int, count: int) -> None:
        local: list[float] = []
        for i in range(count):
            node_id = f"w{worker_id}-n{i}"
            started = time.perf_counter()
            store.upsert_node(GraphNode(node_id=node_id, label=NodeLabel.ASSET, props={"device_uuid": node_id}))
            store.upsert_edge(GraphEdge(
                edge_id=f"w{worker_id}-e{i}", rel_type=RelationType.CONNECTS_VIA,
                src_label=NodeLabel.ASSET, src_id=node_id, dst_label=NodeLabel.SWITCH_PORT,
                dst_id=f"w{worker_id}-n{(i + 1) % count}", confidence=0.9,
            ))
            local.append((time.perf_counter() - started) * 1000)
        with lock:
            latencies.extend(local)

    started = time.perf_counter()
    if threads <= 1:
        worker(0, nodes)
    else:
        chunk = max(1, nodes // threads)
        pool = [threading.Thread(target=worker, args=(index, chunk)) for index in range(threads)]
        for thread in pool:
            thread.start()
        for thread in pool:
            thread.join()
    elapsed = time.perf_counter() - started
    written = len(latencies) * 2  # 每轮一次节点 + 一次边
    return {
        "backend": settings.graph.backend,
        "threads": threads,
        "operations": written,
        "elapsed_s": round(elapsed, 3),
        "ops_per_s": round(written / elapsed, 1) if elapsed else 0.0,
        "per_op": summarize(latencies),
        "note": "ops = upsert_node + upsert_edge 各一次；单机参考值，非集群吞吐验收",
    }


def bench_graph_read(settings: Settings, *, nodes: int = 400, edges_per_node: int = 3, queries: int = 100, hops: int = 2) -> dict[str, Any]:
    """N 跳子图查询延迟（种子图规模可控；对照 §7.4 3 跳 P95 ≤300ms 仅作本机参考）。"""

    from campus_aegis.graph.store import build_graph_store

    store = build_graph_store(settings)
    _seed_graph(store, nodes, edges_per_node)
    samples: list[float] = []
    empty = 0
    for i in range(queries):
        root = f"bench-n{i % nodes}"
        started = time.perf_counter()
        sub = store.subgraph(root, hops=hops)
        samples.append((time.perf_counter() - started) * 1000)
        if not sub.nodes:
            empty += 1
    return {
        "backend": settings.graph.backend,
        "hops": hops,
        "graph": {"nodes": nodes, "edges": nodes * edges_per_node},
        "queries": queries,
        "empty_results": empty,
        "latency": summarize(samples),
        "note": "本机单进程参考；§7.4 的 3 跳 P95 ≤300ms 需 Flink 预聚合 + 缓存 + 真实集群验收",
    }


# -- API ---------------------------------------------------------------------------------
def bench_api(container, *, requests: int = 200, root_id: str | None = None) -> dict[str, Any]:
    """真实 HTTP（uvicorn 随机端口）端点延迟：健康、资产列表、子图查询。"""

    import httpx
    import uvicorn

    from campus_aegis.api.app import create_app

    app = create_app(container=container)
    # 端口 0 由内核分配；uvicorn 在 Windows 不支持 fd 传入（AF_UNIX 不存在）
    config = uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning", lifespan="on")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 20
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    if not server.started:
        server.should_exit = True
        thread.join(timeout=5)
        raise RuntimeError("uvicorn 未能在期限内启动（bench_api）")
    port = server.servers[0].sockets[0].getsockname()[1]

    client = httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=30, trust_env=False)
    results: dict[str, Any] = {"port": port, "requests_per_endpoint": requests, "endpoints": {}}
    try:
        endpoints = [
            ("health", "GET", "/health", None),
            ("assets", "GET", "/api/v1/assets?limit=20", None),
        ]
        if root_id:
            endpoints.append(("graph_subgraph", "POST", "/api/v1/graph/query",
                             {"root_id": root_id, "hops": 2, "include_graph": True}))
        for name, method, path, payload in endpoints:
            samples: list[float] = []
            statuses: dict[int, int] = {}
            for index in range(requests):
                # 建立独立 trace_id 便于与真实观测对齐
                headers = {"x-trace-id": f"bench-{name}-{index}"}
                started = time.perf_counter()
                response = client.request(method, path, json=payload, headers=headers)
                samples.append((time.perf_counter() - started) * 1000)
                statuses[response.status_code] = statuses.get(response.status_code, 0) + 1
            results["endpoints"][name] = {
                "path": path,
                "latency": summarize(samples),
                "status_codes": {str(k): v for k, v in statuses.items()},
            }
    finally:
        client.close()
        server.should_exit = True
        thread.join(timeout=10)
    return results


# -- 作业队列 ------------------------------------------------------------------------------
def bench_jobs(store, *, jobs: int = 200) -> dict[str, Any]:
    """持久化作业队列 submit→claim→finish 吞吐（SQLite）。"""

    latencies: list[float] = []
    started = time.perf_counter()
    for i in range(jobs):
        t0 = time.perf_counter()
        job = store.submit("bench.noop", {"i": i}, actor="bench", request_key=f"bench-{i}")
        claimed = store.claim(lease_s=60)
        if claimed is None:
            raise RuntimeError("作业未能被 claim（bench_jobs）")
        claimed_job, token = claimed
        store.finish(claimed_job["id"], token, result={"ok": True})
        latencies.append((time.perf_counter() - t0) * 1000)
        assert job["id"] == claimed_job["id"]
    elapsed = time.perf_counter() - started
    return {"jobs": jobs, "elapsed_s": round(elapsed, 3), "jobs_per_s": round(jobs / elapsed, 1) if elapsed else 0.0,
            "roundtrip": summarize(latencies), "note": "submit+claim+finish 视为一次完整往返"}


# -- 采集管道 ------------------------------------------------------------------------------
def bench_ingest(container, *, records: int = 300) -> dict[str, Any]:
    """采集管道吞吐：脱敏 stub → ECS → 质量稽核 → 总线。"""

    from campus_aegis.ingestion.adapters.s01_mirror_traffic import MirrorTrafficAdapter
    from campus_aegis.ingestion.base import RawRecord

    pipeline = container.get("ingest_pipeline")
    adapter = MirrorTrafficAdapter(config={})
    batch = [
        RawRecord(source="bench", payload={
            "src_ip": f"10.0.{i % 250}.{(i % 200) + 1}", "dst_ip": "10.0.0.1",
            "dst_port": 443, "proto": "tcp", "ts": 1763500000.0 + i, "orig_bytes": 512 + i, "resp_bytes": 1024,
        })
        for i in range(records)
    ]
    started = time.perf_counter()
    events = pipeline.ingest(adapter, batch)
    elapsed = time.perf_counter() - started
    return {"records": records, "events": len(events), "elapsed_s": round(elapsed, 3),
            "records_per_s": round(records / elapsed, 1) if elapsed else 0.0,
            "pipeline_stats": pipeline.stats()}


# -- 套件入口 ------------------------------------------------------------------------------
def run_suite(settings: Settings, *, suites: list[str], scale: float = 1.0, container=None, jobs_store=None) -> dict[str, Any]:
    """执行指定套件并返回含环境信息的结果（机器可读）。"""

    from campus_aegis.platform.container import build_container

    container = container or build_container(settings)
    results: dict[str, Any] = {
        "environment": {
            "app_version": __version__,
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "processor": platform.processor() or platform.machine(),
            "cpu_count": __import__("os").cpu_count(),
            "runtime_profile": settings.app.runtime_profile,
            "deployment_mode": settings.app.deployment_mode.value,
            "scale": scale,
        },
        "suites": {},
        "note": "单机本地参考测量；不构成 §7.4 容量验收（无集群/副本/TLS/真实流量）。",
    }
    if "graph_write" in suites:
        results["suites"]["graph_write"] = bench_graph_write(settings, nodes=max(10, int(400 * scale)))
    if "graph_read" in suites:
        results["suites"]["graph_read"] = bench_graph_read(settings, nodes=max(10, int(300 * scale)),
                                                          edges_per_node=3, queries=max(10, int(80 * scale)))
    if "jobs" in suites:
        import tempfile

        from campus_aegis.platform.jobs import JobStore

        if jobs_store is not None:
            job_store = jobs_store
        else:
            # 独立临时库：基准测试绝不能消费/污染生产作业队列
            job_store = JobStore(Path(tempfile.mkdtemp(prefix="aegis-bench-jobs-")) / "jobs.sqlite3")
        results["suites"]["jobs"] = bench_jobs(job_store, jobs=max(10, int(150 * scale)))
    if "ingest" in suites:
        results["suites"]["ingest"] = bench_ingest(container, records=max(10, int(200 * scale)))
    if "api" in suites:
        # 先播种一个资产，使资产列表与子图查询有真实数据
        from campus_aegis.models.graph import GraphNode, NodeLabel

        store = container.get("graph_store")
        store.upsert_node(GraphNode(node_id="bench-api-root", label=NodeLabel.ASSET, props={"device_uuid": "bench-api-root"}))
        results["suites"]["api"] = bench_api(container, requests=max(10, int(60 * scale)), root_id="bench-api-root")
    return results


def write_results(results: dict[str, Any], out: str | Path) -> Path:
    import json

    path = Path(out).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")
    return path
