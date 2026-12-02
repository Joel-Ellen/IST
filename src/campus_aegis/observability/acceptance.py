"""验收规模测量（M12/M16/M17 的**本机可复现实验**）。

诚实边界：
- 10,000 台巡检使用确定性模拟探测结果，不访问真实网络，``synthetic=true``；
- 100,000 条事件经真实采集管道（脱敏→ECS→质量稽核→证据库→总线）与检测出口，
  但事件为合成流量，不代表校园真实流量；
- 5 秒响应使用 stub PEP，测量的是平台编排/审批/验证链路，不是真实设备生效时延。

任何结果均写入 ``acceptance_eligible=false``，不得作为现场验收签核；它解决的是
"没有可复现、可对账的规模实验"这一工程缺口，而不是替代真实验收。
"""

from __future__ import annotations

import hashlib
import json
import platform
import time
from pathlib import Path
from typing import Any

from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.mapping.scheduler import PatrolKind
from campus_aegis.observability.bench import summarize
from campus_aegis.version import __version__

logger = get_logger(__name__)


def run_agent_task_scale(
    container: Any,
    *,
    tasks: int = 10_000,
    concurrency: int = 1_000,
) -> dict[str, Any]:
    """M10 万次任务、千并发调度实验。

    使用真实契约校验、优先级队列、工具模拟、critic 和检查点，避免对外部系统产生写操作。
    为隔离本次统计，使用独立的内存编排器实例。
    """

    from campus_aegis.agents.orchestration.state_machine import MemoryStateGraphOrchestrator
    from campus_aegis.models.task import AgentTaskContract, TaskState

    orchestrator = MemoryStateGraphOrchestrator(container)
    orchestrator._agents = None  # noqa: SLF001 - 压测直接走契约步骤，避免角色二次封装影响口径
    succeeded = 0
    failed = 0
    scheduling: list[float] = []
    started = time.perf_counter()
    for offset in range(0, tasks, concurrency):
        count = min(concurrency, tasks - offset)
        contracts = [
            AgentTaskContract.model_validate({
                "task_id": f"m10-load-{offset + index:06d}",
                "type": "acceptance_dry_run",
                "priority": "P2",
                "created_by": "acceptance-harness",
                "assignee": "scout",
                "steps": [{"tool": "passive_features.pull", "args": {"modalities": ["xstat"]}}],
                "review": {"critic": "assessor", "on_disagree": "escalate_human"},
                "sla": {"success_rate": 0.98, "timeout_s": 300, "retry": 3, "backup_worker_switch_s": 3},
            })
            for index in range(count)
        ]
        results = orchestrator.submit_many(
            contracts,
            dry_run=True,
            parallel=True,
            parallelism=concurrency,
        )
        succeeded += sum(result.state in {TaskState.SUCCEEDED, TaskState.WAITING_HUMAN} for result in results)
        failed += sum(result.state not in {TaskState.SUCCEEDED, TaskState.WAITING_HUMAN} for result in results)
        scheduling.extend(result.scheduling_ms for result in results)
    elapsed = time.perf_counter() - started
    stats = summarize(scheduling)
    return {
        "tasks": tasks,
        "configured_concurrency": concurrency,
        "succeeded": succeeded,
        "failed": failed,
        "success_rate": round(succeeded / tasks, 4) if tasks else 0.0,
        "elapsed_s": round(elapsed, 3),
        "tasks_per_s": round(tasks / elapsed, 2) if elapsed else 0.0,
        "scheduling_latency": stats,
        "queue_remaining": len(orchestrator.queue),
        "passed": succeeded / tasks >= 0.98 if tasks else False,
        "synthetic": True,
        "note": "真实编排代码的 dry-run 压测；工具调用为模拟，不含生产 LangGraph/Redis/Kafka",
    }


def run_patrol_scale(container: Any, *, devices: int = 10_000, seed: int = 42) -> dict[str, Any]:
    """万台巡检计划/执行记账/覆盖率对账（模拟探测结果，不触碰网络）。"""

    scheduler = container.get("mapping_scheduler")
    targets = [f"sim-dev-{i:06d}" for i in range(devices)]
    started = time.perf_counter()
    plan = scheduler.plan(targets, kind=PatrolKind.FULL_WEEKLY)
    elapsed_plan_ms = (time.perf_counter() - started) * 1000

    # 确定性失败注入：约 2% 目标探测失败；真实执行器应以实际结果调用 record_run
    failed = min(devices, max(0, devices // 50))
    succeeded = devices - failed
    run_started = time.perf_counter()
    run = scheduler.record_run(plan, probed=devices, succeeded=succeeded, failed=failed, status="done")
    elapsed_run_ms = (time.perf_counter() - run_started) * 1000
    coverage = scheduler.coverage(ledger_total=devices)
    unique_targets = len(set(plan.targets))
    reconcile = {
        "planned": plan.target_count,
        "probed": run.probed,
        "succeeded": run.succeeded,
        "failed": run.failed,
        "sum_matches": run.succeeded + run.failed == run.probed,
        "planned_matches_probed": plan.target_count == run.probed,
        "unique_targets": unique_targets,
        "coverage_vs_ledger": round(run.probed / devices, 4) if devices else 0.0,
        "failure_rate": round(run.failed / run.probed, 4) if run.probed else 0.0,
    }
    result = {
        "devices": devices,
        "plan_id": plan.plan_id,
        "shards": len(plan.shards),
        "concurrency": plan.concurrency,
        "profile": plan.profile.value,
        "plan_ms": round(elapsed_plan_ms, 3),
        "run_accounting_ms": round(elapsed_run_ms, 3),
        "run": {"probed": run.probed, "succeeded": run.succeeded, "failed": run.failed, "status": run.status},
        "coverage": coverage,
        "reconcile": reconcile,
        "consistent": all(reconcile[key] for key in ("sum_matches", "planned_matches_probed")) and unique_targets == devices,
        "synthetic": True,
        "note": "模拟探测结果；M17 现场验收需真实扫描器覆盖与台账对账",
    }
    logger.info("巡检规模测量: devices=%d probed=%d failed=%d consistent=%s", devices, run.probed, run.failed, result["consistent"])
    return result


def run_event_scale(
    container: Any, *, events: int = 100_000, batch_size: int = 2_000, seed: int = 42,
) -> dict[str, Any]:
    """事件规模测量：采集→检测出口，统计吞吐、拒绝、唯一 ID 与告警计数。"""

    from campus_aegis.ingestion.adapters.s01_mirror_traffic import MirrorTrafficAdapter
    from campus_aegis.ingestion.base import RawRecord

    pipeline = container.get("ingest_pipeline")
    detection = container.get("detection_pipeline")
    adapter = MirrorTrafficAdapter(config={})
    before = pipeline.stats()
    accepted = 0
    alerts = 0
    unique_ids: set[str] = set()
    duplicates = 0
    detection_sampled = 0
    started = time.perf_counter()
    for offset in range(0, events, batch_size):
        count = min(batch_size, events - offset)
        batch = []
        for index in range(offset, offset + count):
            payload = {
                "src_ip": f"10.{(index // 65536) % 250}.{(index // 256) % 256}.{index % 254 + 1}",
                "dst_ip": "10.0.0.1",
                "dst_port": 443 if index % 3 else 80,
                "proto": "tcp",
                "ts": 1763500000.0 + index,
                "orig_bytes": 512 + (index % 4096),
                "resp_bytes": 1024 + (index % 8192),
                "duration": 0.01 + (index % 100) / 1000,
            }
            # 每 100 条事件带设备标识，触发 L2 行为层；其余仅走 L1/质量门
            if index % 100 == 0:
                payload["device_uuid"] = f"sim-dev-{index % 1000:06d}"
            batch.append(RawRecord(source="acceptance-scale", payload=payload))
        published = pipeline.ingest(adapter, batch)
        accepted += len(published)
        batch_ids = [event.event_id for event in published]
        seen = set(batch_ids)
        duplicates += len(batch_ids) - len(seen) + len(seen & unique_ids)
        unique_ids.update(seen)
        for event in published:
            event_alerts = detection.detect_event(event)
            alerts += len(event_alerts)
            if event.payload.get("device_uuid"):
                detection_sampled += 1
    elapsed = time.perf_counter() - started
    after = pipeline.stats()
    rejected = int(after.get("rejected", 0) - before.get("rejected", 0))
    records = int(after.get("records", 0) - before.get("records", 0))
    events_per_s = accepted / elapsed if elapsed else 0.0
    result = {
        "offered": events,
        "records_parsed": records,
        "accepted": accepted,
        "rejected": rejected,
        "duplicate_event_ids": duplicates,
        "unique_event_ids": len(unique_ids),
        "alerts": alerts,
        "detection_l2_sampled": detection_sampled,
        "elapsed_s": round(elapsed, 3),
        "events_per_s": round(events_per_s, 2),
        "projected_per_day": int(round(events_per_s * 86400)),
        "batch_size": batch_size,
        "masked_fields": int(after.get("masked_fields", 0) - before.get("masked_fields", 0)),
        "reconcile": {
            "accepted_plus_rejected_matches_records": accepted + rejected == records,
            "unique_ids_match_accepted": len(unique_ids) == accepted,
            "duplicates": duplicates,
        },
        "consistent": accepted + rejected == records and len(unique_ids) == accepted and duplicates == 0,
        "synthetic": True,
        "note": "合成流量；M16 现场验收需真实流量峰值、Kafka 集群与连续 24h 对账",
    }
    logger.info("事件规模测量: offered=%d accepted=%d rejected=%d eps=%.1f consistent=%s",
                events, accepted, rejected, events_per_s, result["consistent"])
    return result


def run_response_scale(
    container: Any, *, responses: int = 100, seed: int = 42,
) -> dict[str, Any]:
    """端到端响应时延（t0 检测 → t4 验证），stub PEP，M12 的本机参考口径。"""

    soar = container.get("soar_engine")
    latencies: list[float] = []
    successes = 0
    failures = 0
    started = time.perf_counter()
    for index in range(responses):
        response = soar.respond(
            target=f"sim-response-{index:05d}",
            tscore=30.0,
            confidence=0.95,
            asset_ids=[f"sim-response-{index:05d}"],
            playbook_name="pb_fastpath_contain_compromised_host",
            trace_id=f"acceptance-response-{seed}-{index}",
            run_slow_path=False,
        )
        record = response.get("record") or {}
        if record.get("success"):
            successes += 1
        else:
            failures += 1
        value = record.get("timings_ms") or {}
        if "t_detect" in value and "t_verify" in value:
            latencies.append(round(value["t_verify"] - value["t_detect"], 3))
    elapsed = time.perf_counter() - started
    stats = summarize(latencies)
    result = {
        "responses": responses,
        "successes": successes,
        "failures": failures,
        "success_rate": round(successes / responses, 4) if responses else 0.0,
        "elapsed_s": round(elapsed, 3),
        "latency": stats,
        "within_5s": stats["p95_ms"] <= 5000.0,
        "pep_backend": container.settings.zerotrust.pep.backend,
        "synthetic": True,
        "note": "stub PEP 的编排时延；M12 验收需真实设备生效（PacketFence/Cilium/OpenZiti）与回执",
    }
    logger.info("响应规模测量: responses=%d success=%.3f p95=%.1fms", responses, result["success_rate"], stats["p95_ms"])
    return result


def run_acceptance_scale(
    container: Any,
    *,
    devices: int = 10_000,
    events: int = 100_000,
    responses: int = 100,
    seed: int = 42,
    out_dir: str | Path | None = None,
) -> dict[str, Any]:
    """执行三项规模测量并写出可复核 JSON/Markdown。"""

    started = time.perf_counter()
    report: dict[str, Any] = {
        "run_id": f"acceptance-{utcnow().strftime('%Y%m%dT%H%M%S')}",
        "generated_at": utcnow().isoformat(),
        "synthetic": True,
        "acceptance_eligible": False,
        "environment": {
            "app_version": __version__,
            "python": platform.python_version(),
            "platform": platform.platform(),
            "processor": platform.processor() or platform.machine(),
            "deployment_mode": container.settings.app.deployment_mode.value,
            "runtime_profile": container.settings.app.runtime_profile,
            "pep_backend": container.settings.zerotrust.pep.backend,
            "seed": seed,
        },
        "configuration": {"devices": devices, "events": events, "responses": responses},
        "suites": {},
        "limitations": [
            "巡检为模拟探测，未访问真实网络",
            "事件为合成流量，未接真实 Zeek/Suricata/Kafka 集群",
            "响应使用 stub PEP，未证明真实设备生效时延与回执",
            "单机结果不构成 M12/M16/M17 现场验收",
        ],
    }
    report["suites"]["patrol"] = run_patrol_scale(container, devices=devices, seed=seed)
    report["suites"]["events"] = run_event_scale(container, events=events, seed=seed)
    report["suites"]["response"] = run_response_scale(container, responses=responses, seed=seed)
    report["duration_s"] = round(time.perf_counter() - started, 3)
    report["summary"] = {
        "patrol_consistent": report["suites"]["patrol"]["consistent"],
        "events_consistent": report["suites"]["events"]["consistent"],
        "response_within_5s": report["suites"]["response"]["within_5s"],
        "events_per_s": report["suites"]["events"]["events_per_s"],
        "response_p95_ms": report["suites"]["response"]["latency"]["p95_ms"],
        "all_local_checks_passed": all([
            report["suites"]["patrol"]["consistent"],
            report["suites"]["events"]["consistent"],
            report["suites"]["response"]["within_5s"],
        ]),
    }
    if out_dir is not None:
        target = Path(out_dir).expanduser()
        target.mkdir(parents=True, exist_ok=True)
        json_path = target / "acceptance_scale.json"
        md_path = target / "acceptance_scale.md"
        _atomic_write(json_path, json.dumps(report, ensure_ascii=False, indent=1))
        _atomic_write(md_path, _markdown(report))
        hashes = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in (json_path, md_path)}
        history_path = target / "history.jsonl"
        with history_path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps({
                "run_id": report["run_id"], "generated_at": report["generated_at"],
                "configuration": report["configuration"], "summary": report["summary"],
                "artifacts": hashes,
            }, ensure_ascii=False, sort_keys=True) + "\n")
        sums_path = target / "SHA256SUMS"
        _atomic_write(sums_path, "\n".join(f"{digest}  {name}" for name, digest in sorted(hashes.items())) + "\n")
        report["artifacts"] = {"json": str(json_path), "markdown": str(md_path),
                               "history": str(history_path), "sha256sums": str(sums_path)}
    return report


def _atomic_write(path: Path, text: str) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    temporary.replace(path)


def _markdown(report: dict[str, Any]) -> str:
    patrol = report["suites"]["patrol"]
    events = report["suites"]["events"]
    response = report["suites"]["response"]
    lines = [
        "# 验收规模测量（本机合成，不可作为现场验收）",
        "",
        f"- 生成时间：{report['generated_at']}",
        f"- 环境：{report['environment']['platform']} / Python {report['environment']['python']} / 模式 {report['environment']['deployment_mode']}",
        f"- seed：{report['environment']['seed']}",
        "",
        "| 套件 | 规模 | 结果 | 对账 |",
        "|---|---|---|---|",
        f"| 巡检 | {patrol['devices']} 台 | probed={patrol['run']['probed']} / succeeded={patrol['run']['succeeded']} / failed={patrol['run']['failed']} | {'✅' if patrol['consistent'] else '❌'} |",
        f"| 事件 | {events['offered']} 条 | accepted={events['accepted']} / rejected={events['rejected']} / {events['events_per_s']} 条/s | {'✅' if events['consistent'] else '❌'} |",
        f"| 响应 | {response['responses']} 次 | p50={response['latency']['p50_ms']}ms / p95={response['latency']['p95_ms']}ms / 成功率={response['success_rate']} | {'✅' if response['within_5s'] else '❌'} |",
        "",
        "## 边界",
        "",
        *[f"- {item}" for item in report["limitations"]],
        "",
        "本报告 `acceptance_eligible=false`：仅证明本机链路可运行且计数可对账。",
    ]
    return "\n".join(lines) + "\n"
