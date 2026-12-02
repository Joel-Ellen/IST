"""连续运行对账（接口 / 巡检 / 报告 / 审计 / 回执）。

每个周期执行并核对：
- **接口**：健康、资产、指标、告警、审批延迟、报告统计、回执哈希链、审计链；
- **巡检**：计划 → 执行记账（probed/succeeded/failed）→ 覆盖率；
- **报告**：真实 ReportEngine 渲染并核对输出文件存在与哈希；
- **审计**：链增长、完整性校验、热副本逐 ID 对账；
- **回执**：stub 处置的 enforce/verify 回执与动作 ID 对账。

本模块是**本机连续运行对账**，可注入一次失败验证对账能发现问题；不替代生产 7×24。
"""

from __future__ import annotations

import hashlib
import json
import random
import time
from pathlib import Path
from typing import Any

from campus_aegis.compliance.audit.reconcile import Reconciler
from campus_aegis.compliance.reports.engine import DEFAULT_TEMPLATES
from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.mapping.scheduler import PatrolKind
from campus_aegis.models.report import ReportRequest, ReportType
from campus_aegis.observability.bench import summarize
from campus_aegis.version import __version__

logger = get_logger(__name__)


API_PROBES: tuple[tuple[str, str], ...] = (
    ("health", "/health"),
    ("assets", "/api/v1/assets?limit=5"),
    ("metrics", "/api/v1/meta/metrics"),
    ("alerts", "/api/v1/alerts?limit=5"),
    ("approvals_latency", "/api/v1/approvals/latency"),
    ("report_stats", "/api/v1/reports/stats"),
    ("receipts_verify", "/api/v1/receipts/verify"),
    ("audit_verify", "/api/v1/audit/verify"),
)


def run_continuous_reconciliation(
    container: Any,
    *,
    cycles: int = 3,
    devices_per_cycle: int = 100,
    out_dir: str | Path | None = None,
    client: Any = None,
    inject_failure: bool = False,
    interval_s: float = 0.0,
    seed: int = 42,
) -> dict[str, Any]:
    """执行 N 个周期并返回逐周期与汇总对账结果；``interval_s`` 控制周期节奏。"""

    from campus_aegis.api.app import create_app

    if cycles < 1:
        raise ValueError("cycles 必须 >= 1")
    rng = random.Random(seed)
    own_client = client is None
    if own_client:
        from fastapi.testclient import TestClient

        context = TestClient(create_app(container=container))
        client = context.__enter__()
    try:
        result = _run_cycles(
            container, client, cycles=cycles, devices_per_cycle=devices_per_cycle,
            inject_failure=inject_failure, interval_s=interval_s, rng=rng, seed=seed,
        )
    finally:
        if own_client:
            context.__exit__(None, None, None)
    if out_dir is not None:
        target = Path(out_dir).expanduser()
        target.mkdir(parents=True, exist_ok=True)
        json_path = target / "continuous_reconciliation.json"
        md_path = target / "continuous_reconciliation.md"
        _atomic_write(json_path, json.dumps(result, ensure_ascii=False, indent=1))
        _atomic_write(md_path, _markdown(result))
        hashes = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in (json_path, md_path)}
        history_path = target / "history.jsonl"
        with history_path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps({
                "run_id": result["run_id"], "generated_at": result["generated_at"],
                "summary": result["summary"], "artifacts": hashes,
            }, ensure_ascii=False, sort_keys=True) + "\n")
        sums_path = target / "SHA256SUMS"
        _atomic_write(sums_path, "\n".join(f"{digest}  {name}" for name, digest in sorted(hashes.items())) + "\n")
        result["artifacts"] = {"json": str(json_path), "markdown": str(md_path),
                               "history": str(history_path), "sha256sums": str(sums_path)}
    return result


def _run_cycles(
    container: Any, client: Any, *, cycles: int, devices_per_cycle: int,
    inject_failure: bool, interval_s: float, rng: random.Random, seed: int,
) -> dict[str, Any]:
    scheduler = container.get("mapping_scheduler")
    report_engine = container.get("report_engine")
    audit = container.get("audit_chain")
    receipts = container.get("receipt_store")
    recon = Reconciler()
    cycle_reports: list[dict[str, Any]] = []
    unique_targets: set[str] = set()
    naive_probed = 0
    started = time.perf_counter()

    for index in range(cycles):
        cycle = {"cycle": index + 1, "started_at": utcnow().isoformat()}
        # -- 巡检 ---------------------------------------------------------------------
        targets = [f"cycle{index}-dev-{number:04d}" for number in range(devices_per_cycle)]
        unique_targets.update(targets)
        plan = scheduler.plan(targets, kind=PatrolKind.INCREMENTAL_DAILY)
        failed = rng.randrange(0, max(1, devices_per_cycle // 20))
        run = scheduler.record_run(plan, probed=devices_per_cycle,
                                   succeeded=devices_per_cycle - failed, failed=failed)
        naive_probed += run.probed
        cycle["patrol"] = {
            "plan_id": plan.plan_id,
            "planned": plan.target_count,
            "probed": run.probed,
            "succeeded": run.succeeded,
            "failed": run.failed,
            "coverage": scheduler.coverage(ledger_total=devices_per_cycle),
            "consistent": plan.target_count == run.probed == run.succeeded + run.failed,
        }

        # -- 处置 + 回执 ---------------------------------------------------------------
        response = container.get("soar_engine").respond(
            target=f"cycle{index}-response-target",
            tscore=30.0,
            confidence=0.95,
            asset_ids=[f"cycle{index}-response-target"],
            playbook_name="pb_fastpath_contain_compromised_host",
            trace_id=f"reconcile-{seed}-{index}",
            run_slow_path=False,
        )
        record = response.get("record") or {}
        expected_actions = [item.get("action_id") for item in record.get("action_results") or []
                            if item.get("action_id") and item.get("tool") != "approval"]
        receipt_reconcile = receipts.reconcile(expected_action_ids=expected_actions,
                                               record_id=record.get("record_id"))
        cycle["response"] = {
            "record_id": record.get("record_id"),
            "success": bool(record.get("success")),
            "actions": len(expected_actions),
            "receipt_reconcile": receipt_reconcile,
        }

        # -- 报告 ---------------------------------------------------------------------
        report_request = ReportRequest(
            report_id=f"reconcile-rpt-{seed}-{index}",
            report_type=ReportType.ASSET_LEDGER,
            template=DEFAULT_TEMPLATES[ReportType.ASSET_LEDGER.value],
            scope={"campus": "本机连续运行对账", "period": f"cycle-{index + 1}"},
            renderer="markdown",
            trace_id=f"reconcile-{seed}-{index}",
        )
        report = report_engine.generate(report_request, {
            "stats": {"total_assets": devices_per_cycle, "managed": devices_per_cycle - failed,
                      "shadow": 0, "isolated": 0, "by_type": []},
            "metrics": {"M1": "n/a（连续运行对账不评测识别精度）"},
        })
        output_path = Path(report.output_uri) if report.output_uri else None
        report_ok = report.status in {"succeeded", "degraded"} and output_path is not None and output_path.exists()
        cycle["report"] = {
            "report_id": report.report_id,
            "status": report.status,
            "renderer": report.renderer_used,
            "output": report.output_uri,
            "sha256": hashlib.sha256(output_path.read_bytes()).hexdigest() if output_path and output_path.exists() else None,
            "consistent": report_ok,
        }

        # -- 审计 + 热副本对账 ---------------------------------------------------------
        audit.append(category="chain_integrity", actor="acceptance-harness",
                     action="continuous_reconciliation_cycle", target=f"cycle-{index + 1}",
                     params={"cycle": index + 1, "patrol_plan": plan.plan_id, "report_id": report.report_id,
                             "record_id": record.get("record_id")},
                     trace_id=f"reconcile-{seed}-{index}")
        integrity = audit.verify_integrity()
        records = audit.records(limit=100_000)
        replica_ids = [item.record_id for item in records]
        if inject_failure and index == cycles - 1 and replica_ids:
            replica_ids = replica_ids[:-1]  # 故意缺失一条，验证对账能发现
        audit_reconcile = recon.reconcile(records, replica_ids)
        cycle["audit"] = {
            "records": len(records),
            "integrity": integrity,
            "reconcile": audit_reconcile,
            "failure_injected": bool(inject_failure and index == cycles - 1),
        }

        # -- 接口探针 -----------------------------------------------------------------
        probes: dict[str, Any] = {}
        failures = 0
        latencies: list[float] = []
        for name, path in API_PROBES:
            started_probe = time.perf_counter()
            try:
                response_obj = client.get(path, headers={"x-trace-id": f"reconcile-{seed}-{index}-{name}"})
                status = response_obj.status_code
                body_ok = status < 400
            except Exception as exc:  # noqa: BLE001 - 连续对账需记录而非中断
                status = None
                body_ok = False
                response_obj = None
                logger.warning("连续对账接口探针异常 name=%s err=%s", name, exc)
            elapsed = (time.perf_counter() - started_probe) * 1000
            latencies.append(elapsed)
            if not body_ok:
                failures += 1
            probes[name] = {"path": path, "status": status, "ok": body_ok,
                            "latency_ms": round(elapsed, 3),
                            "body_keys": sorted(response_obj.json())[:8] if body_ok and response_obj is not None
                            and response_obj.headers.get("content-type", "").startswith("application/json") else []}
        cycle["api"] = {
            "probes": probes,
            "failures": failures,
            "latency": summarize(latencies),
            "all_ok": failures == 0,
        }

        cycle["consistent"] = all([
            cycle["patrol"]["consistent"],
            cycle["response"]["receipt_reconcile"]["consistent"],
            cycle["report"]["consistent"],
            bool(cycle["audit"]["integrity"].get("consistent")),
            cycle["api"]["all_ok"],
        ])
        if cycle["audit"]["failure_injected"]:
            cycle["failure_detected"] = not cycle["audit"]["reconcile"]["consistent"]
        cycle_reports.append(cycle)
        if interval_s > 0 and index < cycles - 1:
            time.sleep(interval_s)

    elapsed_s = round(time.perf_counter() - started, 3)
    injected = [c for c in cycle_reports if c["audit"].get("failure_injected")]
    api_calls = len(cycle_reports) * len(API_PROBES)
    api_failures = sum(c["api"]["failures"] for c in cycle_reports)
    report_failures = sum(1 for c in cycle_reports if not c["report"]["consistent"])
    response_failures = sum(1 for c in cycle_reports if not c["response"]["receipt_reconcile"]["consistent"])
    final_audit = cycle_reports[-1]["audit"]["reconcile"] if cycle_reports else {}
    audit_primary = int(final_audit.get("primary_count") or 0)
    audit_diff = int(final_audit.get("diff_count") or 0)
    summary = {
        "cycles": len(cycle_reports),
        "all_cycles_consistent": all(c["consistent"] for c in cycle_reports),
        "api_calls": api_calls,
        "api_failures": api_failures,
        "api_success_rate": round((api_calls - api_failures) / api_calls, 6) if api_calls else 0.0,
        "report_attempts": len(cycle_reports),
        "report_failures": report_failures,
        "report_success_rate": round((len(cycle_reports) - report_failures) / len(cycle_reports), 6)
        if cycle_reports else 0.0,
        "audit_failures": sum(1 for c in cycle_reports if not c["audit"]["integrity"].get("consistent")),
        "audit_records": audit_primary,
        "audit_diff_records": audit_diff,
        "audit_completeness": round((audit_primary - audit_diff) / audit_primary, 6) if audit_primary else 0.0,
        "response_attempts": len(cycle_reports),
        "receipt_failures": response_failures,
        "response_success_rate": round((len(cycle_reports) - response_failures) / len(cycle_reports), 6)
        if cycle_reports else 0.0,
        "injected_failure_detected": all(c.get("failure_detected") for c in injected) if injected else None,
        "naive_probed_sum": naive_probed,
        "unique_probed_targets": len(unique_targets),
        "naive_vs_unique_delta": naive_probed - len(unique_targets),
        "duration_s": elapsed_s,
        "metric_gates": {
            "M11": response_failures / len(cycle_reports) <= 0.10 if cycle_reports else False,
            "M15": api_failures / api_calls <= 0.005 if api_calls else False,
            "M18": report_failures / len(cycle_reports) <= 0.01 if cycle_reports else False,
            "M19": audit_diff / audit_primary <= 0.001 if audit_primary else False,
        },
    }
    if injected:
        summary["all_cycles_consistent"] = summary["all_cycles_consistent"] and bool(summary["injected_failure_detected"])
    return {
        "run_id": f"continuous-{utcnow().strftime('%Y%m%dT%H%M%S')}",
        "generated_at": utcnow().isoformat(),
        "synthetic": True,
        "acceptance_eligible": False,
        "environment": {
            "app_version": __version__,
            "deployment_mode": container.settings.app.deployment_mode.value,
            "runtime_profile": container.settings.app.runtime_profile,
            "pep_backend": container.settings.zerotrust.pep.backend,
            "seed": seed,
        },
        "configuration": {"cycles": cycles, "devices_per_cycle": devices_per_cycle,
                          "inject_failure": inject_failure},
        "cycles": cycle_reports,
        "summary": summary,
        "limitations": [
            "接口探针使用进程内 FastAPI TestClient，不是真实网络/网关",
            "巡检为模拟执行记账，未接真实扫描器",
            "PEP 为 stub，回执为 simulated；报告落在本机 var/reports",
            "不构成 7×24 生产长稳或现场验收",
        ],
    }


def _atomic_write(path: Path, text: str) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    temporary.replace(path)


def _markdown(result: dict[str, Any]) -> str:
    summary = result["summary"]
    lines = [
        "# 连续运行对账（本机合成，不可作为现场验收）",
        "",
        f"- 运行：{result['run_id']}",
        f"- 周期：{summary['cycles']} / 总耗时：{summary['duration_s']}s",
        f"- 接口失败：{summary['api_failures']} / 报告失败：{summary['report_failures']} / 审计失败：{summary['audit_failures']} / 回执失败：{summary['receipt_failures']}",
        f"- 注入失败被检出：{summary['injected_failure_detected']}",
        "",
        "| 周期 | 巡检 | 回执 | 报告 | 审计 | 接口 | 一致 |",
        "|---|---|---|---|---|---|---|",
    ]
    for cycle in result["cycles"]:
        lines.append(
            f"| {cycle['cycle']} | {cycle['patrol']['probed']} | "
            f"{'✅' if cycle['response']['receipt_reconcile']['consistent'] else '❌'} | "
            f"{'✅' if cycle['report']['consistent'] else '❌'} | "
            f"{'✅' if cycle['audit']['integrity'].get('consistent') else '❌'} | "
            f"{'✅' if cycle['api']['all_ok'] else '❌'} | "
            f"{'✅' if cycle['consistent'] else '❌'} |"
        )
    lines += ["", "## 边界", "", *[f"- {item}" for item in result["limitations"]], ""]
    return "\n".join(lines)
