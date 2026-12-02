"""Build one auditable M1-M19 matrix from the latest reproducible evidence artifacts."""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from campus_aegis.observability.metrics_registry import MetricCatalog


def _load(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"缺少验收证据: {path}")
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"验收证据不是 JSON 对象: {path}")
    return payload


def _outcome(report: dict[str, Any], metric_id: str) -> dict[str, Any]:
    for item in report.get("outcomes", []):
        if item.get("metric_id") == metric_id:
            return item
    raise ValueError(f"报告中缺少 {metric_id}")


def _format_number(value: float) -> str:
    if float(value).is_integer():
        return str(int(value))
    return f"{value:.4f}".rstrip("0").rstrip(".")


def _display(values: Sequence[float], units: Sequence[str]) -> str:
    return " / ".join(
        f"{_format_number(float(value))}{units[index] if index < len(units) else ''}"
        for index, value in enumerate(values)
    )


def build_current_acceptance_matrix(
    root: Path,
    *,
    data_sources: int,
    agent_roles: int,
    deployment_modes: int,
) -> dict[str, Any]:
    """Load current evidence and classify numerical success separately from formal acceptance."""

    root = Path(root)
    asset_path = root / "var/eval/asset-eval-20000-v3/latest.json"
    security_path = root / "var/acceptance/security-20261129-v3/latest.json"
    kev_path = root / "var/eval/cisa-kev-300-m4/latest.json"
    unsw_path = root / "var/eval/unsw-nb15-m7-m9/evaluation.json"
    m10_path = root / "var/acceptance/m10-20261129/agent_task_scale.json"
    reconcile_path = root / "var/acceptance/reconcile-100cycles-20261129/continuous_reconciliation.json"
    scale_path = root / "var/acceptance/local-20261124/acceptance_scale.json"
    m13_path = root / "var/acceptance/m13-field-study/m13_human_baseline.json"
    m13_sim_path = root / "var/acceptance/m13-tabletop-sim/m13_tabletop.json"
    m1_public_path = root / "var/eval/unsw2016-m1-trained/latest.json"

    asset = _load(asset_path)
    security = _load(security_path)
    kev = _load(kev_path)
    unsw = _load(unsw_path)
    m13_sim = _load(m13_sim_path) if m13_sim_path.exists() else None
    m10 = _load(m10_path)
    reconcile = _load(reconcile_path)
    scale = _load(scale_path)
    continuous = reconcile["summary"]
    scale_suites = scale["suites"]

    mode_checks = []
    for path in sorted((root / "var/local-lab").glob("d*-check.txt")):
        payload = _load(path)
        mode_checks.append(
            {
                "mode": payload.get("mode"),
                "ok": payload.get("summary", {}).get("ok", 0),
                "failed": payload.get("summary", {}).get("failed", 0),
                "unverified": payload.get("summary", {}).get("unverified", 0),
                "evidence": str(path.relative_to(root)),
            }
        )

    catalog = MetricCatalog()
    rows: list[dict[str, Any]] = []

    def add(
        metric_id: str,
        values: Sequence[float] | None,
        *,
        units: Sequence[str] = ("%", "%", "%"),
        samples: int | None,
        evidence: Path | Sequence[Path],
        evidence_kind: str,
        acceptance_eligible: bool,
        caveat: str,
        detail: dict[str, Any] | None = None,
    ) -> None:
        definition = catalog.get(metric_id)
        evidence_paths = [evidence] if isinstance(evidence, Path) else list(evidence)
        relative_evidence = [str(path.relative_to(root)) for path in evidence_paths]
        if values is None:
            threshold_passed = None
            actual = "未实测"
        else:
            primary = float(values[0])
            secondary = float(values[1]) if len(values) > 1 else None
            additional = [float(item) for item in values[2:]]
            threshold_passed = MetricCatalog._passes(definition, primary, secondary, additional)
            actual = _display(values, units)
        formal_passed = threshold_passed is True and acceptance_eligible
        rows.append(
            {
                "metric_id": metric_id,
                "name": definition.name,
                "threshold": definition.threshold,
                "values": list(values) if values is not None else None,
                "actual": actual,
                "samples": samples,
                "threshold_passed": threshold_passed,
                "acceptance_eligible": acceptance_eligible,
                "formal_passed": formal_passed,
                "evidence_kind": evidence_kind,
                "evidence": relative_evidence,
                "caveat": caveat,
                "detail": detail or {},
            }
        )

    m1, m2, m3 = (_outcome(asset, metric) for metric in ("M1", "M2", "M3"))
    add(
        "M1", [m1["primary_value"]], samples=m1["samples"], evidence=[asset_path, m1_public_path],
        evidence_kind="synthetic_pass_real_public_red_flag", acceptance_eligible=False,
        caveat=(
            "20,000 台十类型合成集的独立 test 有 11,087 台并过线；但真实公开 UNSW 2016 "
            "物理设备留出集仅 3 类，M1 只有 38.5%，暴露跨设备泛化不足，不能签核。"
        ),
        detail={"real_public_device_heldout_accuracy_pct": 38.5, "real_public_classes": 3, "real_public_samples": 3270},
    )
    add(
        "M2", [m2["primary_value"], 100 * m2["detail"]["location_top1_accuracy"]],
        samples=m2["samples"], evidence=asset_path, evidence_kind="synthetic_offline",
        acceptance_eligible=False, caveat="归属与位置均过阈值，但事实标签和可观测图证据为合成。",
    )
    add(
        "M3", [m3["primary_value"], m3["secondary_value"]], samples=m3["samples"],
        evidence=asset_path, evidence_kind="synthetic_offline", acceptance_eligible=False,
        caveat="全量 20,000 台合成影子预埋；需要现场未知设备盲测复核。",
    )

    for metric_id in ("M5", "M6"):
        item = _outcome(security, metric_id)
        values = [item["primary_value"]]
        caveats = {
            "M5": "960 个高危资产-漏洞候选宇宙，误报率过阈值；仍是合成金标准。",
            "M6": "160 个隔离留出风险标签，阈值只在 80 个校准样本上拟合；仍是合成专家标签。",
        }
        add(
            metric_id, values, samples=item["samples"], evidence=security_path,
            evidence_kind="synthetic_security", acceptance_eligible=False, caveat=caveats[metric_id],
        )

    kev_m4 = _outcome(kev, "M4")
    add(
        "M4", [kev_m4["primary_value"]], samples=kev_m4["samples"],
        evidence=[kev_path, security_path], evidence_kind="real_catalog_synthetic_assets",
        acceptance_eligible=False,
        caveat=(
            "300 个真实 CISA KEV CVE（SHA-256 校验快照）经被动匹配流水线全部检出；"
            "但资产/SBOM 为按产品生成的合成行，不是 Vulhub 利用验证，也不是校园资产清单。"
        ),
        detail={"catalog_size": kev.get("dataset_summary", {}).get("vulnerabilities")},
    )

    m8_item = _outcome(security, "M8")
    add(
        "M8", [m8_item["primary_value"]], samples=m8_item["samples"], evidence=security_path,
        evidence_kind="synthetic_security", acceptance_eligible=False,
        caveat="20 条合成攻击链（含碎片化跨设备剧本）全部命中；剧本仍为合成，缺真实跨域剧本盲测。",
    )

    add(
        "M7", [100 * unsw["M7"]["holdout"]["accuracy"], 100 * unsw["M7"]["holdout"]["f1"]],
        samples=unsw["M7"]["holdout"]["samples"], evidence=unsw_path, evidence_kind="real_public_benchmark",
        acceptance_eligible=False, caveat="真实公开 UNSW-NB15 隔离留出集；不是校园流量或现场验收集。",
    )
    add(
        "M9", [100 * unsw["M9"]["holdout"]["recall"], 100 * unsw["M9"]["holdout"]["false_positive_rate"]],
        samples=unsw["M9"]["holdout"]["samples"], evidence=unsw_path, evidence_kind="real_public_benchmark",
        acceptance_eligible=False, caveat="真实公开基准中的低慢类别代理；缺少校园 30 天长窗与 APT 盲测。",
    )
    add(
        "M10", [100 * m10["success_rate"]], samples=m10["tasks"], evidence=m10_path,
        evidence_kind="local_dry_run", acceptance_eligible=False,
        caveat="10,000 个真实编排代码 dry-run；工具调用为模拟，未接生产 LangGraph/Redis/Kafka。",
    )
    add(
        "M11", [100 * continuous["response_success_rate"]], samples=continuous["response_attempts"],
        evidence=reconcile_path, evidence_kind="local_simulation", acceptance_eligible=False,
        caveat="100 次 stub PEP 回执对账；缺少真实 PacketFence/Cilium/OpenZiti 设备侧生效证据。",
    )
    add(
        "M12", [scale_suites["response"]["latency"]["mean_ms"]], units=("ms",),
        samples=scale_suites["response"]["responses"], evidence=scale_path, evidence_kind="local_simulation",
        acceptance_eligible=False, caveat="平均 173.864ms 为 stub PEP 本机编排时延，不是设备侧端到端生效时延。",
    )

    if m13_path.exists():
        m13 = _load(m13_path)
        add(
            "M13", [m13["summary"]["total"]["reduction_pct"]], samples=m13["observation_count"],
            evidence=m13_path, evidence_kind="real_parallel_study",
            acceptance_eligible=bool(m13.get("acceptance_eligible")),
            caveat="三名真实值班人员配对实验；MTTD、MTTR 与总耗时均须通过。",
            detail={"phase_gate": m13.get("gate")},
        )
    elif m13_sim is not None:
        evaluation = m13_sim["evaluation"]
        sim_gate = evaluation["gate"]
        add(
            "M13", [evaluation["summary"]["total"]["reduction_pct"]], samples=evaluation["observation_count"],
            evidence=[m13_sim_path, root / "var/acceptance/m13-field-study/input.csv"],
            evidence_kind="simulated_tabletop_rehearsal", acceptance_eligible=False,
            caveat=(
                "模拟推演：无真实值班人员；人工侧为三档角色画像推演（§7.1 人工基线域假设 900–1800s），"
                "自动化侧为本机真实编排代码实测（stub PEP）。三项缩短率均过阈值，"
                "证明判定链路与对照口径可复算；正式 M13 仍需 3 名真实值班人员时间戳。"
            ),
            detail={
                "summary": evaluation["summary"],
                "phase_gate": sim_gate,
                "responder_profiles": m13_sim.get("responder_profiles"),
                "automation_side": m13_sim.get("automation_side"),
            },
        )
    else:
        add(
            "M13", None, samples=None, evidence=root / "var/acceptance/m13-field-study/input.csv",
            evidence_kind="awaiting_real_parallel_study", acceptance_eligible=False,
            caveat="采集模板和严格判定器已就绪；仍缺三名真实值班人员的带时区时间戳。",
        )

    m14_all_modes_loaded = len(mode_checks) == deployment_modes and all(item["failed"] == 0 for item in mode_checks)
    add(
        "M14", [data_sources, agent_roles, deployment_modes], units=(" 类", " 角色", " 模式"),
        samples=data_sources + agent_roles + deployment_modes,
        evidence=[item_path for item_path in sorted((root / "var/local-lab").glob("d*-check.txt"))],
        evidence_kind="implementation_configuration", acceptance_eligible=m14_all_modes_loaded,
        caveat="数量与四模式加载可静态验收；每个本地模式仍有 2 项外部系统联调未验证，不等同于生产就绪。",
        detail={"mode_checks": mode_checks},
    )
    add(
        "M15", [100 * continuous["api_success_rate"]], samples=continuous["api_calls"],
        evidence=reconcile_path, evidence_kind="in_process_continuous", acceptance_eligible=False,
        caveat="800 次 FastAPI TestClient 探针全成功；缺少真实网关混沌与 7×24 长稳。",
    )
    add(
        "M16", [scale_suites["events"]["accepted"]], units=(" 条",),
        samples=scale_suites["events"]["records_parsed"], evidence=scale_path,
        evidence_kind="local_synthetic_capacity", acceptance_eligible=False,
        caveat="单次接收 100,000 条合成事件；不是连续 24h 真实流量，不采用外推日处理量签核。",
    )
    add(
        "M17", [scale_suites["patrol"]["reconcile"]["unique_targets"]], units=(" 台",),
        samples=scale_suites["patrol"]["devices"], evidence=scale_path, evidence_kind="local_simulation",
        acceptance_eligible=False, caveat="10,000 个唯一模拟巡检目标；未接真实扫描器与授权网段。",
    )
    add(
        "M18", [100 * continuous["report_success_rate"]], samples=continuous["report_attempts"],
        evidence=reconcile_path, evidence_kind="local_continuous", acceptance_eligible=False,
        caveat="本机连续生成 100/100 份 Markdown 报告；缺少跨进程月度生产账本。",
    )
    add(
        "M19", [100 * continuous["audit_completeness"]], samples=continuous["audit_records"],
        evidence=reconcile_path, evidence_kind="local_memory_reconcile", acceptance_eligible=False,
        caveat="600 条内存审计链与副本零差异；缺少真实 immudb/WORM 与跨机房副本。",
    )

    rows.sort(key=lambda item: int(item["metric_id"][1:]))
    threshold_passed = sum(item["threshold_passed"] is True for item in rows)
    measured = sum(item["threshold_passed"] is not None for item in rows)
    formal_passed = sum(item["formal_passed"] for item in rows)
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "project_root": str(root),
        "classification_rule": (
            "threshold_passed 只表示当前证据的数值过线；formal_passed 还要求 acceptance_eligible=true。"
            "合成、公开基准、本机 stub/TestClient 结果不得冒充校园现场验收。"
        ),
        "summary": {
            "metrics": len(rows),
            "measured": measured,
            "threshold_passed": threshold_passed,
            "threshold_failed": sum(item["threshold_passed"] is False for item in rows),
            "not_measured": sum(item["threshold_passed"] is None for item in rows),
            "formal_passed": formal_passed,
            "formal_pending": len(rows) - formal_passed,
            "known_real_data_red_flags": 1,
        },
        "metrics": rows,
    }


def record_matrix_actuals(matrix: dict[str, Any], ledger_path: Path) -> None:
    """Record measured values with provenance while preserving acceptance eligibility."""

    catalog = MetricCatalog(persist_path=Path(ledger_path))
    for row in matrix["metrics"]:
        values = row["values"]
        if not values:
            continue
        catalog.record_actual(
            row["metric_id"],
            float(values[0]),
            secondary=float(values[1]) if len(values) > 1 else None,
            additional=[float(item) for item in values[2:]] if len(values) > 2 else None,
            provenance={
                "generated_at": matrix["generated_at"],
                "acceptance_eligible": row["acceptance_eligible"],
                "evidence_kind": row["evidence_kind"],
                "evidence": row["evidence"],
                "caveat": row["caveat"],
            },
        )


def write_acceptance_matrix(matrix: dict[str, Any], output_dir: Path) -> tuple[Path, Path]:
    """Write JSON and a compact Chinese Markdown review."""

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "acceptance_matrix.json"
    markdown_path = output_dir / "acceptance_matrix.md"
    json_path.write_text(json.dumps(matrix, ensure_ascii=False, indent=2), encoding="utf-8")
    summary = matrix["summary"]
    lines = [
        "# CampusAegis M1–M19 当前验收矩阵",
        "",
        f"生成时间：`{matrix['generated_at']}`",
        "",
        "> 数值过线与正式验收是两件事。合成、公开基准、本机 stub/TestClient 只算工程证据，不能替代校园现场签核。",
        "",
        "## 汇总结论",
        "",
        f"- 已测：{summary['measured']}/19；数值过线：{summary['threshold_passed']}/{summary['measured']}；未实测：{summary['not_measured']}。",
        f"- 具备正式验收资格并通过：{summary['formal_passed']}/19；仍待真实现场/人工证据：{summary['formal_pending']}。",
        f"- 已知真实数据红旗：{summary['known_real_data_red_flags']}（M1 跨物理设备泛化）。",
        "",
        "## 逐项核对",
        "",
        "| 指标 | 当前实测 | 要求 | 数值 | 正式验收 | 证据属性 | 主要缺口 |",
        "|---|---:|---:|:---:|:---:|---|---|",
    ]
    for row in matrix["metrics"]:
        threshold_mark = {True: "✅", False: "❌", None: "—"}[row["threshold_passed"]]
        formal_mark = "✅" if row["formal_passed"] else "⏳"
        lines.append(
            f"| {row['metric_id']} {row['name']} | {row['actual']} | {row['threshold']} | {threshold_mark} | "
            f"{formal_mark} | `{row['evidence_kind']}` | {row['caveat']} |"
        )
    lines.extend(
        [
            "",
            "## 证据索引",
            "",
        ]
    )
    for row in matrix["metrics"]:
        lines.append(f"- **{row['metric_id']}**：" + "；".join(f"`{path}`" for path in row["evidence"]))
    lines.append("")
    markdown_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, markdown_path
