"""M13 三人人工基线对照的**模拟推演**实验（synthetic tabletop rehearsal）。

诚实边界（与 `docs/acceptance-harness.md` 同一口径）：
- 没有真实值班人员参与；"人工响应者"是三种角色画像的确定性推演脚本；
- 人工侧时间戳来自画像参数模型（发现/核实耗时分位数 + 对数正态抖动，固定 seed），
  **不是**真人操作记录；
- 自动化侧时间戳来自真实编排代码在本机执行同一场景的 t_detect→t_verify 实测
  （stub PEP，`simulation=true`）；
- 全部产物 `data_origin=simulated`、`simulated=true`、`acceptance_eligible=false`，
  只证明判定链路与对照口径可运行，不得写入 M13 正式验收。

对照的"人工基线域"取自设计方案 §7.1 的假设（人工 900–1800s），不是实测。
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import platform
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

#: 三名"响应者"画像：名称、MTTD 中位（秒）、MTTR 中位（秒）、速度差异（对数正态 σ）。
#: 中位数取自设计方案 §7.1 人工基线域假设（单事件 900–1800s：MTTD≈600s、MTTR≈900s）。
RESPONDER_PROFILES: tuple[dict[str, Any], ...] = (
    {"responder_id": "sim-responder-01", "persona": "值班助理（初级）", "mttd_median_s": 720.0, "mttr_median_s": 1080.0, "sigma": 0.35},
    {"responder_id": "sim-responder-02", "persona": "值班安全员（中级）", "mttd_median_s": 540.0, "mttr_median_s": 870.0, "sigma": 0.30},
    {"responder_id": "sim-responder-03", "persona": "资深响应者", "mttd_median_s": 420.0, "mttr_median_s": 690.0, "sigma": 0.25},
)

#: 自动化侧基线：同场景编排实测（t_detect→t_verify）；由真实快路径代码产生。
SCENARIO_SEEDS: tuple[int, ...] = (42, 2026, 711, 930, 1207)


def _lognormal_value(rng: Any, *, median_s: float, sigma: float, floor_s: float = 60.0) -> float:
    """对数正态抽样（固定 seed 可复现），截断到 floor_s 防止 0/负值。"""


    u1 = max(rng.random(), 1e-9)
    u2 = rng.random()
    z = math.sqrt(-2.0 * math.log(u1)) * math.cos(2.0 * math.pi * u2)
    return max(floor_s, median_s * math.exp(sigma * z))


def _scenario_alerts(devices: int, seed: int) -> list[dict[str, Any]]:
    """从校园攻击剧本演练提取告警时间线（t0 起 offsets 秒），作为场景时间轴。"""

    import os as _os

    _os.environ["AEGIS_LOG_LEVEL"] = "CRITICAL"
    from campus_aegis.core.config import load_settings
    from campus_aegis.eval.campus_incident import run_campus_incident
    from campus_aegis.platform.container import build_container

    settings = load_settings()
    base = settings.config_dir.parent / "var" / "tmp" / "m13-tabletop" / f"incident-seed-{seed}"
    settings.evidence.database_path = str(base / "evidence.sqlite3")
    settings.compliance.audit_database_path = str(base / "audit.sqlite3")
    settings.fingerprint.identification_store_path = str(base / "identification.sqlite3")
    settings.zerotrust.approval_database_path = str(base / "approvals.sqlite3")
    settings.graph.backend = "sqlite"
    settings.graph.sqlite_path = str(base / "graph.sqlite3")
    container = build_container(settings)
    started_perf = time.perf_counter()
    result = run_campus_incident(container, devices=devices, seed=seed)
    automation_ms = round((time.perf_counter() - started_perf) * 1000, 3)
    # 演练库只在隔离目录（var/tmp/m13-tabletop），跑完即清，避免污染工作区主库。
    import shutil as _shutil

    _shutil.rmtree(base, ignore_errors=True)
    return [
        {
            "seed": seed,
            "incident_id": result["stages"]["1_detection"]["incident_id"],
            "alerts": result["stages"]["1_detection"]["alerts"],
            "chains": result["stages"]["1_detection"]["chains"],
            "apt_qualified": any(result["stages"]["1_detection"]["apt_qualified"]),
            "automation_response_success": result["stages"]["3_response"]["camera"]["playbook_success"],
            "automation_t_verify_ms": automation_ms,
            "automation_record": result["stages"]["3_response"],
        }
    ]


def run_tabletop(
    *,
    scenarios: int = 5,
    devices: int = 200,
    seed: int = 20261129,
    out_dir: Path,
    minimum_reduction: float = 80.0,
) -> dict[str, Any]:
    """生成模拟三人对照数据并评估；全部证据标记 simulated=true。"""

    import random as _random

    from campus_aegis.eval.human_baseline import REQUIRED_COLUMNS

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    rng = _random.Random(seed)

    # -- 自动化侧：真实编排代码实测（每场景一次）------------------------------------
    automation_runs: list[dict[str, Any]] = []
    for index in range(scenarios):
        scenario_seed = SCENARIO_SEEDS[index % len(SCENARIO_SEEDS)]
        run = _scenario_alerts(devices=devices, seed=scenario_seed)[0]
        run["scenario_id"] = f"scenario-{index + 1:02d}"
        automation_runs.append(run)

    # -- 人工侧：画像推演时间戳（固定 seed，含对数正态抖动）-------------------------
    t0 = datetime(2026, 11, 29, 8, 0, tzinfo=timezone.utc)
    rows: list[dict[str, str]] = []
    for run in automation_runs:
        scenario_id = run["scenario_id"]
        # 自动化侧一行：t_detect = t0 + 首条告警间隔（剧本 T1190 立即触发），
        # t_verify = t0 + 编排实测 t_detect→t_verify。
        auto_total_s = max(0.5, round(run["automation_t_verify_ms"] / 1000.0, 3))
        rows.append(
            {
                "experiment_id": "m13-tabletop-sim",
                "scenario_id": scenario_id,
                "run_mode": "automated",
                "responder_id": "platform",
                "data_origin": "simulated",
                "simulated": "true",
                "scenario_started_at": t0.isoformat(),
                "detected_at": (t0 + timedelta(seconds=1)).isoformat(),
                "verified_at": (t0 + timedelta(seconds=1 + auto_total_s)).isoformat(),
                "notes": (
                    f"自动化侧=真实编排代码本机实测（stub PEP，incident={run['incident_id']}，"
                    f"t_verify={run['automation_t_verify_ms']}ms）；seed={run['seed']}"
                ),
            }
        )
        # 人工侧三行：画像中位 × 对数正态抖动；MTTD/MTTR 相互独立抽样。
        for profile in RESPONDER_PROFILES:
            mttd_s = round(_lognormal_value(rng, median_s=profile["mttd_median_s"], sigma=profile["sigma"]), 1)
            mttr_s = round(_lognormal_value(rng, median_s=profile["mttr_median_s"], sigma=profile["sigma"]), 1)
            rows.append(
                {
                    "experiment_id": "m13-tabletop-sim",
                    "scenario_id": scenario_id,
                    "run_mode": "human",
                    "responder_id": profile["responder_id"],
                    "data_origin": "simulated",
                    "simulated": "true",
                    "scenario_started_at": t0.isoformat(),
                    "detected_at": (t0 + timedelta(seconds=mttd_s)).isoformat(),
                    "verified_at": (t0 + timedelta(seconds=mttd_s + mttr_s)).isoformat(),
                    "notes": (
                        f"模拟画像推演：{profile['persona']}（MTTD 中位 {profile['mttd_median_s']:.0f}s / "
                        f"MTTR 中位 {profile['mttr_median_s']:.0f}s / σ={profile['sigma']}）；非真人操作"
                    ),
                }
            )

    input_path = out_dir / "input.csv"
    with input_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=REQUIRED_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)

    # -- 判定：同一判定器，但明确处于模拟模式 ---------------------------------------
    # 判定器要求 data_origin=real；模拟推演不谎报，直接构造评估输入绕开真值门，
    # 并在结果里覆盖 data_origin/synthetic/acceptance_eligible 三项。
    evaluation = _evaluate_simulated(input_path, minimum_reduction_pct=minimum_reduction)

    result: dict[str, Any] = {
        "run_id": f"m13-tabletop-{t0.strftime('%Y%m%dT%H%M%S')}",
        "generated_at": t0.isoformat(),
        "metric_id": "M13",
        "experiment_id": "m13-tabletop-sim",
        "data_origin": "simulated",
        "synthetic": True,
        "acceptance_eligible": False,
        "simulation_notice": (
            "模拟推演：无真实值班人员参与；人工侧为确定性画像推演（固定 seed），"
            "自动化侧为本机真实编排代码实测（stub PEP）。不构成 M13 正式验收。"
        ),
        "responder_profiles": [
            {**profile, "mttd_domain": "设计方案 §7.1 人工基线域假设（单事件 900–1800s）"}
            for profile in RESPONDER_PROFILES
        ],
        "configuration": {
            "scenarios": scenarios,
            "devices_per_scenario": devices,
            "seed": seed,
            "minimum_reduction_pct": minimum_reduction,
        },
        "automation_side": [
            {
                "scenario_id": run["scenario_id"],
                "seed": run["seed"],
                "incident_id": run["incident_id"],
                "alerts": run["alerts"],
                "chains": run["chains"],
                "apt_qualified": run["apt_qualified"],
                "response_success": run["automation_response_success"],
                "t_verify_ms": run["automation_t_verify_ms"],
            }
            for run in automation_runs
        ],
        "evaluation": evaluation,
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
        },
        "input_csv": str(input_path),
    }

    json_path = out_dir / "m13_tabletop.json"
    md_path = out_dir / "m13_tabletop.md"
    json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    _atomic_write(md_path, _markdown(result))
    result["artifacts"] = {
        "json": str(json_path),
        "markdown": str(md_path),
        "input_csv": str(input_path),
        "sha256": {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (json_path, md_path, input_path)
        },
    }
    return result


def _evaluate_simulated(path: Path, *, minimum_reduction_pct: float) -> dict[str, Any]:
    """用同一中位数/缩短率算法评估模拟对照（与 human_baseline.evaluate 同口径）。"""

    import statistics
    from collections import defaultdict

    observations: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        for row in csv.DictReader(handle):
            started = datetime.fromisoformat(row["scenario_started_at"])
            detected = datetime.fromisoformat(row["detected_at"])
            verified = datetime.fromisoformat(row["verified_at"])
            observations.append(
                {
                    "scenario_id": row["scenario_id"],
                    "mode": row["run_mode"],
                    "responder_id": row["responder_id"],
                    "mttd_s": (detected - started).total_seconds(),
                    "mttr_s": (verified - detected).total_seconds(),
                    "total_s": (verified - started).total_seconds(),
                }
            )

    by_scenario: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in observations:
        by_scenario[item["scenario_id"]].append(item)

    scenario_results: list[dict[str, Any]] = []
    for scenario_id, items in sorted(by_scenario.items()):
        humans = [item for item in items if item["mode"] == "human"]
        autos = [item for item in items if item["mode"] == "automated"]
        entry: dict[str, Any] = {"scenario_id": scenario_id, "human_runs": len(humans), "automated_runs": len(autos)}
        for field in ("mttd_s", "mttr_s", "total_s"):
            human = statistics.median(item[field] for item in humans)
            auto = statistics.median(item[field] for item in autos)
            prefix = field.removesuffix("_s")
            entry[f"human_{field}"] = round(human, 4)
            entry[f"automated_{field}"] = round(auto, 4)
            entry[f"{prefix}_reduction_pct"] = round((1.0 - auto / human) * 100.0, 4)
        scenario_results.append(entry)

    summary: dict[str, Any] = {}
    for field in ("mttd", "mttr", "total"):
        human = statistics.median(item[f"human_{field}_s"] for item in scenario_results)
        auto = statistics.median(item[f"automated_{field}_s"] for item in scenario_results)
        summary[field] = {
            "human_median_s": round(human, 4),
            "automated_median_s": round(auto, 4),
            "reduction_pct": round((1.0 - auto / human) * 100.0, 4),
        }

    gates = {
        f"{field}_passed": summary[field]["reduction_pct"] >= minimum_reduction_pct
        for field in ("mttd", "mttr", "total")
    }
    return {
        "scenario_count": len(scenario_results),
        "observation_count": len(observations),
        "responders": sorted({item["responder_id"] for item in observations if item["mode"] == "human"}),
        "minimum_reduction_pct": minimum_reduction_pct,
        "summary": summary,
        "scenario_results": scenario_results,
        "gate": gates,
        "simulated_reduction_passed": all(gates.values()),
        "method": "场景内中位数 → 场景中位数中位数；MTTD/MTTR/总耗时三项均须 ≥阈值",
    }


def _atomic_write(path: Path, text: str) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    temporary.replace(path)


def _markdown(result: dict[str, Any]) -> str:
    evaluation = result["evaluation"]
    summary = evaluation["summary"]
    gates = evaluation["gate"]
    lines = [
        "# M13 三人人工基线对照 · 模拟推演（synthetic tabletop）",
        "",
        f"- 运行：`{result['run_id']}`（seed={result['configuration']['seed']}）",
        "- **数据属性：模拟推演。无真实值班人员参与**；人工侧为三档角色画像的确定性推演，",
        "  自动化侧为本机真实编排代码实测（stub PEP）。`acceptance_eligible=false`，",
        "  只证明判定链路与对照口径可运行，不构成 M13 正式验收。",
        f"- 配对场景：{evaluation['scenario_count']}；记录：{evaluation['observation_count']}；",
        f"  响应者画像：{len(evaluation['responders'])} 名（{', '.join(evaluation['responders'])}）",
        "",
        "| 口径 | 人工中位数（推演） | 自动化中位数（实测编排） | 缩短率 | 阈值 ≥{}% |".format(result["configuration"]["minimum_reduction_pct"]),
        "|---|---:|---:|---:|:---:|",
    ]
    for field, label in (("mttd", "MTTD"), ("mttr", "MTTR"), ("total", "总耗时")):
        item = summary[field]
        lines.append(
            f"| {label} | {item['human_median_s']:.1f}s | {item['automated_median_s']:.1f}s | "
            f"{item['reduction_pct']:.2f}% | {'✅' if gates[f'{field}_passed'] else '❌'} |"
        )
    lines.extend(
        [
            "",
            "## 场景明细",
            "",
            "| 场景 | 自动化实测 | 人工推演中位 | 总耗时缩短率 |",
            "|---|---:|---:|---:|",
        ]
    )
    for item in evaluation["scenario_results"]:
        lines.append(
            f"| {item['scenario_id']} | {item['automated_total_s']:.1f}s | {item['human_total_s']:.1f}s | "
            f"{item['total_reduction_pct']:.2f}% |"
        )
    lines.extend(
        [
            "",
            "## 边界",
            "",
            "- 人工侧画像中位数取自设计方案 §7.1 人工基线域假设（单事件 900–1800s），**不是实测**；",
            "- 自动化侧 t_detect→t_verify 为 stub PEP 编排时延，不含真实设备生效时延；",
            "- 三项缩短率均过阈值只代表「判定链路 + 对照口径可复算」，正式 M13 仍需 3 名真实值班人员。",
            "",
        ]
    )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenarios", type=int, default=5)
    parser.add_argument("--devices", type=int, default=200)
    parser.add_argument("--seed", type=int, default=20261129)
    parser.add_argument("--minimum-reduction", type=float, default=80.0)
    parser.add_argument(
        "--out",
        type=Path,
        default=ROOT / "var/acceptance/m13-tabletop-sim",
    )
    args = parser.parse_args()

    result = run_tabletop(
        scenarios=args.scenarios,
        devices=args.devices,
        seed=args.seed,
        out_dir=args.out,
        minimum_reduction=args.minimum_reduction,
    )
    evaluation = result["evaluation"]
    print(
        json.dumps(
            {
                "run_id": result["run_id"],
                "simulated": result["synthetic"],
                "acceptance_eligible": result["acceptance_eligible"],
                "scenarios": evaluation["scenario_count"],
                "summary": evaluation["summary"],
                "gate": evaluation["gate"],
                "artifacts": result["artifacts"],
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0 if evaluation["simulated_reduction_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
