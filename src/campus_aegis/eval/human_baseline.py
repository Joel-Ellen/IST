"""M13 三人真实值班基线对照实验的采集、校验与判定。

该模块只接受明确标记为真实、非模拟的时间戳记录。模板本身不带任何成绩；只有完成
至少三名不同响应者与自动化平台的同场景配对后，才会计算 MTTD/MTTR/总耗时缩短率。
"""

from __future__ import annotations

import csv
import json
import statistics
from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path
from typing import Any

REQUIRED_COLUMNS = (
    "experiment_id",
    "scenario_id",
    "run_mode",
    "responder_id",
    "data_origin",
    "simulated",
    "scenario_started_at",
    "detected_at",
    "verified_at",
    "notes",
)


class HumanBaselineError(ValueError):
    """Raised when an M13 input cannot support an auditable comparison."""


def write_human_baseline_template(
    path: Path,
    *,
    scenarios: int = 10,
    responders: int = 3,
    experiment_id: str = "m13-field-study",
) -> Path:
    """Write an empty study worksheet; blank evidence fields deliberately cannot pass evaluation."""

    if scenarios < 1 or responders < 3:
        raise HumanBaselineError("模板至少需要 1 个场景和 3 名人工响应者")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=REQUIRED_COLUMNS)
        writer.writeheader()
        for index in range(1, scenarios + 1):
            scenario_id = f"scenario-{index:02d}"
            writer.writerow(
                {
                    "experiment_id": experiment_id,
                    "scenario_id": scenario_id,
                    "run_mode": "automated",
                    "responder_id": "platform",
                    "data_origin": "",
                    "simulated": "",
                    "scenario_started_at": "",
                    "detected_at": "",
                    "verified_at": "",
                    "notes": "",
                }
            )
            for responder in range(1, responders + 1):
                writer.writerow(
                    {
                        "experiment_id": experiment_id,
                        "scenario_id": scenario_id,
                        "run_mode": "human",
                        "responder_id": f"responder-{responder:02d}",
                        "data_origin": "",
                        "simulated": "",
                        "scenario_started_at": "",
                        "detected_at": "",
                        "verified_at": "",
                        "notes": "",
                    }
                )
    return path


def _parse_timestamp(value: str, *, row_number: int, field: str) -> datetime:
    text = value.strip()
    if not text:
        raise HumanBaselineError(f"第 {row_number} 行缺少 {field}")
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    try:
        timestamp = datetime.fromisoformat(text)
    except ValueError as exc:
        raise HumanBaselineError(f"第 {row_number} 行 {field} 不是 ISO-8601 时间: {value!r}") from exc
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise HumanBaselineError(f"第 {row_number} 行 {field} 必须带时区")
    return timestamp


def _is_false(value: str) -> bool:
    return value.strip().lower() in {"false", "0", "no"}


def _median(values: Iterable[float]) -> float:
    materialized = list(values)
    if not materialized:
        raise HumanBaselineError("无法对空样本计算中位数")
    return float(statistics.median(materialized))


def _reduction(human_seconds: float, automated_seconds: float) -> float:
    if human_seconds <= 0:
        raise HumanBaselineError("人工基线耗时必须大于 0 秒")
    return round((1.0 - automated_seconds / human_seconds) * 100.0, 4)


def evaluate_human_baseline(
    path: Path,
    *,
    minimum_responders: int = 3,
    minimum_reduction_pct: float = 80.0,
) -> dict[str, Any]:
    """Validate and evaluate a real paired M13 study.

    A scenario is eligible only when it contains at least one automated run and observations from
    every required human responder. The final comparison uses a median within each scenario and a
    median across scenarios so one extreme incident cannot dominate the result.
    """

    path = Path(path)
    if minimum_responders < 3:
        raise HumanBaselineError("M13 至少需要 3 名不同的人工响应者")
    if not path.exists():
        raise HumanBaselineError(f"输入文件不存在: {path}")

    observations: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        missing = [column for column in REQUIRED_COLUMNS if column not in (reader.fieldnames or [])]
        if missing:
            raise HumanBaselineError(f"CSV 缺少列: {', '.join(missing)}")
        for row_number, row in enumerate(reader, start=2):
            mode = row["run_mode"].strip().lower()
            if mode not in {"human", "automated"}:
                raise HumanBaselineError(f"第 {row_number} 行 run_mode 必须为 human 或 automated")
            if row["data_origin"].strip().lower() != "real":
                raise HumanBaselineError(f"第 {row_number} 行 data_origin 必须明确为 real")
            if not _is_false(row["simulated"]):
                raise HumanBaselineError(f"第 {row_number} 行 simulated 必须明确为 false")
            experiment_id = row["experiment_id"].strip()
            scenario_id = row["scenario_id"].strip()
            responder_id = row["responder_id"].strip()
            if not experiment_id or not scenario_id or not responder_id:
                raise HumanBaselineError(f"第 {row_number} 行实验、场景和响应者标识不得为空")
            started = _parse_timestamp(row["scenario_started_at"], row_number=row_number, field="scenario_started_at")
            detected = _parse_timestamp(row["detected_at"], row_number=row_number, field="detected_at")
            verified = _parse_timestamp(row["verified_at"], row_number=row_number, field="verified_at")
            if not started <= detected <= verified:
                raise HumanBaselineError(f"第 {row_number} 行时间顺序必须满足 started ≤ detected ≤ verified")
            observations.append(
                {
                    "experiment_id": experiment_id,
                    "scenario_id": scenario_id,
                    "mode": mode,
                    "responder_id": responder_id,
                    "mttd_s": (detected - started).total_seconds(),
                    "mttr_s": (verified - detected).total_seconds(),
                    "total_s": (verified - started).total_seconds(),
                }
            )
    if not observations:
        raise HumanBaselineError("CSV 没有实验记录")
    experiments = {item["experiment_id"] for item in observations}
    if len(experiments) != 1:
        raise HumanBaselineError("一次评估只能包含一个 experiment_id")

    human_responders = {item["responder_id"] for item in observations if item["mode"] == "human"}
    if len(human_responders) < minimum_responders:
        raise HumanBaselineError(
            f"人工响应者不足：需要 {minimum_responders} 名，实际 {len(human_responders)} 名"
        )

    by_scenario: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in observations:
        by_scenario[item["scenario_id"]].append(item)

    scenario_results: list[dict[str, Any]] = []
    for scenario_id, items in sorted(by_scenario.items()):
        automated = [item for item in items if item["mode"] == "automated"]
        humans = [item for item in items if item["mode"] == "human"]
        scenario_responders = {item["responder_id"] for item in humans}
        if not automated:
            raise HumanBaselineError(f"场景 {scenario_id} 缺少 automated 配对记录")
        if len(scenario_responders) < minimum_responders:
            raise HumanBaselineError(
                f"场景 {scenario_id} 仅有 {len(scenario_responders)} 名人工作答，需要 {minimum_responders} 名"
            )
        result: dict[str, Any] = {
            "scenario_id": scenario_id,
            "human_runs": len(humans),
            "automated_runs": len(automated),
        }
        for field in ("mttd_s", "mttr_s", "total_s"):
            human_value = _median(item[field] for item in humans)
            automated_value = _median(item[field] for item in automated)
            prefix = field.removesuffix("_s")
            result[f"human_{field}"] = round(human_value, 4)
            result[f"automated_{field}"] = round(automated_value, 4)
            result[f"{prefix}_reduction_pct"] = _reduction(human_value, automated_value)
        scenario_results.append(result)

    summary: dict[str, Any] = {}
    for field in ("mttd", "mttr", "total"):
        human_seconds = _median(item[f"human_{field}_s"] for item in scenario_results)
        automated_seconds = _median(item[f"automated_{field}_s"] for item in scenario_results)
        summary[field] = {
            "human_median_s": round(human_seconds, 4),
            "automated_median_s": round(automated_seconds, 4),
            "reduction_pct": _reduction(human_seconds, automated_seconds),
        }

    phase_passed = all(summary[field]["reduction_pct"] >= minimum_reduction_pct for field in ("mttd", "mttr"))
    total_passed = summary["total"]["reduction_pct"] >= minimum_reduction_pct
    passed = phase_passed and total_passed
    return {
        "metric_id": "M13",
        "experiment_id": next(iter(experiments)),
        "source": str(path),
        "data_origin": "real",
        "synthetic": False,
        "acceptance_eligible": True,
        "minimum_responders": minimum_responders,
        "responders": sorted(human_responders),
        "scenario_count": len(scenario_results),
        "observation_count": len(observations),
        "minimum_reduction_pct": minimum_reduction_pct,
        "summary": summary,
        "scenario_results": scenario_results,
        "passed": passed,
        "gate": {
            "mttd_passed": summary["mttd"]["reduction_pct"] >= minimum_reduction_pct,
            "mttr_passed": summary["mttr"]["reduction_pct"] >= minimum_reduction_pct,
            "total_passed": total_passed,
        },
        "method": "场景内中位数，再对场景中位数取中位数；MTTD、MTTR、总耗时均须达到阈值",
    }


def write_human_baseline_report(result: dict[str, Any], output_dir: Path) -> tuple[Path, Path]:
    """Write JSON and Markdown evidence for a completed M13 evaluation."""

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "m13_human_baseline.json"
    markdown_path = output_dir / "m13_human_baseline.md"
    json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    summary = result["summary"]
    lines = [
        "# M13 三人真实值班基线对照实验",
        "",
        f"- 实验：`{result['experiment_id']}`",
        f"- 响应者：{len(result['responders'])} 名（{', '.join(result['responders'])}）",
        f"- 配对场景：{result['scenario_count']}；记录：{result['observation_count']}",
        "- 数据属性：真实、非模拟；验收资格：是",
        f"- 结论：{'通过' if result['passed'] else '未通过'}（阈值 ≥{result['minimum_reduction_pct']}%）",
        "",
        "| 口径 | 人工中位数 | 自动化中位数 | 缩短率 | 达标 |",
        "|---|---:|---:|---:|:---:|",
    ]
    for field, label in (("mttd", "MTTD"), ("mttr", "MTTR"), ("total", "总耗时")):
        item = summary[field]
        lines.append(
            f"| {label} | {item['human_median_s']:.4f}s | {item['automated_median_s']:.4f}s | "
            f"{item['reduction_pct']:.4f}% | {'✅' if result['gate'][f'{field}_passed'] else '❌'} |"
        )
    lines.extend(["", f"方法：{result['method']}。", ""])
    markdown_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, markdown_path
