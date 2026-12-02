"""指标门禁（设计方案 §7.3：离线评测入 CI 门禁，回归不达标禁止上线；§8 阶段门禁）。

阈值口径：
  - 默认以**任务书阈值**判定（§7.2 明确"验收判定仍以任务书阈值为准"）；
  - `--strict` 时以**设计目标值**判定（工程承诺余量）；
  - M3 为双阈值（召回率 ≥90% / 误报率 ≤5%），两个都必须满足。
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from typing import Any

from pydantic import Field

from campus_aegis.core.logging import get_logger
from campus_aegis.eval.report import EvaluationReport, MetricOutcome
from campus_aegis.models.base import AegisModel
from campus_aegis.observability.metrics_registry import MetricCatalog

logger = get_logger(__name__)

_THRESHOLD_RE = re.compile(r"([≥≤><]=?)\s*([-+]?\d+(?:\.\d+)?)")


class GateRow(AegisModel):
    """单条门禁判定。"""

    metric_id: str
    name: str
    predictor: str
    values: list[float | None] = Field(default_factory=list)
    thresholds: list[str] = Field(default_factory=list)
    passed: bool | None = None
    margins: list[float | None] = Field(default_factory=list)
    reason: str = ""


class GateResult(AegisModel):
    """门禁结论。"""

    passed: bool = False
    threshold_source: str = "task_book"  # task_book / design_target
    acceptance_guard: bool = False  # true 时拒绝合成/演示数据集通过验收门禁
    rows: list[GateRow] = Field(default_factory=list)
    failures: list[str] = Field(default_factory=list)
    missing: list[str] = Field(default_factory=list)

    def to_markdown(self) -> str:
        lines = ["| 指标 | 名称 | 预测器 | 实测 | 阈值 | 余量 | 判定 |", "|---|---|---|---|---|---|---|"]
        for row in self.rows:
            values = " / ".join("n/a" if v is None else f"{v}" for v in row.values)
            margins = " / ".join("n/a" if m is None else f"{m:+.2f}" for m in row.margins)
            verdict = {True: "✅ PASS", False: "❌ FAIL", None: "— N/A"}[row.passed]
            lines.append(f"| {row.metric_id} | {row.name} | {row.predictor} | {values} | {' 且 '.join(row.thresholds)} | {margins} | {verdict} |")
        return "\n".join(lines)


def parse_thresholds(expression: str) -> list[tuple[str, float]]:
    """解析 `≥90% / ≤5%`、`≤5s`、`≥10 万条` 等表达式为 [(op, bound)]。"""

    found = _THRESHOLD_RE.findall(expression or "")
    normalized: list[tuple[str, float]] = []
    for op, value in found:
        mapping = {"≥": ">=", "≤": "<=", ">": ">", "<": "<", ">=": ">=", "<=": "<="}
        normalized.append((mapping.get(op, op), float(value)))
    return normalized


def parse_thresholds_units(expression: str, unit: str = "percent") -> list[tuple[str, float]]:
    """按指标单位换算阈值：ms 的 ``5s → 5000``、count 的 ``10 万 → 100000``。

    保留 :func:`parse_thresholds` 的原始数值契约（测试与历史报告依赖），本函数只供
    门禁/指标台账做单位一致的比较。
    """

    thresholds = parse_thresholds(expression)
    if unit == "ms" and "ms" not in expression.lower() and re.search(r"\d\s*s\b", expression):
        return [(op, bound * 1000.0) for op, bound in thresholds]
    if unit == "count" and "万" in expression:
        return [(op, bound * 10000.0) for op, bound in thresholds]
    return thresholds


def _check(op: str, value: float, bound: float) -> bool:
    return {">=": value >= bound, "<=": value <= bound, ">": value > bound, "<": value < bound}[op]


def evaluate_gate(
    report: EvaluationReport,
    *,
    metrics: Sequence[str] | None = None,
    predictor: str = "fusion",
    strict: bool = False,
    acceptance: bool = False,
    catalog: MetricCatalog | None = None,
) -> GateResult:
    """对报告执行门禁判定。

    Args:
        metrics: 需要判定的指标（默认取报告中出现的全部指标）。
        predictor: 以哪个预测器的结果作为平台指标（默认 `fusion`，即完整分层融合链路）。
        strict: True 时以设计目标值判定（工程余量承诺）。
        acceptance: True 时增加验收级守护——数据集 ``acceptance_eligible=false``
            （合成/演示/未双人标注）即使数值达标也不得通过。
    """

    catalog = catalog or MetricCatalog()
    wanted = list(metrics) if metrics else sorted({o.metric_id for o in report.outcomes}, key=lambda m: int(m[1:]))
    result = GateResult(threshold_source="design_target" if strict else "task_book", acceptance_guard=acceptance)

    for metric_id in wanted:
        definition = catalog.get(metric_id)
        expression = definition.design_target if strict else definition.threshold
        thresholds = parse_thresholds_units(expression, definition.unit)
        outcome = _select_outcome(report, metric_id, predictor)
        if outcome is None:
            result.missing.append(metric_id)
            result.rows.append(
                GateRow(metric_id=metric_id, name=definition.name, predictor=predictor, passed=None, reason="报告中无该指标结果")
            )
            continue
        values = [outcome.primary_value, outcome.secondary_value]
        if metric_id == "M2":
            # M2's two acceptance values are owner Top-1 and location Top-1. Keep using
            # the explicit detail field when reading legacy reports whose secondary value
            # represented owner Top-3 instead of location.
            location = outcome.detail.get("location_top1_accuracy")
            values[1] = round(100 * location, 4) if location is not None else None
            if len(thresholds) == 1:
                thresholds = thresholds * 2
        margins: list[float | None] = []
        passed_all = True
        if not thresholds:
            passed_all = None  # type: ignore[assignment]
            result.rows.append(
                GateRow(metric_id=metric_id, name=definition.name, predictor=outcome.predictor, values=values, thresholds=[expression], passed=None, reason="阈值不可解析，需人工判定")
            )
            continue
        for index, (op, bound) in enumerate(thresholds):
            value = values[index] if index < len(values) else None
            if value is None:
                passed_all = False
                margins.append(None)
                continue
            ok = _check(op, value, bound)
            margins.append(round(value - bound, 3) if op in {">=", ">"} else round(bound - value, 3))
            passed_all = passed_all and ok
        row = GateRow(
            metric_id=metric_id,
            name=definition.name,
            predictor=outcome.predictor,
            values=values[: len(thresholds)],
            thresholds=[f"{op}{bound}" for op, bound in thresholds],
            passed=bool(passed_all),
            margins=margins,
            reason="" if passed_all else f"{metric_id} 未达{'设计目标' if strict else '任务书阈值'}",
        )
        result.rows.append(row)
        if not passed_all:
            result.failures.append(row.reason)

    if acceptance and not bool(report.dataset_summary.get("acceptance_eligible", False)):
        result.failures.append(
            "验收守护：数据集 acceptance_eligible=false（合成/演示/未完成双人标注的数据不能作为验收依据）"
        )
    result.passed = not result.failures and not result.missing
    level = "设计目标（strict）" if strict else "任务书阈值"
    logger.info("门禁判定（%s，predictor=%s，acceptance=%s）: %s",
                level, predictor, acceptance, "PASS" if result.passed else f"FAIL {result.failures}")
    return result


def _select_outcome(report: EvaluationReport, metric_id: str, predictor: str) -> MetricOutcome | None:
    direct = report.outcome(metric_id, predictor)
    if direct is not None:
        return direct
    if metric_id == "M1":
        return None
    candidates = report.outcomes_for(metric_id)
    if not candidates:
        return None
    preferred = [o for o in candidates if o.predictor in {"", "platform", "han", "shadow"}]
    return (preferred or candidates)[0]


def gate_summary(result: GateResult) -> dict[str, Any]:
    return {
        "passed": result.passed,
        "threshold_source": result.threshold_source,
        "acceptance_guard": result.acceptance_guard,
        "failures": result.failures,
        "missing": result.missing,
        "rows": [r.to_json_dict() for r in result.rows],
    }


def metrics_from_names(names: Iterable[str]) -> list[str]:
    return [n.strip().upper() for n in names if n.strip()]
