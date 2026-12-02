"""指标计算（设计方案 §7.2 阈值 vs 设计目标；§7.1 验证方法）。

约定（写入 `docs/evaluation.md`，避免口径歧义）：
  - M1 识别准确率 = 严格 Top-1 准确率；**未识别（None / 转人工）计为错误**，并单独报告 `unresolved_rate`；
  - M2 归属准确率 = owner_org_id Top-1 准确率（同时报告 Top-3 与位置准确率，§5.3 输出 TOP-3 候选）；
  - M3 影子召回率 = TP/(TP+FN)；**误报率 = FP/(FP+TN)**（FPR，主口径），同时报告 FDR = FP/(FP+TN+TP+FN 中被判正的比例) 便于对照；
  - M7 检测准确率/F1 用二分类口径（告警级），由 `binary_report` 计算。
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from typing import Any

from pydantic import Field

from campus_aegis.models.base import AegisModel


class PerClassMetrics(AegisModel):
    """单类别的精确率/召回率/F1 与支持度。"""

    label: str
    support: int = 0
    tp: int = 0
    fp: int = 0
    fn: int = 0
    precision: float = 0.0
    recall: float = 0.0
    f1: float = 0.0


class ClassificationReport(AegisModel):
    """多分类评测报告（M1）。"""

    metric_id: str = "M1"
    samples: int = 0
    correct: int = 0
    accuracy: float = 0.0
    macro_precision: float = 0.0
    macro_recall: float = 0.0
    macro_f1: float = 0.0
    weighted_f1: float = 0.0
    unresolved: int = 0
    unresolved_rate: float = 0.0
    labels: list[str] = Field(default_factory=list)
    per_class: list[PerClassMetrics] = Field(default_factory=list)
    confusion: dict[str, dict[str, int]] = Field(default_factory=dict)
    top_errors: list[dict[str, Any]] = Field(default_factory=list)

    def primary_value(self) -> float:
        """门禁主口径：准确率（百分比）。"""

        return round(self.accuracy * 100, 3)


class BinaryReport(AegisModel):
    """二分类报告（M7 检测 / M9 APT 检出）。"""

    metric_id: str = "M7"
    samples: int = 0
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    accuracy: float = 0.0
    precision: float = 0.0
    recall: float = 0.0
    f1: float = 0.0
    false_positive_rate: float = 0.0

    def primary_value(self) -> float:
        return round(self.accuracy * 100, 3)


class ShadowReport(AegisModel):
    """影子资产发现报告（M3：召回率 ≥90% / 误报率 ≤5%）。"""

    metric_id: str = "M3"
    devices: int = 0
    true_shadow: int = 0
    detected: int = 0
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0
    recall: float = 0.0
    false_positive_rate: float = 0.0  # FP/(FP+TN) 主口径
    false_discovery_rate: float = 0.0  # FP/(FP+TP) 参考口径
    precision: float = 0.0
    missed: list[str] = Field(default_factory=list)
    false_alarms: list[str] = Field(default_factory=list)
    by_reason: dict[str, int] = Field(default_factory=dict)

    def primary_value(self) -> float:
        return round(self.recall * 100, 3)

    def secondary_value(self) -> float:
        return round(self.false_positive_rate * 100, 3)


class AttributionReport(AegisModel):
    """归属与位置识别报告（M2：≥90%）。"""

    metric_id: str = "M2"
    samples: int = 0
    owner_top1: int = 0
    owner_top3: int = 0
    location_top1: int = 0
    owner_accuracy: float = 0.0
    owner_top3_accuracy: float = 0.0
    location_accuracy: float = 0.0
    unresolved: int = 0
    mean_confidence: float = 0.0
    needs_confirmation: int = 0
    per_org: dict[str, int] = Field(default_factory=dict)

    def primary_value(self) -> float:
        """门禁主口径：归属 Top-1 准确率（%）。位置准确率同时报告，二者取较低值做严格判定。"""

        return round(min(self.owner_accuracy, self.location_accuracy) * 100, 3)


class PairDetectionReport(AegisModel):
    """资产-漏洞对检出报告（M4：召回率 ≥95%，精确率参考）。"""

    metric_id: str = "M4"
    truth_pairs: int = 0
    predicted_pairs: int = 0
    tp: int = 0
    fp: int = 0
    fn: int = 0
    recall: float = 0.0
    precision: float = 0.0
    f1: float = 0.0
    missed: list[str] = Field(default_factory=list)
    false_alarms: list[str] = Field(default_factory=list)

    def primary_value(self) -> float:
        return round(self.recall * 100, 3)

    def secondary_value(self) -> float:
        return round(self.precision * 100, 3)


class RiskGradingReport(AegisModel):
    """风险定级报告（M6：与专家等级对照，精确/差一级准确率）。"""

    metric_id: str = "M6"
    samples: int = 0
    correct: int = 0
    within_one: int = 0
    accuracy: float = 0.0
    within_one_accuracy: float = 0.0
    confusion: dict[str, dict[str, int]] = Field(default_factory=dict)
    errors: list[dict[str, Any]] = Field(default_factory=list)

    def primary_value(self) -> float:
        return round(self.accuracy * 100, 3)

    def secondary_value(self) -> float:
        return round(self.within_one_accuracy * 100, 3)


class ChainCorrelationReport(AegisModel):
    """攻击链关联报告（M8：链级召回 ≥85%，精确率为参考）。"""

    metric_id: str = "M8"
    scenarios: int = 0
    truth_chains: int = 0
    predicted_chains: int = 0
    matched: int = 0
    recall: float = 0.0
    precision: float = 0.0
    apt_agreement: float = 0.0
    details: list[dict[str, Any]] = Field(default_factory=list)

    def primary_value(self) -> float:
        return round(self.recall * 100, 3)

    def secondary_value(self) -> float:
        return round(self.precision * 100, 3)


def pair_detection_report(
    truth_pairs: Iterable[tuple[str, str]],
    predicted_pairs: Iterable[tuple[str, str]],
    *,
    metric_id: str = "M4",
) -> PairDetectionReport:
    """资产-漏洞对集合的召回/精确率。"""

    truth = set(truth_pairs)
    found = set(predicted_pairs)
    tp = len(truth & found)
    fp = len(found - truth)
    fn = len(truth - found)
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    return PairDetectionReport(
        metric_id=metric_id,
        truth_pairs=len(truth),
        predicted_pairs=len(found),
        tp=tp, fp=fp, fn=fn,
        recall=round(recall, 4),
        precision=round(precision, 4),
        f1=round(2 * precision * recall / (precision + recall), 4) if (precision + recall) else 0.0,
        missed=[f"{device}:{vuln}" for device, vuln in sorted(truth - found)[:50]],
        false_alarms=[f"{device}:{vuln}" for device, vuln in sorted(found - truth)[:50]],
    )


_LEVEL_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def risk_grading_report(rows: Sequence[dict[str, Any]], *, metric_id: str = "M6") -> RiskGradingReport:
    """专家等级对照；``predicted`` 为 None 表示未产出评估。"""

    correct = within_one = 0
    confusion: dict[str, dict[str, int]] = {}
    errors: list[dict[str, Any]] = []
    for row in rows:
        expected = str(row.get("expected") or "info")
        predicted = row.get("predicted")
        predicted = str(predicted) if predicted is not None else "__unresolved__"
        confusion.setdefault(expected, {})
        confusion[expected][predicted] = confusion[expected].get(predicted, 0) + 1
        if predicted == expected:
            correct += 1
        if predicted in _LEVEL_RANK and expected in _LEVEL_RANK and abs(_LEVEL_RANK[predicted] - _LEVEL_RANK[expected]) <= 1:
            within_one += 1
        if predicted != expected:
            errors.append(row)
    total = len(rows)
    return RiskGradingReport(
        metric_id=metric_id,
        samples=total,
        correct=correct,
        within_one=within_one,
        accuracy=round(correct / total, 4) if total else 0.0,
        within_one_accuracy=round(within_one / total, 4) if total else 0.0,
        confusion=confusion,
        errors=errors[:50],
    )


def chain_correlation_report(details: Sequence[dict[str, Any]], *, metric_id: str = "M8") -> ChainCorrelationReport:
    """按剧本汇总链级召回/精确率；``details`` 由评测器提供匹配结果。"""

    truths = sum(1 for item in details if item.get("truth_alert_ids"))
    predicted = sum(int(item.get("predicted_chains") or 0) for item in details)
    matched = sum(1 for item in details if item.get("matched"))
    apt_items = [item for item in details if item.get("apt_agreement") is not None]
    apt_ok = sum(1 for item in apt_items if item.get("apt_agreement"))
    return ChainCorrelationReport(
        metric_id=metric_id,
        scenarios=len(details),
        truth_chains=truths,
        predicted_chains=predicted,
        matched=matched,
        recall=round(matched / truths, 4) if truths else 0.0,
        precision=round(matched / predicted, 4) if predicted else 0.0,
        apt_agreement=round(apt_ok / len(apt_items), 4) if apt_items else 0.0,
        details=list(details)[:100],
    )


def confusion_matrix(y_true: Sequence[str | None], y_pred: Sequence[str | None], *, labels: Iterable[str] | None = None) -> dict[str, dict[str, int]]:
    """混淆矩阵（行=真实，列=预测；未识别归入 `__unresolved__` 列）。"""

    if len(y_true) != len(y_pred):
        raise ValueError("y_true 与 y_pred 长度不一致")
    resolved = sorted({t for t in y_true if t}) if labels is None else list(labels)
    columns = [*resolved, "__unresolved__"]
    matrix = {t: {c: 0 for c in columns} for t in resolved}
    for truth, pred in zip(y_true, y_pred, strict=False):
        if truth is None:
            continue
        matrix.setdefault(truth, {c: 0 for c in columns})
        matrix[truth][pred if pred in resolved else "__unresolved__"] += 1
    return matrix


def multiclass_report(
    y_true: Sequence[str | None],
    y_pred: Sequence[str | None],
    *,
    metric_id: str = "M1",
    labels: Iterable[str] | None = None,
    errors: Iterable[dict[str, Any]] | None = None,
    top_errors: int = 10,
) -> ClassificationReport:
    """多分类评测（准确率 / 宏平均 / 加权 F1 / 混淆矩阵）。"""

    if len(y_true) != len(y_pred):
        raise ValueError("y_true 与 y_pred 长度不一致")
    resolved_labels = sorted({t for t in y_true if t}) if labels is None else sorted(set(labels))
    total = len(y_true)
    correct = sum(1 for t, p in zip(y_true, y_pred, strict=False) if t is not None and t == p)
    unresolved = sum(1 for p in y_pred if p is None)

    per_class: list[PerClassMetrics] = []
    tp_by_label: dict[str, int] = defaultdict(int)
    fp_by_label: dict[str, int] = defaultdict(int)
    fn_by_label: dict[str, int] = defaultdict(int)
    support_by_label: Counter[str] = Counter(t for t in y_true if t)
    for truth, pred in zip(y_true, y_pred, strict=False):
        if truth is not None and truth == pred:
            tp_by_label[truth] += 1
        else:
            if truth is not None:
                fn_by_label[truth] += 1
            if pred is not None:
                fp_by_label[pred] += 1
    for label in resolved_labels:
        tp, fp, fn = tp_by_label[label], fp_by_label[label], fn_by_label[label]
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
        per_class.append(
            PerClassMetrics(
                label=label,
                support=support_by_label[label],
                tp=tp,
                fp=fp,
                fn=fn,
                precision=round(precision, 4),
                recall=round(recall, 4),
                f1=round(f1, 4),
            )
        )
    macro_precision = sum(p.precision for p in per_class) / len(per_class) if per_class else 0.0
    macro_recall = sum(p.recall for p in per_class) / len(per_class) if per_class else 0.0
    macro_f1 = sum(p.f1 for p in per_class) / len(per_class) if per_class else 0.0
    support_total = sum(p.support for p in per_class) or 1
    weighted_f1 = sum(p.f1 * p.support for p in per_class) / support_total

    return ClassificationReport(
        metric_id=metric_id,
        samples=total,
        correct=correct,
        accuracy=round(correct / total, 4) if total else 0.0,
        macro_precision=round(macro_precision, 4),
        macro_recall=round(macro_recall, 4),
        macro_f1=round(macro_f1, 4),
        weighted_f1=round(weighted_f1, 4),
        unresolved=unresolved,
        unresolved_rate=round(unresolved / total, 4) if total else 0.0,
        labels=resolved_labels,
        per_class=per_class,
        confusion=confusion_matrix(y_true, y_pred, labels=resolved_labels),
        top_errors=list(errors or [])[:top_errors],
    )


def binary_report(
    y_true: Sequence[bool],
    y_pred: Sequence[bool],
    *,
    metric_id: str = "M7",
) -> BinaryReport:
    """二分类评测（M7 / M9 通用）。"""

    if len(y_true) != len(y_pred):
        raise ValueError("y_true 与 y_pred 长度不一致")
    tp = sum(1 for t, p in zip(y_true, y_pred, strict=False) if t and p)
    fp = sum(1 for t, p in zip(y_true, y_pred, strict=False) if not t and p)
    tn = sum(1 for t, p in zip(y_true, y_pred, strict=False) if not t and not p)
    fn = sum(1 for t, p in zip(y_true, y_pred, strict=False) if t and not p)
    total = len(y_true) or 1
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    return BinaryReport(
        metric_id=metric_id,
        samples=len(y_true),
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        accuracy=round((tp + tn) / total, 4),
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1=round(2 * precision * recall / (precision + recall), 4) if (precision + recall) else 0.0,
        false_positive_rate=round(fp / (fp + tn), 4) if (fp + tn) else 0.0,
    )


def shadow_report(
    truth_shadow: Iterable[str],
    detected: Iterable[str],
    *,
    all_devices: Iterable[str],
    reasons: dict[str, list[str]] | None = None,
    metric_id: str = "M3",
) -> ShadowReport:
    """影子资产发现评测（M3）。"""

    truth = set(truth_shadow)
    found = set(detected)
    universe = set(all_devices) | truth | found
    tp = len(truth & found)
    fp = len(found - truth)
    fn = len(truth - found)
    tn = len(universe - truth - found)
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    by_reason: dict[str, int] = defaultdict(int)
    for device, device_reasons in (reasons or {}).items():
        if device in found:
            for reason in device_reasons:
                by_reason[reason] += 1
    return ShadowReport(
        metric_id=metric_id,
        devices=len(universe),
        true_shadow=len(truth),
        detected=len(found),
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        recall=round(recall, 4),
        false_positive_rate=round(fpr, 4),
        false_discovery_rate=round(fp / len(found), 4) if found else 0.0,
        precision=round(tp / len(found), 4) if found else 0.0,
        missed=sorted(truth - found)[:50],
        false_alarms=sorted(found - truth)[:50],
        by_reason=dict(sorted(by_reason.items())),
    )


def attribution_report(
    predictions: Sequence[dict[str, Any]],
    truth: Sequence[dict[str, Any]],
    *,
    metric_id: str = "M2",
) -> AttributionReport:
    """归属与位置识别评测（M2）。

    Args:
        predictions: 每项含 `owner_candidates`（按置信度降序的 org_id 列表）、`space_candidates`、`confidence`。
        truth: 每项含 `owner_org_id`、`space_id`。
    """

    if len(predictions) != len(truth):
        raise ValueError("predictions 与 truth 长度不一致")
    total = len(truth)
    owner_top1 = owner_top3 = location_top1 = unresolved = needs_confirmation = 0
    confidence_sum = 0.0
    per_org: Counter[str] = Counter()
    for pred, gt in zip(predictions, truth, strict=False):
        owners = list(pred.get("owner_candidates") or [])
        spaces = list(pred.get("space_candidates") or [])
        confidence = float(pred.get("confidence") or 0.0)
        confidence_sum += confidence
        if confidence and confidence < 0.9:
            needs_confirmation += 1
        target_owner = gt.get("owner_org_id")
        target_space = gt.get("space_id")
        if not owners:
            unresolved += 1
        else:
            if target_owner and owners[0] == target_owner:
                owner_top1 += 1
            if target_owner and target_owner in owners[:3]:
                owner_top3 += 1
            if target_owner:
                per_org[str(target_owner)] += 1
        if spaces and target_space and spaces[0] == target_space:
            location_top1 += 1
    return AttributionReport(
        metric_id=metric_id,
        samples=total,
        owner_top1=owner_top1,
        owner_top3=owner_top3,
        location_top1=location_top1,
        owner_accuracy=round(owner_top1 / total, 4) if total else 0.0,
        owner_top3_accuracy=round(owner_top3 / total, 4) if total else 0.0,
        location_accuracy=round(location_top1 / total, 4) if total else 0.0,
        unresolved=unresolved,
        mean_confidence=round(confidence_sum / total, 4) if total else 0.0,
        needs_confirmation=needs_confirmation,
        per_org=dict(sorted(per_org.items())),
    )