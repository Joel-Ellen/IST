"""中文 PII 识别精度评估（合成语料；§5.9 脱敏效果验证的工程方法）。

评估口径（span 级，类型必须一致，IoU ≥ 阈值）：
- TP：命中的标注实体；FP：未标注的检出；FN：漏检的标注实体；
- 逐类型 precision/recall/F1 + micro/macro；
- 负样本（无 PII 文本）上的任何检出都计入 FP（检验误报）。

**它不是验收**：语料是合成的，真实识别精度需校园真实脱敏文本与人工标注。
评估对象需实现 ``detect(text) -> [{"entity_type","start","end"}]``（Presidio 网关已实现）。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from campus_aegis.core.errors import NotFoundError, ValidationError

#: 标签别名 → 网关实体类型
TYPE_ALIASES = {"student_id": "student_staff_id", "staff_id": "student_staff_id"}


@dataclass
class EvaluationCounts:
    tp: int = 0
    fp: int = 0
    fn: int = 0

    def merge(self, other: EvaluationCounts) -> None:
        self.tp += other.tp
        self.fp += other.fp
        self.fn += other.fn

    def metrics(self) -> dict[str, float]:
        precision = self.tp / (self.tp + self.fp) if (self.tp + self.fp) else 0.0
        recall = self.tp / (self.tp + self.fn) if (self.tp + self.fn) else 0.0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
        return {"precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4),
                "tp": self.tp, "fp": self.fp, "fn": self.fn}


@dataclass
class PiiEvaluation:
    samples: int = 0
    negatives: int = 0
    per_type: dict[str, EvaluationCounts] = field(default_factory=dict)
    negatives_false_positive: int = 0
    misses: list[dict[str, Any]] = field(default_factory=list)
    false_positives: list[dict[str, Any]] = field(default_factory=list)

    def report(self) -> dict[str, Any]:
        per_type = {kind: counts.metrics() for kind, counts in sorted(self.per_type.items())}
        micro = EvaluationCounts()
        for counts in self.per_type.values():
            micro.merge(counts)
        micro.metrics()
        macro_recall = (sum(item["recall"] for item in per_type.values()) / len(per_type)) if per_type else 0.0
        macro_precision = (sum(item["precision"] for item in per_type.values()) / len(per_type)) if per_type else 0.0
        return {
            "samples": self.samples,
            "negatives": self.negatives,
            "negatives_false_positive": self.negatives_false_positive,
            "per_type": per_type,
            "micro": micro.metrics(),
            "macro": {"precision": round(macro_precision, 4), "recall": round(macro_recall, 4)},
            "misses": self.misses[:20],
            "false_positives": self.false_positives[:20],
            "note": "合成语料评估，不等于校园真实脱敏验收",
        }


def load_corpus(path: str | Path) -> list[dict[str, Any]]:
    target = Path(path).expanduser().resolve()
    if not target.exists():
        raise NotFoundError(f"PII 评测语料不存在: {target}")
    samples: list[dict[str, Any]] = []
    with target.open("r", encoding="utf-8") as fh:
        for line_number, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                sample = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValidationError(f"语料第 {line_number} 行不是合法 JSON") from exc
            if not isinstance(sample, dict) or not isinstance(sample.get("text"), str):
                raise ValidationError(f"语料第 {line_number} 行缺少 text")
            entities = sample.get("entities") or []
            if not isinstance(entities, list):
                raise ValidationError(f"语料第 {line_number} 行 entities 必须是列表")
            for entity in entities:
                if not isinstance(entity, dict) or not isinstance(entity.get("start"), int) \
                        or not isinstance(entity.get("end"), int) or not isinstance(entity.get("type"), str):
                    raise ValidationError(f"语料第 {line_number} 行实体缺少 start/end/type")
                if not 0 <= entity["start"] < entity["end"] <= len(sample["text"]):
                    raise ValidationError(f"语料第 {line_number} 行实体偏移越界")
            samples.append(sample)
    if not samples:
        raise ValidationError("PII 评测语料为空")
    return samples


def _iou(first: dict[str, Any], second: dict[str, Any]) -> float:
    start = max(first["start"], second["start"])
    end = min(first["end"], second["end"])
    overlap = max(0, end - start)
    union = max(first["end"], second["end"]) - min(first["start"], second["start"])
    return overlap / union if union else 0.0


def _normalize_type(kind: str) -> str:
    return TYPE_ALIASES.get(kind, kind)


def evaluate(gateway, samples: list[dict[str, Any]], *, iou_threshold: float = 0.5) -> PiiEvaluation:
    """对实现 ``detect`` 的网关逐样本评估。"""

    if not hasattr(gateway, "detect"):
        raise ValidationError("脱敏网关不支持 detect()，无法做 span 级精度评估（需 Presidio 后端）")
    evaluation = PiiEvaluation(samples=len(samples))
    for sample in samples:
        text = sample["text"]
        expected = [
            {"type": _normalize_type(entity["type"]), "start": entity["start"], "end": entity["end"],
             "value": text[entity["start"]:entity["end"]]}
            for entity in sample.get("entities") or []
        ]
        detected = [
            {**item, "type": _normalize_type(str(item.get("entity_type", "")))}
            for item in gateway.detect(text)
            if isinstance(item, dict) and isinstance(item.get("start"), int) and isinstance(item.get("end"), int)
        ]
        if not expected:
            evaluation.negatives += 1
            if detected:
                evaluation.negatives_false_positive += 1
                evaluation.false_positives.append({
                    "id": sample.get("id"), "reason": "negative_sample_detection",
                    "detected": detected[:5], "text": text[:120],
                })
            for item in detected:
                evaluation.per_type.setdefault(item["type"], EvaluationCounts()).fp += 1
            continue
        matched: set[int] = set()
        for entity in expected:
            counts = evaluation.per_type.setdefault(entity["type"], EvaluationCounts())
            best_index, best_iou = None, 0.0
            for index, item in enumerate(detected):
                if index in matched or item["type"] != entity["type"]:
                    continue
                overlap = _iou(entity, item)
                if overlap > best_iou:
                    best_index, best_iou = index, overlap
            if best_index is not None and best_iou >= iou_threshold:
                matched.add(best_index)
                counts.tp += 1
            else:
                counts.fn += 1
                evaluation.misses.append({"id": sample.get("id"), "type": entity["type"],
                                          "value": entity["value"], "text": text[:120]})
        for index, item in enumerate(detected):
            if index in matched:
                continue
            evaluation.per_type.setdefault(item["type"], EvaluationCounts()).fp += 1
            evaluation.false_positives.append({"id": sample.get("id"), "type": item["type"],
                                               "value": text[item["start"]:item["end"]],
                                               "text": text[:120]})
    return evaluation
