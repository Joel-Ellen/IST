"""攻击标签接入（设计方案 §5.5.2：真实攻击标签进入检测/关联/评测流）。

标签来源可以是 Suricata/Wazuh 规则元数据、ATT&CK 导出、Caldera 剧本回放或人工标注。
本模块负责把**带来源与置信度**的标签匹配到告警上，并在匹配时保留原标签来源，
避免把导入标签冒称为平台检测能力。评测场景使用 ``override=True`` 表达"评测金标准"。
"""

from __future__ import annotations

import csv
import json
import re
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from pydantic import Field

from campus_aegis.core.errors import ValidationError
from campus_aegis.core.logging import get_logger
from campus_aegis.models.base import AegisModel
from campus_aegis.models.detection import Alert, TacticPhase

logger = get_logger(__name__)


class AttackLabel(AegisModel):
    """单条攻击标签（可匹配告警 ID / 规则 / 设备）。"""

    alert_id: str | None = None
    rule_id: str | None = None
    device_uuid: str | None = None
    attck_ids: list[str] = Field(default_factory=list)
    tactic_phases: list[TacticPhase] = Field(default_factory=list)
    source: str = "imported"
    confidence: float | None = 1.0

    def matches(self, alert: Alert) -> bool:
        if self.alert_id:
            return alert.alert_id == self.alert_id
        if self.rule_id and alert.rule_id != self.rule_id:
            return False
        if self.device_uuid and alert.device_uuid != self.device_uuid:
            return False
        return bool(self.rule_id or self.device_uuid)


class LabelApplication(AegisModel):
    """标签匹配结果（可核对，不静默丢弃）。"""

    applied: int = 0
    unmatched: list[str] = Field(default_factory=list)
    overridden: int = 0
    unresolved_labels: list[str] = Field(default_factory=list)  # 非法/未知技术编号


_TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def _split_techniques(values: Iterable[str]) -> tuple[list[str], list[str]]:
    """校验 ATT&CK 技术编号格式；非法值返回给调用方记入 unresolved。"""

    valid: list[str] = []
    invalid: list[str] = []
    for value in values:
        text = str(value).strip()
        if not text:
            continue
        if _TECHNIQUE_RE.match(text):
            valid.append(text)
        else:
            invalid.append(text)
    return list(dict.fromkeys(valid)), list(dict.fromkeys(invalid))


def apply_attack_labels(
    alerts: Sequence[Alert],
    labels: Iterable[AttackLabel],
    *,
    override: bool = False,
) -> LabelApplication:
    """把标签匹配到告警；``override=False`` 时只补齐缺失字段。"""

    result = LabelApplication()
    pool = list(alerts)
    for label in labels:
        valid_ids, invalid_ids = _split_techniques(label.attck_ids)
        result.unresolved_labels.extend(invalid_ids)
        matched = [alert for alert in pool if label.matches(alert)]
        if not matched:
            result.unmatched.append(label.alert_id or label.rule_id or label.device_uuid or "unknown")
            continue
        for alert in matched:
            changed = False
            techniques = list(dict.fromkeys([*alert.attck_ids, *valid_ids]))
            tactics = list(dict.fromkeys([*alert.tactic_phases, *label.tactic_phases]))
            if override:
                techniques = list(dict.fromkeys(valid_ids)) or alert.attck_ids
                tactics = list(dict.fromkeys(label.tactic_phases)) or alert.tactic_phases
                result.overridden += 1
            if techniques != alert.attck_ids:
                alert.attck_ids = techniques
                changed = True
            if tactics != alert.tactic_phases:
                alert.tactic_phases = tactics
                changed = True
            if label.source and (alert.label_source is None or override):
                alert.label_source = label.source
                changed = True
            if label.confidence is not None and (alert.label_confidence is None or override):
                alert.label_confidence = label.confidence
                changed = True
            if changed:
                result.applied += 1
    result.unresolved_labels = list(dict.fromkeys(result.unresolved_labels))
    if result.unmatched:
        logger.warning("攻击标签未匹配: %d 条（%s）", len(result.unmatched), result.unmatched[:5])
    if result.unresolved_labels:
        logger.warning("攻击标签含非法技术编号: %s", result.unresolved_labels[:5])
    return result


def load_attack_labels(path: str | Path) -> list[AttackLabel]:
    """加载 JSONL/CSV 标签文件（最少需要 alert_id 或 rule_id/device_uuid 之一）。"""

    source = Path(path).expanduser()
    if not source.exists():
        raise ValidationError(f"攻击标签文件不存在: {source}")
    rows: list[dict[str, Any]] = []
    if source.suffix.lower() == ".jsonl":
        for number, line in enumerate(source.read_text(encoding="utf-8-sig").splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValidationError(f"{source.name}:{number}: JSON 解析失败: {exc}") from exc
            if not isinstance(payload, dict):
                raise ValidationError(f"{source.name}:{number}: 标签必须是 JSON 对象")
            rows.append(payload)
    elif source.suffix.lower() == ".csv":
        with source.open("r", encoding="utf-8-sig", newline="") as handle:
            for raw in csv.DictReader(handle):
                rows.append(_coerce_csv_row(raw))
    else:
        raise ValidationError(f"不支持的标签格式: {source.suffix}（仅 JSONL/CSV）")
    labels: list[AttackLabel] = []
    for index, row in enumerate(rows, start=1):
        try:
            labels.append(AttackLabel.model_validate(row))
        except Exception as exc:  # noqa: BLE001
            raise ValidationError(f"{source.name}:{index}: 标签校验失败: {exc}") from exc
    return labels


def _coerce_csv_row(row: dict[str, Any]) -> dict[str, Any]:
    payload = {key: (value.strip() if isinstance(value, str) else value) for key, value in row.items() if key}
    for key in ("attck_ids", "tactic_phases"):
        value = payload.get(key)
        if isinstance(value, str):
            payload[key] = [part.strip() for part in value.replace(";", ",").split(",") if part.strip()]
    if payload.get("confidence") not in (None, ""):
        payload["confidence"] = float(payload["confidence"])
    else:
        payload.pop("confidence", None)
    for key in ("alert_id", "rule_id", "device_uuid"):
        if payload.get(key) == "":
            payload.pop(key, None)
    payload.setdefault("source", "imported_csv")
    return payload
