"""指纹库治理（设计方案 §5.1.4）。

- 社区库（Recog / FingerprintHub / JA4 / Mercury 模型）：每周自动同步 → 回归 → 灰度；
- 自研学习库：由聚类与 LLM 零样本高置信结果生成候选，双人复核入库；
- 全部指纹带版本与命中率统计，低效规则自动下线。
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import Field

from campus_aegis.core.config import Settings
from campus_aegis.core.errors import NotFoundError, ValidationError
from campus_aegis.core.logging import get_logger
from campus_aegis.fingerprint.modalities import FeatureVector
from campus_aegis.models.base import AegisModel

logger = get_logger(__name__)

DEFAULT_RULES_PATH = "config/fingerprint/rules.example.yaml"


class MatchCondition(AegisModel):
    """单条匹配条件（field + 操作符）。"""

    field: str
    regex: str | None = None
    equals: Any | None = None
    gt: float | None = None
    gte: float | None = None
    lt: float | None = None
    lte: float | None = None
    range: list[float] | None = None
    contains: str | None = None

    def evaluate(self, value: Any) -> bool:
        if value is None:
            return False
        if self.equals is not None:
            return str(value) == str(self.equals)
        if self.contains is not None:
            return self.contains in str(value)
        if self.regex is not None:
            return re.search(self.regex, str(value)) is not None
        try:
            num = float(value)
        except (TypeError, ValueError):
            return False
        if self.gt is not None and not num > self.gt:
            return False
        if self.gte is not None and not num >= self.gte:
            return False
        if self.lt is not None and not num < self.lt:
            return False
        if self.lte is not None and not num <= self.lte:
            return False
        if self.range is not None:
            return len(self.range) == 2 and self.range[0] <= num <= self.range[1]
        return True


class MatchSpec(AegisModel):
    """规则匹配体：模态 + any_of/all_of 条件组。"""

    modality: str
    any_of: list[MatchCondition] = Field(default_factory=list)
    all_of: list[MatchCondition] = Field(default_factory=list)
    protocol_hint: str | None = None


class FingerprintRule(AegisModel):
    """指纹规则。"""

    rule_id: str
    source: Literal["community", "learned", "vendor"] = "community"
    asset_type: str
    vendor: str | None = None
    model_hint: str | None = None
    match: MatchSpec
    confidence: float = 0.9
    enabled: bool = True
    version: int = 1
    hit_count: int = 0
    miss_count: int = 0
    note: str | None = None
    approved_by: list[str] = Field(default_factory=list)  # 双人复核（§5.1.4）


class RuleHit(AegisModel):
    rule_id: str
    asset_type: str
    vendor: str | None = None
    model_hint: str | None = None
    confidence: float
    modality: str
    matched_fields: list[str] = Field(default_factory=list)


class FingerprintLibrary:
    """指纹库（加载 / 匹配 / 治理）。"""

    def __init__(self, settings: Settings | None = None, *, rules_path: str | Path | None = None) -> None:
        self.settings = settings
        self.rules_path = Path(rules_path or (settings.config_dir.parent / DEFAULT_RULES_PATH if settings else DEFAULT_RULES_PATH))
        self._rules: dict[str, FingerprintRule] = {}
        self.version = 0
        if self.rules_path.exists():
            self.load(self.rules_path)

    # -- 加载 -------------------------------------------------------------------------
    def load(self, path: str | Path) -> int:
        p = Path(path)
        if not p.exists():
            raise NotFoundError(f"指纹库文件不存在: {p}")
        with p.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        raw_rules = data.get("rules", [])
        loaded = 0
        for item in raw_rules:
            try:
                rule = FingerprintRule.model_validate(item)
            except Exception as exc:  # pydantic.ValidationError
                logger.warning("指纹规则校验失败，已跳过: %s (%s)", item.get("rule_id"), exc)
                continue
            self._rules[rule.rule_id] = rule
            loaded += 1
        self.version = int(data.get("version", self.version + 1))
        logger.info("指纹库加载完成: %d 条规则（version=%s, path=%s）", loaded, self.version, p)
        return loaded

    # -- 查询 -------------------------------------------------------------------------
    def rules(self, *, enabled_only: bool = True) -> list[FingerprintRule]:
        return [r for r in self._rules.values() if (r.enabled or not enabled_only)]

    def get(self, rule_id: str) -> FingerprintRule:
        if rule_id not in self._rules:
            raise NotFoundError(f"指纹规则不存在: {rule_id}")
        return self._rules[rule_id]

    def count(self) -> int:
        return len(self._rules)

    # -- 匹配（L0 规则直判，§5.1.2）------------------------------------------------------
    def match(self, features: dict[str, FeatureVector]) -> list[RuleHit]:
        """对四模态特征做规则匹配，返回按置信度降序的命中列表。"""

        hits: list[RuleHit] = []
        for rule in self.rules():
            vector = features.get(rule.match.modality)
            if vector is None or not vector.available:
                continue
            matched = self._evaluate(rule, vector)
            if matched is None:
                continue
            rule.hit_count += 1
            hits.append(
                RuleHit(
                    rule_id=rule.rule_id,
                    asset_type=rule.asset_type,
                    vendor=rule.vendor,
                    model_hint=rule.model_hint,
                    confidence=rule.confidence,
                    modality=rule.match.modality,
                    matched_fields=matched,
                )
            )
        return sorted(hits, key=lambda h: h.confidence, reverse=True)

    def _evaluate(self, rule: FingerprintRule, vector: FeatureVector) -> list[str] | None:
        matched: list[str] = []
        if rule.match.all_of:
            for cond in rule.match.all_of:
                value = self._resolve(cond.field, vector)
                if not cond.evaluate(value):
                    return None
                matched.append(cond.field)
        if rule.match.any_of:
            ok = False
            for cond in rule.match.any_of:
                value = self._resolve(cond.field, vector)
                if cond.evaluate(value):
                    matched.append(cond.field)
                    ok = True
            if not ok:
                return None
        return matched or None

    @staticmethod
    def _resolve(field: str, vector: FeatureVector) -> Any:
        """字段解析顺序：raw（支持点号路径）→ values（末段名）→ meta。"""

        cursor: Any = vector.raw
        for part in field.split("."):
            if isinstance(cursor, dict) and part in cursor:
                cursor = cursor[part]
            else:
                cursor = None
                break
        if cursor is not None:
            return cursor
        leaf = field.split(".")[-1]
        if leaf in vector.values:
            return vector.values[leaf]
        if field in vector.values:
            return vector.values[field]
        return vector.raw.get(field)

    # -- 治理（§5.1.4）-----------------------------------------------------------------
    def propose_learned_rule(self, rule: FingerprintRule) -> FingerprintRule:
        """提交学习库候选（需双人复核后入库）。"""

        if rule.source != "learned":
            raise ValidationError("仅 learned 来源规则可走候选复核流程")
        rule.enabled = False
        rule.approved_by = []
        self._rules[rule.rule_id] = rule
        logger.info("已登记候选指纹规则: %s（待双人复核）", rule.rule_id)
        return rule

    def approve(self, rule_id: str, reviewer: str, *, required_reviewers: int = 2) -> bool:
        """双人复核入库；达到人数后启用规则。"""

        rule = self.get(rule_id)
        if reviewer not in rule.approved_by:
            rule.approved_by.append(reviewer)
        if len(rule.approved_by) >= required_reviewers:
            rule.enabled = True
            rule.version += 1
            logger.info("指纹规则已启用: %s（复核人 %s）", rule_id, rule.approved_by)
            return True
        return False

    def retire_low_efficiency(self, *, min_hits: int = 1, min_ratio: float = 0.05) -> list[str]:
        """低效规则自动下线（命中率统计）。"""

        retired: list[str] = []
        for rule in self._rules.values():
            total = rule.hit_count + rule.miss_count
            if total >= 20 and (rule.hit_count < min_hits or rule.hit_count / total < min_ratio):
                rule.enabled = False
                retired.append(rule.rule_id)
        if retired:
            logger.info("低效指纹规则已下线: %s", retired)
        return retired

    def sync_community(self) -> dict[str, Any]:
        """社区库周同步（占位）。

        TODO(§5.1.4): 拉取 Recog / FingerprintHub / JA4 / Mercury 模型 → 回归测试 → 灰度发布。
        """

        return {
            "status": "not_implemented",
            "design_ref": "§5.1.4",
            "sources": ["recog", "fingerprinthub", "ja4", "mercury"],
            "cron": self.settings.fingerprint.library_sync_cron if self.settings else None,
        }

    def stats(self) -> dict[str, Any]:
        rules = list(self._rules.values())
        return {
            "version": self.version,
            "total": len(rules),
            "enabled": sum(1 for r in rules if r.enabled),
            "community": sum(1 for r in rules if r.source == "community"),
            "learned": sum(1 for r in rules if r.source == "learned"),
            "hits": sum(r.hit_count for r in rules),
        }