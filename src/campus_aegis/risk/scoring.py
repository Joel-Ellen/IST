"""上下文风险评分（设计方案 §5.4.3 公式与五级定级）。

    Rctx = w1*CVSSbase + w2*(10*EPSS) + w3*PathReachability(MulVAL) + w4*AssetCriticality

其中 AssetCriticality = NetBox 重要度 × 图中心度；权重以校园专家标注集季度回归校准。
输出五级等级（超危/高危/中危/低危/信息）+ 因子贡献解释（SHAP 式）。
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from campus_aegis.core.constants import RiskLevel
from campus_aegis.core.logging import get_logger
from campus_aegis.models.risk import ContextRiskFactors, RiskAssessment, Vulnerability

logger = get_logger(__name__)

DEFAULT_WEIGHTS: dict[str, float] = {"cvss_base": 0.35, "epss": 0.20, "path_reachability": 0.25, "asset_criticality": 0.20}

#: Rctx（0–10 归一）→ 五级等级阈值
LEVEL_THRESHOLDS: tuple[tuple[float, RiskLevel], ...] = (
    (9.0, RiskLevel.CRITICAL),
    (7.0, RiskLevel.HIGH),
    (4.0, RiskLevel.MEDIUM),
    (1.5, RiskLevel.LOW),
    (0.0, RiskLevel.INFO),
)


class ContextRiskScorer:
    """Rctx 计算器。"""

    def __init__(
        self,
        weights: dict[str, float] | None = None,
        level_thresholds: Iterable[tuple[float, RiskLevel]] | None = None,
    ) -> None:
        self.weights = dict(weights or DEFAULT_WEIGHTS)
        self.level_thresholds = tuple(level_thresholds or LEVEL_THRESHOLDS)

    def score(
        self,
        *,
        cvss_base: float,
        epss: float,
        path_reachability: float,
        asset_criticality: float,
        graph_centrality: float = 1.0,
        exposure: dict[str, Any] | None = None,
    ) -> tuple[float, ContextRiskFactors]:
        criticality = asset_criticality * max(graph_centrality, 0.1) * 2.0  # 归一到 ~0–10
        contributions = {
            "cvss_base": round(self.weights["cvss_base"] * cvss_base, 4),
            "epss": round(self.weights["epss"] * (10.0 * epss), 4),
            "path_reachability": round(self.weights["path_reachability"] * (10.0 * path_reachability), 4),
            "asset_criticality": round(self.weights["asset_criticality"] * criticality, 4),
        }
        rctx = round(sum(contributions.values()), 4)
        factors = ContextRiskFactors(
            cvss_base=cvss_base,
            epss=epss,
            path_reachability=path_reachability,
            asset_criticality=asset_criticality,
            graph_centrality=graph_centrality,
            exposure=exposure or {},
            weights=dict(self.weights),
            contributions=contributions,
        )
        return rctx, factors

    def to_level(self, rctx: float) -> RiskLevel:
        for threshold, level in self.level_thresholds:
            if rctx >= threshold:
                return level
        return RiskLevel.INFO

    def assess(
        self,
        *,
        risk_id: str,
        asset_id: str,
        vuln: Vulnerability,
        path_reachability: float,
        asset_criticality: float,
        graph_centrality: float = 1.0,
        exposure: dict[str, Any] | None = None,
        evidence_ids: list[str] | None = None,
    ) -> RiskAssessment:
        """生成风险评估结论（含因子贡献解释）。"""

        rctx, factors = self.score(
            cvss_base=vuln.cvss_base,
            epss=vuln.epss,
            path_reachability=path_reachability,
            asset_criticality=asset_criticality,
            graph_centrality=graph_centrality,
            exposure=exposure,
        )
        level = self.to_level(rctx)
        assessment = RiskAssessment(
            risk_id=risk_id,
            asset_id=asset_id,
            vuln_id=vuln.vuln_id,
            level=level,
            rctx=rctx,
            factors=factors,
            evidence_ids=evidence_ids or [vuln.vuln_id],
            method="mulval_rctx_v1",
            confidence=min(1.0, 0.6 + 0.4 * path_reachability),
        )
        logger.debug("Rctx(%s/%s)=%.2f → %s", asset_id, vuln.vuln_id, rctx, level.value)
        return assessment

    def recalibrate(self, labeled: list[dict[str, Any]]) -> dict[str, Any]:
        """用独立专家标注校准等级分界线。

        每个分界线都转化为一个有序二分类问题，在相邻实测分数的中点中选择准确率最高的
        阈值。没有覆盖到的等级沿用默认值。调用方必须用独立留出集评测，不能在同一批
        标注上同时校准和报准确率。
        """

        rank = {
            RiskLevel.INFO: 0,
            RiskLevel.LOW: 1,
            RiskLevel.MEDIUM: 2,
            RiskLevel.HIGH: 3,
            RiskLevel.CRITICAL: 4,
        }
        rows: list[tuple[float, RiskLevel]] = []
        for item in labeled:
            raw_level = item.get("expected_level", item.get("expected"))
            raw_score = item.get("rctx")
            if raw_level is None or raw_score is None:
                continue
            try:
                rows.append((float(raw_score), RiskLevel(str(raw_level))))
            except (TypeError, ValueError):
                continue
        if len(rows) < 2:
            raise ValueError("风险阈值校准至少需要两条含 rctx 与 expected_level 的有效标注")

        defaults = {level: threshold for threshold, level in LEVEL_THRESHOLDS}
        calibrated = dict(defaults)
        for boundary in (RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL):
            boundary_rank = rank[boundary]
            lower = [score for score, level in rows if rank[level] < boundary_rank]
            upper = [score for score, level in rows if rank[level] >= boundary_rank]
            if not lower or not upper:
                continue
            scores = sorted({score for score, _level in rows})
            candidates = [(left + right) / 2.0 for left, right in zip(scores, scores[1:], strict=False)]
            if not candidates:
                continue
            calibrated[boundary] = max(
                candidates,
                key=lambda threshold: (
                    sum((score >= threshold) == (rank[level] >= boundary_rank) for score, level in rows),
                    -abs(threshold - defaults[boundary]),
                ),
            )

        ordered = sorted(
            ((round(calibrated[level], 4), level) for level in calibrated),
            key=lambda item: item[0],
            reverse=True,
        )
        self.level_thresholds = tuple(ordered)
        return {
            "status": "calibrated",
            "samples": len(rows),
            "thresholds": {level.value: threshold for threshold, level in self.level_thresholds},
            "design_ref": "§5.4.3 专家标注阈值校准",
        }
