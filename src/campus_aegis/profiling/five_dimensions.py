"""五维全息画像（设计方案 §5.3，V1.1 命名对齐）。"""

from __future__ import annotations

from enum import Enum
from typing import TYPE_CHECKING, Any

from pydantic import Field

from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.models.asset import Asset
from campus_aegis.models.base import AegisModel

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class ProfileDimension(str, Enum):
    """五维全息画像。"""

    BASIC_ATTRIBUTE = "basic_attribute"  # 基础属性维
    PHYSICAL_SPACE = "physical_space"  # 物理空间维
    ORG_RESPONSIBILITY = "org_responsibility"  # 组织责任维
    BEHAVIOR_BASELINE = "behavior_baseline"  # 行为基线维
    VULNERABILITY_EXPOSURE = "vulnerability_exposure"  # 脆弱性暴露维


DIMENSIONS: tuple[ProfileDimension, ...] = tuple(ProfileDimension)


class AssetProfile(AegisModel):
    """画像结果（写入 `Asset.profile` 与图谱节点属性）。"""

    device_uuid: str
    dimensions: dict[ProfileDimension, dict[str, Any]] = Field(default_factory=dict)
    completeness: float = 0.0
    generated_at: str = Field(default_factory=lambda: utcnow().isoformat())
    evidence_ids: list[str] = Field(default_factory=list)


class AssetProfiler:
    """画像构建器：从图谱与检测结果聚合五维特征。"""

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container
        self._store = container.get("graph_store") if container else None

    def build(self, asset: Asset, *, risks: list[Any] | None = None, baseline: dict[str, Any] | None = None) -> AssetProfile:
        """构建五维画像（框架阶段：结构化聚合，HAN 推理结果由 `han_metapaths` 注入）。"""

        dims: dict[ProfileDimension, dict[str, Any]] = {
            ProfileDimension.BASIC_ATTRIBUTE: {
                "asset_id": asset.asset_id,
                "type": asset.type.value,
                "vendor": asset.vendor,
                "model": asset.model,
                "os": asset.os,
                "criticality": asset.criticality,
                "status": asset.status.value,
                "confidence": asset.confidence,
            },
            ProfileDimension.PHYSICAL_SPACE: {
                "space_id": asset.space_id,
                "zone_id": asset.zone_id,
                "switch_port": self._lookup_space(asset),
            },
            ProfileDimension.ORG_RESPONSIBILITY: {
                "owner_org_id": asset.owner_org_id,
                "responsible_person_id": asset.responsible_person_id,
                "han_candidates": asset.profile.get("han_owner_candidates", []),
            },
            ProfileDimension.BEHAVIOR_BASELINE: baseline or {"status": "not_collected", "design_ref": "§5.3 / §5.5.1"},
            ProfileDimension.VULNERABILITY_EXPOSURE: {
                "risk_count": len(risks or []),
                "max_level": max((r.level.value for r in (risks or [])), default=None),
                "open_high": sum(1 for r in (risks or []) if getattr(r.level, "value", None) in {"critical", "high"}),
            },
        }
        filled = sum(1 for value in dims.values() if any(v not in (None, "", [], {}) for v in value.values()))
        profile = AssetProfile(
            device_uuid=asset.device_uuid,
            dimensions=dims,
            completeness=round(filled / len(DIMENSIONS), 3),
            evidence_ids=list(asset.evidence_ids),
        )
        return profile

    def _lookup_space(self, asset: Asset) -> dict[str, Any]:
        """从图谱读取 CONNECTS_VIA → SwitchPort（物理定位一跳）。"""

        if self._store is None:
            return {}
        from campus_aegis.models.graph import RelationType

        edges = self._store.neighbors(asset.device_uuid, rel_types=[RelationType.CONNECTS_VIA], direction="out")
        return {"ports": [e.dst_id for e in edges][:10], "count": len(edges)}