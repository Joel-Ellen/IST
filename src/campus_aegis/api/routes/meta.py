"""元信息接口：图谱 Schema、指标台账、智能体角色、MCP 工具、适配器、看板。"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends

from campus_aegis.api.deps import get_container
from campus_aegis.core.timeutils import utcnow
from campus_aegis.graph.schema import GraphSchema
from campus_aegis.models.graph import NodeLabel
from campus_aegis.platform.container import ServiceContainer

router = APIRouter(prefix="/meta", tags=["meta"])


@router.get("/schema")
def graph_schema() -> dict[str, Any]:
    """附录 A：18/19 实体、26 关系。"""

    return GraphSchema.to_dict()


@router.get("/metrics")
def metrics(container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    """19 项指标台账（§1.3 / §7.2）。"""

    catalog = container.get("metric_catalog")
    return {"count": catalog.count(), "validate": catalog.validate_counts(), "metrics": catalog.report()}


@router.get("/agents")
def agents(container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    registry = container.get("agent_registry")
    return {"count": registry.count(), "roles": registry.describe()}


@router.get("/tools")
def tools(container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    registry = container.get("tool_registry")
    return {"count": registry.count(), "implemented": registry.implemented(), "by_domain": registry.by_domain(), "tools": registry.describe()}


@router.get("/adapters")
def adapters(container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    registry = container.get("adapter_registry")
    return {
        "count": registry.count(),
        "adapters": [
            {
                "source_index": cls.source_index,
                "name": name,
                "title": cls.title,
                "protocols": cls.protocols,
                "components": cls.components,
                "core_fields": cls.core_fields,
                "purpose": cls.purpose,
                "design_ref": cls.design_ref,
            }
            for name, cls in registry
        ],
    }


@router.get("/campus")
def campus_summary(container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    """校园资产分布聚合（仅计数，不含资产明细；供沙盘与覆盖口径使用）。

    楼宇/分区来自图谱 Asset 节点属性。该接口只返回聚合数字，供无资产明细权限的
    值班角色确认监测范围；资产 ID、名称与证据仍由 `/assets` 按权限提供。
    """

    store = container.get("graph_store")
    nodes = store.find_nodes(NodeLabel.ASSET)
    buildings: dict[str, dict[str, Any]] = {}
    zones: dict[str, int] = {}
    registered = shadow = identified = needs_review = critical = 0

    for node in nodes:
        props = node.props or {}
        status = str(props.get("status") or "")
        is_shadow = status in {"shadow", "candidate"}
        if is_shadow:
            shadow += 1
        else:
            registered += 1
        if props.get("asset_type"):
            identified += 1
        if props.get("needs_human_review"):
            needs_review += 1
        if int(props.get("criticality") or 0) >= 4:
            critical += 1

        zone = str(props.get("zone") or "未分区")
        zones[zone] = zones.get(zone, 0) + 1

        building = props.get("building")
        if not building:
            continue
        entry = buildings.setdefault(
            str(building),
            {
                "name": str(building),
                "zone": zone,
                "total": 0,
                "registered": 0,
                "shadow": 0,
                "identified": 0,
                "needs_review": 0,
                "critical": 0,
                "kinds": {},
                "zone_counts": {},
            },
        )
        entry["zone_counts"][zone] = entry["zone_counts"].get(zone, 0) + 1
        entry["total"] += 1
        entry["registered"] += 0 if is_shadow else 1
        entry["shadow"] += 1 if is_shadow else 0
        entry["identified"] += 1 if props.get("asset_type") else 0
        entry["needs_review"] += 1 if props.get("needs_human_review") else 0
        entry["critical"] += 1 if int(props.get("criticality") or 0) >= 4 else 0
        kind = props.get("type") or props.get("asset_type")
        if kind:
            entry["kinds"][str(kind)] = entry["kinds"].get(str(kind), 0) + 1

    building_rows = sorted(buildings.values(), key=lambda item: item["total"], reverse=True)
    for row in building_rows:
        row["kinds"] = [
            {"kind": kind, "count": count}
            for kind, count in sorted(row["kinds"].items(), key=lambda item: item[1], reverse=True)[:3]
        ]
        zone_counts = row.pop("zone_counts", {})
        if zone_counts:
            row["zone"] = max(zone_counts.items(), key=lambda item: item[1])[0]

    return {
        "generated_at": utcnow().isoformat(),
        "total": len(nodes),
        "registered": registered,
        "shadow": shadow,
        "identified": identified,
        "needs_review": needs_review,
        "critical": critical,
        "building_count": len(buildings),
        "buildings": building_rows,
        "zones": [{"name": name, "total": total} for name, total in sorted(zones.items(), key=lambda item: item[1], reverse=True)],
    }


@router.get("/dashboard")
def dashboard(container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    """态势大屏/工作台聚合数据（§6.5 三视图）。"""

    return container.get("dashboard").snapshot()