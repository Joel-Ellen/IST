"""检测与事件接口（附录 D：/incidents、/incidents/{id}/chain）。"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from campus_aegis.api.deps import get_container
from campus_aegis.core.errors import NotFoundError, ValidationError
from campus_aegis.platform.container import ServiceContainer

router = APIRouter(tags=["detection"])


class LabelImportRequest(BaseModel):
    """外部攻击标签导入（ATT&CK/Caldera/厂商标签）。"""

    labels: list[dict[str, Any]] = Field(min_length=1)
    override: bool = False


@router.post("/detection/labels")
def import_attack_labels(payload: LabelImportRequest, container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    """把带来源的标签匹配到当前告警；标签来源写入 ``Alert.label_source``。"""

    from campus_aegis.detection.labels import AttackLabel

    labels = []
    for index, item in enumerate(payload.labels, start=1):
        try:
            labels.append(AttackLabel.model_validate(item))
        except Exception as exc:  # noqa: BLE001
            raise ValidationError(f"labels[{index}] 校验失败: {exc}") from exc
    result = container.get("detection_pipeline").apply_labels(labels, override=payload.override)
    return {"applied": result.applied, "overridden": result.overridden, "unmatched": result.unmatched,
            "unresolved_labels": result.unresolved_labels,
            "alerts_total": len(container.get("detection_pipeline").alerts())}


@router.get("/alerts")
def list_alerts(container: ServiceContainer = Depends(get_container), limit: int = 100) -> dict[str, Any]:
    pipeline = container.get("detection_pipeline")
    alerts = pipeline.alerts()[-limit:]
    return {"count": len(alerts), "alerts": [a.to_json_dict() for a in alerts], "stats": pipeline.stats()}


@router.get("/incidents")
def list_incidents(container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    """事件列表（HSG 摘要图，§5.5.2）。"""

    pipeline = container.get("detection_pipeline")
    chains = pipeline.correlate_chains(publish=False)  # 只读查询不得产生 ATTACK_CHAIN 事件
    incidents = [pipeline.correlator.open_incident([c]) for c in chains if c.qualifies_as_apt]
    return {
        "count": len(incidents),
        "incidents": [i.to_json_dict() for i in incidents],
        "chains": [c.to_json_dict() for c in chains],
    }


@router.get("/incidents/{incident_id}/chain")
def incident_chain(incident_id: str, container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    pipeline = container.get("detection_pipeline")
    for chain in pipeline.correlate_chains(publish=False):
        if chain.chain_id == incident_id or chain.incident_id == incident_id:
            return {"incident_id": incident_id, "chain": chain.to_json_dict()}
    raise NotFoundError(f"攻击链不存在: {incident_id}")