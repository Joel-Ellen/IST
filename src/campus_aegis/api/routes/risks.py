"""风险接口（附录 D：/risks、/risks/{id}/verify）。"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from campus_aegis.api.deps import get_container
from campus_aegis.core.errors import NotFoundError
from campus_aegis.models.risk import VerificationState
from campus_aegis.platform.container import ServiceContainer

router = APIRouter(prefix="/risks", tags=["risks"])


class VerifyRequest(BaseModel):
    asset_id: str
    vuln_id: str
    primitives: list[str] = ["math_echo", "dnslog_oob", "static_resource_diff"]


@router.get("")
def list_risks(container: ServiceContainer = Depends(get_container), level: str | None = None) -> dict[str, Any]:
    """风险列表（框架阶段：返回图谱 Vulnerability 节点与内存评估缓存）。"""

    from campus_aegis.models.graph import NodeLabel

    store = container.get("graph_store")
    nodes = store.find_nodes(NodeLabel.VULNERABILITY)
    return {"count": len(nodes), "level_filter": level, "risks": [n.to_json_dict() for n in nodes]}


@router.post("/{risk_id}/verify")
def verify_risk(risk_id: str, payload: VerifyRequest, container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    """触发 PentestGPT 只读无害复核（§5.4.2，压 M5）。"""

    pipeline = container.get("risk_pipeline")
    record = pipeline.verifier.start(
        verification_id=risk_id, vuln_id=payload.vuln_id, asset_id=payload.asset_id, primitives=payload.primitives
    )
    pipeline.verifier.transition(record, VerificationState.REASONING)
    return {
        "risk_id": risk_id,
        "verification_id": record.verification_id,
        "state": record.state.value,
        "primitives": record.primitives_used,
        "status": "pending_real_verification",
        "design_ref": "§5.4.2",
    }


@router.get("/{risk_id}")
def get_risk(risk_id: str, container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    for record in container.get("risk_pipeline").verifier.history():
        if record.verification_id == risk_id or record.vuln_id == risk_id:
            return record.to_json_dict()
    raise NotFoundError(f"风险记录不存在: {risk_id}")