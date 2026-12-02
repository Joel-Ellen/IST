"""持久化审批接口（附录 D：§6.5 审批视图 / §5.8.3 审批闭环）。

- GET  /approvals           待批与已裁定清单（跨重启可见）
- GET  /approvals/{id}      单条请求 + 结论
- POST /approvals/{id}/sign  人工签核（L3 双人；同人不重复计签，满 2 人放行）
- POST /approvals/{id}/confirm  值班确认（L2 教学核心资产，超时前人工确认）
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from campus_aegis.api.deps import get_container
from campus_aegis.platform.container import ServiceContainer

router = APIRouter(prefix="/approvals", tags=["approvals"])


class SignRequest(BaseModel):
    signer: str = Field(min_length=1, max_length=128)
    approve: bool = True
    comment: str = ""


@router.get("")
def list_approvals(
    container: ServiceContainer = Depends(get_container),
    pending: bool = Query(False, description="仅待批（L2 值班确认 / L3 双人审批未放行）"),
    limit: int = Query(100, ge=1, le=1000),
) -> dict[str, Any]:
    matrix = container.get("approval_matrix")
    records = matrix.list(limit=limit)
    if pending:
        records = [r for r in records if r.get("decision") is not None and not r["decision"]["approved"] and not r["decision"]["auto"]]
    return {"stats": matrix.stats(), "approvals": records}


@router.get("/latency")
def approval_latency(container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    """人工响应耗时（人工/自动/超时自动分组，p50/p95/max）。"""

    return container.get("approval_matrix").latency_report()


@router.get("/{request_id}")
def get_approval(request_id: str, container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    matrix = container.get("approval_matrix")
    decision = matrix.decision(request_id)
    if decision is None:
        from campus_aegis.core.errors import NotFoundError

        raise NotFoundError(f"审批请求不存在: {request_id}")
    records = [r for r in matrix.list(limit=10_000) if r["request_id"] == request_id]
    request = records[0] if records else {"request_id": request_id}
    return {"request": request, "decision": decision.model_dump(mode="json")}


@router.post("/{request_id}/sign")
def sign_approval(request_id: str, payload: SignRequest, container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    """人工签核（L3 双人审批，§6.4 双智能体/双人复核）。"""

    matrix = container.get("approval_matrix")
    decision = matrix.human_sign(request_id, payload.signer, approve=payload.approve, comment=payload.comment)
    return {"decision": decision.model_dump(mode="json")}


@router.post("/{request_id}/confirm")
def confirm_approval(request_id: str, payload: SignRequest, container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    """值班确认（L2 教学核心资产，超时前人工确认，§5.8.3）。"""

    matrix = container.get("approval_matrix")
    decision = matrix.duty_confirm(request_id, payload.signer, approve=payload.approve, comment=payload.comment)
    return {"decision": decision.model_dump(mode="json")}
