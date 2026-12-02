"""剧本接口（附录 D：POST /playbooks/{id}/run，带审批令牌）。"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Header
from pydantic import BaseModel

from campus_aegis.api.deps import get_container
from campus_aegis.core.errors import ApprovalRequiredError, NotFoundError
from campus_aegis.platform.container import ServiceContainer

router = APIRouter(prefix="/playbooks", tags=["playbooks"])


class PlaybookRunRequest(BaseModel):
    target: str
    tscore: float | None = None
    confidence: float = 0.9
    asset_ids: list[str] = []
    asset_criticality: int = 3
    incident_id: str | None = None
    run_slow_path: bool = True


@router.get("")
def list_playbooks(container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    registry = container.get("playbook_registry")
    return {"count": registry.count(), "playbooks": registry.describe()}


@router.post("/{playbook_id}/run")
def run_playbook(
    playbook_id: str,
    payload: PlaybookRunRequest,
    container: ServiceContainer = Depends(get_container),
    x_approval_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """触发剧本（L2+ 需审批令牌；L3 需人工双签，§5.8.3）。"""

    registry = container.get("playbook_registry")
    if not registry.has(playbook_id):
        raise NotFoundError(f"剧本不存在: {playbook_id}")
    playbook = registry.get(playbook_id)
    if playbook.approval.level.value in {"L2", "L3"} and not x_approval_token:
        raise ApprovalRequiredError(
            f"剧本 {playbook_id}（{playbook.approval.level.value}）需要审批令牌",
            detail={"approval_mode": "dual_machine_sign" if playbook.approval.level.value == "L2" else "dual_human_sign"},
        )
    engine = container.get("soar_engine")
    result = engine.respond(
        target=payload.target,
        tscore=payload.tscore,
        confidence=payload.confidence,
        asset_ids=payload.asset_ids or [payload.target],
        asset_criticality=payload.asset_criticality,
        incident_id=payload.incident_id,
        playbook_name=playbook_id,
        run_slow_path=payload.run_slow_path,
    )
    job = result.get("slowpath_job")
    if job:
        result["slowpath_result"] = engine.slow_result(job, timeout=10.0)
    return result