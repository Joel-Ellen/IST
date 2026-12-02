"""智能体任务接口（附录 D：POST /tasks，契约 schema 校验）。"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from campus_aegis.api.deps import get_container
from campus_aegis.core.errors import NotFoundError, ValidationError
from campus_aegis.models.task import AgentTaskContract
from campus_aegis.platform.container import ServiceContainer

router = APIRouter(prefix="/tasks", tags=["tasks"])


class TaskSubmit(BaseModel):
    """任务契约提交体（附录 B 结构）。"""

    task_id: str | None = None
    type: str
    priority: str = "P2"
    assignee: str
    created_by: str = "api"
    inputs: dict[str, Any] = Field(default_factory=dict)
    constraints: dict[str, Any] = Field(default_factory=dict)
    steps: list[dict[str, Any]] = Field(default_factory=list)
    review: dict[str, Any] = Field(default_factory=dict)
    outputs: dict[str, Any] = Field(default_factory=dict)
    sla: dict[str, Any] = Field(default_factory=dict)
    checkpoint: str | None = None
    dry_run: bool = True


@router.post("")
def submit_task(payload: TaskSubmit, container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    """提交智能体任务（契约校验 → 编排内核执行）。"""

    data = payload.model_dump(exclude={"dry_run"}, exclude_none=True)
    if not data.get("task_id"):
        from campus_aegis.core.ids import new_task_id

        data["task_id"] = new_task_id()
    try:
        contract = AgentTaskContract.model_validate(data)
    except Exception as exc:  # pydantic.ValidationError
        raise ValidationError(f"任务契约校验失败: {exc}") from exc
    orchestrator = container.get("orchestrator")
    result = orchestrator.submit(contract, dry_run=payload.dry_run)
    return result.to_json_dict()


@router.get("")
def list_tasks(container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    orchestrator = container.get("orchestrator")
    return {"count": len(orchestrator.results()), "stats": orchestrator.stats(), "tasks": [r.to_json_dict() for r in orchestrator.results()[-50:]]}


@router.get("/{task_id}")
def get_task(task_id: str, container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    orchestrator = container.get("orchestrator")
    for result in orchestrator.results():
        if result.task_id == task_id:
            checkpoints = container.get("checkpointer").history(task_id)
            return {**result.to_json_dict(), "checkpoints": [c.to_json_dict() for c in checkpoints]}
    raise NotFoundError(f"任务不存在: {task_id}")