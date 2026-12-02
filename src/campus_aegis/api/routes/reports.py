"""报告接口（附录 D：POST /reports/generate，异步 + 回调，双引擎）。"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from campus_aegis.api.deps import get_container
from campus_aegis.core.ids import new_event_id
from campus_aegis.models.report import ReportRequest, ReportType
from campus_aegis.platform.container import ServiceContainer

router = APIRouter(prefix="/reports", tags=["reports"])


class ReportGenerateRequest(BaseModel):
    report_type: str = "asset_ledger"
    template: str | None = None
    scope: dict[str, Any] = Field(default_factory=dict)
    context: dict[str, Any] = Field(default_factory=dict)
    renderer: str = "auto"
    callback_url: str | None = None
    async_mode: bool = False  # True：提交持久化后台作业（大报告不阻塞 API），返回 job_id


@router.post("/generate")
def generate_report(payload: ReportGenerateRequest, container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    from campus_aegis.compliance.reports.engine import DEFAULT_TEMPLATES
    from campus_aegis.platform.jobs import JobStore

    report_type = ReportType(payload.report_type)
    report_id = new_event_id("rpt")
    template = payload.template or DEFAULT_TEMPLATES[report_type.value]

    if payload.async_mode:
        # 报告任务：提交持久化队列，由 worker 执行（§5.9 / M18 报告对账）
        store = JobStore.from_settings(container.settings)
        job = store.submit(
            "report.generate",
            {
                "report_id": report_id,
                "report_type": report_type.value,
                "template": template,
                "scope": payload.scope,
                "renderer": payload.renderer,
                "callback_url": payload.callback_url,
                "context": payload.context,
            },
            actor="api",
            request_key=report_id,
            max_attempts=container.settings.jobs.max_attempts,
        )
        return {"report_id": report_id, "job_id": job["id"], "state": job["state"]}

    request = ReportRequest(
        report_id=report_id,
        report_type=report_type,
        template=template,
        scope=payload.scope,
        renderer=payload.renderer,  # type: ignore[arg-type]
        callback_url=payload.callback_url,
    )
    engine = container.get("report_engine")
    result = engine.generate(request, payload.context)
    return {**result.to_json_dict(), "engine_stats": engine.stats()}


@router.get("/stats")
def report_stats(container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    return container.get("report_engine").stats()