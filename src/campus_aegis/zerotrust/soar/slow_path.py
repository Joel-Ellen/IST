"""慢路径（设计方案 §5.8.2：快路径止血同时，后台并行 3–8s）。

异步触发 Auditor/Responder 调用 GraphRAG 生成完整可解释调查卡片推送大屏，
供复核或一键回滚；同时把智能体轨迹与 MCP 参数归档 immudb。
"""

from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor
from typing import TYPE_CHECKING, Any

from campus_aegis.core.ids import new_event_id
from campus_aegis.core.logging import get_logger
from campus_aegis.models.report import ExplainCard
from campus_aegis.models.response import Playbook, ResponseRecord

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class SlowPathWorker:
    """慢路径异步工作器（不在关键路径上，中心异步收单）。"""

    def __init__(self, container: ServiceContainer | None = None, *, max_workers: int = 4, default_deadline_s: float = 8.0) -> None:
        self.container = container
        self.default_deadline_s = default_deadline_s
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="slowpath")
        self._futures: dict[str, Future] = {}

    def submit(self, playbook: Playbook, record: ResponseRecord, *, root_id: str | None = None, incident_id: str | None = None) -> str:
        """提交慢路径任务，返回 job_id（不阻塞快路径）。"""

        job_id = new_event_id("slow")
        future = self._pool.submit(self._run, playbook, record, root_id or (record.asset_ids[0] if record.asset_ids else None), incident_id or record.incident_id)
        self._futures[job_id] = future
        return job_id

    def _run(self, playbook: Playbook, record: ResponseRecord, root_id: str | None, incident_id: str | None) -> dict[str, Any]:
        outputs: dict[str, Any] = {"record_id": record.record_id, "steps": []}
        if self.container is None:
            return outputs
        for step in playbook.slowpath_async:
            try:
                if step.tool == "graphrag.investigation_card":
                    card: ExplainCard = self.container.get("explain_builder").build(
                        incident_id=incident_id, alert_ids=record.alert_ids, root_id=root_id, sections=4, citation_verify=True
                    )
                    outputs["card_id"] = card.card_id
                    outputs["citation_verified"] = card.citation_verified
                    outputs["steps"].append({"tool": step.tool, "status": "succeeded", "push": step.push})
                elif step.tool == "immudb.append_trajectory":
                    audit = self.container.get("audit_chain")
                    audit_record = audit.append(
                        category="agent_trajectory",
                        actor="auditor",
                        action="slowpath_archive",
                        target=record.record_id,
                        params={"include": step.args.get("include", []), "playbook": playbook.name},
                        trace_id=record.trace_id,
                        incident_id=incident_id,
                    )
                    outputs["steps"].append({"tool": step.tool, "status": "succeeded", "record_id": audit_record.record_id})
                else:
                    tools = self.container.get("tool_registry")
                    if tools.has(step.tool):
                        from campus_aegis.agents.mcp.spec import ToolContext

                        result = tools.call(step.tool, dict(step.args), ToolContext(role="auditor", trace_id=record.trace_id))
                        outputs["steps"].append({"tool": step.tool, "status": result.status})
                    else:
                        outputs["steps"].append({"tool": step.tool, "status": "unregistered"})
            except Exception as exc:  # noqa: BLE001 - 慢路径失败不得影响快路径结果
                logger.warning("慢路径步骤失败 tool=%s err=%s", step.tool, exc)
                outputs["steps"].append({"tool": step.tool, "status": "failed", "error": str(exc)})
        logger.info("慢路径完成 record=%s steps=%d", record.record_id, len(outputs["steps"]))
        return outputs

    def result(self, job_id: str, *, timeout: float | None = None) -> dict[str, Any] | None:
        future = self._futures.get(job_id)
        if future is None:
            return None
        try:
            return future.result(timeout=timeout or self.default_deadline_s)
        except TimeoutError:
            logger.warning("慢路径超时（%ss）job=%s", timeout or self.default_deadline_s, job_id)
            return None
        except Exception as exc:  # noqa: BLE001
            logger.error("慢路径异常 job=%s err=%s", job_id, exc)
            return None

    def shutdown(self) -> None:
        self._pool.shutdown(wait=False)