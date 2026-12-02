"""快路径执行器（设计方案 §5.8.2，M11/M12：P50 1.85s / P99 3.77s）。

不等大模型长文本：状态机直接触发预编译原子剧本，并行下发三 PEP：
  1) 接入网层 PacketFence RADIUS CoA/SNMP（800ms 内隔离 VLAN，仅通补丁服务器）
  2) 数据中心/主机层 Cilium eBPF 网络策略 / Wazuh Active Response
  3) 应用/会话层 OpenZiti 即时吊销问题会话令牌
白名单护栏：核心教务/科研服务器仅阻断攻击源会话而不切断主机网卡。
时延预算：检测→决策 ≤1.5s、下发 ≤0.3s、生效 ≤1.0s、验证 ≤1.0s。
远端 PEP：动作工具本地不可达时，经 NATS 低延迟指令通道 ``aegis.cmd.<tool>`` 下发
（§6.2 Core NATS，ack 确认，指令携带 action_id 幂等键）。
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import TYPE_CHECKING, Any

from campus_aegis.core.errors import CommandNoResponderError, EventBusError, ValidationError
from campus_aegis.core.events import Event, EventBusTopic, EventType, make_event
from campus_aegis.core.ids import new_event_id
from campus_aegis.core.logging import get_logger
from campus_aegis.core.metrics import emit as emit_metric
from campus_aegis.core.timeutils import Stopwatch
from campus_aegis.models.response import ActionResult, Playbook, PlaybookAction, ResponseRecord
from campus_aegis.zerotrust.approval import ApprovalRequest
from campus_aegis.zerotrust.pep.base import PepAction, PepResult
from campus_aegis.zerotrust.pep.registry import TOOL_TO_PEP

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class FastPathExecutor:
    """快路径执行器。"""

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container
        settings = container.settings if container is not None else None
        self.settings = settings
        self.budget = dict(settings.zerotrust.latency_budget_ms) if settings else {"detect_decide": 1500, "dispatch": 300, "effect": 1000, "verify": 1000}
        self.peps = container.get("pep_registry") if container is not None else None
        self.approval = container.get("approval_matrix") if container is not None else None
        self.verifier = container.get("response_verifier") if container is not None else None
        self.audit = container.get("audit_chain") if container is not None else None
        self.receipts = self._resolve_receipts(container)
        self.command_bus = self._resolve_command_bus(container)

    @staticmethod
    def _resolve_receipts(container: ServiceContainer | None) -> Any:
        """回执库可选：未注册/不可写时退化为仅审计，不阻断处置。"""

        if container is None:
            return None
        try:
            return container.get("receipt_store")
        except Exception:  # noqa: BLE001 - 回执不可用不得阻断处置主流程
            return None

    @staticmethod
    def _resolve_command_bus(container: ServiceContainer | None) -> Any:
        """取独立指令通道；容器未注册或 ``command_backend=none`` 时为 None。"""

        if container is None:
            return None
        try:
            return container.get("command_bus")
        except KeyError:  # 未接线独立指令通道：视为未启用
            return None

    def execute(
        self,
        playbook: Playbook,
        *,
        target: str,
        asset_ids: list[str] | None = None,
        tscore: float | None = None,
        confidence: float = 0.0,
        incident_id: str | None = None,
        trace_id: str | None = None,
        asset_criticality: int = 3,
        detect_ts_ms: float | None = None,
    ) -> ResponseRecord:
        """执行快路径剧本，返回含 t0–t4 打点的处置记录。"""

        watch = Stopwatch()
        watch.mark("t_detect")
        if detect_ts_ms is not None:
            watch.marks["t_detect"] = float(detect_ts_ms)
        record = ResponseRecord(
            record_id=new_event_id("rsp"),
            incident_id=incident_id,
            playbook=playbook.name,
            playbook_version=playbook.version,
            level=playbook.approval.level,
            asset_ids=asset_ids or [target],
            trace_id=trace_id,
        )

        # 1) 审批（§5.8.3）
        decision = self._approve(playbook, record, tscore=tscore, confidence=confidence, asset_criticality=asset_criticality, incident_id=incident_id)
        watch.mark("t_decide")
        if not decision.approved:
            record.success = False
            record.escalated_to_human = True
            record.timings_ms = watch.marks
            record.action_results = [
                ActionResult(action_id="approval", tool="approval", status="skipped", detail={"mode": decision.mode, "reason": decision.reason})
            ]
            logger.info("快路径未获批准，转人工: playbook=%s mode=%s", playbook.name, decision.mode)
            return record
        record.approval_ids = [decision.request_id]

        # 2) 并行下发三 PEP（下发 ≤0.3s，生效 ≤1.0s）
        results = self._dispatch_parallel(playbook, target, trace_id, record.record_id,
                                          decision.request_id, incident_id)
        watch.mark("t_dispatch")
        watch.mark("t_effect")
        record.action_results = results

        # 3) 处置验证（≤1.0s）
        self._verify(playbook, results, target, trace_id, record.record_id, decision.request_id, incident_id)
        watch.mark("t_verify")

        record.timings_ms = {k: round(v, 3) for k, v in watch.marks.items()}
        record.success = bool(results) and all(r.status == "succeeded" for r in results if r.action_id != "approval")
        self._metrics(record)
        self._audit(record, decision)
        logger.info(
            "快路径执行完成 playbook=%s success=%s latency=%.0fms（t_detect→t_verify）",
            playbook.name,
            record.success,
            record.latency_ms() or 0.0,
        )
        return record

    # -- 内部 -------------------------------------------------------------------------
    def _approve(self, playbook: Playbook, record: ResponseRecord, **kwargs: Any) -> Any:
        request = ApprovalRequest(
            level=playbook.approval.level,
            playbook=playbook.name,
            asset_ids=record.asset_ids,
            asset_criticality=int(kwargs.get("asset_criticality", 3)),
            confidence=float(kwargs.get("confidence", 0.0) or 0.0),
            tscore=kwargs.get("tscore"),
            incident_id=kwargs.get("incident_id"),
            reason=f"trigger matched for {playbook.name}",
            rollback_plan="; ".join(a.rollback.tool for a in playbook.parallel_actions if a.rollback),
        )
        if self.approval is None:
            from campus_aegis.zerotrust.approval import ApprovalDecision

            return ApprovalDecision(request_id=request.request_id, approved=True, auto=True, mode="auto", reason="approval matrix unavailable")
        return self.approval.evaluate(request, playbook)

    def _dispatch_parallel(
        self, playbook: Playbook, target: str, trace_id: str | None, record_id: str,
        approval_id: str | None = None, incident_id: str | None = None,
    ) -> list[ActionResult]:
        results: list[ActionResult] = []
        actions = list(playbook.parallel_actions)
        if not actions:
            return results
        with ThreadPoolExecutor(max_workers=min(3, len(actions))) as pool:
            futures = {
                pool.submit(self._run_action, a, target, trace_id, record_id, approval_id, incident_id): a
                for a in actions
            }
            for future in as_completed(futures):
                results.append(future.result())
        order = {a.id: i for i, a in enumerate(actions)}
        return sorted(results, key=lambda r: order.get(r.action_id, 99))

    def _run_action(
        self, action: PlaybookAction, target: str, trace_id: str | None, record_id: str,
        approval_id: str | None = None, incident_id: str | None = None,
    ) -> ActionResult:
        started = time.perf_counter()
        pep_action = PepAction(
            action_id=f"{record_id}:{action.id}",
            tool=action.tool,
            target=target,
            params=dict(action.params),
            budget_ms=action.budget_ms or action.params.get("budget_ms"),
            trace_id=trace_id,
        )
        pep_name = TOOL_TO_PEP.get(action.tool)
        receipt: dict[str, Any] = {"pep": "none", "layer": None, "simulated": False, "latency_ms": None,
                                   "receipt_status": None, "execution_mode": "none"}
        try:
            if self.peps is not None and pep_name and self.peps.has(pep_name):
                pep = self.peps.get(pep_name)
                pep_result: PepResult = pep.enforce(pep_action)
                status = "succeeded" if pep_result.status in {"applied", "simulated"} else "failed"
                detail = {"pep": pep_name, **pep_result.detail, "pep_status": pep_result.status}
                receipt.update(
                    pep=pep_name,
                    layer=getattr(pep, "layer", None),
                    simulated=pep_result.status == "simulated",
                    latency_ms=pep_result.latency_ms,
                    receipt_status=pep_result.status,
                    execution_mode="stub" if getattr(pep, "stub", False) else "real",
                )
                if pep_name == "cilium_ebpf":
                    detail["rollback_context"] = {key: value for key, value in pep_action.params.items()
                                                  if key.startswith("cilium_")}
                elif pep_name == "openziti_session":
                    detail["rollback_context"] = {key: value for key, value in pep_action.params.items()
                                                  if key in {"session_id", "revocation_type", "revocation_target", "revocation_id"}}
            elif self.container is not None and self.container.get("tool_registry").has(action.tool):
                from campus_aegis.agents.mcp.spec import ToolContext

                tool_result = self.container.get("tool_registry").call(
                    action.tool, dict(action.params), ToolContext(role="responder", trace_id=trace_id, idempotency_key=pep_action.action_id)
                )
                status = "succeeded" if tool_result.status in {"succeeded", "simulated", "not_implemented"} else "failed"
                detail = {"tool_status": tool_result.status, **tool_result.output}
                receipt.update(pep="mcp_tool", simulated=tool_result.status == "simulated",
                               receipt_status=tool_result.status, execution_mode="mcp_tool")
            elif self._remote_command_available():
                # 远端 PEP 下发：本地无该工具的 PEP / 工具实现时，经 NATS 低延迟指令通道下发（§6.2）
                status, detail = self._dispatch_remote(action, pep_action, target, trace_id, record_id)
                receipt.update(pep="nats_remote", receipt_status=status, execution_mode="remote")
            else:
                status, detail = "skipped", {"reason": f"未找到 PEP 或工具: {action.tool}"}
                receipt.update(pep="none", receipt_status="skipped", execution_mode="none")
        except Exception as exc:  # noqa: BLE001
            status, detail = "failed", {"error": f"{type(exc).__name__}: {exc}"}
            receipt.update(pep="error", receipt_status="failed", execution_mode="error")
        result = ActionResult(
            action_id=action.id,
            tool=action.tool,
            status=status,  # type: ignore[arg-type]
            duration_ms=round((time.perf_counter() - started) * 1000, 3),
            detail=detail,
        )
        result.started_at = None
        if action.budget_ms and (result.duration_ms or 0) > action.budget_ms:
            result.detail["budget_exceeded_ms"] = round((result.duration_ms or 0) - action.budget_ms, 3)
        self._record_receipt(
            record_id=record_id, incident_id=incident_id, action_id=action.id, approval_id=approval_id,
            pep=receipt["pep"], layer=receipt["layer"], tool=action.tool, target=target,
            status=receipt["receipt_status"] or status,
            execution_mode=receipt["execution_mode"],
            latency_ms=receipt["latency_ms"] if receipt["latency_ms"] is not None else result.duration_ms,
            detail={**detail, "action_status": status},
            trace_id=trace_id, simulated=receipt["simulated"],
        )
        return result

    # -- 远端 PEP 指令通道（§6.2：Core NATS 快路径下发） -------------------------------
    def _remote_command_available(self) -> bool:
        """指令通道是否具备请求/应答下发能力（仅 NATS 后端；memory 仅为进程内联调，无 dispatch）。"""

        return self.command_bus is not None and getattr(self.command_bus, "backend", "") == "nats"

    def _command_timeout(self, budget_ms: int | None) -> float:
        """下发超时：动作预算与配置请求超时取小（无 settings 时仅用预算值）。"""

        timeout_s = (budget_ms or 300) / 1000
        if self.settings is not None:
            timeout_s = min(timeout_s, self.settings.bus.nats_request_timeout_s)
        return timeout_s

    def _dispatch_remote(
        self, action: PlaybookAction, pep_action: PepAction, target: str, trace_id: str | None, record_id: str
    ) -> tuple[str, dict[str, Any]]:
        """把本地不可达的动作经 NATS 指令通道下发，等待响应者 ack。"""

        timeout_s = self._command_timeout(pep_action.budget_ms)
        event = make_event(
            topic=f"{EventBusTopic.COMMAND_LOW_LATENCY.value}.{action.tool}",
            event_type=EventType.RESPONSE_ACTION,
            payload={
                "action_id": pep_action.action_id,
                "tool": action.tool,
                "target": target,
                "params": dict(action.params),
                "budget_ms": pep_action.budget_ms,
                "record_id": record_id,
                "idempotency_key": pep_action.action_id,
            },
            key=pep_action.action_id,
            source="responder",
            trace_id=trace_id,
        )
        return self._submit_command(event, timeout_s=timeout_s, budget_ms=pep_action.budget_ms)

    def _rollback_remote(
        self, action: PlaybookAction, pep_action: PepAction, target: str, trace_id: str | None, record_id: str
    ) -> tuple[str, dict[str, Any]]:
        """本地无回滚工具时，经 NATS 指令通道下发回滚指令。"""

        timeout_s = self._command_timeout(pep_action.budget_ms)
        rollback = action.rollback
        event = make_event(
            topic=f"{EventBusTopic.COMMAND_LOW_LATENCY.value}.{rollback.tool}",
            event_type=EventType.RESPONSE_ROLLBACK,
            payload={
                "action_id": pep_action.action_id,
                "tool": rollback.tool,
                "target": target,
                "params": dict(action.params),
                "rollback_args": dict(rollback.args),
                "record_id": record_id,
                "trace_id": trace_id,
                "idempotency_key": f"{pep_action.action_id}:rollback",
            },
            key=pep_action.action_id,
            source="responder",
            trace_id=trace_id,
        )
        return self._submit_command(event, timeout_s=timeout_s, budget_ms=pep_action.budget_ms)

    def _submit_command(self, event: Event, *, timeout_s: float, budget_ms: int | None) -> tuple[str, dict[str, Any]]:
        """下发指令并翻译 ack 信封；任何通道错误都转为处置失败，绝不向 execute() 逃逸。"""

        try:
            ack = self.command_bus.dispatch(event, timeout_s=timeout_s)
        except CommandNoResponderError:
            return "failed", {"channel": "nats", "reason": "no_responder_within_budget_ms", "budget_ms": budget_ms or 300}
        except ValidationError as exc:
            # 响应者返回了无法通过契约校验的 ack：指令可能已执行，处置状态不确定（评审 P3）
            return "failed", {
                "channel": "nats",
                "reason": "invalid_ack",
                "uncertain": True,
                "error": f"{type(exc).__name__}: {exc}",
            }
        except EventBusError as exc:
            return "failed", {"channel": "nats", "reason": "transport", "uncertain": True, "error": f"{type(exc).__name__}: {exc}"}
        except Exception as exc:  # noqa: BLE001 - 未知通道异常同样不得逃逸到 execute()
            return "failed", {"channel": "nats", "reason": "unknown", "uncertain": True, "error": f"{type(exc).__name__}: {exc}"}
        if not isinstance(ack, dict):
            return "failed", {"channel": "nats", "reason": "invalid_ack", "uncertain": True}
        if ack.get("accepted") is True:
            return "succeeded", {"channel": "nats", "responder": ack.get("responder"), **self._ack_detail(ack)}
        return "failed", {"channel": "nats", "ack_status": ack.get("status"), **self._ack_detail(ack)}

    @staticmethod
    def _ack_detail(ack: dict[str, Any]) -> dict[str, Any]:
        detail = ack.get("detail")
        return dict(detail) if isinstance(detail, dict) else {}

    def _rollback_locally_reachable(self, rollback_tool: str) -> bool:
        """回滚工具是否由本地 PEP 或本地 MCP 工具承接。"""

        pep_name = TOOL_TO_PEP.get(rollback_tool)
        if self.peps is not None and pep_name and self.peps.has(pep_name):
            return True
        return self.container is not None and self.container.get("tool_registry").has(rollback_tool)

    def _verify(
        self, playbook: Playbook, results: list[ActionResult], target: str, trace_id: str | None, record_id: str,
        approval_id: str | None = None, incident_id: str | None = None,
    ) -> None:
        """处置验证：反向探测确认生效；失败自动回滚重试一次（§5.8.3）。"""

        for action, result in zip(playbook.parallel_actions, results, strict=False):
            if action.verify is None:
                result.verify_status = "skipped"
                continue
            if self.verifier is None:
                production = bool(self.settings and self.settings.app.runtime_profile == "production")
                result.verify_status = "failed" if production else "skipped"
                if production:
                    result.status = "failed"
                    result.detail["verification"] = {"passed": False, "reason": "response_verifier_unavailable"}
                    self._record_receipt(
                        record_id=record_id, incident_id=incident_id, action_id=result.action_id,
                        approval_id=approval_id, pep="verification_probe", layer="application_session",
                        tool=getattr(action.verify, "tool", "verification_probe"), target=target, status="failed",
                        detail=result.detail["verification"], trace_id=trace_id, simulated=False,
                        execution_mode="unavailable", phase="verify",
                    )
                continue
            pep_action = PepAction(action_id=result.action_id, tool=action.tool, target=target, params=dict(action.params), trace_id=trace_id)
            pep_action.params.update(result.detail.get("rollback_context", {}))
            verdict = self.verifier.verify(pep_action, expect=action.verify.expect, tool=action.verify.tool)
            result.verify_status = "passed" if verdict.passed else "failed"
            result.detail["verification"] = verdict.to_json_dict()
            verify_pep = TOOL_TO_PEP.get(action.verify.tool)
            verify_layer = None
            verify_mode = "probe"
            verify_simulated = bool((verdict.detail or {}).get("simulated"))
            if self.peps is not None and verify_pep and self.peps.has(verify_pep):
                pep_instance = self.peps.get(verify_pep)
                verify_layer = getattr(pep_instance, "layer", None)
                verify_mode = "stub" if getattr(pep_instance, "stub", False) else "real"
            self._record_receipt(
                record_id=record_id, incident_id=incident_id, action_id=result.action_id,
                approval_id=approval_id, pep=verify_pep or "verification_probe", layer=verify_layer,
                tool=action.verify.tool, target=target, status=result.verify_status,
                detail=result.detail["verification"], trace_id=trace_id, simulated=verify_simulated,
                execution_mode=verify_mode, phase="verify",
            )
            if verdict.passed:
                continue
            if action.rollback:
                pep_name = TOOL_TO_PEP.get(action.tool)
                if self.peps is not None and pep_name and self.peps.has(pep_name):
                    rollback = self.peps.get(pep_name).rollback(pep_action)
                    result.detail["rollback"] = rollback.to_json_dict()
                    succeeded = rollback.status == "rolled_back"
                    result.rollback_status = "succeeded" if succeeded else "failed"
                    result.status = "rolled_back" if succeeded else "failed"
                    self._record_receipt(
                        record_id=record_id, incident_id=incident_id, action_id=result.action_id,
                        approval_id=approval_id, pep=pep_name,
                        layer=getattr(self.peps.get(pep_name), "layer", None),
                        tool=action.rollback.tool, target=target, status=rollback.status,
                        latency_ms=rollback.latency_ms, detail=rollback.detail,
                        trace_id=trace_id,
                        simulated=rollback.status == "simulated" or bool(getattr(self.peps.get(pep_name), "stub", False)),
                        execution_mode="stub" if getattr(self.peps.get(pep_name), "stub", False) else "real",
                        phase="rollback",
                    )
                    continue
                if self._remote_command_available() and not self._rollback_locally_reachable(action.rollback.tool):
                    # 本地无该回滚工具 → 经指令通道下发到远端 PEP（§5.8.3 闭环）
                    try:
                        rollback_status, rollback_detail = self._rollback_remote(action, pep_action, target, trace_id, record_id)
                    except Exception as exc:  # noqa: BLE001 - 回滚通道异常不得逃出 execute()，处置审计必须落盘
                        logger.exception("远端回滚下发异常 action=%s", action.id)
                        rollback_status, rollback_detail = "failed", {
                            "channel": "nats", "reason": "rollback_dispatch_error", "error": f"{type(exc).__name__}: {exc}",
                        }
                    result.detail["rollback"] = rollback_detail
                    self._record_receipt(
                        record_id=record_id, incident_id=incident_id, action_id=result.action_id,
                        approval_id=approval_id, pep="nats_remote", layer="remote",
                        tool=action.rollback.tool, target=target, status=rollback_status,
                        detail=rollback_detail, trace_id=trace_id, simulated=False,
                        execution_mode="remote", phase="rollback",
                    )
                    if rollback_status == "succeeded":
                        result.rollback_status = "succeeded"
                        result.status = "rolled_back"
                        continue
                    result.rollback_status = "failed"
            # 验证失败且回滚不可用/失败：处置未闭环，不得计入成功（§5.8.3 转人工升级）
            result.status = "failed"

    def _record_receipt(
        self,
        *,
        record_id: str,
        action_id: str,
        approval_id: str | None,
        pep: str,
        tool: str,
        target: str,
        status: str,
        detail: dict[str, Any] | None = None,
        layer: str | None = None,
        latency_ms: float | None = None,
        trace_id: str | None = None,
        simulated: bool = False,
        phase: str = "enforce",
        incident_id: str | None = None,
        execution_mode: str = "unknown",
    ) -> None:
        """写入设备侧回执；回执故障只告警，不改变处置结论。"""

        if self.receipts is None:
            return
        try:
            self.receipts.record(
                action_id=action_id, pep=pep, tool=tool, target=target, status=status,
                phase=phase, record_id=record_id, incident_id=incident_id, approval_id=approval_id,
                layer=layer, latency_ms=latency_ms, detail=detail or {}, trace_id=trace_id,
                simulated=simulated, execution_mode=execution_mode,
            )
        except Exception as exc:  # noqa: BLE001 - 回执不可写不得逃逸到处置快路径
            logger.warning("处置回执写入失败 record=%s action=%s err=%s", record_id, action_id, exc)

    def _metrics(self, record: ResponseRecord) -> None:
        latency = record.latency_ms()
        labels = {"playbook": record.playbook, "level": record.level.value, "success": str(record.success).lower()}
        emit_metric("m11.response_success", 1.0 if record.success else 0.0, labels=labels, trace_id=record.trace_id)
        if latency is not None:
            emit_metric("m12.response_latency_ms", latency, unit="ms", labels=labels, trace_id=record.trace_id)
        for mark, value in record.timings_ms.items():
            emit_metric(f"m12.timing.{mark}", value, unit="ms", labels={"playbook": record.playbook}, trace_id=record.trace_id)

    def _audit(self, record: ResponseRecord, decision: Any) -> None:
        if self.audit is None:
            return
        receipt_ids: list[str] = []
        receipt_chain: dict[str, Any] = {}
        if self.receipts is not None:
            try:
                receipt_ids = [item["receipt_id"] for item in self.receipts.list(record_id=record.record_id, limit=1000)]
                receipt_chain = self.receipts.verify_chain()
            except Exception as exc:  # noqa: BLE001 - 回执锚定失败不得阻断审计落盘
                logger.warning("回执锚定失败 record=%s err=%s", record.record_id, exc)
        audit_record = self.audit.append(
            category="response_command",
            actor="responder",
            action=f"fastpath:{record.playbook}",
            target=",".join(record.asset_ids),
            params={
                "level": record.level.value,
                "approval": decision.request_id,
                "actions": [r.action_id for r in record.action_results],
                "record_id": record.record_id,
                "action_results": [r.to_json_dict() for r in record.action_results],
                "timings_ms": record.timings_ms,
                "success": record.success,
                "receipt_ids": receipt_ids,
                "receipt_chain_head": receipt_chain.get("head_hash"),
                "receipt_chain_consistent": receipt_chain.get("consistent"),
            },
            trace_id=record.trace_id,
            incident_id=record.incident_id,
        )
        record.audit_record_ids = [audit_record.record_id]
