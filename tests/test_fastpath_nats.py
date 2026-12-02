"""快路径远端 PEP 下发（§5.8.2 / §6.2：NATS 低延迟指令通道 + ack 确认）。

覆盖 ``FastPathExecutor`` 的指令通道接线：本地 PEP 优先、远端 ack 翻译、
无响应者/传输失败降级、指令主题与幂等键、验证失败后的远端回滚，
以及 ``command_backend=none``（默认容器）时保持原有 skipped 行为。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import CommandNoResponderError, EventBusError
from campus_aegis.core.events import Event
from campus_aegis.models.response import Playbook
from campus_aegis.platform.container import build_container
from campus_aegis.zerotrust.soar.fast_path import FastPathExecutor
from campus_aegis.zerotrust.verification import VerificationResult

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG_DIR = REPO_ROOT / "config"
REMOTE_TOOL = "remote.pep.isolate"
REMOTE_ROLLBACK_TOOL = "remote.pep.restore"


class FakeCommandBus:
    """最小指令通道替身：记录 dispatch 调用，按预设顺序返回 ack 或抛错。"""

    backend = "nats"

    def __init__(self, outcomes: list[Any] | None = None) -> None:
        self.outcomes = list(outcomes or [])
        self.calls: list[tuple[Event, float | None]] = []
        self.subscriptions: list[tuple[str, Any]] = []
        self.responders: dict[str, Any] = {}
        self._stats = {
            "published": 0,
            "delivered": 0,
            "failed": 0,
            "dispatched": 0,
            "dispatches_failed": 0,
            "no_responders": 0,
            "acks_sent": 0,
            "acks_failed": 0,
            "reconnects": 0,
            "disconnects": 0,
            "connected": 1,
            "topics": 0,
        }

    def dispatch(self, event: Event, timeout_s: float | None = None) -> dict:
        self.calls.append((event, timeout_s))
        self._stats["dispatched"] += 1
        outcome = self.outcomes.pop(0) if self.outcomes else _ack(event)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    def subscribe(self, topic: str, handler: Any) -> None:
        self.subscriptions.append((topic, handler))

    def register_responder(self, topic: str, responder: Any) -> None:
        self.responders[topic] = responder

    def stats(self) -> dict:
        return dict(self._stats)

    def clear(self) -> None:
        self.calls.clear()


def _ack(
    event: Event,
    *,
    accepted: bool = True,
    responder: str = "remote-pep-1",
    status: str | None = None,
    detail: dict | None = None,
) -> dict:
    return {
        "schema": "aegis.nats.ack",
        "schema_version": "v1",
        "event_id": event.event_id,
        "accepted": accepted,
        "responder": responder,
        "status": status or ("accepted" if accepted else "rejected"),
        "detail": detail or {},
    }


def _static_ack(*, accepted: bool = True, status: str | None = None, detail: dict | None = None) -> dict:
    """与具体 event_id 无关的 ack（FastPath 只消费 accepted/status/detail）。"""

    return {
        "schema": "aegis.nats.ack",
        "schema_version": "v1",
        "event_id": "evt-prebuilt",
        "accepted": accepted,
        "responder": "remote-pep-1",
        "status": status or ("accepted" if accepted else "rejected"),
        "detail": detail or {},
    }


def _playbook(
    tool: str = REMOTE_TOOL,
    *,
    verify: bool = False,
    rollback_tool: str | None = None,
) -> Playbook:
    action: dict[str, Any] = {
        "id": "isolate",
        "tool": tool,
        "params": {"budget_ms": 200, "action": "quarantine_vlan"},
    }
    if verify:
        action["verify"] = {"tool": "net.check_reachability", "expect": "denied"}
    if rollback_tool:
        action["rollback"] = {"tool": rollback_tool, "args": {"vlan": "original"}}
    return Playbook.model_validate(
        {
            "playbook": "pb_fastpath_nats_test",
            "version": 4,
            "mode": "fastpath_precompiled",
            "approval": {"level": "L2"},
            "parallel_actions": [action],
        }
    )


def _container(tmp_path: Path, command_bus: FakeCommandBus | None = None):
    settings = load_settings(CONFIG_DIR).model_copy(deep=True)
    settings.app.runtime_profile = "local"
    settings.evidence.database_path = str(tmp_path / "evidence.sqlite3")
    settings.bus.consumer_state_path = str(tmp_path / "consumer.sqlite3")
    settings.zerotrust.approval_database_path = str(tmp_path / "approvals.sqlite3")
    settings.zerotrust.receipt_database_path = str(tmp_path / "receipts.sqlite3")
    settings.bus.backend = "memory"
    settings.bus.command_backend = "nats" if command_bus is not None else "none"
    container = build_container(settings)
    if command_bus is not None:
        container.register_instance("command_bus", command_bus)
    return container


def _execute(container, playbook: Playbook):
    executor = FastPathExecutor(container)
    return executor.execute(
        playbook,
        target="10.0.0.8",
        asset_ids=["10.0.0.8"],
        tscore=25.0,
        confidence=0.95,
        asset_criticality=2,
        incident_id="inc-nats-1",
        trace_id="trace-nats-1",
    )


def test_local_pep_available_does_not_use_command_bus(tmp_path: Path) -> None:
    bus = FakeCommandBus()
    container = _container(tmp_path, bus)
    record = _execute(container, _playbook("packetfence.coa"))

    assert bus.calls == [], "本地 PEP 可用时不得走 NATS 指令通道"
    assert record.success is True
    assert record.action_results[0].status == "succeeded"
    assert record.action_results[0].detail["pep"] == "packetfence_coa"


def test_remote_dispatch_accepted_ack_marks_succeeded(tmp_path: Path) -> None:
    bus = FakeCommandBus()
    container = _container(tmp_path, bus)
    executor = FastPathExecutor(container)
    playbook = _playbook(verify=False)
    bus.outcomes = [_static_ack(accepted=True, detail={"effect": "quarantined"})]

    record = executor.execute(playbook, target="10.0.0.8", tscore=25.0, confidence=0.95, asset_criticality=2)

    result = record.action_results[0]
    assert result.status == "succeeded"
    assert result.detail["channel"] == "nats"
    assert result.detail["responder"] == "remote-pep-1"
    assert result.detail["effect"] == "quarantined"
    assert record.success is True
    assert len(bus.calls) == 1
    assert bus.calls[0][1] == pytest.approx(0.2), "下发超时应取动作预算与配置请求超时的较小值"


def test_remote_dispatch_rejected_ack_marks_failed(tmp_path: Path) -> None:
    bus = FakeCommandBus([_static_ack(accepted=False, status="rejected", detail={"error": "policy denied"})])
    container = _container(tmp_path, bus)

    record = _execute(container, _playbook())

    result = record.action_results[0]
    assert result.status == "failed"
    assert result.detail["channel"] == "nats"
    assert result.detail["ack_status"] == "rejected"
    assert result.detail["error"] == "policy denied"
    assert record.success is False


def test_remote_dispatch_no_responder_marks_failed(tmp_path: Path) -> None:
    bus = FakeCommandBus([CommandNoResponderError("no responders for aegis.cmd.remote.pep.isolate")])
    container = _container(tmp_path, bus)

    record = _execute(container, _playbook())

    result = record.action_results[0]
    assert result.status == "failed"
    assert result.detail["channel"] == "nats"
    assert "no_responder" in result.detail["reason"]
    assert result.detail["budget_ms"] == 200
    assert record.success is False


def test_remote_dispatch_transport_error_marks_failed(tmp_path: Path) -> None:
    bus = FakeCommandBus([EventBusError("NATS connection lost")])
    container = _container(tmp_path, bus)

    record = _execute(container, _playbook())

    result = record.action_results[0]
    assert result.status == "failed"
    assert result.detail["channel"] == "nats"
    assert result.detail["reason"] == "transport"
    assert "EventBusError" in result.detail["error"]
    assert record.success is False


def test_remote_command_subject_and_idempotency_key(tmp_path: Path) -> None:
    bus = FakeCommandBus()
    container = _container(tmp_path, bus)

    record = _execute(container, _playbook(verify=False))

    event, _timeout = bus.calls[0]
    assert event.topic == f"aegis.cmd.{REMOTE_TOOL}"
    assert event.event_type.value == "response_action"
    assert event.trace_id == "trace-nats-1"
    assert event.payload["tool"] == REMOTE_TOOL
    assert event.payload["idempotency_key"] == event.payload["action_id"]
    assert event.payload["idempotency_key"] == f"{record.record_id}:isolate"
    assert event.payload["action_id"].endswith(":isolate")


def _fail_verification(monkeypatch: pytest.MonkeyPatch, container) -> None:
    def failed_verify(action, *, expect="denied", tool="net.check_reachability"):
        return VerificationResult(action_id=action.action_id, expected=expect, observed="allowed", passed=False)

    monkeypatch.setattr(container.get("response_verifier"), "verify", failed_verify)


def test_verify_failure_dispatches_remote_rollback_succeeded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bus = FakeCommandBus()
    container = _container(tmp_path, bus)
    _fail_verification(monkeypatch, container)
    bus.outcomes = [
        _static_ack(accepted=True, detail={"effect": "quarantined"}),
        _static_ack(accepted=True, detail={"restored": True}),
    ]

    record = _execute(container, _playbook(verify=True, rollback_tool=REMOTE_ROLLBACK_TOOL))

    result = record.action_results[0]
    assert result.verify_status == "failed"
    assert result.rollback_status == "succeeded"
    assert result.status == "rolled_back"
    assert result.detail["rollback"]["channel"] == "nats"
    assert len(bus.calls) == 2
    rollback_event, _ = bus.calls[1]
    assert rollback_event.topic == f"aegis.cmd.{REMOTE_ROLLBACK_TOOL}"
    assert rollback_event.event_type.value == "response_rollback"
    assert rollback_event.payload["idempotency_key"].endswith(":rollback")


def test_verify_failure_remote_rollback_transport_error_marks_failed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bus = FakeCommandBus(
        [
            _static_ack(accepted=True, detail={"effect": "quarantined"}),
            EventBusError("restore transport failed"),
        ]
    )
    container = _container(tmp_path, bus)
    _fail_verification(monkeypatch, container)

    record = _execute(container, _playbook(verify=True, rollback_tool=REMOTE_ROLLBACK_TOOL))

    result = record.action_results[0]
    assert result.verify_status == "failed"
    assert result.rollback_status == "failed"
    assert result.detail["rollback"]["channel"] == "nats"
    assert result.detail["rollback"]["reason"] == "transport"
    assert record.success is False


def test_default_container_without_command_bus_keeps_skipped(tmp_path: Path) -> None:
    container = _container(tmp_path, None)
    assert container.get("command_bus") is None

    record = _execute(container, _playbook())

    result = record.action_results[0]
    assert result.status == "skipped"
    assert "未找到 PEP 或工具" in result.detail["reason"]
    assert record.success is False
