"""Real NATS wire integration, explicitly requiring an isolated configured server.

Mirrors ``tests/test_kafka_integration.py``: gated by ``AEGIS_TEST_NATS_SERVER``
(comma-separated server URLs). Set ``AEGIS_REQUIRE_NATS_TESTS=1`` to fail instead of
skip when the server is not configured.
"""
import os
import threading
import time
import uuid

import pytest

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import (
    CommandNoResponderError,
    ConfigurationError,
    EventBusError,
    ValidationError,
)
from campus_aegis.core.events import EventType, make_event
from campus_aegis.platform.nats_bus import NatsCommandBus, NatsSessionImpl

pytest.importorskip("nats")


def wait_for(condition, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return
        time.sleep(0.02)
    pytest.fail("NATS integration condition timed out")


class RecordingSession(NatsSessionImpl):
    """Real session that records inbound headers for contract verification."""

    def __init__(self, settings):
        super().__init__(settings)
        self.inbound_headers = []
        self._recording_lock = threading.Lock()

    def subscribe(self, subject, callback):
        def recording(subject_, reply, headers, data):
            with self._recording_lock:
                self.inbound_headers.append(headers)
            return callback(subject_, reply, headers, data)

        super().subscribe(subject, recording)


@pytest.fixture
def nats_settings(tmp_path):
    server = os.getenv("AEGIS_TEST_NATS_SERVER")
    if not server:
        if os.getenv("AEGIS_REQUIRE_NATS_TESTS") == "1":
            pytest.fail("NATS integration required but AEGIS_TEST_NATS_SERVER is missing")
        pytest.skip("AEGIS_TEST_NATS_SERVER is not configured")
    settings = load_settings()
    settings.bus.command_backend = "nats"
    settings.bus.nats_servers = server
    settings.bus.nats_connection_name = "aegis-integration-" + uuid.uuid4().hex
    settings.bus.nats_connect_timeout_s = 5
    settings.bus.nats_publish_timeout_s = 2
    settings.bus.nats_request_timeout_s = 2
    settings.bus.nats_readiness_timeout_s = 2
    settings.bus.nats_drain_timeout_s = 2
    settings.bus.consumer_state_path = str(tmp_path / "consumer.sqlite3")
    return settings


def subject(prefix="aegis.cmd.integration"):
    return f"{prefix}.{uuid.uuid4().hex}"


def test_real_publish_is_server_acknowledged_and_ready(nats_settings):
    driver = NatsCommandBus(nats_settings)
    topic = subject()
    try:
        driver.start()
        assert driver.ready() is True
        incoming = make_event(topic, EventType.RESPONSE_ACTION, {"action_id": "act-" + uuid.uuid4().hex})
        driver.publish(incoming)
        assert driver.stats()["published"] == 1 and driver.stats()["failed"] == 0
    finally:
        driver.stop()
    assert driver.ready() is False


def test_real_request_reply_round_trip(nats_settings):
    topic = subject()
    seen = []

    def responder(incoming):
        assert incoming.taint == "untrusted"
        seen.append(incoming.event_id)
        return {"accepted": True, "status": "applied", "detail": {"subject": topic}}

    recorder = RecordingSession(nats_settings)
    responder_bus = NatsCommandBus(nats_settings, session_factory=lambda: recorder)
    commander = NatsCommandBus(nats_settings)
    responder_bus.register_responder(topic, responder)
    try:
        responder_bus.start()
        commander.start()
        incoming = make_event(
            topic, EventType.RESPONSE_ACTION, {"action_id": "act-integration"}, trace_id="trace-integration"
        )
        ack = commander.dispatch(incoming, timeout_s=2)
        assert ack["schema"] == "aegis.nats.ack" and ack["schema_version"] == "v1"
        assert ack["event_id"] == incoming.event_id
        assert ack["accepted"] is True and ack["status"] == "applied"
        assert seen == [incoming.event_id]
        assert commander.stats()["dispatched"] == 1
        assert responder_bus.stats()["delivered"] == 1
        assert responder_bus.stats()["acks_sent"] == 1
        # dispatch 路径同样必须携带事件信封 headers（响应者侧核对）
        with recorder._recording_lock:
            headers = recorder.inbound_headers[0]
        assert headers["event_id"] == incoming.event_id
        assert headers["trace_id"] == "trace-integration"
        assert headers["schema_version"] == "v1"
    finally:
        commander.stop()
        responder_bus.stop()


def test_real_dispatch_without_responder_raises(nats_settings):
    driver = NatsCommandBus(nats_settings)
    topic = subject()
    try:
        driver.start()
        with pytest.raises(CommandNoResponderError):
            driver.dispatch(make_event(topic, EventType.RESPONSE_ACTION, {"action_id": "act-nobody"}), timeout_s=0.5)
        assert driver.stats()["no_responders"] == 1
        assert driver.stats()["dispatched"] == 0
    finally:
        driver.stop()


def test_real_headers_are_preserved_for_subscriber(nats_settings):
    # publish 是单向投递（无 reply inbox）：headers 契约由普通订阅者核对，
    # 而不是响应者（响应者仅在带 reply 的下发路径执行）。
    topic = subject()
    recorder = RecordingSession(nats_settings)
    receiver = NatsCommandBus(nats_settings, session_factory=lambda: recorder)
    commander = NatsCommandBus(nats_settings)
    observed = []
    receiver.subscribe(topic, lambda incoming: observed.append(incoming.event_id))
    try:
        receiver.start()
        commander.start()
        incoming = make_event(
            topic, EventType.RESPONSE_ACTION, {"action_id": "act-headers"}, trace_id="trace-headers"
        )
        commander.publish(incoming)
        wait_for(lambda: bool(observed))
        assert observed == [incoming.event_id]
        with recorder._recording_lock:
            headers = recorder.inbound_headers[0]
        assert headers["event_id"] == incoming.event_id
        assert headers["schema_version"] == incoming.schema_version == "v1"
        assert headers["trace_id"] == "trace-headers"
    finally:
        commander.stop()
        receiver.stop()


def test_real_stop_drains_pending_publication(nats_settings):
    driver = NatsCommandBus(nats_settings)
    topic = subject()
    try:
        driver.start()
        for index in range(5):
            driver.publish(make_event(topic, EventType.RESPONSE_ACTION, {"action_id": f"act-{index}"}))
        assert driver.stats()["published"] == 5
    finally:
        driver.stop()
    assert driver.ready() is False
    with pytest.raises(EventBusError):
        driver.publish(make_event(topic, EventType.RESPONSE_ACTION, {"action_id": "act-after-stop"}))


def test_production_requires_tls_and_subject_namespace(nats_settings):
    settings = nats_settings.model_copy(deep=True)
    settings.app.runtime_profile = "production"
    settings.bus.nats_tls_enabled = False
    with pytest.raises(ConfigurationError, match="TLS"):
        NatsCommandBus(settings, session_factory=lambda: object())

    settings.bus.nats_tls_enabled = True
    settings.bus.nats_token = "integration-token"
    driver = NatsCommandBus(settings, session_factory=lambda: object())
    for invalid in ("aegis.raw.ingest", "aegis.cmd.*", "aegis.cmd.>"):
        with pytest.raises(ValidationError):
            driver.publish(make_event(invalid, EventType.RESPONSE_ACTION, {"action_id": "act-invalid"}))
