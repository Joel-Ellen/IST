"""NATS command-bus contracts with an injected session double.

Mirrors ``tests/test_kafka_bus.py``: the real transport is replaced by a synchronous
fake that implements the ``NatsSession`` signature, so publication/ack semantics,
failure isolation and lifecycle rules are exercised without a broker.
"""
import asyncio
import json
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import (
    CommandNoResponderError,
    ConfigurationError,
    EventBusError,
    ValidationError,
)
from campus_aegis.core.events import EventType, make_event
from campus_aegis.platform.nats_bus import ACK_SCHEMA, ACK_VERSION, NatsCommandBus, NatsSessionImpl

TOPIC = "aegis.cmd.packetfence.coa"
REPLY = "_INBOX.aegis.test-reply"


class FakeSession:
    """Synchronous NatsSession double with injectable failures."""

    def __init__(
        self,
        *,
        connect_error=None,
        publish_error=None,
        dispatch_error=None,
        drain_error=None,
        flush_error=None,
        status="CONNECTED",
        ack_overrides=None,
        ack_payload=None,
        fail_ack_publish=False,
    ):
        self.connect_error = connect_error
        self.publish_error = publish_error
        self.dispatch_error = dispatch_error
        self.drain_error = drain_error
        self.flush_error = flush_error
        self.ack_overrides = ack_overrides or {}
        self.ack_payload = ack_payload
        self.fail_ack_publish = fail_ack_publish
        self._status = status
        self.published = []
        self.dispatch_calls = []
        self.subscriptions = {}
        self.connect_calls = 0
        self.drain_calls = 0
        self.close_calls = 0
        self.flush_calls = 0

    def connect(self):
        self.connect_calls += 1
        if self.connect_error is not None:
            raise self.connect_error
        self._status = "CONNECTED"

    def publish(self, subject, data, *, reply, headers, timeout):
        self.published.append(
            {"subject": subject, "data": data, "reply": reply, "headers": headers, "timeout": timeout}
        )
        if self.fail_ack_publish and subject.startswith("_INBOX"):
            raise EventBusError("ack publish failed")
        if self.publish_error is not None:
            raise self.publish_error

    def dispatch(self, subject, data, *, headers=None, timeout):
        self.dispatch_calls.append({"subject": subject, "data": data, "timeout": timeout})
        if self.dispatch_error is not None:
            raise self.dispatch_error
        if self.ack_payload is not None:
            return self.ack_payload
        envelope = json.loads(data.decode("utf-8"))
        ack = {
            "schema": ACK_SCHEMA,
            "schema_version": ACK_VERSION,
            "event_id": envelope["event_id"],
            "accepted": True,
            "responder": "tests.test_nats_bus.fake",
            "status": "accepted",
            "detail": {},
        }
        ack.update(self.ack_overrides)
        return json.dumps(ack, ensure_ascii=False).encode()

    def subscribe(self, subject, callback):
        self.subscriptions[subject] = callback

    def drain(self, timeout):
        self.drain_calls += 1
        if self.drain_error is not None:
            raise self.drain_error

    def close(self):
        self.close_calls += 1

    def status(self):
        return self._status

    def flush(self, timeout):
        self.flush_calls += 1
        if self.flush_error is not None:
            raise self.flush_error

    def stats(self):
        return {"reconnects": 2, "disconnects": 3}

    def deliver(self, subject, event, *, reply=None, headers=None):
        data = event.model_dump_json().encode()
        self.subscriptions[subject](subject, reply, headers, data)


def configured(tmp_path):
    settings = load_settings()
    settings.bus.command_backend = "nats"
    return settings


def bus(settings, session=None):
    session = session or FakeSession()
    return NatsCommandBus(settings, session_factory=lambda: session), session


def event(topic=TOPIC, **payload):
    body = {"action_id": "act-1", **payload}
    return make_event(topic, EventType.RESPONSE_ACTION, body, key="device", trace_id="trace-1")


# -- publish -------------------------------------------------------------------


def test_publish_serializes_envelope_and_waits_for_server_ack(tmp_path):
    settings = configured(tmp_path)
    driver, session = bus(settings)
    driver.start()
    incoming = event()
    driver.publish(incoming)

    sent = session.published[0]
    assert sent["subject"] == TOPIC and sent["reply"] is None
    assert sent["headers"] == {"event_id": incoming.event_id, "schema_version": "v1", "trace_id": "trace-1"}
    assert sent["timeout"] == settings.bus.nats_publish_timeout_s
    envelope = json.loads(sent["data"])
    assert envelope["topic"] == TOPIC and envelope["event_id"] == incoming.event_id
    assert envelope["payload"]["action_id"] == "act-1"
    assert driver.stats()["published"] == 1 and driver.stats()["failed"] == 0


def test_publish_requires_started_and_rejects_after_stop(tmp_path):
    driver, _ = bus(configured(tmp_path))
    with pytest.raises(EventBusError):
        driver.publish(event())
    driver.start()
    driver.stop()
    with pytest.raises(EventBusError):
        driver.publish(event())
    with pytest.raises(EventBusError):
        driver.dispatch(event())


def test_publish_failure_raises_and_does_not_count_as_published(tmp_path):
    session = FakeSession(publish_error=EventBusError("NATS 发布未获服务器确认（超时）"))
    driver, _ = bus(configured(tmp_path), session)
    driver.start()
    with pytest.raises(EventBusError, match="确认"):
        driver.publish(event())
    assert driver.stats()["published"] == 0
    assert driver.stats()["failed"] == 1


def test_publish_rejects_oversized_payload(tmp_path):
    settings = configured(tmp_path)
    settings.bus.nats_max_message_bytes = 1024
    driver, session = bus(settings)
    driver.start()
    with pytest.raises(ValidationError):
        driver.publish(event(blob="x" * 2000))
    assert not session.published


@pytest.mark.parametrize(
    "topic",
    [
        "aegis.raw.ingest",
        "aegis.cmd.*",
        "aegis.cmd.>",
        "aegis.cmd.",
        "aegis.cmd..tool",
        "aegis.cmd." + "x" * 250,
        "",
    ],
    ids=["foreign-namespace", "star-wildcard", "gt-wildcard", "trailing-dot", "empty-token", "too-long", "empty"],
)
def test_only_command_namespace_subjects_are_accepted(tmp_path, topic):
    driver, _ = bus(configured(tmp_path))
    driver.start()
    for call in (
        lambda: driver.publish(event(topic)),
        lambda: driver.subscribe(topic, lambda received: None),
        lambda: driver.register_responder(topic, lambda received: None),
    ):
        with pytest.raises(ValidationError):
            call()


# -- dispatch ------------------------------------------------------------------


def test_dispatch_returns_validated_ack(tmp_path):
    settings = configured(tmp_path)
    driver, session = bus(settings)
    driver.start()
    incoming = event()
    ack = driver.dispatch(incoming)
    assert ack["schema"] == ACK_SCHEMA and ack["event_id"] == incoming.event_id
    assert ack["accepted"] is True and ack["status"] == "accepted"
    assert session.dispatch_calls[0]["subject"] == TOPIC
    assert session.dispatch_calls[0]["timeout"] == settings.bus.nats_request_timeout_s
    driver.dispatch(incoming, timeout_s=0.5)
    assert session.dispatch_calls[1]["timeout"] == 0.5
    assert driver.stats()["dispatched"] == 2


@pytest.mark.parametrize(
    "overrides",
    [
        {"event_id": "evt-other"},
        {"accepted": "yes"},
        {"schema": "wrong.schema"},
        {"detail": []},
        {"status": 7},
    ],
    ids=["event-id", "accepted-type", "schema", "detail-type", "status-type"],
)
def test_dispatch_rejects_invalid_ack_envelopes(tmp_path, overrides):
    driver, _ = bus(configured(tmp_path), FakeSession(ack_overrides=overrides))
    driver.start()
    with pytest.raises(ValidationError):
        driver.dispatch(event())
    assert driver.stats()["dispatched"] == 0
    assert driver.stats()["dispatches_failed"] == 1


def test_dispatch_rejects_ack_missing_fields(tmp_path):
    payload = json.dumps(
        {"schema": ACK_SCHEMA, "schema_version": ACK_VERSION, "event_id": "evt-1", "accepted": True}
    ).encode()
    driver, _ = bus(configured(tmp_path), FakeSession(ack_payload=payload))
    driver.start()
    with pytest.raises(ValidationError, match="缺少字段"):
        driver.dispatch(event())


def test_dispatch_without_responder_raises_no_responders(tmp_path):
    session = FakeSession(dispatch_error=CommandNoResponderError("NATS 指令在期限内无响应者"))
    driver, _ = bus(configured(tmp_path), session)
    driver.start()
    with pytest.raises(CommandNoResponderError) as excinfo:
        driver.dispatch(event(), timeout_s=0.2)
    assert excinfo.value.code == "no_responders" and excinfo.value.http_status == 503
    stats = driver.stats()
    assert stats["no_responders"] == 1 and stats["dispatched"] == 0 and stats["dispatches_failed"] == 1


def test_dispatch_transport_failure_is_event_bus_error(tmp_path):
    driver, _ = bus(configured(tmp_path), FakeSession(dispatch_error=EventBusError("transport down")))
    driver.start()
    with pytest.raises(EventBusError) as excinfo:
        driver.dispatch(event())
    assert not isinstance(excinfo.value, CommandNoResponderError)
    assert driver.stats()["dispatches_failed"] == 1 and driver.stats()["no_responders"] == 0


# -- inbound subscription / responder -----------------------------------------


def test_inbound_events_are_untrusted_and_handler_failures_are_isolated(tmp_path):
    driver, session = bus(configured(tmp_path))
    seen = []

    def failing(received):
        assert received.taint == "untrusted"
        raise RuntimeError("handler boom")

    def healthy(received):
        assert received.taint == "untrusted"
        seen.append(received.event_id)

    driver.subscribe(TOPIC, failing)
    driver.subscribe(TOPIC, healthy)
    driver.start()

    first = event()
    session.deliver(TOPIC, first)
    assert seen == [first.event_id]
    assert driver.stats()["delivered"] == 1 and driver.stats()["failed"] == 1

    second = event()
    session.deliver(TOPIC, second)
    assert seen == [first.event_id, second.event_id]
    assert driver.stats()["delivered"] == 2 and driver.stats()["failed"] == 2


def test_responder_returning_none_sends_accepted_ack(tmp_path):
    driver, session = bus(configured(tmp_path))
    driver.register_responder(TOPIC, lambda received: None)
    driver.start()
    incoming = event()
    session.deliver(TOPIC, incoming, reply=REPLY)

    ack = json.loads(session.published[0]["data"])
    assert session.published[0]["subject"] == REPLY
    assert ack == {
        "schema": ACK_SCHEMA,
        "schema_version": ACK_VERSION,
        "event_id": incoming.event_id,
        "accepted": True,
        "status": "accepted",
        "detail": {},
        "responder": ack["responder"],
    }
    assert "lambda" in ack["responder"]
    assert driver.stats()["acks_sent"] == 1 and driver.stats()["acks_failed"] == 0


def test_responder_exception_is_converted_to_rejected_ack(tmp_path):
    driver, session = bus(configured(tmp_path))

    def responder(received):
        raise RuntimeError("PEP offline")

    driver.register_responder(TOPIC, responder)
    driver.start()
    incoming = event()
    session.deliver(TOPIC, incoming, reply=REPLY)

    ack = json.loads(session.published[0]["data"])
    assert ack["event_id"] == incoming.event_id
    assert ack["accepted"] is False and ack["status"] == "rejected"
    assert "RuntimeError: PEP offline" in ack["detail"]["error"]
    assert "responder" in ack["responder"]
    assert driver.stats()["failed"] == 1 and driver.stats()["acks_sent"] == 1


def test_inbound_invalid_envelope_is_counted_without_breaking_loop(tmp_path):
    driver, session = bus(configured(tmp_path))
    seen = []
    driver.subscribe(TOPIC, lambda received: seen.append(received.event_id))
    driver.start()
    session.subscriptions[TOPIC](TOPIC, None, None, b"not-json")
    assert driver.stats()["failed"] == 1
    incoming = event()
    session.deliver(TOPIC, incoming)
    assert seen == [incoming.event_id] and driver.stats()["delivered"] == 1


def test_ack_publish_failure_is_counted(tmp_path):
    driver, _ = bus(configured(tmp_path), FakeSession(fail_ack_publish=True))
    driver.register_responder(TOPIC, lambda received: None)
    driver.start()
    driver_session = driver._session
    driver_session.deliver(TOPIC, event(), reply=REPLY)
    stats = driver.stats()
    assert stats["acks_failed"] == 1 and stats["acks_sent"] == 0


# -- lifecycle -----------------------------------------------------------------


def test_startup_failure_is_surfaced_and_cleaned_up(tmp_path):
    session = FakeSession(connect_error=EventBusError("NATS 连接失败"))
    driver, _ = bus(configured(tmp_path), session)
    with pytest.raises(EventBusError, match="连接"):
        driver.start()
    assert session.close_calls == 1
    assert driver.ready() is False


def test_readiness_lifecycle_and_idempotent_start_stop(tmp_path):
    settings = configured(tmp_path)
    driver, session = bus(settings)
    assert driver.ready() is False

    driver.start()
    driver.start()
    assert session.connect_calls == 1
    assert session.subscriptions == {}
    assert driver.ready() is True
    assert session.flush_calls >= 1

    session._status = "DISCONNECTED"
    assert driver.ready() is False
    session._status = "CONNECTED"
    session.flush_error = EventBusError("flush failed")
    assert driver.ready() is False
    session.flush_error = None

    driver.stop()
    driver.stop()
    assert session.drain_calls == 1 and session.close_calls == 1
    assert driver.ready() is False


def test_subscribe_and_register_before_start_are_bound_on_start(tmp_path):
    driver, session = bus(configured(tmp_path))
    driver.subscribe(TOPIC, lambda received: None)
    driver.register_responder("aegis.cmd.cilium_ebpf", lambda received: None)
    assert session.subscriptions == {}
    driver.start()
    assert set(session.subscriptions) == {TOPIC, "aegis.cmd.cilium_ebpf"}


def test_stop_surfaces_drain_timeout_without_pretending_success(tmp_path):
    session = FakeSession(drain_error=EventBusError("NATS drain 未在期限内完成"))
    driver, _ = bus(configured(tmp_path), session)
    driver.start()
    with pytest.raises(EventBusError, match="drain"):
        driver.stop()
    assert session.close_calls == 1
    driver.stop()
    with pytest.raises(EventBusError):
        driver.publish(event())


def test_stats_expose_required_keys_and_session_counters(tmp_path):
    driver, _ = bus(configured(tmp_path))
    stats = driver.stats()
    assert {
        "published",
        "delivered",
        "failed",
        "dispatched",
        "dispatches_failed",
        "no_responders",
        "acks_sent",
        "acks_failed",
        "reconnects",
        "disconnects",
        "connected",
        "topics",
    } <= set(stats)
    assert stats["connected"] == 0
    driver.start()
    stats = driver.stats()
    assert stats["reconnects"] == 2 and stats["disconnects"] == 3 and stats["connected"] == 1


# -- configuration -------------------------------------------------------------


def test_production_requires_tls_and_authentication():
    settings = load_settings()
    settings.app.runtime_profile = "production"

    with pytest.raises(ConfigurationError, match="TLS"):
        NatsCommandBus(settings, session_factory=FakeSession)

    settings.bus.nats_tls_enabled = True
    with pytest.raises(ConfigurationError, match="authentication"):
        NatsCommandBus(settings, session_factory=FakeSession)

    settings.bus.nats_user = "ops"
    with pytest.raises(ConfigurationError, match="password"):
        NatsCommandBus(settings, session_factory=FakeSession)

    settings.bus.nats_password = "secret"
    NatsCommandBus(settings, session_factory=FakeSession)


def test_credentials_are_validated_for_all_profiles(tmp_path):
    settings = load_settings()
    assert settings.app.runtime_profile == "local"

    # user 无 password / password 无 user
    settings.bus.nats_user = "ops"
    with pytest.raises(ConfigurationError, match="password"):
        NatsCommandBus(settings, session_factory=FakeSession)
    settings.bus.nats_user = None
    settings.bus.nats_password = "secret"
    with pytest.raises(ConfigurationError, match="user"):
        NatsCommandBus(settings, session_factory=FakeSession)

    # token 与 user 互斥
    settings.bus.nats_password = None
    settings.bus.nats_token = "token"
    settings.bus.nats_user = "ops"
    settings.bus.nats_password = "secret"
    with pytest.raises(ConfigurationError, match="mutually exclusive"):
        NatsCommandBus(settings, session_factory=FakeSession)

    # creds 文件与 user/token 互斥；文件必须存在
    settings.bus.nats_user = None
    settings.bus.nats_password = None
    settings.bus.nats_token = None
    settings.bus.nats_creds_file = str(tmp_path / "missing.creds")
    with pytest.raises(ConfigurationError, match="不存在"):
        NatsCommandBus(settings, session_factory=FakeSession)
    creds = tmp_path / "nats.creds"
    creds.write_text("-----BEGIN NATS USER JWT-----\nfake\n")
    settings.bus.nats_creds_file = str(creds)
    NatsCommandBus(settings, session_factory=FakeSession)
    settings.bus.nats_token = "token"
    with pytest.raises(ConfigurationError, match="mutually exclusive"):
        NatsCommandBus(settings, session_factory=FakeSession)


def test_server_url_embedded_credentials_are_rejected(tmp_path):
    settings = load_settings()
    settings.bus.nats_servers = "nats://ops:s3cret@nats.internal:4222"
    with pytest.raises(ConfigurationError, match="内嵌"):
        NatsCommandBus(settings, session_factory=FakeSession)


def test_tls_parameters_require_explicit_enable_and_cert_key_pairing(tmp_path):
    settings = load_settings()

    settings.bus.nats_ssl_ca_location = str(tmp_path / "ca.pem")
    with pytest.raises(ConfigurationError, match="nats_tls_enabled"):
        NatsCommandBus(settings, session_factory=FakeSession)

    settings.bus.nats_tls_enabled = True
    settings.bus.nats_ssl_ca_location = None
    settings.bus.nats_ssl_key_location = str(tmp_path / "key.pem")
    with pytest.raises(ConfigurationError, match="certificate"):
        NatsCommandBus(settings, session_factory=FakeSession)

    settings.bus.nats_ssl_key_location = None
    settings.bus.nats_ssl_certificate_location = str(tmp_path / "cert.pem")
    with pytest.raises(ConfigurationError, match="key"):
        NatsCommandBus(settings, session_factory=FakeSession)

    settings.bus.nats_ssl_key_location = str(tmp_path / "key.pem")
    settings.bus.nats_token = "t"
    NatsCommandBus(settings, session_factory=FakeSession)

    # 私钥密码必须配套私钥
    settings.bus.nats_ssl_key_location = None
    settings.bus.nats_ssl_certificate_location = None
    settings.bus.nats_token = None
    settings.bus.nats_ssl_key_password = "pw"
    with pytest.raises(ConfigurationError, match="key"):
        NatsCommandBus(settings, session_factory=FakeSession)


def test_local_profile_defaults_to_no_command_backend(tmp_path):
    settings = load_settings()
    assert settings.app.runtime_profile == "local"
    assert settings.bus.command_backend == "none"


def test_constructor_does_not_import_nats(monkeypatch):
    monkeypatch.delitem(sys.modules, "nats", raising=False)
    built = []
    driver = NatsCommandBus(load_settings(), session_factory=lambda: built.append(1))
    assert "nats" not in sys.modules
    assert built == [] and driver._session is None


# -- NatsSessionImpl 会话级行为（真实事件循环 + 假 nc 客户端） -------------------------


class FakeNc:
    """nats-py Client 的最小替身：可编程 flush 延迟/故障与订阅回调。"""

    def __init__(self):
        self.is_connected = True
        self.is_closed = False
        self.published = []
        self.subscriptions = {}
        self.flush_delay = 0.0
        self.flush_error = None
        self.closed = False
        self.drained = False

    async def publish(self, subject, data, reply="", headers=None):
        self.published.append({"subject": subject, "data": data, "reply": reply, "headers": headers})

    async def flush(self, timeout):
        # 先按延迟模拟服务器迟滞，再抛错——允许 ack 在 flush 失败前到达
        if self.flush_delay:
            await asyncio.sleep(self.flush_delay)
        if self.flush_error is not None:
            raise self.flush_error

    async def subscribe(self, subject, cb=None):
        sub = SimpleNamespace(unsubscribed=False)

        async def unsubscribe():
            sub.unsubscribed = True

        sub.unsubscribe = unsubscribe
        self.subscriptions[subject] = (sub, cb)
        return sub

    async def drain(self):
        self.drained = True

    async def close(self):
        self.closed = True
        self.is_closed = True


def bootstrap_session(settings):
    """启动 NatsSessionImpl 的真实事件循环线程并注入假 nc（不联网）。"""

    session = NatsSessionImpl(settings)
    session._loop_ready.clear()
    thread = threading.Thread(target=session._run_loop, name="aegis-nats-test", daemon=True)
    with session._lock:
        session._thread = thread
    thread.start()
    assert session._loop_ready.wait(5), "事件循环未启动"
    nc = FakeNc()
    with session._lock:
        session._nc = nc
        session._connected = True
        session._status = "CONNECTED"
        session._executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="aegis-nats-cb-test")
    return session, nc


def session_settings(tmp_path):
    settings = load_settings()
    settings.bus.nats_publish_timeout_s = 0.5
    settings.bus.nats_request_timeout_s = 1
    return settings


def test_session_callback_thread_flag_marks_executor_thread(tmp_path):
    session, nc = bootstrap_session(session_settings(tmp_path))
    observed = {}

    def callback(subject, reply, headers, data):
        observed["in_callback"] = session.in_callback_thread()
        observed["thread"] = threading.current_thread().name

    session.subscribe("aegis.cmd.integration.test", callback)
    sub, cb = nc.subscriptions["aegis.cmd.integration.test"]
    with session._lock:
        loop = session._loop
    asyncio.run_coroutine_threadsafe(
        cb(SimpleNamespace(headers=None, data=b"{}", subject="x", reply=None)), loop
    ).result(timeout=5)
    deadline = time.monotonic() + 5
    while "in_callback" not in observed and time.monotonic() < deadline:
        time.sleep(0.02)
    assert observed["in_callback"] is True, "回调线程标记必须在实际执行线程可见（评审 R7 复核）"
    assert observed["thread"].startswith("aegis-nats-cb"), f"回调应运行在专用执行器线程: {observed}"
    assert session.in_callback_thread() is False
    session.close()


def dispatch_with_ack_injection(session, nc, timeout, flush_delay, flush_error, reply_delay, *, deliver_ack=True):
    """拦截订阅捕获 inbox，从另一线程注入 ack；返回 dispatch 结果或异常。"""

    captured = {}

    async def tracking_subscribe(subject, cb=None):
        captured["inbox"] = subject
        captured["cb"] = cb
        sub = SimpleNamespace(unsubscribed=False)

        async def unsubscribe():
            sub.unsubscribed = True

        sub.unsubscribe = unsubscribe
        nc.subscriptions[subject] = (sub, cb)
        return sub

    nc.subscribe = tracking_subscribe
    nc.flush_delay = flush_delay
    nc.flush_error = flush_error
    ack_data = (
        b'{"schema":"aegis.nats.ack","schema_version":"v1","event_id":"evt-x",'
        b'"accepted":true,"responder":"r","status":"applied","detail":{}}'
    )

    def deliver():
        deadline = time.monotonic() + 5
        while "inbox" not in captured and time.monotonic() < deadline:
            time.sleep(0.01)  # 等待 dispatch 完成 inbox 订阅；未订阅到则静默退出
        if "inbox" not in captured:
            return
        if reply_delay:
            time.sleep(reply_delay)
        if not deliver_ack:
            return  # 模拟无响应者：订阅了 inbox 但不回复
        message = SimpleNamespace(headers={}, data=ack_data, subject=captured["inbox"])
        with session._lock:
            loop = session._loop
        asyncio.run_coroutine_threadsafe(captured["cb"](message), loop).result(timeout=5)

    thread = threading.Thread(target=deliver, daemon=True)
    thread.start()
    outcome = {}
    try:
        outcome["result"] = session.dispatch(
            "aegis.cmd.integration.test", b"{}", headers={"event_id": "evt-x"}, timeout=timeout
        )
    except Exception as exc:  # noqa: BLE001 - 测试需要捕获并分类
        outcome["error"] = exc
    thread.join(timeout=5)
    return outcome, captured


def test_dispatch_returns_ack_arrived_despite_flush_exceeding_budget(tmp_path):
    # flush 用掉整个预算且越过截止，但响应者 ack 已经到达：必须返回有效 ack 而非误报不确定
    session, nc = bootstrap_session(session_settings(tmp_path))
    try:
        outcome, captured = dispatch_with_ack_injection(session, nc, timeout=0.2, flush_delay=0.4, flush_error=None, reply_delay=0.05)
        assert "error" not in outcome, f"不应报错: {outcome.get('error')}"
        payload = json.loads(outcome["result"].decode("utf-8"))
        assert payload["event_id"] == "evt-x" and payload["status"] == "applied"
        assert captured["inbox"].startswith("_INBOX.aegis.")
    finally:
        session.close()


def test_dispatch_returns_ack_despite_flush_error(tmp_path):
    # flush 抛传输超时，但 ack 已到达（经同一服务器回传 ⇒ 送达已确认）：返回 ack
    session, nc = bootstrap_session(session_settings(tmp_path))
    try:
        outcome, _ = dispatch_with_ack_injection(
            session, nc, timeout=0.5, flush_delay=0.1, flush_error=asyncio.TimeoutError("flush"), reply_delay=0.05
        )
        assert "error" not in outcome, f"不应报错: {outcome.get('error')}"
        assert json.loads(outcome["result"])["event_id"] == "evt-x"
    finally:
        session.close()


def test_dispatch_flush_exceeding_budget_without_ack_is_transport_failure(tmp_path):
    session, nc = bootstrap_session(session_settings(tmp_path))
    try:
        outcome, _ = dispatch_with_ack_injection(session, nc, timeout=0.2, flush_delay=0.4, flush_error=None, reply_delay=None, deliver_ack=False)
        assert isinstance(outcome["error"], EventBusError), f"flush 越预算无 ack 应归为传输失败: {outcome.get('error')}"
    finally:
        session.close()


def test_dispatch_flush_error_without_ack_is_transport_failure(tmp_path):
    session, nc = bootstrap_session(session_settings(tmp_path))
    try:
        outcome, _ = dispatch_with_ack_injection(
            session, nc, timeout=0.5, flush_delay=0.0, flush_error=asyncio.TimeoutError("flush"), reply_delay=None, deliver_ack=False
        )
        assert isinstance(outcome["error"], EventBusError)
    finally:
        session.close()


def test_dispatch_within_budget_no_reply_is_no_responder(tmp_path):
    session, nc = bootstrap_session(session_settings(tmp_path))
    try:
        outcome, _ = dispatch_with_ack_injection(session, nc, timeout=0.3, flush_delay=0.0, flush_error=None, reply_delay=None, deliver_ack=False)
        assert isinstance(outcome["error"], CommandNoResponderError)
    finally:
        session.close()


def test_start_rolls_back_when_subscription_binding_fails(tmp_path):
    class FailingSubscribeSession(FakeSession):
        fail_once = True  # 类级共享：跨实例只失败一次（start 每次构造新实例）

        def __init__(self):
            super().__init__()
            self.subscribe_attempts = 0

        def subscribe(self, subject, callback):
            self.subscribe_attempts += 1
            if self.subscribe_attempts == 2 and type(self).fail_once:
                type(self).fail_once = False
                raise EventBusError("subscription failed")

    settings = load_settings()
    driver = NatsCommandBus(settings, session_factory=FailingSubscribeSession)
    driver.subscribe(TOPIC, lambda item: None)
    driver.register_responder("aegis.cmd.openziti.revoke_token", lambda item: None)
    with pytest.raises(EventBusError, match="subscription failed"):
        driver.start()
    # 半启动必须整体回滚：会话清空、ready() False、可重试
    assert driver._session is None and driver._started is False
    assert driver.ready() is False
    assert driver._subscribed_subjects == set()
    with pytest.raises(EventBusError, match="未启动"):
        driver.publish(make_event(TOPIC, EventType.RESPONSE_ACTION, {"action_id": "x"}))
    # 故障恢复后重试 start 能完整绑定
    driver.start()
    assert driver._subscribed_subjects == {TOPIC, "aegis.cmd.openziti.revoke_token"}
    driver.stop()
