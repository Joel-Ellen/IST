"""Kafka acknowledgement, manual commits, durable replay and handler failure contracts."""
import json
from types import SimpleNamespace

import pytest

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import ConfigurationError, ConflictError, EventBusError, GraphStoreError
from campus_aegis.core.events import EventBusTopic, EventType, make_event
from campus_aegis.platform.consumer_inbox import ConsumerInbox
from campus_aegis.platform.kafka_bus import KafkaEventBus

TOPIC = EventBusTopic.RAW_INGEST.value


class Producer:
    def __init__(self, config, *, error=None):
        self.config = config
        self.error = error
        self.pending = None
        self.messages = []

    def list_topics(self, timeout):
        return SimpleNamespace(topics={TOPIC: SimpleNamespace(error=None, partitions={0: SimpleNamespace(replicas=[0])})})

    def produce(self, topic, **kwargs):
        self.messages.append((topic, kwargs))
        self.pending = kwargs["on_delivery"]

    def poll(self, timeout):
        if self.pending:
            callback, self.pending = self.pending, None
            callback(self.error, None)

    def flush(self, timeout):
        return 0


class Consumer:
    def __init__(self, config=None):
        self.commits = []
        self.commit_error = False

    def commit(self, *, message, asynchronous):
        assert asynchronous is False
        self.commits.append(message)
        return [SimpleNamespace(error="failed" if self.commit_error else None)]


class Message:
    def __init__(self, event, value=None, topic=TOPIC):
        self.event, self.content, self.actual_topic = event, value, topic

    def value(self):
        return self.content if self.content is not None else self.event.model_dump_json().encode()

    def topic(self):
        return self.actual_topic


def configured(tmp_path):
    settings = load_settings()
    settings.bus.backend = "kafka"
    settings.bus.consumer_state_path = str(tmp_path / "consumer.sqlite3")
    return settings


def bus(settings, producer=None):
    producer = producer or Producer({})
    return KafkaEventBus(settings, producer_factory=lambda config: producer,
        consumer_factory=Consumer, partition_factory=lambda *args: args), producer


def event():
    return make_event(TOPIC, EventType.PASSIVE_FLOW, {"protocol": "tcp"}, key="device")


def test_producer_acknowledgement_and_failure(tmp_path):
    driver, producer = bus(configured(tmp_path))
    driver.publish(event())
    assert driver.stats()["published"] == 1
    sent = producer.messages[0]
    assert sent[1]["key"] == "device"
    assert json.loads(sent[1]["value"])["topic"] == TOPIC
    producer.error = "broker_failure"
    with pytest.raises(EventBusError, match="rejected"):
        driver.publish(event())
    assert driver.stats()["published"] == 1 and driver.stats()["failed"] == 1
    driver.stop()
    with pytest.raises(EventBusError, match="stopped"):
        driver.publish(event())


def test_safe_configuration_and_finite_values(tmp_path):
    settings = configured(tmp_path)
    driver, _ = bus(settings)
    producer_config = []
    driver._producer_factory = lambda config: producer_config.append(config) or Producer(config)
    driver.publish(event())
    assert producer_config[0]["acks"] == "all" and producer_config[0]["enable.idempotence"] is True
    config = driver._consumer_config()
    assert config["enable.auto.commit"] is config["enable.auto.offset.store"] is False
    assert config["auto.offset.reset"] == "earliest"
    settings.bus.kafka_acks = "1"
    with pytest.raises(ConfigurationError, match="acks"):
        bus(settings)
    settings.bus.kafka_acks = "all"
    settings.app.runtime_profile = "production"
    with pytest.raises(ConfigurationError, match="TLS"):
        bus(settings)
    driver.stop()


def test_handler_failures_never_commit_and_success_is_durable(tmp_path):
    settings = configured(tmp_path)
    driver, _ = bus(settings)
    consumer = Consumer()
    fail = [True]
    calls = []
    def handler(received):
        assert received.taint == "untrusted"
        if fail[0]:
            raise GraphStoreError("offline")
        calls.append(received.event_id)
    driver.subscribe(TOPIC, handler)
    message = Message(event())
    with pytest.raises(GraphStoreError):
        driver._process(consumer, message)
    assert not consumer.commits
    fail[0] = False
    driver._process(consumer, message)
    assert len(consumer.commits) == len(calls) == 1
    fresh, _ = bus(settings)
    fresh.subscribe(TOPIC, handler)
    fresh._process(consumer, message)
    assert len(calls) == 1 and fresh.stats()["duplicates"] == 1
    changed = message.event.model_copy(deep=True, update={"payload": {"different": True}})
    with pytest.raises(ConflictError):
        fresh._process(consumer, Message(changed))
    assert len(consumer.commits) == 2


def test_commit_failure_replays_receipt_without_reapplying_handler(tmp_path):
    driver, _ = bus(configured(tmp_path))
    consumer = Consumer()
    calls = []
    def handler(received):
        calls.append(received.event_id)
    driver.subscribe(TOPIC, handler)
    message = Message(event())
    consumer.commit_error = True
    with pytest.raises(EventBusError, match="commit"):
        driver._process(consumer, message)
    consumer.commit_error = False
    driver._process(consumer, message)
    assert len(calls) == 1 and driver.stats()["committed"] == 1


@pytest.mark.parametrize("value,actual_topic", [(b"bad-json", TOPIC), (b"x" * 1048577, TOPIC), (None, "other-topic")], ids=["invalid-json", "oversized", "wrong-topic"])
def test_invalid_envelope_never_commits(tmp_path, value, actual_topic):
    driver, _ = bus(configured(tmp_path))
    consumer = Consumer()
    driver.subscribe(TOPIC, lambda item: None)
    with pytest.raises((ValueError, EventBusError)):
        driver._process(consumer, Message(event(), value=value, topic=actual_topic))
    assert not consumer.commits


def test_cdc_surfaces_storage_failures_for_replay(container, monkeypatch):
    cdc = container.get("graph_cdc")
    def fail(*args, **kwargs):
        raise RuntimeError("graph unavailable")
    monkeypatch.setattr(container.get("graph_store"), "upsert_node", fail)
    incoming = make_event(TOPIC, EventType.ASSET_UPSERT, {"device_uuid": "test-device"})
    with pytest.raises(GraphStoreError):
        cdc.on_event(incoming)
    assert cdc.stats()["errors"] == 1


def test_temporal_ip_replay_cannot_revert_newer_assignment(container):
    from datetime import timedelta

    from campus_aegis.core.timeutils import utcnow
    from campus_aegis.graph.anchoring import EntityAnchor
    from campus_aegis.models.graph import RelationType
    anchor = EntityAnchor(container.get("graph_store"))
    moment = utcnow()
    anchor.assign_ip("device", "10.1.2.3", at=moment, assignment_id="source-1")
    anchor.assign_ip("device", "10.1.2.4", at=moment+timedelta(seconds=1), assignment_id="source-2")
    assert anchor.assign_ip("device", "10.1.2.3", at=moment, assignment_id="source-1") is None
    assert container.get("graph_store").edge_count(RelationType.ASSIGNED_IP) == 2
    assert anchor.ip_history("device")[0]["ip"] == "10.1.2.4"


def inbox_contract(settings):
    from campus_aegis.platform.database import connect
    inbox = ConsumerInbox(settings)
    incoming = event()
    calls = []
    def nested_write(received):
        with connect(inbox.target) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS handler_side_effect(id TEXT PRIMARY KEY)")
            db.execute("INSERT OR IGNORE INTO handler_side_effect VALUES (?)", (received.event_id,))
        calls.append(received.event_id)
    assert inbox.process("test-group", incoming, "nested-handler", nested_write)
    assert not ConsumerInbox(settings).process("test-group", incoming, "nested-handler", nested_write)
    assert calls == [incoming.event_id]


def test_receipt_callback_can_write_same_database_without_deadlock(tmp_path):
    inbox_contract(configured(tmp_path))


def test_readiness_requires_started_broker_and_no_blocked_partition(tmp_path):
    driver, producer = bus(configured(tmp_path))
    assert driver.ready() is False
    driver.start()
    assert driver.ready() is True
    driver._blocked.add((TOPIC, 0))
    assert driver.ready() is False
    driver._blocked.clear()
    def fail(*args, **kwargs):
        raise RuntimeError("broker offline")
    producer.list_topics = fail
    assert driver.ready() is False
    driver.stop()


def test_unready_bus_returns_http_503(container):
    from fastapi.testclient import TestClient

    from campus_aegis.api.app import create_app
    from campus_aegis.platform.bus import InMemoryEventBus
    class UnreadyBus(InMemoryEventBus):
        def ready(self):
            return False
    container.register_instance("event_bus", UnreadyBus())
    with TestClient(create_app(container=container)) as client:
        response = client.get("/ready")
        assert response.status_code == 503 and response.json()["ready"] is False
