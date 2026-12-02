"""Real Kafka wire integration, explicitly requiring an isolated configured broker."""
import os
import threading
import time
from uuid import uuid4

import pytest

from campus_aegis.core.config import load_settings
from campus_aegis.core.events import EventType, make_event
from campus_aegis.graph.backends.sqlite import SqliteGraphStore
from campus_aegis.graph.cdc import CdcGraphWriter
from campus_aegis.models.graph import NodeLabel
from campus_aegis.platform.container import build_container
from campus_aegis.platform.kafka_bus import KafkaEventBus


def wait_for(condition, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return
        time.sleep(0.05)
    pytest.fail("Kafka integration condition timed out")


@pytest.fixture
def kafka_settings(tmp_path):
    bootstrap = os.getenv("AEGIS_TEST_KAFKA_BOOTSTRAP")
    if not bootstrap:
        if os.getenv("AEGIS_REQUIRE_KAFKA_TESTS") == "1":
            pytest.fail("Kafka integration required but AEGIS_TEST_KAFKA_BOOTSTRAP is missing")
        pytest.skip("AEGIS_TEST_KAFKA_BOOTSTRAP is not configured")
    from confluent_kafka.admin import AdminClient, NewTopic
    settings = load_settings()
    settings.bus.backend = "kafka"
    settings.bus.kafka_bootstrap_servers = bootstrap
    settings.bus.kafka_group_id = "aegis-integration-" + uuid4().hex
    settings.bus.kafka_publish_timeout_s = 5
    settings.bus.kafka_partitions = 1
    settings.bus.kafka_replication_factor = 1
    settings.bus.kafka_consumer_retry_delay_s = 0.1
    settings.bus.consumer_state_path = str(tmp_path / "consumer.sqlite3")
    settings.evidence.database_path = str(tmp_path / "evidence.sqlite3")
    settings.evidence.delivery_retry_delay_s = 0
    settings.graph.backend = "sqlite"
    settings.graph.sqlite_path = str(tmp_path / "graph.sqlite3")
    topic = "aegis.integration." + uuid4().hex
    provisioning = KafkaEventBus(settings)
    admin = AdminClient(provisioning._common())
    futures = admin.create_topics([NewTopic(topic, num_partitions=1, replication_factor=1,
                                          config={"retention.ms": "3600000"})], request_timeout=10)
    futures[topic].result(timeout=15)
    # Retained only in the explicitly isolated test broker for inspection; no existing topic is altered.
    yield settings, topic
    provisioning.stop()


def test_real_outbox_to_cdc_retry_and_duplicate_receipt(kafka_settings, monkeypatch):
    settings, topic = kafka_settings
    container = build_container(settings)
    store = container.get("graph_store")
    evidence = container.get("evidence_store")
    publisher, subscriber = KafkaEventBus(settings), KafkaEventBus(settings)
    cdc = CdcGraphWriter(store, subscriber)
    original = store.upsert_node
    attempts = []
    def transient_failure(node):
        attempts.append(node.node_id)
        if len(attempts) == 1:
            raise RuntimeError("isolated transient graph failure")
        return original(node)
    monkeypatch.setattr(store, "upsert_node", transient_failure)
    subscriber.subscribe(topic, cdc.on_event)
    incoming = make_event(topic, EventType.ASSET_UPSERT, {"device_uuid": "integration-device", "name": "integration asset"}, source="isolated-kafka-test")
    evidence.register(source=incoming.source, source_record_id=incoming.event_id, evidence_id=incoming.event_id,
        payload=incoming.payload, captured_at=incoming.occurred_at, actor="isolated-test", outbound_event=incoming)
    try:
        publisher.start()
        subscriber.start()
        assert evidence.deliver_one(publisher)
        wait_for(lambda: subscriber.stats()["committed"] >= 1)
        assert subscriber.stats()["consumer_failed"] >= 1
        assert evidence.deliveries()["states"] == {"sent": 1}
        assert SqliteGraphStore(store.path).get_node(NodeLabel.ASSET, "integration-device").props["name"] == "integration asset"
        saved, _ = evidence.outbound_event(incoming.event_id)
        publisher.publish(saved)
        wait_for(lambda: subscriber.stats()["committed"] >= 2)
        assert subscriber.stats()["duplicates"] >= 1 and len(attempts) == 2
    finally:
        subscriber.stop()
        publisher.stop()
        container.close_resources()


def test_real_uncommitted_message_replays_after_consumer_restart(kafka_settings):
    from confluent_kafka import Consumer
    settings, topic = kafka_settings
    commit_attempted = threading.Event()
    calls = []
    def handler(event):
        calls.append(event.event_id)
    first = None
    class CrashBeforeCommit:
        def __init__(self, config):
            self.inner = Consumer(config)

        def __getattr__(self, name):
            return getattr(self.inner, name)

        def commit(self, **kwargs):
            first._stopping.set()
            commit_attempted.set()
            raise RuntimeError("isolated simulated exit before offset commit")
    first = KafkaEventBus(settings, consumer_factory=CrashBeforeCommit)
    resumed, publisher = KafkaEventBus(settings), KafkaEventBus(settings)
    first.subscribe(topic, handler)
    resumed.subscribe(topic, handler)
    try:
        first.start()
        publisher.start()
        incoming = make_event(topic, EventType.PASSIVE_FLOW, {"protocol": "tcp"}, source="isolated-test")
        publisher.publish(incoming)
        assert commit_attempted.wait(20)
        first.stop()
        resumed.start()
        wait_for(lambda: resumed.stats()["committed"] >= 1)
        assert resumed.stats()["duplicates"] >= 1 and calls == [incoming.event_id]
    finally:
        first.stop()
        resumed.stop()
        publisher.stop()


def test_real_topic_preflight_and_explicit_provisioning(kafka_settings):
    from campus_aegis.platform.kafka_admin import manage_topics
    settings, existing_topic = kafka_settings
    created_topic = "aegis.integration." + uuid4().hex
    result = manage_topics(settings, [existing_topic, created_topic], provision=True)
    assert {topic["topic"] for topic in result["topics"]} == {existing_topic, created_topic}
    assert all(topic["partitions"] == 1 and topic["replication_factors"] == [1] and topic["min_insync_replicas"] == 1 for topic in result["topics"])
    assert manage_topics(settings, [created_topic])["topics"][0]["topic"] == created_topic
