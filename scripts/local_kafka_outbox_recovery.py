"""Verify durable application outbox delivery around a real Kafka outage."""
import json
import os
import subprocess
import sys
import secrets
import time

from confluent_kafka import Consumer

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import EventBusError
from campus_aegis.core.events import EventType, make_event
from campus_aegis.platform.container import build_container


def run_outbox_recovery(connection, topic, run, stop_brokers, restart_brokers, *,
                        consumer_connection=None, consumer_group=None):
    settings = load_settings(use_env=False)
    postgres_dsn = os.environ.get("IST_OUTBOX_POSTGRES_DSN")
    if postgres_dsn:
        from pydantic import SecretStr

        settings.storage.business_database_url = SecretStr(postgres_dsn)
    settings.bus.backend = "kafka"
    settings.bus.kafka_security_protocol = "SSL"
    settings.bus.kafka_bootstrap_servers = connection["bootstrap.servers"]
    settings.bus.kafka_ssl_ca_location = connection["ssl.ca.location"]
    settings.bus.kafka_ssl_certificate_location = connection.get("ssl.certificate.location")
    settings.bus.kafka_ssl_key_location = connection.get("ssl.key.location")
    settings.bus.kafka_publish_timeout_s = 3
    settings.bus.consumer_state_path = str(run / "outbox-consumer.sqlite3")
    settings.evidence.database_path = str(run / "outbox-recovery.sqlite3")
    settings.evidence.delivery_retry_delay_s = 0
    event = make_event(topic, EventType.ALERT, {"title": "Synthetic outbox recovery"}, source="ist-lab")

    first = build_container(settings)
    bus = first.get("event_bus")
    try:
        bus.start()
        stop_brokers()
        store = first.get("evidence_store")
        store.register(source=event.source, source_record_id=event.event_id, evidence_id=event.event_id,
                       captured_at=event.occurred_at, payload=event.payload, actor="ist-lab", outbound_event=event)
        try:
            store.deliver_one(bus, event_id=event.event_id, raise_on_error=True)
        except EventBusError:
            pass
        else:
            raise AssertionError("Delivery unexpectedly succeeded while brokers were stopped")
        saved, state = store.outbound_event(event.event_id)
        assert state == "pending" and saved.event_id == event.event_id and saved.payload == event.payload
    finally:
        first.close_resources()

    restart_brokers()
    second = build_container(settings)
    consumer = Consumer({**(consumer_connection or connection), "group.id": consumer_group or "outbox-" + secrets.token_hex(8),
                         "auto.offset.reset": "earliest", "enable.auto.commit": False})
    try:
        store = second.get("evidence_store")
        assert store.deliveries()["states"] == {"pending": 1}
        env = {key: value for key, value in os.environ.items() if not key.startswith("AEGIS")}
        env.update(
            AEGIS__APP__RUNTIME_PROFILE="local", AEGIS__BUS__BACKEND="kafka",
            AEGIS__BUS__KAFKA_SECURITY_PROTOCOL="SSL",
            AEGIS__BUS__KAFKA_BOOTSTRAP_SERVERS=connection["bootstrap.servers"],
            AEGIS__BUS__KAFKA_SSL_CA_LOCATION=connection["ssl.ca.location"],
            AEGIS__BUS__CONSUMER_STATE_PATH=settings.bus.consumer_state_path,
            AEGIS__EVIDENCE__DATABASE_PATH=settings.evidence.database_path,
            AEGIS__JOBS__DATABASE_PATH=str(run / "jobs.sqlite3"),
            AEGIS__GRAPH__BACKEND="sqlite", AEGIS__GRAPH__SQLITE_PATH=str(run / "graph.sqlite3"),
        )
        if postgres_dsn:
            env["AEGIS__STORAGE__BUSINESS_DATABASE_URL"] = postgres_dsn
        for field, key in (("KAFKA_SSL_CERTIFICATE_LOCATION", "ssl.certificate.location"),
                           ("KAFKA_SSL_KEY_LOCATION", "ssl.key.location")):
            if connection.get(key):
                env["AEGIS__BUS__" + field] = connection[key]
        with (run / "worker.log").open("wb") as log:
            subprocess.run([sys.executable, "-m", "campus_aegis.worker", "--once"],
                           env=env, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=60)
        assert store.deliveries()["states"] == {"sent": 1}
        consumer.subscribe([topic])
        seen = []
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            message = consumer.poll(0.5)
            if message is None:
                if seen:
                    break
                continue
            assert not message.error(), message.error()
            seen.append(json.loads(message.value())["event_id"])
        assert seen == [event.event_id], seen
        return {"passed": True, "state_during_outage": state, "state_after_replay": "sent",
                "reopened_evidence_store": True, "worker_once": True, "evidence_backend": "postgresql" if postgres_dsn else "sqlite", "event_id": event.event_id, "consumed_count": len(seen)}
    finally:
        consumer.close()
        second.close_resources()
