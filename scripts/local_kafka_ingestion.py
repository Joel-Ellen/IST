"""Reconcile synthetic IDS events across the real application and Kafka TLS."""
import json
import os
import secrets
import time
from collections import Counter
from pathlib import Path

from confluent_kafka import Consumer

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import ConfigurationError
from campus_aegis.core.events import EventBusTopic
from campus_aegis.ingestion.adapters.s07_ids_alerts import IdsAlertAdapter
from campus_aegis.ingestion.base import RawRecord
from campus_aegis.ingestion.pipeline import IngestPipeline
from campus_aegis.platform.container import build_container
from campus_aegis.platform.kafka_admin import manage_topics


def run_ingestion(connection, run: Path):
    settings = load_settings(use_env=False)
    dsn = os.environ.get("IST_OUTBOX_POSTGRES_DSN")
    if dsn:
        from pydantic import SecretStr

        settings.storage.business_database_url = SecretStr(dsn)
    settings.bus.backend = "kafka"
    settings.bus.kafka_bootstrap_servers = connection["bootstrap.servers"]
    settings.bus.kafka_security_protocol = "SSL"
    settings.bus.kafka_ssl_ca_location = connection["ssl.ca.location"]
    settings.bus.consumer_state_path = str(run / "consumer.sqlite3")
    settings.evidence.database_path = str(run / "evidence.sqlite3")
    topic = EventBusTopic.ALERT_DETECTED.value
    for attempt in range(5):
        try:
            topology = manage_topics(settings, [topic], provision=True)
            break
        except ConfigurationError as error:
            cause = error.__cause__
            transient = str(error) == "Kafka topics must be provisioned before use" or (
                cause is not None and "UNKNOWN_TOPIC_OR_PART" in str(cause)
            )
            if attempt == 4 or not transient:
                raise
            time.sleep(2)
    container = build_container(settings)
    pipeline = IngestPipeline(container)
    consumer = Consumer({**connection, "group.id": "ist-ingest-" + secrets.token_hex(8),
                         "auto.offset.reset": "earliest", "enable.auto.commit": False})
    adapter = IdsAlertAdapter()
    generated = int(os.environ.get("IST_INGESTION_EVENTS", "600"))
    if not 1 <= generated <= 20000:
        raise ValueError("IST_INGESTION_EVENTS must be between 1 and 20000")
    published = []
    received = Counter()
    errors = []
    try:
        pipeline.bus.start()
        consumer.subscribe([topic])
        started = time.monotonic()
        for offset in range(0, generated, 60):
            records = [
                RawRecord(source=adapter.name, payload={
                    "src_ip": "192.0.2.1", "dest_ip": "192.0.2.2", "proto": "UDP",
                    "src_port": 20000 + index, "dest_port": 9999,
                    "alert": {"signature_id": 1000000 + index, "signature": "IST synthetic alert", "severity": 3},
                })
                for index in range(offset, min(offset + 60, generated))
            ]
            published.extend(pipeline.ingest(adapter, records))
        ingest_seconds = time.monotonic() - started
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            message = consumer.poll(0.25)
            if message is None:
                if len(received) >= len(published):
                    break
                continue
            if message.error():
                errors.append(str(message.error()))
            else:
                received[json.loads(message.value())["event_id"]] += 1
        expected = {event.event_id for event in published}
        states = pipeline.evidence.deliveries()["states"]
        report = {
            "evidence_backend": "postgresql" if dsn else "sqlite", "input_events": generated, "published": len(published), "unique_consumed": len(received),
            "missing": len(expected - received.keys()), "unexpected": len(received.keys() - expected),
            "duplicates": sum(count - 1 for count in received.values()), "consumer_errors": errors,
            "ingest_seconds": round(ingest_seconds, 3), "events_per_second": round(len(published) / ingest_seconds, 2),
            "outbox_states": states, "pipeline": pipeline.stats(), "topology": topology,
        }
        report["passed"] = (
            len(expected) == generated and states == {"sent": generated}
            and not any(report[key] for key in ("missing", "unexpected", "duplicates", "consumer_errors"))
        )
        return report
    finally:
        consumer.close()
        pipeline.bus.stop()
        container.close_resources()
