"""Explicit Kafka topic provisioning/preflight; runtime application identities need no create privilege."""
from __future__ import annotations

import argparse
import json
import sys

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import CampusAegisError, ConfigurationError
from campus_aegis.core.events import EventBusTopic
from campus_aegis.platform.kafka_bus import KafkaEventBus


def manage_topics(settings, topics: list[str], *, provision: bool = False):
    from confluent_kafka.admin import AdminClient, ConfigResource, NewTopic, ResourceType

    if settings.bus.backend != "kafka":
        raise ConfigurationError("Set bus.backend=kafka before provisioning topics")
    if settings.app.runtime_profile == "production" and (settings.bus.kafka_partitions < 24 or settings.bus.kafka_replication_factor < 3):
        raise ConfigurationError("Production provisioning requires at least 24 partitions and three replicas")
    bus = KafkaEventBus(settings)
    for topic in topics:
        bus._topic(topic)
    client = AdminClient(bus._common())
    timeout = settings.bus.kafka_publish_timeout_s
    try:
        metadata = client.list_topics(timeout=timeout)
        if provision:
            requested = [NewTopic(topic, num_partitions=settings.bus.kafka_partitions,
                         replication_factor=settings.bus.kafka_replication_factor,
                         config={"min.insync.replicas": str(min(2, settings.bus.kafka_replication_factor))})
                         for topic in topics if topic not in metadata.topics]
            if requested:
                for future in client.create_topics(requested, request_timeout=timeout).values():
                    future.result(timeout=timeout)
                metadata = client.list_topics(timeout=timeout)
        result = []
        for topic in topics:
            bus._validate_topic(topic, metadata)
            resource = ConfigResource(ResourceType.TOPIC, topic)
            options = client.describe_configs([resource], request_timeout=timeout)[resource].result(timeout=timeout)
            min_isr = int(options["min.insync.replicas"].value)
            if settings.app.runtime_profile == "production" and min_isr < 2:
                raise ConfigurationError("Kafka production topics require min.insync.replicas>=2")
            partitions = metadata.topics[topic].partitions
            result.append({"topic": topic, "partitions": len(partitions),
                           "replication_factors": sorted({len(item.replicas) for item in partitions.values()}),
                           "min_insync_replicas": min_isr})
        return {"topics": result}
    except ConfigurationError:
        raise
    except Exception as exc:
        raise ConfigurationError("Kafka topic management failed; check broker configuration and ACLs") from exc
    finally:
        bus.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["check", "provision"])
    parser.add_argument("--topic", action="append", help="Explicit topic; repeat for multiple topics")
    args = parser.parse_args()
    topics = args.topic or [item.value for item in EventBusTopic if item != EventBusTopic.COMMAND_LOW_LATENCY]
    try:
        print(json.dumps(manage_topics(load_settings(), list(dict.fromkeys(topics)), provision=args.action == "provision")))
    except CampusAegisError as exc:
        print(f"{exc.code}: {exc.message}", file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
