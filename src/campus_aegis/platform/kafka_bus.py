"""Kafka broker-acknowledged producer and manual-commit consumer with durable receipts."""
from __future__ import annotations

import json
import re
import threading
import time
from collections import defaultdict

from campus_aegis.core.errors import ConfigurationError, EventBusError, ValidationError
from campus_aegis.core.events import Event
from campus_aegis.platform.consumer_inbox import ConsumerInbox
from campus_aegis.platform.event_bus_base import EventBus


class KafkaEventBus(EventBus):
    backend = "kafka"

    def __init__(self, settings, *, producer_factory=None, consumer_factory=None, partition_factory=None):
        self.settings = settings
        self.config = settings.bus
        if self.config.kafka_acks != "all":
            raise ConfigurationError("Kafka publication requires acks=all")
        if settings.app.runtime_profile == "production" and self.config.kafka_security_protocol not in {"SSL", "SASL_SSL"}:
            raise ConfigurationError("Production Kafka requires TLS")
        if self.config.kafka_security_protocol.startswith("SASL") and (not self.config.kafka_username or not self.config.kafka_password):
            raise ConfigurationError("Kafka SASL requires configured credentials")
        if producer_factory is None or consumer_factory is None or partition_factory is None:
            try:
                from confluent_kafka import Consumer, Producer, TopicPartition
            except ImportError as exc:
                raise ConfigurationError("Kafka backend requires the kafka extra") from exc
            producer_factory = producer_factory or Producer
            consumer_factory = consumer_factory or Consumer
            partition_factory = partition_factory or TopicPartition
        self._producer_factory = producer_factory
        self._consumer_factory = consumer_factory
        self._partition_factory = partition_factory
        self._producer = None
        self._thread = None
        self._inbox = None
        self._handlers = defaultdict(dict)
        self._lock = threading.RLock()
        self._publish_lock = threading.Lock()
        self._stopping = threading.Event()
        self._topics_changed = threading.Event()
        self._started = False
        self._verified_topics = set()
        self._blocked = set()
        self._counts = {"published": 0, "delivered": 0, "duplicates": 0, "failed": 0, "consumer_failed": 0, "committed": 0}

    def _common(self):
        cfg = self.config
        result = {"bootstrap.servers": cfg.kafka_bootstrap_servers, "client.id": cfg.kafka_client_id,
                  "security.protocol": cfg.kafka_security_protocol}
        if cfg.kafka_security_protocol.startswith("SASL"):
            result.update({"sasl.mechanism": cfg.kafka_sasl_mechanism, "sasl.username": cfg.kafka_username,
                           "sasl.password": cfg.kafka_password.get_secret_value()})
        for setting, name in ((cfg.kafka_ssl_ca_location, "ssl.ca.location"),
                              (cfg.kafka_ssl_certificate_location, "ssl.certificate.location"),
                              (cfg.kafka_ssl_key_location, "ssl.key.location")):
            if setting:
                result[name] = setting
        if cfg.kafka_ssl_key_password:
            result["ssl.key.password"] = cfg.kafka_ssl_key_password.get_secret_value()
        return result

    def _ensure_producer(self):
        with self._lock:
            if self._stopping.is_set():
                raise EventBusError("Kafka bus is stopped")
            if self._producer is None:
                config = self._common()
                # publish waits for each acknowledgement before enqueueing the next event.
                # A producer batching delay adds latency here without growing the batch.
                config.update({"acks": "all", "enable.idempotence": True, "max.in.flight.requests.per.connection": 5,
                               "linger.ms": 0,
                               "message.timeout.ms": int(self.config.kafka_publish_timeout_s * 1000),
                               "message.max.bytes": self.config.kafka_max_message_bytes,
                               "queue.buffering.max.messages": 10000})
                try:
                    self._producer = self._producer_factory(config)
                except Exception as exc:
                    raise EventBusError("Kafka producer initialization failed") from exc
            return self._producer

    @staticmethod
    def _topic(topic):
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,249}", topic) or topic in {".", ".."}:
            raise ValidationError("Kafka topic must be an explicit valid topic name")

    def publish(self, event):
        self._topic(event.topic)
        try:
            value = json.dumps(event.model_dump(mode="json"), ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
        except (ValueError, TypeError) as exc:
            raise ValidationError("Kafka event must contain finite JSON values") from exc
        if len(value) > self.config.kafka_max_message_bytes:
            raise ValidationError("Kafka event exceeds configured message size")
        done, errors = threading.Event(), []
        def acknowledge(error, _message):
            errors.append(error)
            done.set()
        with self._publish_lock:
            producer = self._ensure_producer()
            if event.topic not in self._verified_topics:
                try:
                    self._validate_topic(event.topic, producer.list_topics(timeout=self.config.kafka_publish_timeout_s))
                except ConfigurationError:
                    raise
                except Exception as exc:
                    raise EventBusError("Kafka topic metadata unavailable") from exc
            deadline = time.monotonic() + self.config.kafka_publish_timeout_s
            try:
                producer.produce(event.topic, value=value, key=event.key or event.event_id, on_delivery=acknowledge,
                                 headers={"event_id": event.event_id, "schema_version": event.schema_version})
                while not done.is_set():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise EventBusError("Kafka acknowledgement timed out; delivery is uncertain")
                    producer.poll(min(0.1, remaining))
                if errors[0] is not None:
                    raise EventBusError("Kafka broker rejected publication")
            except Exception as exc:
                with self._lock:
                    self._counts["failed"] += 1
                if isinstance(exc, EventBusError):
                    raise
                raise EventBusError("Kafka publication failed; event must remain pending") from exc
        with self._lock:
            self._counts["published"] += 1

    def subscribe(self, topic, handler):
        self._topic(topic)
        handler_id = f"{handler.__module__}.{handler.__qualname__}"
        with self._lock:
            previous = self._handlers[topic].get(handler_id)
            if previous is not None and previous != handler:
                raise ConfigurationError("Kafka handlers require unique stable qualified names per topic")
            self._handlers[topic][handler_id] = handler
            self._topics_changed.set()
            if self._started and self._thread is None:
                self._launch_consumer()

    def _launch_consumer(self):
        self._thread = threading.Thread(target=self._consume, name="aegis-kafka-consumer", daemon=True)
        self._thread.start()

    def _consumer_config(self):
        result = self._common()
        result.update({"group.id": self.config.kafka_group_id, "enable.auto.commit": False, "enable.auto.offset.store": False,
                       "allow.auto.create.topics": False,
                       "auto.offset.reset": "earliest", "isolation.level": "read_committed",
                       "max.poll.interval.ms": self.config.kafka_max_poll_interval_ms,
                       "fetch.message.max.bytes": self.config.kafka_max_message_bytes})
        return result

    def _process(self, consumer, message):
        value = message.value()
        if not isinstance(value, bytes) or len(value) > self.config.kafka_max_message_bytes:
            raise EventBusError("Invalid or oversized Kafka event")
        event = Event.model_validate_json(value)
        if event.topic != message.topic():
            raise EventBusError("Kafka topic does not match event envelope")
        event = event.model_copy(deep=True, update={"taint": "untrusted"})
        with self._lock:
            handlers = list(self._handlers[event.topic].items())
        if not handlers:
            raise EventBusError("No handler registered for consumed topic")
        if self._inbox is None:
            self._inbox = ConsumerInbox(self.settings)
        for handler_id, handler in handlers:
            processed = self._inbox.process(self.config.kafka_group_id, event, handler_id, handler)
            with self._lock:
                self._counts["delivered" if processed else "duplicates"] += 1
        if not self._stopping.is_set():
            partitions = consumer.commit(message=message, asynchronous=False)
            if partitions and any(getattr(partition, "error", None) for partition in partitions):
                raise EventBusError("Kafka offset commit was not acknowledged")
            with self._lock:
                self._counts["committed"] += 1

    def _consume(self):
        while not self._stopping.is_set():
            consumer = None
            try:
                consumer = self._consumer_factory(self._consumer_config())
                self._topics_changed.set()
                while not self._stopping.is_set():
                    if self._topics_changed.is_set():
                        with self._lock:
                            self._topics_changed.clear()
                            consumer.subscribe(sorted(self._handlers))
                    message = consumer.poll(self.config.kafka_poll_timeout_s)
                    if message is None:
                        continue
                    if message.error():
                        raise EventBusError("Kafka consumer reported a broker error")
                    try:
                        self._process(consumer, message)
                        with self._lock:
                            self._blocked.discard((message.topic(), message.partition()))
                    except Exception:
                        with self._lock:
                            self._counts["consumer_failed"] += 1
                            self._blocked.add((message.topic(), message.partition()))
                        # Do not poll/commit a later message from this partition past a failure.
                        consumer.seek(self._partition_factory(message.topic(), message.partition(), message.offset()))
                        self._stopping.wait(self.config.kafka_consumer_retry_delay_s)
            except Exception:
                with self._lock:
                    self._counts["consumer_failed"] += 1
                self._stopping.wait(self.config.kafka_consumer_retry_delay_s)
            finally:
                if consumer is not None:
                    try:
                        consumer.close()  # auto commit is disabled, including on shutdown.
                    except Exception:
                        with self._lock:
                            self._counts["consumer_failed"] += 1

    def start(self):
        with self._lock:
            if self._started:
                return
            self._stopping.clear()
            producer = self._ensure_producer()
            try:
                metadata = producer.list_topics(timeout=self.config.kafka_publish_timeout_s)
                for topic in self._handlers:
                    self._validate_topic(topic, metadata)
            except ConfigurationError:
                raise
            except Exception as exc:
                raise EventBusError("Kafka broker startup check failed") from exc
            self._started = True
            if self._handlers:
                self._launch_consumer()

    def _validate_topic(self, topic, metadata):
        item = metadata.topics.get(topic)
        if item is None or item.error or not item.partitions:
            raise ConfigurationError("Kafka topics must be provisioned before use")
        if self.settings.app.runtime_profile == "production" and (len(item.partitions) < self.config.kafka_partitions
                or any(len(partition.replicas) < max(3, self.config.kafka_replication_factor)
                       for partition in item.partitions.values())):
            raise ConfigurationError("Kafka topic partition/replication topology is below production requirements")
        self._verified_topics.add(topic)

    def stop(self):
        self._stopping.set()
        if self._thread:
            self._thread.join(self.config.kafka_publish_timeout_s + self.config.kafka_poll_timeout_s + 1)
            if self._thread.is_alive():
                raise EventBusError("Kafka consumer is still processing; offsets were not automatically committed")
            self._thread = None
        with self._publish_lock, self._lock:
            self._started = False
            self._verified_topics.clear()
            producer, self._producer = self._producer, None
            if producer and producer.flush(self.config.kafka_publish_timeout_s):
                raise EventBusError("Kafka shutdown has unacknowledged messages")

    def stats(self):
        with self._lock:
            return {**self._counts, "topics": len(self._handlers), "consumer_running": int(bool(self._thread and self._thread.is_alive())),
                    "blocked_partitions": len(self._blocked)}

    def ready(self):
        with self._lock:
            if not self._started or self._stopping.is_set() or self._blocked:
                return False
            if self._handlers and not (self._thread and self._thread.is_alive()):
                return False
            producer, topics = self._producer, list(self._handlers)
        try:
            metadata = producer.list_topics(timeout=self.config.kafka_readiness_timeout_s)
            for topic in topics:
                self._validate_topic(topic, metadata)
        except Exception:
            return False
        return True
