"""Paced synthetic load and delivery reconciliation for the local Kafka TLS lab."""
import time
from collections import Counter

from confluent_kafka import Consumer, Producer


def run_capacity(connection, topic):
    phases = [(60, 60), (300, 10)]
    producer = Producer({**connection, "acks": "all", "enable.idempotence": True})
    consumer = Consumer({**connection, "group.id": topic, "enable.auto.commit": False,
                         "auto.offset.reset": "earliest"})
    ack_ms = []
    errors = []
    received = Counter()
    timestamps = {}

    def on_delivery(error, message):
        if error:
            errors.append(error.name())
        else:
            event_id = int(message.key())
            ack_ms.append((time.monotonic() - timestamps.pop(event_id)) * 1000)

    def poll():
        producer.poll(0)
        while (message := consumer.poll(0)) is not None:
            if message.error():
                errors.append(message.error().name())
            else:
                received[int(message.key())] += 1

    count = 0
    measured = []
    consumer.subscribe([topic])
    try:
        for rate, seconds in phases:
            start = time.monotonic()
            for index in range(rate * seconds):
                due = start + index / rate
                while (remaining := due - time.monotonic()) > 0:
                    poll()
                    time.sleep(min(remaining, 0.005))
                timestamps[count] = time.monotonic()
                producer.produce(topic, key=str(count), value=b"x" * 1024, on_delivery=on_delivery)
                count += 1
                poll()
            elapsed = time.monotonic() - start
            measured.append({"target_events_per_second": rate, "events": rate * seconds,
                             "elapsed_seconds": round(elapsed, 3),
                             "measured_events_per_second": round(rate * seconds / elapsed, 2)})
        pending = producer.flush(30)
        deadline = time.monotonic() + 30
        while len(received) < count and time.monotonic() < deadline:
            poll()
            time.sleep(0.02)
        # Drain one more second to observe delayed duplicates on the subscribed partitions.
        deadline = time.monotonic() + 1
        while time.monotonic() < deadline:
            poll()
            time.sleep(0.02)
        ordered = sorted(ack_ms)
        missing = len(set(range(count)) - received.keys())
        unexpected = len(received.keys() - set(range(count)))
        duplicates = sum(hits - 1 for hits in received.values())
        return {
            "phases": measured, "payload_bytes": 1024, "sent": count, "acked": len(ack_ms),
            "unique_received": len(received), "missing": missing, "unexpected": unexpected,
            "duplicates": duplicates, "unflushed": pending, "errors": errors,
            "ack_latency_ms": {
                f"p{p}": round(ordered[min(len(ordered) - 1, int(len(ordered) * p / 100))], 3)
                for p in (50, 95, 99) if ordered
            },
            "passed": not (missing or unexpected or duplicates or pending or errors) and len(ack_ms) == count,
        }
    finally:
        consumer.close()
