"""Actual StandardAuthorizer checks for distinct mTLS lab identities."""
import secrets
import subprocess
import time

from confluent_kafka import Consumer, KafkaError, KafkaException, Producer
from confluent_kafka.admin import (
    AclBinding,
    AclOperation,
    AclPermissionType,
    AdminClient,
    NewTopic,
    ResourcePatternType,
    ResourceType,
)

from campus_aegis.core.config import load_settings
from campus_aegis.core.events import EventType, make_event
from campus_aegis.platform.kafka_bus import KafkaEventBus


def run_acl(admin_config: dict, run) -> dict:
    admin = AdminClient(admin_config)
    topic = "ist.acl.allowed." + secrets.token_hex(4)
    forbidden = "ist.acl.forbidden." + secrets.token_hex(4)
    group = "ist.acl.reader." + secrets.token_hex(4)
    for future in admin.create_topics([NewTopic(topic, 24, 3), NewTopic(forbidden, 24, 3)]).values():
        future.result(30)

    def binding(resource, name, principal, operation):
        return AclBinding(resource, name, ResourcePatternType.LITERAL, "User:CN=ist-kafka-" + principal,
                          "*", operation, AclPermissionType.ALLOW)

    rules = [binding(ResourceType.TOPIC, topic, "writer", AclOperation.WRITE),
             binding(ResourceType.TOPIC, topic, "reader", AclOperation.READ),
             binding(ResourceType.GROUP, group, "reader", AclOperation.READ),
             binding(ResourceType.BROKER, "kafka-cluster", "writer", AclOperation.IDEMPOTENT_WRITE)]
    for future in admin.create_acls(rules).values():
        future.result(30)
    time.sleep(3)

    def config(identity):
        return {**admin_config, "ssl.certificate.location": str(run / identity / "node.pem"),
                "ssl.key.location": str(run / identity / "node.key")}

    def produce(identity, destination, value, *, idempotent=True):
        outcomes = []
        producer = Producer({**config(identity), "acks": "all", "enable.idempotence": idempotent,
                             "message.timeout.ms": 10000})
        producer.produce(destination, value=value, on_delivery=lambda error, _: outcomes.append(error))
        assert producer.flush(15) == 0 and len(outcomes) == 1
        return outcomes[0]

    assert produce("writer", topic, b"authorized-message") is None
    settings = load_settings(use_env=False)
    settings.app.runtime_profile = "production"
    settings.bus.kafka_bootstrap_servers = admin_config["bootstrap.servers"]
    settings.bus.kafka_security_protocol = "SSL"
    settings.bus.kafka_ssl_ca_location = str(run / "ca.pem")
    settings.bus.kafka_ssl_certificate_location = str(run / "writer/node.pem")
    settings.bus.kafka_ssl_key_location = str(run / "writer/node.key")
    bus = KafkaEventBus(settings)
    event = make_event(topic, EventType.ALERT, {"synthetic": True, "purpose": "restricted-mTLS"})
    try:
        bus.publish(event)
        assert bus.stats()["published"] == 1
    finally:
        bus.stop()
    denied = {}
    for identity, destination, label in [("writer", forbidden, "writer_other_topic"),
                                         ("reader", topic, "reader_write"),
                                         ("outsider", topic, "outsider_write")]:
        error = produce(identity, destination, b"must-not-be-written", idempotent=False)
        assert error is not None and error.code() == KafkaError.TOPIC_AUTHORIZATION_FAILED, str(error)
        denied[label] = error.name()

    consumer = Consumer({**config("reader"), "group.id": group,
        "auto.offset.reset": "earliest", "enable.auto.commit": False})
    try:
        consumer.subscribe([topic])
        messages = []
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            message = consumer.poll(1)
            if message is not None:
                assert not message.error(), message.error()
                messages.append(message.value())
                if len(messages) == 2:
                    break
        assert len(messages) == 2 and b"authorized-message" in messages
        assert event.event_id.encode() in next(value for value in messages if value != b"authorized-message")
    finally:
        consumer.close()
    bad_group = Consumer({**config("reader"), "group.id": group + ".not-granted",
        "auto.offset.reset": "earliest", "enable.auto.commit": False})
    try:
        bad_group.subscribe([topic])
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            message = bad_group.poll(1)
            if message is not None and message.error():
                assert message.error().code() == KafkaError.GROUP_AUTHORIZATION_FAILED, message.error()
                denied["reader_other_group"] = message.error().name()
                break
        assert "reader_other_group" in denied
    finally:
        bad_group.close()
    try:
        restricted_admin = AdminClient(config("writer"))
        restricted_admin.delete_topics([topic])[topic].result(20)
    except KafkaException as error:
        assert error.args[0].code() == KafkaError.TOPIC_AUTHORIZATION_FAILED, str(error)
        denied["writer_delete_topic"] = error.args[0].name()
    else:
        raise AssertionError("Restricted writer deleted a topic")
    return {"passed": True, "identity_authentication": "mTLS", "authorizer": "StandardAuthorizer",
            "default_deny": True, "authorized_write_and_read": True,
            "production_kafka_event_bus_restricted_publish_and_readback": True,
            "denied": denied, "synthetic_payload": True, "cross_host": False}


def run_acl_outbox_recovery(admin_config, run, processes, command, logs):
    from local_kafka_outbox_recovery import run_outbox_recovery

    topic = "ist.acl.outbox." + secrets.token_hex(4)
    group = "ist.acl.outbox-reader." + secrets.token_hex(4)
    admin = AdminClient(admin_config)
    admin.create_topics([NewTopic(topic, 24, 3, config={"min.insync.replicas": "2"})])[topic].result(30)
    rules = [AclBinding(kind, name, ResourcePatternType.LITERAL, "User:CN=ist-kafka-" + principal,
                        "*", operation, AclPermissionType.ALLOW)
             for kind, name, principal, operation in [
                 (ResourceType.TOPIC, topic, "writer", AclOperation.WRITE),
                 (ResourceType.TOPIC, topic, "reader", AclOperation.READ),
                 (ResourceType.GROUP, group, "reader", AclOperation.READ)]]
    for future in admin.create_acls(rules).values():
        future.result(30)
    time.sleep(3)

    def stop():
        for index in (0, 1):
            processes[index].terminate()
            processes[index].wait(20)

    recovered = {}

    def restart():
        started = time.monotonic()
        for index in (0, 1):
            processes[index] = subprocess.Popen([*command, "kafka.Kafka", str(run / str(index + 1) / "server.properties")],
                stdout=logs[index], stderr=logs[index], creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            try:
                partitions = admin.list_topics(topic, timeout=3).topics[topic].partitions
                if len(partitions) == 24 and all(len(partition.isrs) == 3 for partition in partitions.values()):
                    recovered.update(partitions=24, all_isr=3, observed_recovery_s=round(time.monotonic() - started, 3))
                    return
            except Exception:
                pass
            time.sleep(1)
        raise RuntimeError("ACL-enabled RF3 cluster did not restore full ISR")

    def client(identity):
        return {**admin_config, "ssl.certificate.location": str(run / identity / "node.pem"),
                "ssl.key.location": str(run / identity / "node.key")}

    result = run_outbox_recovery(client("writer"), topic, run, stop, restart,
        consumer_connection=client("reader"), consumer_group=group)
    return {**result, "stopped_combined_nodes": 2, "total_combined_nodes": 3,
            "publisher_identity": "restricted writer", "consumer_identity": "restricted reader",
            "mtls_and_default_deny_acl_enabled": True, "restored_topology": recovered,
            "worker_runtime_profile": "local", "cross_host": False}
