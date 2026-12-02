"""Syslog 接收器：真实回环 UDP/TCP socket + RFC3164/5424 解析（§4.4 #1/#7 被动接入）。"""

from __future__ import annotations

import socket
import time

from campus_aegis.ingestion.syslog_receiver import SyslogReceiver, parse_syslog_message


def wait_for(condition, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return
        time.sleep(0.02)
    raise AssertionError("syslog 条件超时")


def test_parse_rfc5424_message():
    raw = b"<34>1 2026-01-01T08:00:00Z host.local suricata 12345 - [meta key=\"v\"] blocked 10.1.2.3"
    parsed = parse_syslog_message(raw)
    assert parsed["format"] == "rfc5424"
    assert parsed["facility"] == "security/authorization" or parsed["facility"].startswith("auth")  # pri34: facility 4 = auth
    assert parsed["severity"] == "crit"
    assert parsed["app_name"] == "suricata" and parsed["hostname"] == "host.local"
    assert parsed["message"] == "blocked 10.1.2.3"
    assert parsed["timestamp"].startswith("2026-01-01T08:00:00")


def test_parse_rfc3164_message():
    raw = b"<134>Jan  1 08:00:00 switch1 IFNET: port 5 link up"
    parsed = parse_syslog_message(raw)
    assert parsed["format"] == "rfc3164"
    assert parsed["hostname"] == "switch1" and parsed["app_name"] == "IFNET"
    assert parsed["severity"] == "info"
    assert "link up" in parsed["message"]


def test_parse_unknown_counts_but_does_not_crash():
    parsed = parse_syslog_message(b"\xff\xfe garbage")
    assert parsed["format"] == "unknown" and parsed["raw"]


def test_udp_receiver_receives_real_datagrams():
    receiver = SyslogReceiver(adapter=None, proto="udp", source="s07_ids_alerts").start()
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.sendto(b"<165>1 2026-01-01T08:00:00Z ids1 suricata 1 - - alert", ("127.0.0.1", receiver.bound_port))
        sock.close()
        wait_for(lambda: receiver.stats()["received"] == 1)
        assert receiver.stats()["received"] == 1 and receiver.stats()["parse_failed"] == 0
    finally:
        receiver.stop()


def test_tcp_receiver_frames_by_newline():
    class Collector:
        def __init__(self):
            self.records = []

        def receive(self, raw):
            self.records.append(raw)

    collector = Collector()
    receiver = SyslogReceiver(adapter=collector, proto="tcp", source="s01_mirror_traffic").start()
    try:
        sock = socket.create_connection(("127.0.0.1", receiver.bound_port), timeout=5)
        sock.sendall(b"<34>1 2026-01-01T08:00:00Z a b c d - one\n<35>1 2026-01-01T08:00:01Z a b c d - two\n")
        sock.close()
        wait_for(lambda: receiver.stats()["received"] == 2)
        assert len(collector.records) == 2
        assert receiver.stats()["connections"] == 1
    finally:
        receiver.stop()


def test_stop_is_idempotent_and_port_bound():
    receiver = SyslogReceiver(proto="udp").start()
    port = receiver.bound_port
    assert port > 0
    receiver.stop()
    receiver.stop()  # 幂等
