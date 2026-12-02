"""L2 行为模型与 APT 狩猎补全：可训练模型、隧道检测、内存取证查询（§5.5.1/§5.5.3）。"""

from __future__ import annotations

import math
import random

import pytest

from campus_aegis.core.errors import NotImplementedCapabilityError
from campus_aegis.detection.apt_hunting import BeaconDetector, SlowAttackHunter, TunnelDetector
from campus_aegis.detection.l2_behavior import BehaviorLayer, BiGruTrafficModel, DeviceAutoEncoder


def normal_sequence(rng: random.Random, n: int = 64) -> list[float]:
    return [math.sin(i / 4) + rng.gauss(0, 0.05) for i in range(n)]


def test_bigru_backend_trains_and_scores_outliers_higher():
    rng = random.Random(7)
    model = BiGruTrafficModel(contamination=0.05)
    summary = model.fit([normal_sequence(rng) for _ in range(60)])
    assert summary["model"] == "isolation_forest_sequence_baseline" and summary["samples"] == 60
    normal = model.score(normal_sequence(rng))
    outlier = model.score([100.0 if i % 3 == 0 else -100.0 for i in range(64)])
    assert 0.0 <= normal <= 1.0 and 0.0 <= outlier <= 1.0
    assert outlier > normal


def test_bigru_fit_requires_enough_samples():
    with pytest.raises(ValueError, match="20"):
        BiGruTrafficModel().fit([[1.0, 2.0]] * 5)


def test_device_isolation_forest_and_behavior_layer_fusion():
    rng = random.Random(11)
    features = {"bytes": 100.0, "ports": 5.0, "conns": 20.0}
    samples = [[100 + rng.gauss(0, 5), 5 + rng.gauss(0, 0.5), 20 + rng.gauss(0, 2)] for _ in range(60)]
    ae = DeviceAutoEncoder()
    summary = ae.fit_isolation_forest(samples, feature_names=["bytes", "ports", "conns"])
    assert summary["model"] == "isolation_forest"
    assert ae.score_anomaly(features) < ae.score_anomaly({"bytes": 1000.0, "ports": 90.0, "conns": 900.0})

    layer = BehaviorLayer()
    layer.ae = ae
    anomaly = layer.detect_device("device-x", {"bytes": 5000.0, "ports": 200.0, "conns": 2000.0}, threshold=0.5)
    assert anomaly is not None
    assert any("isolation_forest" in reason for reason in anomaly.deviation_explain.split("; "))


def test_tunnel_detector_dns_icmp_https_and_benign():
    detector = TunnelDetector()
    rows = []
    for i in range(20):
        rows.append({"src_ip": "10.30.1.5", "dst_ip": "8.8.8.8", "protocol": "udp",
                     "dns_query": "a" * 40 + str(i) + ".exfil.example.com", "query_type": "TXT"})
    findings = detector.detect(rows)
    assert any(f["type"] == "dns_tunnel" and f["subject"] == "10.30.1.5" for f in findings)

    icmp_rows = [{"src_ip": "10.30.1.6", "dst_ip": "198.51.100.7", "protocol": "icmp",
                  "bytes_total": 1400} for _ in range(30)]
    assert any(f["type"] == "icmp_tunnel" for f in detector.detect(icmp_rows))

    https_rows = [{"src_ip": "10.30.1.7", "dst_ip": "198.51.100.9", "dst_port": 443,
                   "bytes_total": 120, "duration_s": 0.2} for _ in range(60)]
    assert any(f["type"] == "https_tunnel" for f in detector.detect(https_rows))

    benign = [{"src_ip": "10.10.1.9", "dst_ip": "10.10.0.1", "dst_port": 443,
               "bytes_total": 20000, "duration_s": 30.0} for _ in range(5)]
    assert detector.detect(benign) == []


def test_slow_attack_hunter_memory_queries_and_escalation():
    hunter = SlowAttackHunter()
    for i in range(30):
        hunter.record_connection(subject="cam-1", peer="203.0.113.9", ts=1763500000 + i * 60, bytes_total=200)
    for i in range(20):
        hunter.record_connection(subject="pc-7", peer="8.8.8.8", ts=1763500000 + i * 10,
                                 dns_query="a" * 40 + str(i) + ".exfil.example.com", query_type="TXT")
    for i in range(6):
        hunter.record_connection(subject="srv-2", peer="10.70.0.9", ts=1763521200 + i * 60, dst_port=445)
    # 罕见指纹：3 次，占比 < 2%（对照 300 次常见指纹）
    for i in range(300):
        hunter.record_connection(subject=f"pc-{i % 40}", peer="10.20.0.9", ts=1763500000 + i,
                                 ja4="t13d1516h2_common_0f1e2d")
    for i in range(3):
        hunter.record_connection(subject="pc-9", peer="203.0.113.44", ts=1763500000 + i * 60,
                                 ja4="t13d1516h2_rare_abc123")

    beacon = hunter.hunt("hyp-beacon-c2")
    assert beacon["escalate_to_incident"] is True
    assert any(item["type"] == "beacon" for item in beacon["evidence"])

    tunnel = hunter.hunt("hyp-dns-tunnel")
    assert any(item["type"] == "dns_tunnel" for item in tunnel["evidence"])

    lateral = hunter.hunt("hyp-lateral-after-hours")
    assert any(item["type"] == "off_hours_lateral" for item in lateral["evidence"])

    rare = hunter.hunt("hyp-rare-ja4")
    assert any(item["type"] == "rare_ja4" for item in rare["evidence"])

    summary = hunter.long_window_summary({"events": 10, "nodes": 5, "by_domain": {"network": 10}})
    assert summary["status"] == "in_memory" and summary["connections_buffered"] == hunter.connection_count()


def test_unknown_forensic_store_is_explicitly_unsupported():
    hunter = SlowAttackHunter()
    hunter.load_hypothesis_library()
    hypothesis = hunter.hypotheses[0].model_copy(deep=True)
    hypothesis.queries = [{"store": "clickhouse", "sql": "select 1"}]
    with pytest.raises(NotImplementedCapabilityError, match="clickhouse"):
        hunter.run_forensic_queries(hypothesis)


def test_beacon_detector_rejects_irregular_traffic():
    detector = BeaconDetector()
    irregular = [0.0, 5.0, 300.0, 420.0, 430.0, 900.0, 1500.0, 1520.0, 3000.0, 3100.0, 6000.0]
    verdict = detector.analyze("host", irregular)
    assert verdict.is_beacon is False
