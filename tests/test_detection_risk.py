"""T4 风险评估与 T5 检测/攻击链（§5.4 / §5.5，M4–M9）。"""

from __future__ import annotations

from datetime import timedelta

import pytest

from campus_aegis.core.constants import MIN_TACTIC_PHASES_FOR_CHAIN, RiskLevel, SecurityDomain
from campus_aegis.core.timeutils import utcnow
from campus_aegis.detection.apt_hunting import BeaconDetector
from campus_aegis.detection.l3_provenance import HolmesHsg, KairosTgn, UnicornSketch
from campus_aegis.models.asset import Asset, Service, Software
from campus_aegis.models.detection import (
    Alert,
    DetectionLayer,
    ProvenanceEvent,
    ProvenanceEventType,
    TacticPhase,
)
from campus_aegis.models.risk import VerificationState
from campus_aegis.risk.mulval import DatalogFact, MulValReasoner
from campus_aegis.risk.passive_cve import CAMPUS_BASELINE_CHECKS, PassiveCveMatcher
from campus_aegis.risk.scoring import ContextRiskScorer


def _asset() -> Asset:
    return Asset(
        asset_id="a-cam-1",
        device_uuid="u-cam-1",
        name="lab-camera",
        criticality=4,
        services=[Service(service_id="s-80", port=80, product="Hikvision-Webs")],
        software=[Software(software_id="sw-1", name="Hikvision firmware", version="V5.5.0", vendor="Hikvision", cpe="cpe:/o:hikvision:firmware:5.5.0")],
    )


# --- T4 风险 ---------------------------------------------------------------------------
def test_passive_cve_match_is_zero_disturbance(container) -> None:
    matcher: PassiveCveMatcher = container.get("risk_pipeline").passive
    matcher.register(PassiveCveMatcher.make_vuln("CVE-2024-1111", cvss=9.8, epss=0.7, cpe=["cpe:/o:hikvision:firmware:5.5.0"]))
    findings = matcher.match_asset(_asset())
    assert len(findings) == 1
    assert findings[0]["method"] == "passive_cpe_match"
    assert findings[0]["network_disturbance"] is False


def test_campus_baseline_checks() -> None:
    checks = PassiveCveMatcher().baseline_checks(_asset())
    categories = {c.category for c in checks}
    assert {"weak_password", "default_port", "exposed_service", "debug_interface"} <= categories
    assert len(checks) == len(CAMPUS_BASELINE_CHECKS)


def test_rctx_formula_and_levels(container) -> None:
    scorer = ContextRiskScorer(container.settings.risk.rctx_weights)
    rctx, factors = scorer.score(cvss_base=9.8, epss=0.9, path_reachability=0.9, asset_criticality=5, graph_centrality=1.0)
    expected = 0.35 * 9.8 + 0.20 * 9.0 + 0.25 * 9.0 + 0.20 * (5 * 1.0 * 2.0)
    assert rctx == pytest.approx(expected, abs=0.01)
    assert sum(factors.contributions.values()) == pytest.approx(rctx, abs=0.01)
    assert scorer.to_level(rctx) == RiskLevel.CRITICAL
    isolated, _ = scorer.score(cvss_base=9.8, epss=0.9, path_reachability=0.0, asset_criticality=1, graph_centrality=0.2)
    assert isolated < rctx, "无可达路径的漏洞不应被排最高优先级（§5.4.3）"
    assert scorer.to_level(0.5) == RiskLevel.INFO


def test_rctx_threshold_recalibration_uses_expert_boundaries() -> None:
    scorer = ContextRiskScorer()
    result = scorer.recalibrate([
        {"rctx": 5.2, "expected_level": "medium"},
        {"rctx": 5.4, "expected_level": "medium"},
        {"rctx": 6.0, "expected_level": "high"},
        {"rctx": 6.8, "expected_level": "high"},
        {"rctx": 8.5, "expected_level": "critical"},
        {"rctx": 9.0, "expected_level": "critical"},
    ])
    assert result["status"] == "calibrated"
    assert scorer.to_level(5.4) == RiskLevel.MEDIUM
    assert scorer.to_level(6.0) == RiskLevel.HIGH
    assert scorer.to_level(8.5) == RiskLevel.CRITICAL


def test_mulval_reachability_and_what_if() -> None:
    reasoner = MulValReasoner()
    facts = [
        DatalogFact(predicate="hacl", args=["internet", "dmz", "tcp", "443"]),
        DatalogFact(predicate="hacl", args=["dmz", "lab", "tcp", "445"]),
    ]
    assert reasoner.path_reachability("internet", "lab", facts=facts) > 0
    assert reasoner.path_reachability("internet", "unreachable-zone", facts=facts) == 0.0
    what_if = reasoner.what_if({("dmz", "lab")}, "lab", facts=facts)
    assert what_if["after_block"] == 0.0 and what_if["delta"] > 0


def test_risk_pipeline_three_stages(container) -> None:
    pipeline = container.get("risk_pipeline")
    pipeline.passive.register(PassiveCveMatcher.make_vuln("CVE-2024-2222", cvss=8.5, epss=0.4, cpe=["cpe:/o:hikvision:firmware:5.5.0"]))
    assessments = pipeline.assess([_asset()], zone="iot")
    assert len(assessments) == 1
    assessment = assessments[0]
    assert assessment.level in set(RiskLevel)
    assert assessment.factors.contributions
    assert pipeline.verifier.history(), "高危漏洞应进入无害验证流程"
    events = container.get("event_bus").history("aegis.risk.assessed", limit=5)
    assert events, "风险评估事件未发布"


def test_harmless_verification_primitives_restricted(container) -> None:
    verifier = container.get("risk_pipeline").verifier
    record = verifier.start(verification_id="v1", vuln_id="CVE-2024-2222", asset_id="a-cam-1")
    assert set(record.primitives_used) == {"math_echo", "dnslog_oob", "static_resource_diff"}
    with pytest.raises(ValueError):
        verifier.start(verification_id="v2", vuln_id="x", asset_id="y", primitives=["write_payload"])
    with pytest.raises(ValueError):
        verifier.transition(record, VerificationState.CONFIRMED)  # PENDING → CONFIRMED 为非法跳转


# --- T5 检测 ---------------------------------------------------------------------------
def test_signature_layer_from_eve(container) -> None:
    from campus_aegis.core.events import EventBusTopic, EventType, make_event

    pipeline = container.get("detection_pipeline")
    event = make_event(
        EventBusTopic.ALERT_DETECTED,
        EventType.ALERT,
        {"raw": {"rule_id": "2024001", "title": "ET TROJAN C2 beacon", "severity_raw": 1, "src_ip": "10.0.0.5", "device_uuid": "u-1"}},
        source="s07_ids_alerts",
    )
    alerts = pipeline.detect_event(event)
    assert alerts and alerts[0].layer == DetectionLayer.L1_SIGNATURE
    assert alerts[0].severity == RiskLevel.CRITICAL


def test_ioc_collision(container) -> None:
    from campus_aegis.core.events import EventBusTopic, EventType, make_event
    from campus_aegis.models.intelligence import IntelItem, IntelSource, IntelType

    pipeline = container.get("detection_pipeline")
    pipeline.l1.load_ioc([IntelItem(intel_id="ioc-1", intel_type=IntelType.IOC_IP, value="1.2.3.4", source=IntelSource.OPENCTI, confidence=0.8)])
    event = make_event(EventBusTopic.RAW_INGEST, EventType.PASSIVE_FLOW, {"raw": {"src_ip": "10.0.0.5", "dst_ip": "1.2.3.4"}}, source="s01")
    alerts = pipeline.detect_event(event)
    assert any("情报碰撞" in a.title for a in alerts)


def test_behavior_baseline_and_deviation(container) -> None:
    layer = container.get("detection_pipeline").l2
    device = "u-iot-1"
    for _ in range(20):
        layer.ae.update_baseline(device, {"bytes_up": 100.0, "duration_s": 1.0, "dst_port": 502.0})
    alert = layer.detect_device(device, {"bytes_up": 9000.0, "duration_s": 1.0, "dst_port": 502.0})
    assert alert is not None and alert.anomaly_score and alert.anomaly_score > 0
    assert "bytes_up" in (alert.deviation_explain or "")
    assert layer.detect_device(device, {"bytes_up": 101.0, "duration_s": 1.0, "dst_port": 502.0}) is None


def test_beacon_detection() -> None:
    detector = BeaconDetector()
    regular = [i * 60.0 for i in range(40)]
    verdict = detector.analyze("u-1", regular, peer="1.2.3.4")
    assert verdict.is_beacon and verdict.regularity > 0.9
    import random

    random.seed(7)
    irregular = [random.uniform(0, 3600) for _ in range(40)]
    assert not detector.analyze("u-2", irregular).is_beacon


def test_kairos_flags_unseen_edges() -> None:
    kairos = KairosTgn()
    now = utcnow()
    benign = [ProvenanceEvent(event_id=f"b{i}", event_type=ProvenanceEventType.NET_FLOW, ts=now - timedelta(days=i), domain=SecurityDomain.NETWORK, subject="u-1", object="10.0.0.1") for i in range(5)]
    for event in benign:
        kairos.observe(event)
    novel = ProvenanceEvent(event_id="n1", event_type=ProvenanceEventType.NET_CONNECT, ts=now, domain=SecurityDomain.NETWORK, subject="u-1", object="1.2.3.4")
    scored = kairos.anomaly_edges([*benign, novel], threshold=0.7)
    ids = {item["event_id"] for item in scored}
    assert "n1" in ids and not ({"b0"} & ids)


def test_unicorn_sketch_novelty() -> None:
    import networkx as nx

    graph = nx.Graph()
    graph.add_node("a", kind="subject")
    graph.add_node("b", kind="object")
    graph.add_edge("a", "b")
    sketch = UnicornSketch()
    sketch.update(graph)
    same_score, _ = sketch.score(graph)
    other = nx.Graph()
    other.add_node("x", kind="subject")
    other.add_node("y", kind="subject")
    other.add_node("z", kind="object")
    other.add_edges_from([("x", "y"), ("y", "z")])
    novel_score, patterns = sketch.score(other)
    assert novel_score >= same_score
    assert patterns


def test_holmes_hsg_requires_three_phases() -> None:
    hsg = HolmesHsg(theta_apt=0.75)
    def alert(alert_id: str, tactic: TacticPhase, confidence: float) -> Alert:
        return Alert(alert_id=alert_id, rule_id="r", title="t", tactic_phases=[tactic], confidence=confidence)

    two = [alert("a1", TacticPhase.INITIAL_ACCESS, 0.9), alert("a2", TacticPhase.EXECUTION, 0.9)]
    three = [*two, alert("a3", TacticPhase.COMMAND_AND_CONTROL, 0.9)]
    assert hsg.filter_and_score(two)["qualifies"] is False
    result = hsg.filter_and_score(three)
    assert result["phase_count"] >= MIN_TACTIC_PHASES_FOR_CHAIN
    assert result["qualifies"] is True


def test_attack_chain_correlation_and_missing_links(container) -> None:
    correlator = container.get("attack_chain_correlator")
    alerts = [
        Alert(alert_id="a1", rule_id="door", title="深夜门禁进入机房", device_uuid="u-1", tactic_phases=[TacticPhase.INITIAL_ACCESS], confidence=0.9, domain=SecurityDomain.PHYSICAL, evidence_ids=["ev-1"]),
        Alert(alert_id="a2", rule_id="smb", title="lateral smb exec", device_uuid="u-1", tactic_phases=[TacticPhase.LATERAL_MOVEMENT], confidence=0.9, domain=SecurityDomain.HOST, evidence_ids=["ev-1"]),
        Alert(alert_id="a3", rule_id="c2", title="C2 beacon", device_uuid="u-1", tactic_phases=[TacticPhase.COMMAND_AND_CONTROL], confidence=0.95, domain=SecurityDomain.NETWORK, evidence_ids=["ev-1"]),
    ]
    chains = correlator.correlate(alerts)
    assert len(chains) == 1
    chain = chains[0]
    assert chain.qualifies_as_apt
    assert len(chain.tactic_phases) >= 3
    assert chain.missing_links, "应输出缺失环节假设交 Sentinel 狩猎"
    incident = correlator.open_incident(chains)
    assert set(incident.chain_ids) == {chain.chain_id}
    assert len(incident.domains) >= 2


def test_attack_chain_trace_links_cross_device_without_merging_other_trace(container) -> None:
    correlator = container.get("attack_chain_correlator")
    shared = [
        Alert(alert_id="t1", rule_id="r1", title="initial", device_uuid="u-1",
              tactic_phases=[TacticPhase.INITIAL_ACCESS], trace_id="trace-a"),
        Alert(alert_id="t2", rule_id="r2", title="exec", device_uuid="u-2",
              tactic_phases=[TacticPhase.EXECUTION], trace_id="trace-a"),
    ]
    unrelated = Alert(alert_id="t3", rule_id="r3", title="other", device_uuid="u-3",
                      tactic_phases=[TacticPhase.EXFILTRATION], trace_id="trace-b")
    chains = correlator.correlate([*shared, unrelated])
    assert sorted(len(chain.alert_ids) for chain in chains) == [1, 2]


def test_review_budget_caps_daily_alerts(container) -> None:
    pipeline = container.get("detection_pipeline")
    pipeline.review_budget = 2
    alerts = [Alert(alert_id=f"a{i}", rule_id="r", title="t", needs_review=True) for i in range(5)]
    accepted = pipeline._apply_review_budget(alerts)
    assert len(accepted) == 5  # 超预算仅取消人工复核排队，不丢告警
    assert sum(1 for a in accepted if a.needs_review) == 2
    assert sum(1 for a in accepted if "suppressed_by_review_budget" in (a.deviation_explain or "")) == 3
    assert pipeline.stats()["review_used_today"] == 2


def test_publishing_alert_does_not_reenter_detection(container) -> None:
    pipeline = container.get("detection_pipeline")
    before = len(pipeline.alerts())
    pipeline.publish_alert(Alert(alert_id="a-self", rule_id="r-self", title="own output", device_uuid="d-self"))
    assert len(pipeline.alerts()) == before  # 本流水线输出不得回订自检测


def test_external_alert_topic_is_processed_once(container) -> None:
    from campus_aegis.core.events import EventBusTopic, EventType, make_event

    pipeline = container.get("detection_pipeline")
    before = len(pipeline.alerts())
    event = make_event(
        EventBusTopic.ALERT_DETECTED,
        EventType.ALERT,
        {"raw": {"rule_id": "s07-rule", "title": "suricata alert", "device_uuid": "d-ids"}},
        source="s07_ids_alerts",
    )
    container.get("event_bus").publish(event)
    assert len(pipeline.alerts()) == before + 1  # 外部 IDS 告警仍进入检测，且只处理一次
