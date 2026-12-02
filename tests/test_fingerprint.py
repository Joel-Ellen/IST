"""T1 四模态指纹、分层融合与影子资产发现（§5.1，M1/M3）。"""

from __future__ import annotations

from campus_aegis.core.constants import FUSION_CONFIDENCE_TAU
from campus_aegis.fingerprint.fusion import FusionLayer, GatedMultimodalFusion, LayeredFusion
from campus_aegis.fingerprint.modalities import (
    XSTAT_FEATURE_NAMES,
    GcorrExtractor,
    Observation,
    XFreqExtractor,
    XStatExtractor,
    build_extractors,
)
from campus_aegis.fingerprint.shadow import (
    CandidateStatus,
    FiveWayDiffEngine,
    NatSignals,
    RogueNatDetector,
    ShadowReason,
)


def _camera_observation() -> Observation:
    return Observation(
        device_uuid="u-cam-1",
        sessions=[
            {
                "duration_s": 1.5,
                "bytes_up": 800,
                "bytes_down": 1500,
                "packets_up": 8,
                "packets_down": 12,
                "protocol": "tcp",
                "dst_port": 80,
                "dst_ip": "10.0.0.2",
                "src_ip": "10.20.30.40",
                "app": "http",
            }
        ]
        * 30,
        packets=[{"ts": i * 1.0} for i in range(60)],
        probe_results=[{"http_server_header": "Hikvision-Webs", "http_title": "Hikvision", "http_status": 200}],
        peer_stats=[{"peer": f"10.0.0.{i % 4}", "ts": float(i * 5)} for i in range(40)],
        dns_queries=["cam.local"] * 10,
    )


def test_xstat_is_38_dimensional() -> None:
    assert len(XSTAT_FEATURE_NAMES) == 38
    vector = XStatExtractor().extract(_camera_observation())
    assert vector.available and len(vector.as_vector(XSTAT_FEATURE_NAMES)) == 38
    assert vector.values["unique_dst_count"] > 0


def test_xstat_unavailable_without_sessions() -> None:
    vector = XStatExtractor().extract(Observation())
    assert not vector.available and vector.quality == 0.0


def test_xfreq_detects_periodicity() -> None:
    observation = Observation(packets=[{"ts": i * 2.0} for i in range(60)])
    vector = XFreqExtractor().extract(observation)
    assert vector.available
    assert vector.values["regularity_score"] > 0.9
    assert vector.values["periodic_jitter_rate"] < 0.05


def test_gcorr_builds_correlation_graph() -> None:
    vector = GcorrExtractor(window_s=10.0).extract(_camera_observation())
    assert vector.available
    assert vector.values["node_count"] >= 2
    assert vector.raw["edges"], "应产生共现边"


def test_build_extractors_matches_config(settings) -> None:
    extractors = build_extractors(settings)
    assert set(extractors.names()) == set(settings.fingerprint.modalities)


def test_gate_weights_adapt_to_missing_modalities() -> None:
    fusion = GatedMultimodalFusion()
    observation = _camera_observation()
    features = {name: ex.extract(observation) for name, ex in build_extractors().items()}
    weights = fusion.gate_weights(features)
    assert abs(sum(weights.values()) - 1.0) < 0.01
    # 静默设备：无探针回显 → α_probe = 0，被动与频谱权重提升（§5.1.2）
    silent = dict(features)
    from campus_aegis.fingerprint.modalities import FeatureVector

    silent["xprobe"] = FeatureVector(modality="xprobe", available=False, quality=0.0)
    silent_weights = fusion.gate_weights(silent)
    assert silent_weights["xprobe"] == 0.0
    assert silent_weights["xstat"] > weights["xstat"]


def test_layered_fusion_l0_rule_hit(container) -> None:
    fusion: LayeredFusion = container.get("fusion_engine")
    result = fusion.identify(_camera_observation())
    assert result.layer == FusionLayer.L0_RULE
    assert result.asset_type is not None and result.asset_type.value == "security_camera"
    assert result.confidence >= 0.95
    assert result.passed_tau and not result.needs_human_review


def test_layered_fusion_falls_back_to_human(container) -> None:
    fusion: LayeredFusion = container.get("fusion_engine")
    result = fusion.identify(Observation(device_uuid="u-unknown", sessions=[{"protocol": "tcp", "dst_port": 12345, "duration_s": 0.2}]))
    assert result.layer == FusionLayer.L3_HUMAN
    assert result.confidence < FUSION_CONFIDENCE_TAU
    assert result.needs_human_review


def test_fingerprint_library_governance(container) -> None:
    library = container.get("fingerprint_library")
    assert library.count() >= 4
    stats = library.stats()
    assert stats["community"] >= 1 and stats["learned"] >= 1
    # 双人复核入库（§5.1.4）
    from campus_aegis.fingerprint.library import FingerprintRule, MatchCondition, MatchSpec

    rule = FingerprintRule(
        rule_id="fr-test-learned",
        source="learned",
        asset_type="lab_instrument",
        match=MatchSpec(modality="xfreq", all_of=[MatchCondition(field="dominant_period_s", range=[0.9, 1.1])]),
        confidence=0.86,
    )
    library.propose_learned_rule(rule)
    assert library.get("fr-test-learned").enabled is False
    assert library.approve("fr-test-learned", "alice") is False
    assert library.approve("fr-test-learned", "bob") is True
    assert library.get("fr-test-learned").enabled is True


def test_shadow_five_way_diff(container) -> None:
    engine: FiveWayDiffEngine = container.get("shadow_engine")
    candidates = engine.detect(
        observed=["u-known", "u-new", "u-nat"],
        ledger=["u-known"],
        current_scan=["u-known", "u-new", "u-nat", "u-ticket"],
        previous_scan=["u-known"],
        change_tickets=["u-ticket"],
        nat_signals={"u-nat": NatSignals(ip_id_monotonic_violation=0.6, tcp_timestamp_slope_dev=0.5, ttl_hop_anomaly_decrement=1, distinct_ttl_values=3)},
        rogue={"unregistered_aps": ["ap-rogue"], "unauthorized_dhcp": ["dhcp-rogue"]},
    )
    by_id = {c.candidate_id: c for c in candidates}
    assert "u-known" not in by_id
    assert "u-ticket" not in by_id, "变更工单覆盖的实体应被排除"
    assert ShadowReason.LEDGER_DIFF in by_id["u-new"].reasons
    assert ShadowReason.ROGUE_NAT in by_id["u-nat"].reasons
    assert by_id["u-nat"].confidence > by_id["u-new"].confidence
    assert by_id["ap-rogue"].reasons == [ShadowReason.ROGUE_SERVICE]
    assert all(c.status == CandidateStatus.OBSERVING for c in candidates)
    assert all(c.observation_deadline is not None for c in candidates)


def test_shadow_observation_window_confirmation(container) -> None:
    from datetime import timedelta

    from campus_aegis.core.timeutils import utcnow

    engine: FiveWayDiffEngine = container.get("shadow_engine")
    candidates = engine.detect(observed=["u-x"], ledger=[])
    target = candidates[0]
    assert engine.confirm_after_observation(target.candidate_id).status == CandidateStatus.OBSERVING
    later = utcnow() + timedelta(days=engine.observation_window_days + 1)
    confirmed = engine.confirm_after_observation(target.candidate_id, still_active=True, now=later)
    assert confirmed.status == CandidateStatus.CONFIRMED
    dismissed = engine.confirm_after_observation(target.candidate_id, still_active=False, now=later)
    assert dismissed.status == CandidateStatus.DISMISSED


def test_rogue_nat_requires_two_signals() -> None:
    detector = RogueNatDetector()
    assert detector.detect(NatSignals(ip_id_monotonic_violation=0.9)) is False
    assert detector.detect(NatSignals(ip_id_monotonic_violation=0.9, ttl_hop_anomaly_decrement=1)) is True