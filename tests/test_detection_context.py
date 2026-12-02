"""检测上下文与攻击标签接入（§5.5：真实定位/归属 + ATT&CK 标签）。"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from campus_aegis.core.events import EventBusTopic, EventType, make_event
from campus_aegis.detection.context import AlertContextResolver
from campus_aegis.detection.labels import AttackLabel, apply_attack_labels, load_attack_labels
from campus_aegis.models.detection import Alert, DetectionLayer, TacticPhase
from campus_aegis.models.graph import GraphEdge, GraphNode, NodeLabel, RelationType


def _seed_asset(store, *, topology: bool = True) -> None:
    if topology:
        store.upsert_node(GraphNode(node_id="dev-1", label=NodeLabel.ASSET,
                                    props={"type": "security_camera", "zone": "zone-lab"}, source="test"))
        store.upsert_node(GraphNode(node_id="port-1", label=NodeLabel.SWITCH_PORT,
                                    props={"switch": "sw1", "port": "Gi1/0/1"}, source="test"))
        store.upsert_node(GraphNode(node_id="space-1", label=NodeLabel.SPACE,
                                    props={"building": "library", "floor": 3, "room": "301"}, source="test",
                                    evidence_ids=["ev-space"]))
        store.upsert_node(GraphNode(node_id="org-1", label=NodeLabel.ORGANIZATION,
                                    props={"name": "图书馆"}, source="test"))
        store.upsert_edge(GraphEdge(edge_id="e-via", rel_type=RelationType.CONNECTS_VIA,
                                    src_label=NodeLabel.ASSET, src_id="dev-1",
                                    dst_label=NodeLabel.SWITCH_PORT, dst_id="port-1",
                                    confidence=0.9, source="test"))
        store.upsert_edge(GraphEdge(edge_id="e-loc", rel_type=RelationType.LOCATED_AT,
                                    src_label=NodeLabel.SWITCH_PORT, src_id="port-1",
                                    dst_label=NodeLabel.SPACE, dst_id="space-1",
                                    confidence=0.9, source="test", evidence_ids=["ev-loc"]))
        store.upsert_edge(GraphEdge(edge_id="e-own", rel_type=RelationType.OWNED_BY,
                                    src_label=NodeLabel.ASSET, src_id="dev-1",
                                    dst_label=NodeLabel.ORGANIZATION, dst_id="org-1",
                                    confidence=0.95, source="test", evidence_ids=["ev-own"]))
    else:
        store.upsert_node(GraphNode(node_id="dev-2", label=NodeLabel.ASSET,
                                    props={"asset_type": "dc_server", "space_id": "space-2",
                                           "building": "datacenter", "zone_id": "zone-dc",
                                           "owner_org_id": "org-2"}, source="test"))


def test_context_resolves_topology_metapath(container) -> None:
    _seed_asset(container.get("graph_store"))
    context = AlertContextResolver(container).resolve(device_uuid="dev-1")

    assert context.space_id == "space-1"
    assert context.building_id == "library"
    assert context.zone_id == "zone-lab"
    assert context.owner_org_id == "org-1"
    assert context.asset_type == "security_camera"
    assert context.location_method == "graph_topology"
    assert context.location_confidence == 0.9
    assert context.unresolved == []
    assert "graph:edge:e-via" in context.evidence_ids
    assert "ev-loc" in context.evidence_ids and "ev-own" in context.evidence_ids


def test_context_prefers_asset_properties(container) -> None:
    _seed_asset(container.get("graph_store"), topology=False)
    context = AlertContextResolver(container).resolve(device_uuid="dev-2")

    assert context.space_id == "space-2" and context.location_method == "asset_property"
    assert context.location_confidence == 1.0
    assert context.building_id == "datacenter" and context.unresolved == []


def test_context_reports_unresolved_for_unknown_asset(container) -> None:
    context = AlertContextResolver(container).resolve(device_uuid="missing-device")
    assert context.unresolved == ["asset"]


def test_context_filters_edges_by_alert_time(container) -> None:
    store = container.get("graph_store")
    store.upsert_node(GraphNode(node_id="dev-time", label=NodeLabel.ASSET, props={"type": "camera"}, source="test"))
    store.upsert_node(GraphNode(node_id="space-old", label=NodeLabel.SPACE, props={"building": "old"}, source="test"))
    store.upsert_node(GraphNode(node_id="space-new", label=NodeLabel.SPACE, props={"building": "new"}, source="test"))
    store.upsert_edge(GraphEdge(edge_id="e-old", rel_type=RelationType.LOCATED_AT,
                                src_label=NodeLabel.ASSET, src_id="dev-time",
                                dst_label=NodeLabel.SPACE, dst_id="space-old", confidence=0.99,
                                valid_from=datetime(2025, 1, 1, tzinfo=timezone.utc),
                                valid_to=datetime(2025, 6, 1, tzinfo=timezone.utc), source="test"))
    store.upsert_edge(GraphEdge(edge_id="e-new", rel_type=RelationType.LOCATED_AT,
                                src_label=NodeLabel.ASSET, src_id="dev-time",
                                dst_label=NodeLabel.SPACE, dst_id="space-new", confidence=0.8,
                                valid_from=datetime(2025, 6, 2, tzinfo=timezone.utc), source="test"))
    resolver = AlertContextResolver(container)

    past = resolver.resolve(device_uuid="dev-time", as_of=datetime(2025, 3, 1, tzinfo=timezone.utc))
    assert past.space_id == "space-old" and past.as_of.startswith("2025-03-01")
    current = resolver.resolve(device_uuid="dev-time", as_of=datetime(2026, 1, 1, tzinfo=timezone.utc))
    assert current.space_id == "space-new"
    # 缺省按当前时刻过滤：已过期的高置信旧边不得被当作当前定位
    assert resolver.resolve(device_uuid="dev-time").space_id == "space-new"


def test_pipeline_enriches_alert_with_context_and_labels(container) -> None:
    _seed_asset(container.get("graph_store"))
    pipeline = container.get("detection_pipeline")
    event = make_event(
        EventBusTopic.RAW_INGEST,
        EventType.ALERT,
        {
            "raw": {
                "device_uuid": "dev-1",
                "rule_id": "campus-weak-password",
                "title": "摄像头弱口令利用",
                "attck_ids": ["T1190"],
                "label_confidence": 0.97,
            }
        },
        key="dev-1",
        source="suricata",
    )
    alerts = pipeline.detect_event(event)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.context is not None
    assert alert.context.space_id == "space-1" and alert.context.owner_org_id == "org-1"
    assert alert.attck_ids == ["T1190"]
    assert alert.label_source == "suricata"
    assert alert.label_confidence == 0.97

    chains = pipeline.correlate_chains([alert])
    assert chains and chains[0].tactic_phases == [TacticPhase.INITIAL_ACCESS]
    assert chains[0].summary_graph["locations"] == ["space-1"]
    assert pipeline.correlate_chains([alert])[0].chain_id == chains[0].chain_id  # 读路径确定性
    incident = pipeline.correlator.open_incident(chains)
    assert incident.affected_locations == ["space-1"]
    assert "dev-1" in incident.affected_assets
    assert incident.patient_zero == "dev-1"
    assert chains[0].incident_id == incident.incident_id


def test_attack_label_matching_and_override() -> None:
    alert = Alert(alert_id="a-1", rule_id="r-1", device_uuid="dev-1", title="t",
                  layer=DetectionLayer.L1_SIGNATURE, attck_ids=["T1000"])
    label = AttackLabel(rule_id="r-1", device_uuid="dev-1", attck_ids=["T1190"],
                        tactic_phases=[TacticPhase.INITIAL_ACCESS], source="caldera", confidence=0.9)

    result = apply_attack_labels([alert], [label])
    assert result.applied == 1 and result.unmatched == []
    assert alert.attck_ids == ["T1000", "T1190"]
    assert alert.label_source == "caldera" and alert.label_confidence == 0.9

    overridden = apply_attack_labels(
        [alert], [AttackLabel(alert_id="a-1", attck_ids=["T1566"], source="manual")], override=True
    )
    assert overridden.overridden == 1
    assert alert.attck_ids == ["T1566"] and alert.label_source == "manual"

    mixed = apply_attack_labels(
        [alert], [AttackLabel(alert_id="a-1", attck_ids=["not-a-technique", "T1059.001"], source="manual")],
    )
    assert mixed.unresolved_labels == ["not-a-technique"]
    assert alert.attck_ids == ["T1566", "T1059.001"]


def test_label_import_api_applies_to_live_alerts(api_client, container) -> None:
    _seed_asset(container.get("graph_store"))
    pipeline = container.get("detection_pipeline")
    event = make_event(
        EventBusTopic.RAW_INGEST,
        EventType.ALERT,
        {"raw": {"device_uuid": "dev-1", "rule_id": "r-live", "title": "live alert"}},
        key="dev-1",
    )
    assert pipeline.detect_event(event)
    response = api_client.post("/api/v1/detection/labels", json={
        "labels": [{
            "rule_id": "r-live", "device_uuid": "dev-1", "attck_ids": ["T1059"],
            "tactic_phases": ["execution"], "source": "caldera", "confidence": 0.88,
        }]
    })
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["applied"] == 1 and body["unmatched"] == []
    alert = pipeline.alerts()[-1]
    assert alert.attck_ids == ["T1059"]
    assert alert.tactic_phases == [TacticPhase.EXECUTION]
    assert alert.label_source == "caldera" and alert.label_confidence == 0.88


def test_load_attack_labels_jsonl_and_csv(tmp_path: Path) -> None:
    jsonl = tmp_path / "labels.jsonl"
    jsonl.write_text(json.dumps({"alert_id": "a-1", "attck_ids": ["T1190"], "tactic_phases": ["initial_access"]}) + "\n",
                     encoding="utf-8")
    labels = load_attack_labels(jsonl)
    assert labels[0].attck_ids == ["T1190"] and labels[0].tactic_phases == [TacticPhase.INITIAL_ACCESS]

    csv_path = tmp_path / "labels.csv"
    csv_path.write_text("rule_id,device_uuid,attck_ids,tactic_phases,confidence\nr-1,dev-1,T1059;T1053,execution;persistence,0.8\n",
                        encoding="utf-8")
    labels = load_attack_labels(csv_path)
    assert labels[0].attck_ids == ["T1059", "T1053"] and labels[0].confidence == 0.8
    assert labels[0].tactic_phases == [TacticPhase.EXECUTION, TacticPhase.PERSISTENCE]
