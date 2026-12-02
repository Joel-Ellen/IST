"""CDC 真实来源投影：台账/身份事件写入 OWNED_BY/LOCATED_AT/AUTHENTICATED_BY。"""

from __future__ import annotations

from campus_aegis.core.events import EventBusTopic, EventType, make_event
from campus_aegis.detection.context import AlertContextResolver
from campus_aegis.models.graph import NodeLabel, RelationType


def test_asset_upsert_writes_owner_and_location_edges(container) -> None:
    cdc = container.get("graph_cdc")
    store = container.get("graph_store")
    event = make_event(
        EventBusTopic.RAW_INGEST,
        EventType.ASSET_UPSERT,
        {"raw": {
            "device_uuid": "cdc-dev-1", "source_system": "netbox", "asset_type": "security_camera",
            "criticality": 4, "org_id": "org-cdc", "space_id": "space-cdc",
            "building_id": "building-cdc", "zone_id": "zone-cdc",
        }},
        source="s12_cmdb_intel",
    )
    cdc.on_event(event)

    asset = store.get_node(NodeLabel.ASSET, "cdc-dev-1")
    assert asset is not None
    assert asset.props["owner_org_id"] == "org-cdc" and asset.props["space_id"] == "space-cdc"
    assert asset.props["type"] == "security_camera"

    owned = store.neighbors("cdc-dev-1", rel_types=[RelationType.OWNED_BY], direction="out")
    located = store.neighbors("cdc-dev-1", rel_types=[RelationType.LOCATED_AT], direction="out")
    part_of = store.neighbors("space-cdc", rel_types=[RelationType.PART_OF], direction="out")
    assert owned and owned[0].dst_id == "org-cdc" and owned[0].evidence_ids == [event.event_id]
    assert located and located[0].dst_id == "space-cdc"
    assert part_of and part_of[0].dst_id == "building-cdc"

    context = AlertContextResolver(store=store).resolve(device_uuid="cdc-dev-1", as_of=event.occurred_at)
    assert context.space_id == "space-cdc" and context.building_id == "building-cdc"
    assert context.owner_org_id == "org-cdc" and context.zone_id == "zone-cdc"
    assert context.unresolved == []


def test_identity_binding_writes_account_person_org_path(container) -> None:
    cdc = container.get("graph_cdc")
    store = container.get("graph_store")
    event = make_event(
        EventBusTopic.RAW_INGEST,
        EventType.IDENTITY_BINDING,
        {"raw": {"mac": "AA:BB:CC:DD:EE:11", "account": "20230001", "person_id": "person-cdc", "org_id": "org-cdc"}},
        source="s05_nac_radius",
    )
    cdc.on_event(event)

    bound = store.neighbors("20230001", rel_types=[RelationType.BOUND_TO], direction="in")
    auth = store.neighbors("20230001", rel_types=[RelationType.AUTHENTICATED_BY], direction="out")
    member = store.neighbors("person-cdc", rel_types=[RelationType.MEMBER_OF], direction="out")
    assert bound and bound[0].src_label == NodeLabel.ASSET
    assert auth and auth[0].dst_id == "person-cdc"
    assert member and member[0].dst_id == "org-cdc"
    assert store.get_node(NodeLabel.PERSON, "person-cdc") is not None
    assert store.get_node(NodeLabel.ORGANIZATION, "org-cdc") is not None
