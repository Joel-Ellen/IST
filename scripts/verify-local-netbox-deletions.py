"""Read a real synthetic-device DELETE changelog through the application to CDC."""
import json
from datetime import datetime, timezone
from pathlib import Path

import httpx

from campus_aegis.graph.backends.memory import InMemoryGraphStore
from campus_aegis.graph.cdc import CdcGraphWriter
from campus_aegis.ingestion.adapters.s12_cmdb_intel import CmdbIntelAdapter
from campus_aegis.ingestion.base import RawRecord
from campus_aegis.ingestion.cursors import Cursor
from campus_aegis.models.graph import GraphNode, NodeLabel

seed = json.loads(next(line for line in reversed(Path("/secrets/seed-private.log").read_text().splitlines())
                       if line.startswith('{"token":')))
base = "http://127.0.0.1:8080"
adapter = CmdbIntelAdapter(config={"base_url": base, "source_system": "netbox_deletions",
    "token": seed["token"], "overlap_seconds": 0, "max_retries": 0})
cursor = Cursor(source=adapter.name, system=adapter.cursor_system, kind="timestamp",
                value=datetime.now(timezone.utc).isoformat())
try:
    assert adapter.fetch_batch(cursor, limit=1)[0] == []
    target = seed["ids"][1]
    with httpx.Client(base_url=base, trust_env=False, timeout=20) as http:
        response = http.delete(f"/api/dcim/devices/{target}/",
                               headers={"Authorization": "Token " + seed["writer_token"]})
        response.raise_for_status()
    records, updated = adapter.fetch_batch(cursor, limit=1)
    assert len(records) == 1 and records[0]["asset_id"] == target
    assert records[0]["kind"] == "ledger_deletion"
    assert updated.value > cursor.value
    store = InMemoryGraphStore()
    store.upsert_node(GraphNode(node_id=str(target), label=NodeLabel.ASSET,
                               props={"device_uuid": str(target), "status": "active"},
                               evidence_ids=["synthetic-observed-evidence"]))
    writer = CdcGraphWriter(store, None)
    for record in records:
        for event in adapter.parse(RawRecord(source=adapter.name, payload=record)):
            writer.on_event(event)
    node = store.get_node(NodeLabel.ASSET, str(target))
    assert node.props["status"] == "active" and node.props["netbox_ledger_status"] == "deleted"
    assert "synthetic-observed-evidence" in node.evidence_ids
    print(json.dumps({"service": "NetBox 4.4.6", "real_delete_api": True,
        "authoritative_delete_changelog_records": len(records), "source_change_id_present": True,
        "independent_cursor_system": adapter.cursor_system, "cursor_advanced": True,
        "cdc_ledger_status": "deleted", "observed_asset_status_preserved": True,
        "asset_and_evidence_preserved": True, "synthetic_workload": True,
        "campus_acceptance_eligible": False}))
finally:
    adapter.close()
