"""Real NetBox REST inventory reads/delta/page links; synthetic lab devices only."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from campus_aegis.ingestion.adapters.s12_cmdb_intel import CmdbIntelAdapter
from campus_aegis.ingestion.cursors import Cursor

lines = Path("/secrets/seed-private.log").read_text().splitlines()
seed = json.loads(next(line for line in reversed(lines) if line.startswith('{"token":')))
base = "http://127.0.0.1:8080"
adapter = CmdbIntelAdapter(config={"base_url": base, "source_system": "netbox",
    "token": seed["token"], "overlap_seconds": 0, "max_retries": 0})
try:
    records, cursor = adapter.fetch_batch(None, limit=1)
    assert {row["asset_id"] for row in records} == set(seed["ids"])
    assert adapter.stats()["pages"] == 3
    with httpx.Client(base_url=base, trust_env=False, timeout=20) as http:
        path = f"/api/dcim/devices/{seed['ids'][0]}/"
        denied = http.patch(path, headers={"Authorization": "Token " + seed["token"]},
                            json={"status": "offline"}).status_code
        assert denied == 403
        response = http.patch(path, headers={"Authorization": "Token " + seed["writer_token"]},
                              json={"status": "offline"})
        response.raise_for_status()
    delta, updated_cursor = adapter.fetch_batch(cursor, limit=1)
    changed = {row["asset_id"]: row for row in delta}
    assert set(changed) == {seed["ids"][0], seed["ids"][2]}
    assert changed[seed["ids"][0]]["status"] == "offline"
    assert updated_cursor.value > cursor.value
    future = Cursor(source=adapter.name, system=adapter.cursor_system, kind="timestamp",
                    value=(datetime.now(timezone.utc) + timedelta(days=1)).isoformat())
    assert adapter.fetch_batch(future, limit=1)[0] == []
    print(json.dumps({"service": "NetBox 4.4.6", "real_service": True, "synthetic_devices": 3,
        "initial_records": len(records), "initial_pages": 3, "page_size": 1,
        "absolute_next_links_verified": True, "token_auth_verified": True,
        "readonly_write_status": denied, "incremental_records": len(delta),
        "changed_device_and_boundary_record_only": True, "future_window_empty": True,
        "transport": "HTTP in Docker network none; no published ports",
        "campus_acceptance_eligible": False}))
finally:
    adapter.close()
