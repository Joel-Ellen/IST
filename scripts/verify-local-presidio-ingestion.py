"""Exercise real Chinese masking and verify only pseudonyms reach evidence."""
import json
import sys
import secrets
import tempfile
from pathlib import Path

from pydantic import SecretStr

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import MaskingError
from campus_aegis.ingestion.adapters.s07_ids_alerts import IdsAlertAdapter
from campus_aegis.ingestion.base import RawRecord
from campus_aegis.ingestion.pipeline import IngestPipeline
from campus_aegis.platform.container import build_container

names = ("张三", "李明")
original = "张三今天在北京参加会议。李明是他的同事。"
adapter = IdsAlertAdapter()
record = RawRecord(source=adapter.name, payload={
    "src_ip": "192.0.2.1", "dest_ip": "192.0.2.2",
    "alert": {"signature": "Synthetic lab alert", "payload_printable": original, "signature_id": 1000001},
})
proof = {}
with tempfile.TemporaryDirectory() as directory:
    for case, endpoint in (("online", "http://analyzer-zh:3000"), ("unavailable", "http://127.0.0.1:1")):
        if len(sys.argv) > 1 and case != sys.argv[1]:
            continue
        settings = load_settings(use_env=False)
        settings.evidence.database_path = str(Path(directory) / f"{case}.sqlite3")
        settings.compliance.masking_backend = "presidio"
        settings.compliance.presidio_endpoint = endpoint
        settings.compliance.presidio_language = "zh"
        settings.compliance.pii_entity_types = ["person_name"]
        settings.compliance.pseudonymization_key = SecretStr(secrets.token_hex(32))
        container = build_container(settings)
        pipeline = IngestPipeline(container)
        try:
            if case == "unavailable":
                try:
                    pipeline.ingest(adapter, [record])
                except MaskingError:
                    assert pipeline.evidence.deliveries()["count"] == 0
                    assert pipeline.stats()["events"] == 0
                    proof[case] = {"masking_error": True, "outbox_count": 0, "published": 0}
                else:
                    raise AssertionError("Unavailable Analyzer did not fail closed")
            else:
                event, = pipeline.ingest(adapter, [record])
                saved, state = pipeline.evidence.outbound_event(event.event_id)
                assert state == "sent"
                assert saved.payload == event.payload
                serialized = json.dumps(saved.payload, ensure_ascii=False)
                assert all(name not in serialized for name in names)
                assert serialized.count("<person_name:") >= 2
                proof[case] = {"outbox_state": state, "pseudonyms": 2, "raw_names_absent": True}
        finally:
            container.close_resources()
print(json.dumps(proof))
