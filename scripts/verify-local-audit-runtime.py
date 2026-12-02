import json
import os
import tempfile
from pathlib import Path

from pydantic import SecretStr

from campus_aegis.compliance.audit.chain import build_audit_chain
from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import AuditChainError
from campus_aegis.models.audit import AuditCategory

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    settings = load_settings(use_env=False)
    settings.compliance.audit_backend = "immudb"
    settings.compliance.audit_database_path = str(root / "audit.sqlite3")
    settings.compliance.immudb_addr = "127.0.0.1:3322"
    settings.compliance.immudb_client_path = Path(os.environ.get("IST_IMMUCLIENT_PATH", "/tmp/immuclient"))
    settings.compliance.immudb_state_dir = root / "state"
    settings.compliance.immudb_username = "immudb"
    settings.compliance.immudb_password = SecretStr("immudb")
    chain = build_audit_chain(settings)
    record = chain.append(category=next(iter(AuditCategory)), actor="ist-lab", action="audit.runtime.smoke")
    reopened = build_audit_chain(settings)
    integrity = reopened.verify_integrity()
    assert reopened.records()[0].record_id == record.record_id
    assert integrity["consistent"] and integrity["anchor_verified"]
    assert reopened.proof(record.record_id).verified
    unavailable_settings = settings.model_copy(deep=True)
    unavailable_settings.compliance.immudb_addr = "127.0.0.1:1"
    unavailable_settings.compliance.immudb_state_dir = root / "unavailable"
    unavailable = build_audit_chain(unavailable_settings)
    try:
        unavailable.append(category=next(iter(AuditCategory)), actor="ist-lab", action="audit.outage.smoke")
    except AuditChainError:
        assert [item.record_id for item in unavailable.records()] == [record.record_id]
        assert unavailable.verify_integrity()["anchor_verified"] is False
    else:
        raise AssertionError("Audit write succeeded without an available external anchor")
    resumed = reopened.append(category=next(iter(AuditCategory)), actor="ist-lab", action="audit.recovered.smoke")
    assert resumed.prev_hash == record.record_hash
    assert reopened.verify_integrity()["anchor_verified"]
    print(json.dumps({"backend": reopened.backend, "initial_records": 1,
                      "rejected_unanchored_append": True, "records_after_recovery": len(reopened.records()),
                      "recovered_external_anchor_verified": True}))
