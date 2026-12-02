"""Anchor an application audit digest in the local immudb using verified operations."""
import base64
import json
import os
import subprocess
import tempfile

from campus_aegis.compliance.audit.chain import InMemoryHashChain
from campus_aegis.models.audit import AuditCategory

chain = InMemoryHashChain()
record = chain.append(category=next(iter(AuditCategory)), actor="ist-lab", action="audit.anchor.smoke")
key = base64.b64encode(f"ist-audit:{record.record_id}".encode()).decode()
digest = base64.b64encode(record.record_hash.encode()).decode()
with tempfile.TemporaryDirectory() as state:
    env = {**os.environ, "HOME": state, "IMMUCLIENT_IMMUDB_PORT": "3322",
           "IMMUCLIENT_USERNAME": "immudb", "IMMUCLIENT_PASSWORD": "immudb",
           "IMMUCLIENT_DATABASE": "defaultdb"}

    def verified(operation, *args):
        raw = subprocess.check_output(["/tmp/immuclient", operation, *args], text=True, env=env,
                                      cwd=state, timeout=15)
        fields = dict(line.split(":", 1) for line in raw.splitlines() if ":" in line)
        result = {name.strip(): value.strip() for name, value in fields.items()}
        assert result["verified"] == "true" and result["key"] == key and result["value"] == digest
        return int(result["tx"])

    transaction = verified("safeset", key, digest)
    assert transaction == verified("safeget", key)
print(json.dumps({"record_id": record.record_id, "transaction": transaction,
                  "application_digest": record.record_hash, "verified_write_and_read": True}))
