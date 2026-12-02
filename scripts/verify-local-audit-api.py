"""Verify that the packaged HTTP API writes login audit records to immudb."""
import json
import urllib.error
import urllib.request

base = "http://127.0.0.1:18088/api/v1"
http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
payload = json.dumps({"username": "ist-lab-unregistered", "password": "synthetic-test-only"}).encode()
request = urllib.request.Request(base + "/auth/login", payload, {"Content-Type": "application/json"})
try:
    http.open(request, timeout=30)
except urllib.error.HTTPError as error:
    assert error.code == 401, error.code
else:
    raise AssertionError("Unregistered test identity unexpectedly authenticated")
with http.open(base + "/audit", timeout=10) as stream:
    records = json.load(stream)["records"]
assert len(records) == 1 and records[0]["action"] == "login"
assert records[0]["params_masked"] == {"success": False}
with http.open(base + "/audit/verify", timeout=30) as stream:
    verification = json.load(stream)
assert verification["backend"] == "immudb" and verification["anchor_verified"] and verification["consistent"]
print(json.dumps({"login_status": 401, "audit_api_records": len(records),
                  "record_id": records[0]["record_id"], "anchor_verified": True}))
