"""Real TLS controller/session revocation; synthetic service, no traffic claim."""
import json
from pathlib import Path

import httpx

from campus_aegis.core.config import load_settings
from campus_aegis.zerotrust.pep.base import PepAction
from campus_aegis.zerotrust.pep.openziti import OpenZitiSessionRevoker

lab = Path("/root/.config/ist-lab/openziti")
ca = str(lab / "network/pki/root-ca/certs/root-ca.cert")
base = "https://127.0.0.1:18280"
with httpx.Client(base_url=base, verify=ca, trust_env=False, timeout=20) as http:
    response = http.post("/edge/management/v1/authenticate?method=password", json={
        "username": "ist-admin", "password": (lab / "password").read_text().strip()})
    response.raise_for_status()
    token = response.json()["data"]["token"]
    http.headers["zt-session"] = token
    service_id = policy_id = None
    try:
        service = http.post("/edge/management/v1/services", json={"name": "ist-synthetic-service",
            "encryptionRequired": True, "roleAttributes": [], "configs": []})
        service.raise_for_status()
        service_id = service.json()["data"]["id"]
        identity = http.get("/edge/management/v1/current-identity")
        identity.raise_for_status()
        identity_id = identity.json()["data"]["id"]
        policy = http.post("/edge/management/v1/service-policies", json={"name": "ist-synthetic-dial",
            "type": "Dial", "semantic": "AnyOf", "identityRoles": ["@" + identity_id],
            "serviceRoles": ["@" + service_id]})
        policy.raise_for_status()
        policy_id = policy.json()["data"]["id"]
        session = http.post("/edge/client/v1/sessions", json={"serviceId": service_id, "type": "Dial"})
        session.raise_for_status()
        session_id = session.json()["data"]["id"]
        settings = load_settings(use_env=False)
        settings.zerotrust.pep.openziti_api_url = base
        settings.zerotrust.pep.openziti_token = token
        settings.zerotrust.pep.ca_cert = ca
        settings.zerotrust.pep.timeout_s = 10
        pep = OpenZitiSessionRevoker(stub=False, settings=settings)
        action = PepAction(action_id="ist-real-ziti", tool="openziti.revoke_token", target="ist-admin")
        enforced = pep.enforce(action)
        assert enforced.status == "applied", enforced.detail
        assert action.params["session_id"] == session_id
        verified = pep.verify(action)
        assert verified.status == "applied", verified.detail
        assert verified.detail["observed"] == "denied"
        assert http.get("/edge/management/v1/sessions/" + session_id).status_code == 404
        rollback = pep.rollback(action)
        assert rollback.status == "not_implemented" and not enforced.rollback_available
        print(json.dumps({"service": "OpenZiti 2.0.8", "real_controller": True,
            "tls_ca_and_hostname_verified": True, "authentication": "zt-session",
            "identity_resolution": "identity -> api-sessions -> service session",
            "enforce_status": enforced.status, "enforce_latency_ms": enforced.latency_ms,
            "verify_status": verified.status, "deleted_session_status": 404,
            "rollback_status": rollback.status, "synthetic_service": True,
            "dataplane_termination_verified": False, "campus_acceptance_eligible": False}))
    finally:
        if policy_id:
            http.delete("/edge/management/v1/service-policies/" + policy_id).raise_for_status()
        if service_id:
            http.delete("/edge/management/v1/services/" + service_id).raise_for_status()
        http.delete("/edge/management/v1/current-api-session").raise_for_status()
