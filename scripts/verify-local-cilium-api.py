"""Exercise Cilium CRD operations through a local Kubernetes API proxy."""
import json

import httpx

from campus_aegis.core.config import load_settings
from campus_aegis.zerotrust.pep.base import PepAction
from campus_aegis.zerotrust.pep.cilium import CiliumEbpfPolicy

settings = load_settings(use_env=False)
settings.zerotrust.pep.cilium_api_server = "http://127.0.0.1:18091"
settings.zerotrust.pep.cilium_token = "local-proxy-test"
settings.zerotrust.pep.cilium_namespace = "ist-cilium-api-smoke"
pep = CiliumEbpfPolicy(stub=False, settings=settings)
action = PepAction(action_id="real-kube-api", tool="cilium.ebpf_policy", target="synthetic-camera")
created = pep.enforce(action)
assert created.status == "applied", created.detail
assert pep.verify(action).status == "applied"
removed = pep.rollback(action)
assert removed.status == "rolled_back", removed.detail
assert pep.verify(action).status == "failed"
original = {"endpointSelector": {"matchLabels": {"app": "synthetic-camera"}},
            "egress": [{"toCIDR": ["192.0.2.0/24"]}], "description": "Synthetic original policy"}
body = pep._policy_body(action)
body["spec"] = original
collection = pep._collection_url(action)
item = collection + "/" + body["metadata"]["name"]
with httpx.Client(trust_env=False) as client:
    response = client.post(collection, json=body)
    response.raise_for_status()
    try:
        update = PepAction(action_id="restore-existing", tool=action.tool, target=action.target)
        result = pep.enforce(update)
        assert result.status == "applied", result.detail
        result = pep.rollback(update)
        assert result.status == "rolled_back", result.detail
        assert client.get(item).json()["spec"] == original
        conflict = PepAction(action_id="conflicting-restore", tool=action.tool, target=action.target)
        assert pep.enforce(conflict).status == "applied"
        response = client.patch(item, json={"spec": {"description": "Concurrent update"}},
                                headers={"Content-Type": "application/merge-patch+json"})
        response.raise_for_status()
        assert pep.rollback(conflict).status == "failed"
        assert client.get(item).json()["spec"]["description"] == "Concurrent update"
    finally:
        response = client.delete(item)
        assert response.status_code in {200, 202, 404}
print(json.dumps({"real_kubernetes_api": True, "create_verified": True,
                  "delete_preconditions_verified": True, "existing_spec_restored": True,
                  "concurrent_restore_rejected": True, "cilium_dataplane_verified": False}))
