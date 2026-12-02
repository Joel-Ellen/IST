"""Local synthetic traffic experiment using the application Cilium client."""
import json
import os
import sys
from pathlib import Path

from campus_aegis.core.config import load_settings
from campus_aegis.zerotrust.pep.base import PepAction
from campus_aegis.zerotrust.pep.cilium import CiliumEbpfPolicy

settings = load_settings(use_env=False)
settings.zerotrust.pep.cilium_api_server = os.environ.get("IST_CILIUM_API", "http://127.0.0.1:18093")
token_file = os.environ.get("IST_CILIUM_TOKEN_FILE")
settings.zerotrust.pep.cilium_token = Path(token_file).read_text().strip() if token_file else "local-proxy-test"
if os.environ.get("IST_CILIUM_CA"):
    settings.zerotrust.pep.ca_cert = os.environ["IST_CILIUM_CA"]
settings.zerotrust.pep.cilium_namespace = "ist-cilium-traffic"
pep = CiliumEbpfPolicy(stub=False, settings=settings)
path = Path("var/local-lab/bootstrap/cilium-traffic-action.json")
if sys.argv[1] == "enforce":
    action = PepAction(action_id="real-traffic", tool="cilium.ebpf_policy", target="traffic-client")
    result = pep.enforce(action)
    path.write_text(action.model_dump_json(), encoding="utf-8")
    assert result.status == "applied", result.detail
elif sys.argv[1] == "rollback":
    action = PepAction.model_validate_json(path.read_text(encoding="utf-8"))
    result = pep.rollback(action)
    assert result.status == "rolled_back", result.detail
else:
    raise ValueError("Expected enforce or rollback")
print(json.dumps(result.to_json_dict()))
