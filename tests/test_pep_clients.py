"""三类 PEP 真实客户端：PacketFence / Cilium / OpenZiti 的线级行为与回滚（§5.8.2）。"""

from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

import pytest

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import ConfigurationError
from campus_aegis.zerotrust.pep.base import PepAction
from campus_aegis.zerotrust.pep.cilium import CiliumEbpfPolicy
from campus_aegis.zerotrust.pep.openziti import OpenZitiSessionRevoker
from campus_aegis.zerotrust.pep.packetfence import PacketFenceCoa


class WireServer:
    """可编程回环 HTTP 服务器（真实 TCP）；handler(method, path, query, headers, body) -> (status, payload)。"""

    def __init__(self, handler):
        self._handler = handler

        class Handler(BaseHTTPRequestHandler):
            def _serve(self, method):
                parsed = urlparse(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                body = json.loads(raw) if raw else None
                status, payload = self.server.wire(method, parsed.path, parse_qs(parsed.query), self.headers, body)
                data = b"" if payload is None else json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if data:
                    self.wfile.write(data)

            def do_GET(self):  # noqa: N802
                self._serve("GET")

            def do_POST(self):  # noqa: N802
                self._serve("POST")

            def do_PATCH(self):  # noqa: N802
                self._serve("PATCH")

            def do_DELETE(self):  # noqa: N802
                self._serve("DELETE")

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.wire = handler  # type: ignore[attr-defined]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._server.shutdown()
        self._server.server_close()


def real_pep_settings(base_url: str, **overrides):
    settings = load_settings()
    pep = settings.zerotrust.pep
    pep.backend = "real"
    pep.timeout_s = 3.0
    pep.packetfence_base_url = base_url
    pep.packetfence_username = "aegis"
    pep.packetfence_password = "secret"  # type: ignore[assignment]
    pep.cilium_api_server = base_url
    pep.cilium_token = "k8s-token"  # type: ignore[assignment]
    pep.cilium_namespace = "campus-aegis"
    pep.openziti_api_url = base_url
    pep.openziti_token = "ziti-token"  # type: ignore[assignment]
    for key, value in overrides.items():
        setattr(pep, key, value)
    return settings


def test_packetfence_enforce_verify_rollback():
    state = {"vlan": "100", "calls": []}

    def handler(method, path, query, headers, body):
        state["calls"].append((method, path, body, headers.get("Authorization")))
        if "reassign_vlan" in path:
            state["vlan"] = str((body or {}).get("vlan"))
            return 200, {}
        if path.startswith("/api/v1/node/"):
            return 200, {"vlan": state["vlan"]}
        return 404, {}

    server = WireServer(handler).start()
    try:
        pep = PacketFenceCoa(stub=False, settings=real_pep_settings(server.url))
        action = PepAction(action_id="act-pf-1", tool="packetfence.coa", target="AA:BB:CC:DD:EE:01",
                           params={"vlan": "isolation"})
        result = pep.enforce(action)
        assert result.status == "applied" and result.detail["original_vlan"] == "100"
        assert state["vlan"] == "isolation"
        expected_auth = "Basic " + base64.b64encode(b"aegis:secret").decode()
        assert all(call[3] == expected_auth for call in state["calls"])
        assert pep.verify(action).status == "applied"
        rolled = pep.rollback(action)
        assert rolled.status == "rolled_back" and state["vlan"] == "100"
    finally:
        server.stop()


def test_packetfence_failure_returns_failed_result():
    def handler(method, path, query, headers, body):
        if "reassign_vlan" in path:
            return 500, {"error": "controller down"}
        return 200, {"vlan": "100"}

    server = WireServer(handler).start()
    try:
        pep = PacketFenceCoa(stub=False, settings=real_pep_settings(server.url))
        result = pep.enforce(PepAction(action_id="x", tool="packetfence.coa", target="aa:bb", params={}))
        assert result.status == "failed" and "HTTP 500" in result.detail["error"]
    finally:
        server.stop()


def test_cilium_create_patch_verify_rollback():
    policies: dict[str, dict] = {}

    def handler(method, path, query, headers, body):
        assert headers.get("Authorization") == "Bearer k8s-token"
        name = path.rsplit("/", 1)[-1]
        if path.endswith("/ciliumnetworkpolicies"):
            assert method == "POST"
            body["metadata"].update(uid="test-policy-uid", resourceVersion="1")
            policies[(body or {}).get("metadata", {}).get("name", name)] = body
            return 201, body
        if method == "GET":
            return (200, policies[name]) if name in policies else (404, {"kind": "Status"})
        if method == "PATCH":
            policies.setdefault(name, {"metadata": {"name": name}})
            policies[name]["spec"] = (body or {}).get("spec")
            return 200, policies[name]
        if method == "DELETE":
            assert body["preconditions"] == {"uid": "test-policy-uid", "resourceVersion": "1"}
            if name in policies:
                del policies[name]
                return 204, None
            return 404, {"kind": "Status"}
        return 405, {}

    server = WireServer(handler).start()
    try:
        pep = CiliumEbpfPolicy(stub=False, settings=real_pep_settings(server.url))
        action = PepAction(action_id="act-cilium-1", tool="cilium.ebpf_policy", target="camera-7",
                           params={"deny": ["10.70.0.0/16"]})
        created = pep.enforce(action)
        assert created.status == "applied" and created.detail["operation"] == "created"
        patched = pep.enforce(action)  # 第二次为 PATCH（幂等）
        assert patched.status == "applied" and patched.detail["operation"] == "patched"
        one = next(iter(policies.values()))
        assert one["spec"]["endpointSelector"] == {"matchLabels": {"app": "camera-7"}}
        assert one["spec"]["egress"] == [{"toCIDR": ["10.70.0.0/16"]}]
        assert pep.verify(action).status == "applied"
        assert pep.rollback(action).status == "rolled_back"
        assert pep.verify(action).status == "failed"
    finally:
        server.stop()


def test_cilium_default_egress_restricts_dns_ports():
    pep = CiliumEbpfPolicy(stub=False, settings=real_pep_settings("http://127.0.0.1:1"))
    action = PepAction(action_id="dns-default", tool="cilium.ebpf_policy", target="camera")
    body = pep._policy_body(action)
    assert body["spec"]["ingress"] == []
    assert body["spec"]["egress"] == [{
        "toEndpoints": [{"matchLabels": {"k8s-app": "kube-dns"}}],
        "toPorts": [{"ports": [{"port": "53", "protocol": "UDP"}, {"port": "53", "protocol": "TCP"}]}],
    }]


@pytest.mark.parametrize("token_type", ["session", "bearer"])
def test_openziti_session_revocation_and_irreversible_rollback(token_type):
    sessions = {"sess-1": {"id": "sess-1", "identity": "camera-7"}}

    def handler(method, path, query, headers, body):
        if token_type == "session":
            assert headers.get("zt-session") == "ziti-token"
        else:
            assert headers.get("Authorization") == "Bearer ziti-token"
        if path.endswith("/identities"):
            assert query["filter"] == ['name="camera-7"']
            return 200, {"data": [{"id": "identity-1"}], "meta": {"pagination": {"totalCount": 1}}}
        if path.endswith("/api-sessions"):
            assert query["filter"] == ['identity="identity-1"']
            return 200, {"data": [{"id": "api-1"}], "meta": {"pagination": {"totalCount": 1}}}
        if path.endswith("/sessions"):
            assert query["filter"] == ['apiSession="api-1"']
            return 200, {"data": list(sessions.values()), "meta": {"pagination": {"totalCount": len(sessions)}}}
        if path.startswith("/edge/management/v1/sessions/"):
            session_id = unquote(path.rsplit("/", 1)[-1])
            if method == "DELETE":
                sessions.pop(session_id, None)
                return 200, {}
            return (200, sessions[session_id]) if session_id in sessions else (404, {"error": "not found"})
        return 404, {}

    server = WireServer(handler).start()
    try:
        settings = real_pep_settings(server.url)
        settings.zerotrust.pep.openziti_token_type = token_type
        pep = OpenZitiSessionRevoker(stub=False, settings=settings)
        action = PepAction(action_id="act-ziti-1", tool="openziti.revoke_token", target="camera-7",
                           params={"subject": "camera-7"})
        result = pep.enforce(action)
        assert result.status == "applied" and result.detail["session_id"] == "sess-1"
        assert sessions == {}
        assert action.params["session_id"] == "sess-1"
        assert pep.verify(action).detail["observed"] == "denied"
        assert pep.verify(action, expect="allowed").status == "failed"
        assert pep.verify(PepAction(action_id="v", tool=action.tool, target="camera-7",
                                    params={"session_id": "sess-1"})).status == "applied"
        rolled = pep.rollback(action)
        assert rolled.status == "not_implemented" and "不可逆" in rolled.detail["reason"]
    finally:
        server.stop()


def test_openziti_multiple_sessions_refuses_arbitrary_revocation():
    deletes = []

    def handler(method, path, query, headers, body):
        if method == "DELETE":
            deletes.append(path)
        if path.endswith("/identities"):
            rows = [{"id": "i"}]
        elif path.endswith("/api-sessions"):
            offset = int(query["offset"][0])
            rows = [{"id": str(i)} for i in range(offset, min(offset + 100, 101))]
            return 200, {"data": rows, "meta": {"pagination": {"totalCount": 101}}}
        else:
            rows = [{"id": "a"}, {"id": "b"}] if query["filter"] == ['apiSession="100"'] else []
        return 200, {"data": rows, "meta": {"pagination": {"totalCount": len(rows)}}}

    server = WireServer(handler).start()
    try:
        pep = OpenZitiSessionRevoker(stub=False, settings=real_pep_settings(server.url))
        result = pep.enforce(PepAction(action_id="ambiguous", tool="openziti.revoke_token", target="camera"))
        assert result.status == "failed" and "session_id" in result.detail["error"]
        assert not deletes
    finally:
        server.stop()


@pytest.mark.parametrize("scope", ["IDENTITY", "API_SESSION", "JTI"])
def test_openziti_oidc_revocation_is_explicit_and_does_not_claim_dataplane_denial(scope):
    requests = []

    def handler(method, path, query, headers, body):
        requests.append((method, path))
        assert headers.get("zt-session") == "ziti-token"
        if method == "POST":
            assert body == {"type": scope, "id": "target-1"}
            return 201, {"data": {"id": "revocation-1"}}
        return 200, {"data": {"id": "revocation-1", "type": scope,
                              "expiresAt": "2099-01-01T00:00:00Z"}}

    server = WireServer(handler).start()
    try:
        pep = OpenZitiSessionRevoker(stub=False, settings=real_pep_settings(server.url))
        action = PepAction(action_id="oidc", tool="openziti.revoke_token", target="device",
                           params={"revocation_type": scope, "revocation_target": "target-1"})
        result = pep.enforce(action)
        assert result.status == "applied" and not result.rollback_available
        assert action.params["revocation_id"] == "revocation-1"
        verified = pep.verify(action)
        assert verified.status == "applied"
        assert "observed" not in verified.detail
        assert verified.detail["observation_scope"] == "controller_revocation_record"
        assert pep.verify(action, expect="allowed").status == "failed"
        count = len(requests)
        invalid = PepAction(action_id="missing", tool=action.tool, target="device",
                            params={"revocation_type": scope})
        failed = pep.enforce(invalid)
        assert failed.status == "failed" and not failed.rollback_available
        assert len(requests) == count
    finally:
        server.stop()


@pytest.mark.parametrize("concurrent_change", [False, True])
@pytest.mark.parametrize("replaced_object", [False, True])
def test_cilium_restores_existing_policy_after_action_serialization(concurrent_change, replaced_object):
    from copy import deepcopy

    original = {"endpointSelector": {"matchLabels": {"app": "camera-7"}},
                "egress": [{"toCIDR": ["192.0.2.0/24"]}], "description": "Existing policy"}
    current = {"spec": deepcopy(original), "metadata": {"uid": "original-uid", "resourceVersion": "1"}}
    operations = []

    def handler(method, path, query, headers, body):
        operations.append(method)
        if method == "GET":
            return 200, current
        assert method == "PATCH"
        if isinstance(body, list):
            assert headers["Content-Type"] == "application/json-patch+json"
            assert body[0] == {"op": "test", "path": "/metadata/uid", "value": "original-uid"}
            if current["metadata"]["uid"] != body[0]["value"]:
                return 409, {"reason": "Conflict"}
            body = body[1:]
            assert body[0]["op"] == "test" and body[0]["path"] == "/spec"
            if body[0]["value"] != current["spec"]:
                return 409, {"reason": "Conflict"}
            assert body[1]["op"] == "replace"
            current["spec"] = body[1]["value"]
        else:
            assert body["metadata"]["resourceVersion"] == "1"
            current["spec"].update(body["spec"])
        return 200, current

    server = WireServer(handler).start()
    try:
        pep = CiliumEbpfPolicy(stub=False, settings=real_pep_settings(server.url))
        checkpoints = []
        pep.checkpoint = lambda action, phase: checkpoints.append((phase, action.model_dump_json()))
        action = PepAction(action_id="restore", tool="cilium.ebpf_policy", target="camera-7",
                           params={"policy_spec": {"endpointSelector": {}, "egress": [], "ingress": []}})
        assert pep.enforce(action).status == "applied"
        assert [phase for phase, _ in checkpoints] == ["prepared", "applied"]
        prepared = PepAction.model_validate_json(checkpoints[0][1])
        applied = PepAction.model_validate_json(checkpoints[1][1])
        assert prepared.params["cilium_original_spec"] == original
        assert applied.params["cilium_applied_uid"] == "original-uid"
        assert current["spec"] != original
        restored_action = PepAction.model_validate_json(action.model_dump_json())
        if replaced_object:
            current["metadata"]["uid"] = "replacement-uid"
            assert pep.rollback(restored_action).status == "failed"
            assert current["metadata"]["uid"] == "replacement-uid"
            assert "DELETE" not in operations
            return
        if concurrent_change:
            current["spec"]["description"] = "Concurrent update"
            assert pep.rollback(restored_action).status == "failed"
            assert current["spec"]["description"] == "Concurrent update"
        else:
            assert pep.rollback(restored_action).status == "rolled_back"
            assert current["spec"] == original
        assert "DELETE" not in operations
    finally:
        server.stop()


def test_cilium_checkpoint_failure_prevents_policy_mutation():
    calls = []

    def handler(method, path, query, headers, body):
        calls.append(method)
        assert method == "GET"
        return 200, {"spec": {"endpointSelector": {}, "egress": []}}

    def failed_checkpoint(action, phase):
        raise RuntimeError("Synthetic audit outage")

    server = WireServer(handler).start()
    try:
        pep = CiliumEbpfPolicy(stub=False, settings=real_pep_settings(server.url))
        pep.checkpoint = failed_checkpoint
        action = PepAction(action_id="audit-outage", tool="cilium.ebpf_policy", target="test-device")
        assert pep.enforce(action).status == "failed"
        assert calls == ["GET"]
    finally:
        server.stop()


def test_cilium_update_conflict_does_not_record_applied_checkpoint():
    checkpoints = []
    original = {"endpointSelector": {}, "egress": []}

    def handler(method, path, query, headers, body):
        if method == "GET":
            return 200, {"spec": original, "metadata": {"uid": "original", "resourceVersion": "7"}}
        assert method == "PATCH"
        assert body["metadata"]["resourceVersion"] == "7"
        return 409, {"reason": "Conflict"}

    server = WireServer(handler).start()
    try:
        pep = CiliumEbpfPolicy(stub=False, settings=real_pep_settings(server.url))
        pep.checkpoint = lambda action, phase: checkpoints.append((phase, action.model_dump_json()))
        action = PepAction(action_id="conflict", tool="cilium.ebpf_policy", target="local-test")
        result = pep.enforce(action)
        assert result.status == "failed"
        assert "HTTP 409" in result.detail["error"]
        assert [phase for phase, _ in checkpoints] == ["prepared"]
        assert PepAction.model_validate_json(checkpoints[0][1]).params["cilium_original_spec"] == original
    finally:
        server.stop()


def test_real_registry_checkpoints_survive_database_reopen(tmp_path):
    from types import SimpleNamespace

    from campus_aegis.compliance.audit.database import DatabaseAuditChain
    from campus_aegis.zerotrust.pep.registry import build_pep_registry

    original = {"endpointSelector": {}, "egress": []}
    current = {"spec": original.copy(), "metadata": {"uid": "test-uid"}}

    def handler(method, path, query, headers, body):
        if method == "GET":
            return 200, current
        assert method == "PATCH"
        if isinstance(body, list):
            assert body[0] == {"op": "test", "path": "/metadata/uid", "value": "test-uid"}
            assert body[1]["value"] == current["spec"]
            current["spec"] = body[2]["value"]
        else:
            current["spec"] = body["spec"]
        return 200, current

    server = WireServer(handler).start()
    try:
        settings = real_pep_settings(server.url)
        settings.zerotrust.peps = ["cilium_ebpf"]
        target = tmp_path / "audit.sqlite3"
        audit = DatabaseAuditChain(target)
        container = SimpleNamespace(settings=settings, get=lambda name, audit=audit: audit)
        pep = build_pep_registry(container).get("cilium_ebpf")
        action = PepAction(action_id="registry-checkpoint", tool="cilium.ebpf_policy", target="local-test")
        assert pep.enforce(action).status == "applied"
        reopened = DatabaseAuditChain(target)
        records = reopened.records()
        assert {row.action for row in records} == {"cilium:prepared", "cilium:applied"}
        applied = next(row for row in records if row.action == "cilium:applied")
        restored = PepAction.model_validate(applied.params_masked["pep_action"])
        assert restored.params["cilium_applied_uid"] == "test-uid"
        assert restored.params["cilium_original_spec"] == {"endpointSelector": {}, "egress": []}
        assert reopened.verify_integrity()["consistent"]
        del pep, container, audit
        fresh_container = SimpleNamespace(settings=settings, get=lambda name: reopened)
        fresh_pep = build_pep_registry(fresh_container).get("cilium_ebpf")
        assert fresh_pep.rollback(restored).status == "rolled_back"
        assert current["spec"] == original
    finally:
        server.stop()


def test_real_backend_requires_endpoint_configuration():
    settings = load_settings()
    settings.zerotrust.pep.backend = "real"
    settings.zerotrust.pep.packetfence_base_url = None
    with pytest.raises(ConfigurationError, match="packetfence_base_url"):
        PacketFenceCoa(stub=False, settings=settings)
    settings.zerotrust.pep.cilium_api_server = None
    with pytest.raises(ConfigurationError, match="cilium_api_server"):
        CiliumEbpfPolicy(stub=False, settings=settings)
    settings.zerotrust.pep.openziti_api_url = None
    with pytest.raises(ConfigurationError, match="openziti_api_url"):
        OpenZitiSessionRevoker(stub=False, settings=settings)
