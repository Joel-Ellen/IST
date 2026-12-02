"""Wazuh 真实 API 客户端：Basic→JWT、401 刷新、SCA/漏洞转换与管道降级（§5.4.1）。"""

from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import AdapterError, ConfigurationError
from campus_aegis.models.asset import Asset, AssetType
from campus_aegis.risk.pipeline import RiskAssessmentPipeline
from campus_aegis.risk.wazuh import WazuhApiClient


class WireServer:
    def __init__(self, handler):
        self._handler = handler

        class Handler(BaseHTTPRequestHandler):
            def _serve(self, method):
                from urllib.parse import parse_qs, urlparse

                parsed = urlparse(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                body = json.loads(raw) if raw else None
                status, payload = self.server.wire(method, parsed.path, parse_qs(parsed.query), self.headers, body)
                data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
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


def wazuh_settings(base_url: str):
    settings = load_settings()
    settings.risk.wazuh_api_url = base_url
    settings.risk.wazuh_username = "wazuh"
    settings.risk.wazuh_password = "secret"  # type: ignore[assignment]
    settings.risk.wazuh_timeout_s = 3
    return settings


@pytest.mark.parametrize("partial", [False, True])
def test_indexer_uses_separate_auth_and_rejects_truncated_results(partial):
    def handler(method, path, query, headers, body):
        assert method == "POST"
        assert path == "/wazuh-states-vulnerabilities-*/_search"
        assert headers["Authorization"] == "Basic " + base64.b64encode(b"reader:index-secret").decode()
        assert body["query"] == {"term": {"agent.id": "001"}}
        return 200, {"timed_out": False, "_shards": {"failed": 0}, "hits": {
            "total": {"value": 2 if partial else 1, "relation": "eq"},
            "hits": [{"_source": {"vulnerability": {"id": "CVE-2025-0001",
                "severity": "High", "score": {"base": 8.1}},
                "package": {"name": "example", "version": "1.0"}}}],
        }}

    server = WireServer(handler).start()
    settings = wazuh_settings("http://127.0.0.1:1")
    settings.risk.wazuh_indexer_url = server.url
    settings.risk.wazuh_indexer_username = "reader"
    settings.risk.wazuh_indexer_password = "index-secret"
    client = WazuhApiClient(settings)
    try:
        if partial:
            with pytest.raises(AdapterError, match="exceeds limit"):
                client.vulnerabilities("001", limit=1)
        else:
            rows = client.vulnerabilities("001")
            findings = client.vulnerability_entities("001", rows)
            assert findings[0]["cve"] == "CVE-2025-0001"
            assert findings[0]["cvss_base"] == 8.1
            assert findings[0]["package"] == "example"
    finally:
        client.close()
        server.stop()


def default_handler(state):
    def handler(method, path, query, headers, body):
        if path == "/security/user/authenticate":
            expected = "Basic " + base64.b64encode(b"wazuh:secret").decode()
            assert headers.get("Authorization") == expected
            state["tokens"] += 1
            return 200, f"token-{state['tokens']}".encode()
        assert headers.get("Authorization", "").startswith("Bearer token-")
        if state.get("force_401") and not state.get("refreshed"):
            state["refreshed"] = True
            return 401, {"error": "expired"}
        if path == "/agents":
            return 200, {"data": {"affected_items": [
                {"id": "001", "name": "cam-lib", "ip": "10.50.0.11", "status": "active"},
                {"id": "002", "name": "srv-jw", "ip": "10.70.0.9", "status": "active"},
            ]}}
        if path == "/sca/001":
            return 200, {"data": {"affected_items": [{"policy_id": "pci_dss_10", "name": "PCI DSS"}]}}
        if path == "/sca/001/checks/pci_dss_10":
            return 200, {"data": {"affected_items": [
                {"id": 19001, "title": "Ensure SSH root login disabled", "result": "failed",
                 "severity": "high", "rationale": "root 登录会扩大攻击面", "remediation": "设置 PermitRootLogin no"},
                {"id": 19002, "title": "Ensure firewall enabled", "result": "passed", "severity": "medium"},
            ]}}
        if path == "/vulnerability/001":
            return 200, {"data": {"affected_items": [
                {"cve": "CVE-2026-0001", "severity": "high", "cvss3_score": 8.1,
                 "package_name": "openssl", "package_version": "3.0.1", "title": "OpenSSL RCE"},
                {"cve": "CVE-2026-0002", "severity": "medium"},
            ]}}
        if path == "/vulnerability/404":
            return 404, {"error": "not found"}
        return 404, {"error": "unknown"}

    return handler


@pytest.mark.parametrize("truncated", [False, True])
def test_sca_reads_subsequent_pages_and_rejects_missing_tail(truncated):
    client = WazuhApiClient(wazuh_settings("http://127.0.0.1:1"))
    offsets = []

    def page(path, *, params):
        offsets.append(params["offset"])
        assert params["sort"] == "+id"
        items = [{"id": 1}, {"id": 2}] if params["offset"] == 0 else ([] if truncated else [{"id": 3}])
        return {"data": {"total_affected_items": 3, "affected_items": items}}

    client._get = page
    if truncated:
        with pytest.raises(AdapterError, match="inconsistently"):
            client.sca_checks("001", "policy", limit=2)
    else:
        assert [row["id"] for row in client.sca_checks("001", "policy", limit=2)] == [1, 2, 3]
    assert offsets == [0, 2]


def test_sca_findings_preserve_policy_identity():
    client = WazuhApiClient(wazuh_settings("http://127.0.0.1:1"))
    client.sca_policies = lambda agent: [{"policy_id": "linux"}, {"policy_id": "custom"}]
    calls = []

    def checks(agent, policy):
        calls.append((agent, policy))
        return [{"id": 1, "result": "failed", "title": policy}, {"id": 2, "result": "passed"}]

    client.sca_checks = checks
    findings = client.sca_findings("001")
    assert calls == [("001", "linux"), ("001", "custom")]
    assert [(row["policy_id"], row["check_id"]) for row in findings] == [("linux", "1"), ("custom", "1")]


def test_sca_rejects_repeated_page_identity():
    client = WazuhApiClient(wazuh_settings("http://127.0.0.1:1"))
    client._get = lambda path, params: {"data": {"total_affected_items": 2, "affected_items": [{"id": 1}]}}
    with pytest.raises(AdapterError, match="repeated an item"):
        client.sca_checks("001", "policy", limit=1)


def test_authenticate_agents_sca_and_vulnerabilities():
    state = {"tokens": 0}
    server = WireServer(default_handler(state)).start()
    try:
        client = WazuhApiClient(wazuh_settings(server.url))
        agents = client.agents(limit=10)
        assert [agent["id"] for agent in agents] == ["001", "002"]
        policies = client.sca_policies("001")
        assert policies[0]["policy_id"] == "pci_dss_10"
        checks = client.sca_checks("001", "pci_dss_10")
        findings = WazuhApiClient.sca_failed_findings("001", checks)
        assert len(findings) == 1 and findings[0]["severity"] == "high"
        assert findings[0]["cvss_base"] == 8.0

        entities = WazuhApiClient.vulnerability_entities("001", client.vulnerabilities("001"))
        assert entities[0]["vuln_id"].startswith("wazuh-001-CVE-2026-0001-")
        assert entities[0]["cvss_base"] == 8.1 and entities[0]["package"] == "openssl"
        assert entities[1]["cvss_base"] == 5.5  # 缺少 cvss 时按 severity 近似
        client.close()
    finally:
        server.stop()


def test_token_refresh_on_401_happens_once():
    state = {"tokens": 0, "force_401": True}
    server = WireServer(default_handler(state)).start()
    try:
        client = WazuhApiClient(wazuh_settings(server.url))
        agents = client.agents(limit=5)
        assert len(agents) == 2
        assert state["tokens"] == 2  # 首次认证 + 401 后刷新
        client.close()
    finally:
        server.stop()


def test_vulnerability_endpoint_version_hint_and_missing_config():
    server = WireServer(default_handler({"tokens": 0})).start()
    try:
        client = WazuhApiClient(wazuh_settings(server.url))
        with pytest.raises(AdapterError, match="4.8 起已移除.*Indexer"):
            client.vulnerabilities("404")
        client.close()
    finally:
        server.stop()
    settings = load_settings()
    settings.risk.wazuh_api_url = None
    with pytest.raises(ConfigurationError, match="wazuh_api_url"):
        WazuhApiClient(settings)


def test_pipeline_merges_wazuh_vulnerabilities_and_degrades_on_failure():
    state = {"tokens": 0}
    server = WireServer(default_handler(state)).start()
    try:
        pipeline = RiskAssessmentPipeline(container=None)
        pipeline.wazuh = WazuhApiClient(wazuh_settings(server.url))
        asset = Asset(asset_id="cam-lib", device_uuid="cam-lib", type=AssetType.SECURITY_CAMERA,
                      criticality=3, profile={"wazuh_agent_id": "001"})
        findings = pipeline.stage1_detect(asset)
        assert any(item["method"] == "wazuh_vulnerability" for item in findings)
        baseline = [item for item in findings if item["method"] == "wazuh_sca"]
        assert len(baseline) == 1
        assert baseline[0]["vuln"].cve is None
        assert baseline[0]["policy_id"] == "pci_dss_10"
        assert baseline[0]["remediation"]
        pipeline.wazuh.close()

        # 服务不可达：降级为空发现，不抛异常
        broken = WazuhApiClient(wazuh_settings("http://127.0.0.1:1"))
        pipeline.wazuh = broken
        assert pipeline.stage1_detect(asset) == []
        broken.close()
    finally:
        server.stop()


def test_sca_assessment_survives_vulnerability_outage_and_keeps_remediation():
    class Source:
        def vulnerabilities(self, agent, *, limit):
            raise AdapterError("Indexer unavailable")

        def sca_findings(self, agent):
            return [{"policy_id": "linux", "check_id": "1", "title": "SSH baseline",
                     "cvss_base": 5.5, "remediation": "Disable direct root login"}]

    pipeline = RiskAssessmentPipeline(container=None)
    pipeline.wazuh = Source()
    events = []

    class Bus:
        def publish(self, event):
            events.append(event)

    pipeline.bus = Bus()
    asset = Asset(asset_id="test-host", device_uuid="test-host", type=AssetType.SECURITY_CAMERA,
                  criticality=3, profile={"wazuh_agent_id": "001"})
    findings = pipeline.stage1_detect(asset)
    assert len(findings) == 1
    assert findings[0]["method"] == "wazuh_sca"
    assessments = pipeline.assess([asset])
    assert len(assessments) == 1
    assert assessments[0].remediation == "Disable direct root login"
    assert len(events) == 1
    payload = events[0].payload
    assert payload["method"] == "wazuh_sca"
    assert payload["score_basis"] == "severity_approximation"
    assert payload["policy_id"] == "linux"
    assert payload["check_id"] == "1"
    assert payload["remediation"] == assessments[0].remediation
    assert payload["risk_id"] == assessments[0].risk_id


def test_vulnerability_identity_preserves_packages_and_deduplicates_replays():
    first = {"cve": "CVE-2025-0001", "package_name": "first", "package_version": "1"}
    second = {**first, "package_name": "second"}
    newer = {**first, "package_version": "2"}
    rows = WazuhApiClient.vulnerability_entities("001", [first, second, newer, dict(first)])
    assert len(rows) == 3
    assert len({row["vuln_id"] for row in rows}) == 3
    assert rows == WazuhApiClient.vulnerability_entities("001", [first, second, newer])


def test_sca_preserves_zero_check_id():
    rows = WazuhApiClient.sca_failed_findings("001", [{"id": 0, "result": "failed"}])
    assert rows[0]["check_id"] == "0"


def test_container_shutdown_releases_wazuh_connection_pool():
    from campus_aegis.platform.container import ServiceContainer

    pipeline = RiskAssessmentPipeline(container=None)
    client = WazuhApiClient(wazuh_settings("http://127.0.0.1:1"))
    pipeline.wazuh = client
    pool = client._http()
    container = ServiceContainer(load_settings())
    container.register_instance("risk_pipeline", pipeline)
    container.close_resources()
    assert pool.is_closed
    assert client._client is None
    pipeline.close()


@pytest.mark.parametrize("patch,expected", [
    ({"timed_out": True}, "partial"),
    ({"_shards": {"failed": 1}}, "partial"),
    ({"hits": {"total": {"value": 0, "relation": "gte"}, "hits": []}}, "inexact"),
    ({"hits": {"total": -1, "hits": []}}, "invalid result counts"),
])
def test_indexer_rejects_partial_and_invalid_responses(patch, expected):
    def handler(method, path, query, headers, body):
        return 200, {"timed_out": False, "_shards": {"failed": 0},
                     "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []}, **patch}

    server = WireServer(handler).start()
    settings = wazuh_settings("http://127.0.0.1:1")
    settings.risk.wazuh_indexer_url = server.url
    settings.risk.wazuh_indexer_username = "reader"
    settings.risk.wazuh_indexer_password = "secret"
    client = WazuhApiClient(settings)
    try:
        with pytest.raises(AdapterError, match=expected):
            client.vulnerabilities("001")
    finally:
        client.close()
        server.stop()


@pytest.mark.parametrize("failed_tail", [False, True])
def test_indexer_scroll_reads_tail_and_releases_context(failed_tail):
    calls = []

    def handler(method, path, query, headers, body):
        calls.append((method, path))
        if method == "DELETE":
            assert body == {"scroll_id": ["first" if failed_tail else "second"]}
            return 200, {"succeeded": True}
        tail = path == "/_search/scroll"
        if tail:
            assert body["scroll_id"] == "first"
            if failed_tail:
                return 503, {"error": "unavailable"}
        return 200, {"_scroll_id": "second" if tail else "first", "hits": {
            "total": {"value": 2, "relation": "eq"},
            "hits": [{"_source": {"vulnerability": {"id": "CVE-2" if tail else "CVE-1"}}}],
        }}

    server = WireServer(handler).start()
    settings = wazuh_settings("http://127.0.0.1:1")
    settings.risk.wazuh_indexer_url = server.url
    settings.risk.wazuh_indexer_username = "reader"
    settings.risk.wazuh_indexer_password = "secret"
    client = WazuhApiClient(settings)
    try:
        if failed_tail:
            with pytest.raises(AdapterError, match="scroll HTTP 503"):
                client.vulnerabilities("001", limit=1)
        else:
            assert [row["cve"] for row in client.vulnerabilities("001", limit=1)] == ["CVE-1", "CVE-2"]
        assert calls[-1] == ("DELETE", "/_search/scroll")
    finally:
        client.close()
        server.stop()
