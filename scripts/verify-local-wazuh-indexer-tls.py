"""Real TLS/security-plugin acceptance with explicitly synthetic vulnerability data."""
import json
import secrets
import ssl

import httpx

from campus_aegis.core.config import load_settings
from campus_aegis.risk.wazuh import WazuhApiClient

base = "https://127.0.0.1:9200"
ca = "/certs/root-ca.pem"
context = ssl.create_default_context(cafile=ca)
context.load_cert_chain("/certs/admin.pem", "/certs/admin-key.pem")
index = "wazuh-states-vulnerabilities-ist-tls-test"
name = "ist_acceptance_reader"
password = secrets.token_urlsafe(32)
with httpx.Client(base_url=base, verify=context, trust_env=False, timeout=30) as admin:
    security = "/_plugins/_security/api/"
    admin.put(security + "roles/" + name, json={
        "cluster_permissions": ["cluster_composite_ops_ro"],
        "index_permissions": [{"index_patterns": ["wazuh-states-vulnerabilities-*"],
                               "allowed_actions": ["read"]}],
    }).raise_for_status()
    try:
        admin.put(security + "internalusers/" + name, json={"password": password}).raise_for_status()
        admin.put(security + "rolesmapping/" + name, json={"users": [name]}).raise_for_status()
        admin.put("/" + index, json={"mappings": {"properties": {
            "agent": {"properties": {"id": {"type": "keyword"}}}}}}).raise_for_status()
        lines = []
        for number in range(1001):
            lines.extend([json.dumps({"index": {"_index": index, "_id": str(number)}}), json.dumps({
                "agent": {"id": "001"}, "vulnerability": {"id": f"CVE-2099-{number:05d}",
                "severity": "High", "score": {"base": 8.1}},
                "package": {"name": "synthetic", "version": str(number)}})])
        response = admin.post("/_bulk?refresh=true", content="\n".join(lines) + "\n",
                              headers={"Content-Type": "application/x-ndjson"})
        response.raise_for_status()
        assert not response.json()["errors"]
        with httpx.Client(base_url=base, verify=ca, trust_env=False) as reader:
            assert reader.get("/" + index + "/_search").status_code == 401
            denied = reader.put("/" + index + "/_doc/forbidden", auth=(name, password), json={}).status_code
            assert denied == 403
        settings = load_settings(use_env=False)
        settings.risk.wazuh_api_url = "http://127.0.0.1:1"
        settings.risk.wazuh_username = "unused"
        settings.risk.wazuh_password = "unused"
        settings.risk.wazuh_indexer_url = base
        settings.risk.wazuh_indexer_username = name
        settings.risk.wazuh_indexer_password = password
        settings.risk.wazuh_ca_cert = ca
        client = WazuhApiClient(settings)
        try:
            rows = client.vulnerabilities("001", limit=100)
            assert {row["cve"] for row in rows} == {f"CVE-2099-{i:05d}" for i in range(1001)}
            assert len(rows) == 1001
            assert client.vulnerabilities("002", limit=100) == []
        finally:
            client.close()
        print(json.dumps({"real_indexer": True, "security_plugin_enabled": True,
                          "tls_ca_and_hostname_verified": True, "anonymous_status": 401,
                          "reader_write_status": denied, "synthetic_records": 1001,
                          "page_size": 100, "missing": 0, "agent_filter_verified": True,
                          "campus_acceptance_eligible": False}))
    finally:
        admin.delete("/" + index)
        for kind in ("rolesmapping", "internalusers", "roles"):
            admin.delete(security + kind + "/" + name).raise_for_status()
