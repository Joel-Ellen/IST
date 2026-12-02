"""Synthetic records on an isolated real Indexer, with actual scroll pagination."""
import json

import httpx

from campus_aegis.core.config import load_settings
from campus_aegis.risk.wazuh import WazuhApiClient

index = "wazuh-states-vulnerabilities-ist-test"
with httpx.Client(base_url="http://127.0.0.1:9200", trust_env=False, timeout=30) as http:
    http.put("/" + index, json={"mappings": {"properties": {"agent": {"properties": {"id": {"type": "keyword"}}}}}}).raise_for_status()
    try:
        lines = []
        for number in range(1001):
            lines.extend([json.dumps({"index": {"_index": index, "_id": str(number)}}), json.dumps({
                "agent": {"id": "001"}, "vulnerability": {"id": f"CVE-2099-{number:05d}",
                "severity": "High", "score": {"base": 8.1}}, "package": {"name": "synthetic", "version": str(number)}})])
        response = http.post("/_bulk?refresh=true", content="\n".join(lines) + "\n",
                             headers={"Content-Type": "application/x-ndjson"})
        response.raise_for_status()
        assert not response.json()["errors"]
        settings = load_settings(use_env=False)
        settings.risk.wazuh_api_url = "http://127.0.0.1:1"
        settings.risk.wazuh_username = "unused"
        settings.risk.wazuh_password = "unused"
        settings.risk.wazuh_indexer_url = "http://127.0.0.1:9200"
        settings.risk.wazuh_indexer_username = "unused"
        settings.risk.wazuh_indexer_password = "unused"
        client = WazuhApiClient(settings)
        try:
            rows = client.vulnerabilities("001", limit=100)
            assert len(rows) == 1001
            assert {row["cve"] for row in rows} == {f"CVE-2099-{i:05d}" for i in range(1001)}
            assert client.vulnerabilities("002", limit=100) == []
        finally:
            client.close()
        print(json.dumps({"real_indexer": True, "synthetic_records": 1001, "page_size": 100,
                          "missing": 0, "agent_filter_verified": True, "security_plugin_enabled": False}))
    finally:
        http.delete("/" + index).raise_for_status()
