"""北向 API（附录 D）与 CLI 冒烟测试。"""

from __future__ import annotations

import json

from typer.testing import CliRunner

from campus_aegis.cli import app
from campus_aegis.core.constants import AGENT_ROLE_COUNT, DATA_SOURCE_TYPE_COUNT, METRIC_COUNT

runner = CliRunner()


def test_health_endpoint(api_client) -> None:
    response = api_client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["counts"]["adapters"] == DATA_SOURCE_TYPE_COUNT
    assert body["counts"]["agents"] == AGENT_ROLE_COUNT
    assert "x-trace-id" in response.headers


def test_ready_endpoint(api_client) -> None:
    response = api_client.get("/ready")
    assert response.status_code == 200 and response.json()["ready"] is True


def test_root_lists_routes(api_client) -> None:
    body = api_client.get("/").json()
    assert body["prefix"] == "/api/v1"
    assert any(path.startswith("/api/v1/assets") for path in body["routes"])


def test_meta_endpoints(api_client) -> None:
    schema = api_client.get("/api/v1/meta/schema").json()
    assert schema["counts"]["relation_count"] == 26
    metrics = api_client.get("/api/v1/meta/metrics").json()
    assert metrics["count"] == METRIC_COUNT
    tools = api_client.get("/api/v1/meta/tools").json()
    assert tools["count"] > 40
    agents = api_client.get("/api/v1/meta/agents").json()
    assert agents["count"] == AGENT_ROLE_COUNT
    adapters = api_client.get("/api/v1/meta/adapters").json()
    assert adapters["count"] == DATA_SOURCE_TYPE_COUNT
    campus = api_client.get("/api/v1/meta/campus").json()
    assert campus["total"] == campus["registered"] + campus["shadow"]
    assert isinstance(campus["buildings"], list)
    assert isinstance(campus["zones"], list)


def test_asset_lifecycle(api_client) -> None:
    created = api_client.post(
        "/api/v1/assets",
        json={"mac": "3C:5A:B4:11:22:33", "account_8021x": "2021001234", "ip": "10.0.0.21", "name": "lab-cam", "asset_type": "security_camera", "criticality": 4},
    )
    assert created.status_code == 200
    device_uuid = created.json()["device_uuid"]
    assert device_uuid.startswith("u-")
    listing = api_client.get("/api/v1/assets").json()
    assert any(a["node_id"] == device_uuid for a in listing["assets"])
    profile = api_client.get(f"/api/v1/assets/{device_uuid}/profile")
    assert profile.status_code == 200
    assert len(profile.json()["profile"]["dimensions"]) == 5
    missing = api_client.get("/api/v1/assets/u-does-not-exist/profile")
    assert missing.status_code == 404


def test_graph_query_and_snapshot(api_client) -> None:
    sub = api_client.post("/api/v1/graph/query", json={"root_id": "u-unknown", "hops": 2}).json()
    assert sub["mode"] == "subgraph"
    cypher = api_client.post("/api/v1/graph/query", json={"cypher": "MATCH (n) RETURN n LIMIT 1"}).json()
    assert cypher["status"] == "not_implemented"
    assert api_client.get("/api/v1/graph/snapshot").status_code == 200


def test_trust_score_endpoint(api_client) -> None:
    body = api_client.get("/api/v1/trust-score/u-1", params={"i_shadow": 1.0, "r_ctx": 8.0, "s_anomaly": 0.9}).json()
    assert body["triggers_fastpath"] is True
    assert body["decision"] == "fastpath_contain"


def test_task_submission_dry_run(api_client) -> None:
    import yaml

    with open("config/tasks/shadow_asset_handling.yaml", encoding="utf-8") as fh:
        contract = yaml.safe_load(fh)
    contract["dry_run"] = True
    response = api_client.post("/api/v1/tasks", json=contract)
    assert response.status_code == 200
    body = response.json()
    assert body["task_id"] == "T-20261015-0001"
    assert body["dry_run"] is True
    assert len(body["steps"]) == 6
    assert api_client.get("/api/v1/tasks").json()["count"] >= 1


def test_playbook_run_requires_token(api_client) -> None:
    listing = api_client.get("/api/v1/playbooks").json()
    assert listing["count"] >= 3
    denied = api_client.post("/api/v1/playbooks/pb_fastpath_contain_compromised_host/run", json={"target": "u-1", "tscore": 20.0, "confidence": 0.95})
    assert denied.status_code == 403
    allowed = api_client.post(
        "/api/v1/playbooks/pb_fastpath_contain_compromised_host/run",
        json={"target": "u-1", "tscore": 20.0, "confidence": 0.95},
        headers={"x-approval-token": "tok-1"},
    )
    assert allowed.status_code == 200
    assert allowed.json()["record"]["success"] is True


def test_report_and_audit_endpoints(api_client) -> None:
    report = api_client.post("/api/v1/reports/generate", json={"report_type": "asset_ledger", "scope": {"campus": "demo"}, "context": {"stats": {"total_assets": 5}}})
    assert report.status_code == 200
    assert report.json()["status"] in {"succeeded", "degraded"}
    audit = api_client.get("/api/v1/audit").json()
    assert audit["stats"]["records"] >= 1
    assert api_client.get("/api/v1/audit/verify").json()["consistent"] is True


def test_incident_endpoints(api_client) -> None:
    assert api_client.get("/api/v1/alerts").status_code == 200
    assert api_client.get("/api/v1/incidents").status_code == 200


def test_cli_doctor_passes() -> None:
    result = runner.invoke(app, ["doctor", "--quiet"])
    assert result.exit_code == 0, result.output
    assert "框架自检通过" in result.output


def test_cli_version_and_metrics() -> None:
    assert runner.invoke(app, ["version"]).exit_code == 0
    result = runner.invoke(app, ["metrics", "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["count"] == METRIC_COUNT


def test_cli_validators() -> None:
    task = runner.invoke(app, ["task", "validate", "config/tasks/shadow_asset_handling.yaml"])
    assert task.exit_code == 0, task.output
    assert json.loads(task.stdout)["valid"] is True
    playbook = runner.invoke(app, ["playbook", "validate", "config/playbooks/pb_fastpath_contain_compromised_host.yaml"])
    assert playbook.exit_code == 0, playbook.output
    assert json.loads(playbook.stdout)["level"] == "L2"


def test_cli_listings() -> None:
    for command in (["adapters"], ["agents"], ["tools", "--json"], ["graph", "--json"], ["playbook", "list"]):
        result = runner.invoke(app, command)
        assert result.exit_code == 0, f"{command} 失败: {result.output}"


def test_cli_task_run_dry() -> None:
    result = runner.invoke(app, ["task", "run", "config/tasks/attack_chain_investigation.yaml"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["dry_run"] is True
    assert payload["state"] in {"succeeded", "waiting_human"}