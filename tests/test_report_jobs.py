"""报告任务：持久化后台作业（§5.9 / M18 报告对账）——提交、worker 执行、幂等。"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from campus_aegis.core.config import load_settings
from campus_aegis.platform.container import build_container
from campus_aegis.platform.jobs import JobStore


def isolated_container(tmp_path):
    settings = load_settings()
    settings.jobs.database_path = str(tmp_path / "jobs.sqlite3")
    return build_container(settings)


def test_async_report_submit_returns_job_id(container, tmp_path, monkeypatch):
    monkeypatch.setattr(container.settings.jobs, "database_path", str(tmp_path / "jobs.sqlite3"))
    from campus_aegis.api.app import create_app

    with TestClient(create_app(container=container)) as client:
        res = client.post("/api/v1/reports/generate", json={
            "report_type": "asset_ledger", "scope": {"campus": "demo"},
            "context": {"stats": {"total_assets": 5}}, "async_mode": True,
        })
        assert res.status_code == 200
        body = res.json()
        assert body["state"] == "queued" and body["job_id"] and body["report_id"].startswith("rpt-")


def test_worker_executes_report_job(container, tmp_path):
    settings = container.settings
    settings.jobs.database_path = str(tmp_path / "jobs.sqlite3")
    store = JobStore.from_settings(settings)
    report_id = "rpt-test-report-job"
    job = store.submit(
        "report.generate",
        {"report_id": report_id, "report_type": "asset_ledger",
         "scope": {"campus": "demo"}, "context": {"stats": {"total_assets": 3}}},
        actor="api", request_key=report_id,
    )

    from campus_aegis.worker import run_once

    assert run_once(container, store) is True
    finished = store.get(job["id"])
    assert finished["state"] == "succeeded"
    result = finished["result"]
    assert result["report_id"] == report_id
    assert result["status"] in {"succeeded", "degraded", "manual_fallback"}
    assert result.get("output_uri")


def test_report_job_idempotent_by_report_id(container, tmp_path):
    settings = container.settings
    settings.jobs.database_path = str(tmp_path / "jobs.sqlite3")
    store = JobStore.from_settings(settings)
    payload = {"report_id": "rpt-idem", "report_type": "asset_ledger", "scope": {}, "context": {}}
    first = store.submit("report.generate", payload, actor="api", request_key="rpt-idem")
    second = store.submit("report.generate", payload, actor="api", request_key="rpt-idem")
    assert first["id"] == second["id"]  # 幂等：同 report_id 返回同一作业
    from campus_aegis.core.errors import ValidationError

    with pytest.raises(ValidationError, match="Idempotency key"):
        store.submit("report.generate", {**payload, "context": {"changed": 1}}, actor="api", request_key="rpt-idem")


def test_sync_report_path_unchanged(api_client):
    res = api_client.post("/api/v1/reports/generate", json={"report_type": "asset_ledger", "scope": {"campus": "demo"}})
    assert res.status_code == 200
    assert res.json()["status"] in {"succeeded", "degraded", "manual_fallback"}
