"""部署就绪检查：逐模式配置/资产校验，外部依赖如实标记 unverified（§4.5 / §7.5）。"""

from __future__ import annotations

from campus_aegis.core.config import load_settings
from campus_aegis.platform.deploy_check import run_deploy_check


def test_local_profile_reports_ok_with_external_unverified(settings):
    result = run_deploy_check(settings)
    assert result["mode"] == "d1_center_private_cloud"
    statuses = {c["check"]: c["status"] for c in result["checks"]}
    assert statuses["version"] == "ok"
    assert statuses["assets.policies/casbin_policy.csv"] == "ok"
    # 本地档允许桩实现，但不是生产验收
    assert statuses["production_guards"] == "ok"
    assert "unverified" in {c["status"] for c in result["checks"]}  # 未配置模型目录
    assert result["note"].startswith("unverified 不代表通过")


def test_production_memory_graph_fails(settings):
    isolated = settings.model_copy(deep=True)
    isolated.app.runtime_profile = "production"
    isolated.graph.backend = "memory"
    result = run_deploy_check(isolated)
    failed = {c["check"]: c["detail"] for c in result["checks"] if c["status"] == "failed"}
    assert "graph.backend" in failed
    assert result["ok"] is False


def test_external_endpoints_unverified_without_probe(settings):
    isolated = settings.model_copy(deep=True)
    isolated.bus.backend = "kafka"
    result = run_deploy_check(isolated, probe=False)
    kafka = next(c for c in result["checks"] if c["check"] == "external.kafka")
    assert kafka["status"] == "unverified" and "未探测" in kafka["detail"]


def test_probe_marks_unreachable_as_unverified(settings):
    isolated = settings.model_copy(deep=True)
    isolated.bus.backend = "nats"
    isolated.bus.command_backend = "nats"
    isolated.bus.nats_servers = "nats://127.0.0.1:1"
    result = run_deploy_check(isolated, probe=True)
    nats = next(c for c in result["checks"] if c["check"] == "external.nats")
    assert nats["status"] == "unverified" and "unreachable" in nats["detail"]


def test_all_deployment_modes_load_and_check():
    for mode in ("d1_center_private_cloud", "d2_center_with_edge", "d3_hybrid_cloud", "d4_airgap"):
        result = run_deploy_check(load_settings(mode=mode))
        assert result["mode"] == mode and result["checks"]
