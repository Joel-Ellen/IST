"""配置体系（§4.5 3+1 部署模式 / §9 技术栈）。"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from campus_aegis.core.config import load_settings
from campus_aegis.core.constants import DEPLOYMENT_MODE_COUNT, DeploymentMode
from campus_aegis.core.errors import ConfigurationError
from conftest import CONFIG_DIR


@pytest.mark.parametrize("mode", list(DeploymentMode))
def test_all_deployment_modes_load(mode: DeploymentMode) -> None:
    settings = load_settings(CONFIG_DIR, mode=mode)
    assert settings.app.deployment_mode == mode
    assert any(mode.value in f for f in settings.loaded_files)


def test_deployment_mode_count() -> None:
    assert DEPLOYMENT_MODE_COUNT == 4
    assert len(list(DeploymentMode)) == DEPLOYMENT_MODE_COUNT


def test_d1_uses_production_backends(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AEGIS__APP__RUNTIME_PROFILE", "production")
    settings = load_settings(CONFIG_DIR, mode=DeploymentMode.D1_CENTER_PRIVATE_CLOUD)
    assert settings.bus.backend == "kafka"
    assert settings.graph.backend == "nebula"
    assert settings.llm.provider == "vllm"
    assert settings.agents.orchestrator_backend == "langgraph"
    assert settings.compliance.audit_backend == "immudb"


def test_d4_airgap_constraints(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AEGIS__APP__RUNTIME_PROFILE", "production")
    settings = load_settings(CONFIG_DIR, mode=DeploymentMode.D4_AIRGAP)
    assert settings.is_airgapped()
    assert settings.llm.quantization in {"int4", "fp8"}
    assert settings.llm.model_cloud == ""
    assert settings.airgap["egress"] == "none"


def test_local_profile_forces_in_memory(settings) -> None:
    assert settings.app.runtime_profile == "local"
    assert settings.bus.backend == "memory"
    assert settings.graph.backend == "memory"
    assert settings.llm.provider == "echo"


def test_llm_cannot_trigger_high_risk_action(settings) -> None:
    """§5.7.3 硬约束。"""

    assert settings.llm.may_trigger_high_risk_action is False
    with pytest.raises(ValidationError):
        settings.llm.may_trigger_high_risk_action = True  # type: ignore[assignment]


def test_env_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AEGIS__SCAN__WORKER_CONCURRENCY", "32")
    monkeypatch.setenv("AEGIS__APP__CAMPUS_NAME", "测试校区")
    settings = load_settings(CONFIG_DIR)
    assert settings.scan.worker_concurrency == 32
    assert settings.app.campus_name == "测试校区"


def test_redaction_hides_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AEGIS__GRAPH__NEO4J_PASSWORD", "s3cret")
    data = load_settings(CONFIG_DIR).to_redacted_dict()
    assert data["graph"]["neo4j_password"] == "***"


def test_unknown_mode_raises() -> None:
    with pytest.raises(ConfigurationError):
        load_settings(CONFIG_DIR, mode="d9_nonexistent")


def test_latency_budget_matches_design(settings) -> None:
    """§5.8.2 时延预算合计应 ≤ 5s（M12 阈值）。"""

    total = sum(settings.zerotrust.latency_budget_ms.values())
    assert total <= 5000
    assert settings.zerotrust.fastpath_p99_target_ms <= 5000