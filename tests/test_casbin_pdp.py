"""Casbin PDP：与内存 PDP 决策一致、默认拒绝、策略热加载（§5.8.1）。"""

from __future__ import annotations

import pytest

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import ConfigurationError
from campus_aegis.zerotrust.pdp import CasbinPdp, MemoryPdp, build_pdp

CASES = [
    ("scout", "/api/v1/assets", "read"),
    ("scout", "/api/v1/assets/device-1", "read"),
    ("scout", "/api/v1/graph/query", "read"),
    ("scout", "/api/v1/playbooks/pb1/run", "execute"),
    ("sentinel", "/api/v1/assets", "read"),
    ("sentinel", "/api/v1/incidents", "write"),
    ("orchestrator", "/api/v1/tasks", "write"),
    ("responder", "/api/v1/playbooks/pb1/run", "execute"),
    ("auditor", "/api/v1/audit", "read"),
    ("auditor", "/api/v1/audit/verify", "read"),
    ("auditor", "/api/v1/zerotrust/pep/x", "execute"),
    ("unknown-role", "/api/v1/assets", "read"),
]


@pytest.fixture()
def settings():
    return load_settings()


def test_casbin_matches_memory_pdp_for_policy_matrix(settings):
    casbin = CasbinPdp(settings)
    memory = MemoryPdp(settings)
    for subject, obj, action in CASES:
        expected = memory.decide(subject=subject, domain="campus", object=obj, action=action).effect
        actual = casbin.decide(subject=subject, domain="campus", object=obj, action=action).effect
        assert actual == expected, f"{subject} {obj} {action}: casbin={actual} memory={expected}"


def test_casbin_default_deny_and_obligations(settings):
    casbin = CasbinPdp(settings)
    denied = casbin.decide(subject="scout", domain="campus", object="/api/v1/audit", action="read")
    assert denied.effect == "deny" and denied.reason == "casbin_default_deny"
    allowed = casbin.decide(subject="responder", domain="campus", object="/api/v1/playbooks/pb1/run", action="execute")
    assert allowed.effect == "allow" and allowed.obligations.get("approval_required") is True


def test_casbin_reload_and_policies_listing(settings):
    casbin = CasbinPdp(settings)
    policies = casbin.policies()
    assert any(item["type"] == "p" and item["sub"] == "scout" for item in policies)
    assert any(item["type"] == "g" and item["role"] == "agent" for item in policies)
    casbin.reload()
    assert casbin.decide(subject="scout", domain="campus", object="/api/v1/assets", action="read").allowed


def test_casbin_missing_files_are_configuration_errors(settings, tmp_path):
    broken = settings.model_copy(deep=True)
    broken.zerotrust.casbin_model_path = str(tmp_path / "missing.conf")
    with pytest.raises(ConfigurationError, match="策略文件缺失"):
        CasbinPdp(broken)


def test_build_pdp_selects_backend(settings):
    assert isinstance(build_pdp(settings), MemoryPdp)
    settings.zerotrust.pdp_backend = "casbin"
    assert isinstance(build_pdp(settings), CasbinPdp)
