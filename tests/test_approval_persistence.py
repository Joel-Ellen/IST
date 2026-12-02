"""持久化审批：跨重启可见、L3 双人签核、L2 值班确认与 API（§5.8.3 / §6.5）。"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from campus_aegis.core.constants import ActionLevel
from campus_aegis.core.errors import ConflictError, NotFoundError
from campus_aegis.platform.container import build_container
from campus_aegis.zerotrust.approval import ApprovalMatrix, ApprovalRequest
from campus_aegis.zerotrust.approval_store import ApprovalStore


def l3_request(**kwargs) -> ApprovalRequest:
    return ApprovalRequest(
        level=ActionLevel.L3_MAJOR,
        playbook="isolate_vlan",
        asset_ids=["u-core"],
        asset_criticality=5,
        confidence=0.95,
        reason="全校性断网演练",
        **kwargs,
    )


def test_store_roundtrip_and_pending(tmp_path):
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    request = l3_request()
    store.save_request(request)
    assert store.get_request(request.request_id).playbook == "isolate_vlan"
    assert store.count_pending() == 0  # 尚无结论，不算待批（待批=有结论未放行）


def test_matrix_persists_across_instances(tmp_path):
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    matrix = ApprovalMatrix(store=store)
    decision = matrix.evaluate(l3_request())
    assert decision.mode == "dual_human_sign" and decision.approved is False

    # 第二个实例（模拟重启）能看到同一请求与结论
    reopened = ApprovalMatrix(store=ApprovalStore(tmp_path / "approvals.sqlite3"))
    assert reopened.stats()["requests"] == 1
    assert reopened.stats()["pending"] == 1
    pending = reopened.pending()
    assert len(pending) == 1 and pending[0].playbook == "isolate_vlan"
    assert reopened.decision(decision.request_id).mode == "dual_human_sign"


def test_l3_dual_human_signature_flow(tmp_path):
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    matrix = ApprovalMatrix(store=store)
    request_id = matrix.evaluate(l3_request()).request_id

    first = matrix.human_sign(request_id, "sec-admin-1", approve=True)
    assert first.approved is False and first.human_signatures == ["sec-admin-1"]
    assert matrix.stats()["pending"] == 1  # 一人签名仍未放行

    second = matrix.human_sign(request_id, "sec-admin-2", approve=True, comment="同意断网")
    assert second.approved is True and len(second.human_signatures) == 2
    assert matrix.stats()["pending"] == 0


def test_duplicate_signer_does_not_double_count(tmp_path):
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    matrix = ApprovalMatrix(store=store)
    request_id = matrix.evaluate(l3_request()).request_id
    matrix.human_sign(request_id, "a", approve=True)
    decision = matrix.human_sign(request_id, "a", approve=True)  # 同一人重复签
    assert decision.human_signatures == ["a"] and decision.approved is False


def test_deny_and_decision_conflict(tmp_path):
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    matrix = ApprovalMatrix(store=store)
    request_id = matrix.evaluate(l3_request()).request_id
    denied = matrix.human_sign(request_id, "a", approve=False, comment="风险过高")
    assert denied.mode == "denied" and denied.approved is False
    with pytest.raises(ConflictError, match="已裁定"):
        matrix.human_sign(request_id, "b", approve=True)


def test_l2_duty_confirm_flow(tmp_path):
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    matrix = ApprovalMatrix(store=store)
    request = ApprovalRequest(
        level=ActionLevel.L2_BLOCK, playbook="isolate_vlan", asset_ids=["u-core"],
        asset_criticality=5, confidence=0.5, reason="教学核心资产阻断",
    )
    request_id = matrix.evaluate(request).request_id
    decision = matrix.decision(request_id)
    assert decision.mode == "duty_confirm" and decision.approved is False
    # 值班确认模式不接受双人签核（两种模式互斥）
    with pytest.raises(ConflictError, match="不是双人审批"):
        matrix.human_sign(request_id, "x", approve=True)
    confirmed = matrix.duty_confirm(request_id, "duty-01", approve=True)
    assert confirmed.approved is True and "duty-01" in confirmed.human_signatures


def test_not_found_raises(tmp_path):
    matrix = ApprovalMatrix(store=ApprovalStore(tmp_path / "a.sqlite3"))
    with pytest.raises(NotFoundError):
        matrix.human_sign("missing", "a", approve=True)
    with pytest.raises(NotFoundError):
        matrix.duty_confirm("missing", "a", approve=True)


def test_approvals_api_list_and_sign(container, tmp_path):
    # 用隔离 store 注入容器，避免测试写工作区库
    store = ApprovalStore(tmp_path / "api.sqlite3")
    matrix = ApprovalMatrix(container=container, store=store)
    request_id = matrix.evaluate(l3_request()).request_id
    container.register_instance("approval_matrix", matrix)

    from campus_aegis.api.app import create_app

    with TestClient(create_app(container=container)) as client:
        listed = client.get("/api/v1/approvals?pending=true").json()
        assert listed["stats"]["pending"] == 1
        assert listed["approvals"][0]["request_id"] == request_id

        one = client.post(f"/api/v1/approvals/{request_id}/sign", json={"signer": "admin-1", "approve": True}).json()
        assert one["decision"]["approved"] is False and one["decision"]["human_signatures"] == ["admin-1"]

        two = client.post(f"/api/v1/approvals/{request_id}/sign", json={"signer": "admin-2", "approve": True}).json()
        assert two["decision"]["approved"] is True


def test_default_matrix_uses_settings_path(settings, tmp_path, monkeypatch):
    isolated = settings.model_copy(deep=True)
    isolated.zerotrust.approval_database_path = str(tmp_path / "default.sqlite3")
    container = build_container(isolated)
    matrix = container.get("approval_matrix")
    assert matrix.store is not None
    matrix.evaluate(l3_request())
    assert matrix.stats()["requests"] == 1 and matrix.stats()["persistent"] is True
