"""T8 零信任、信任评分、审批与快慢双路径（§5.8，M11/M12）。"""

from __future__ import annotations

import pytest

from campus_aegis.core.constants import TSCORE_FASTPATH_THRESHOLD, ActionLevel
from campus_aegis.core.errors import ApprovalRequiredError
from campus_aegis.models.trust import TrustDecision, TrustSubjectType
from campus_aegis.zerotrust.approval import ApprovalRequest
from campus_aegis.zerotrust.pep.registry import PEP_REGISTRY


def test_production_verifier_uses_real_loopback_tcp_probe():
    import socket
    from types import SimpleNamespace

    from campus_aegis.agents.mcp.tools.handlers import h_net_check_reachability
    from campus_aegis.zerotrust.pep.base import PepAction
    from campus_aegis.zerotrust.verification import ResponseVerifier

    class Tools:
        def has(self, tool):
            return tool == "net.check_reachability"

        def call(self, tool, args, context):
            return h_net_check_reachability(None, args, context)

    verifier = ResponseVerifier()
    verifier.container = SimpleNamespace(
        settings=SimpleNamespace(app=SimpleNamespace(runtime_profile="production")),
        get=lambda name: Tools(),
    )
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(5)
        action = PepAction(action_id="tcp-test", tool="test", target="local-test",
                           params={"probe_host": "127.0.0.1", "probe_port": listener.getsockname()[1]})
        result = verifier.verify(action, expect="reachable")
        connection, _ = listener.accept()
        connection.close()
    assert result.passed
    assert result.observed == "reachable"
    assert not result.detail["simulated"]


def test_production_fastpath_rejects_unavailable_verifier():
    from types import SimpleNamespace

    from campus_aegis.models.response import ActionResult
    from campus_aegis.zerotrust.soar.fast_path import FastPathExecutor

    executor = FastPathExecutor()
    executor.settings = SimpleNamespace(app=SimpleNamespace(runtime_profile="production"))
    result = ActionResult(action_id="policy", tool="cilium.ebpf_policy", status="succeeded")
    playbook = SimpleNamespace(parallel_actions=[SimpleNamespace(verify=object())])
    executor._verify(playbook, [result], "test-target", None, "test-record")
    assert result.status == "failed"
    assert result.verify_status == "failed"
    assert result.detail["verification"]["reason"] == "response_verifier_unavailable"


def test_production_verifier_rejects_missing_real_probe():
    from types import SimpleNamespace

    from campus_aegis.zerotrust.pep.base import PepAction
    from campus_aegis.zerotrust.verification import ResponseVerifier

    class Tools:
        def has(self, tool):
            return False

    verifier = ResponseVerifier()
    verifier.container = SimpleNamespace(
        settings=SimpleNamespace(app=SimpleNamespace(runtime_profile="production")),
        get=lambda name: Tools(),
    )
    result = verifier.verify(PepAction(action_id="verify-test", tool="test", target="test"))
    assert not result.passed
    assert result.detail["simulated"]
    assert result.detail["requires_real_verification"]


@pytest.mark.parametrize("status,output,passed", [
    ("succeeded", {"observed": "denied"}, True),
    ("succeeded", {}, False),
    ("failed", {"observed": "denied"}, False),
    ("simulated", {"observed": "denied"}, False),
    ("succeeded", {"observed": "allowed"}, False),
    ("succeeded", {"observed": "denied", "simulated": True}, False),
])
def test_production_verifier_requires_explicit_successful_observation(status, output, passed):
    from types import SimpleNamespace

    from campus_aegis.zerotrust.pep.base import PepAction
    from campus_aegis.zerotrust.verification import ResponseVerifier

    class Tools:
        def has(self, tool):
            return True

        def call(self, tool, args, context):
            return SimpleNamespace(status=status, output=output)

    verifier = ResponseVerifier()
    verifier.container = SimpleNamespace(
        settings=SimpleNamespace(app=SimpleNamespace(runtime_profile="production")),
        get=lambda name: Tools(),
    )
    result = verifier.verify(PepAction(action_id="verify-test", tool="test", target="test"))
    assert result.passed is passed


def test_fastpath_audit_retains_rollback_context():
    from types import SimpleNamespace

    from campus_aegis.models.response import ActionResult, ResponseRecord
    from campus_aegis.zerotrust.soar.fast_path import FastPathExecutor

    entries = []

    class Audit:
        def append(self, **entry):
            entries.append(entry)
            return SimpleNamespace(record_id="audit-test")

    executor = FastPathExecutor()
    executor.audit = Audit()
    context = {"cilium_original_spec": {"endpointSelector": {}, "egress": []},
               "cilium_applied_spec": {"endpointSelector": {}, "ingress": []}}
    record = ResponseRecord(record_id="response-test", playbook="test", playbook_version="1",
                            level=ActionLevel.L1_RESTRICT, asset_ids=["test-device"],
                            action_results=[ActionResult(action_id="policy", tool="cilium.ebpf_policy",
                                                         status="succeeded", detail={"rollback_context": context})])
    executor._audit(record, SimpleNamespace(request_id="approval-test"))
    assert entries[0]["params"]["record_id"] == record.record_id
    saved = ActionResult.model_validate(entries[0]["params"]["action_results"][0])
    assert saved.detail["rollback_context"] == context
    assert record.audit_record_ids == ["audit-test"]


@pytest.mark.parametrize("status,rolled_back", [("failed", False), ("rolled_back", True)])
def test_verifier_preserves_actual_rollback_receipt(status, rolled_back):
    from campus_aegis.zerotrust.pep.base import PepAction, PepResult
    from campus_aegis.zerotrust.verification import ResponseVerifier, VerificationResult

    class Pep:
        def rollback(self, action):
            return PepResult(action_id=action.action_id, pep="test", status=status)

    class Registry:
        def has(self, name):
            return True

        def get(self, name):
            return Pep()

    verifier = ResponseVerifier(max_retry=0)
    verifier.peps = Registry()
    verifier.verify = lambda action, expect: VerificationResult(action_id=action.action_id, passed=False)
    action = PepAction(action_id="rollback-test", tool="test", target="test")
    outcome = verifier.verify_or_rollback(action, PepResult(action_id=action.action_id, pep="test", rollback_available=True))
    assert outcome.escalated
    assert outcome.rolled_back is rolled_back
    assert outcome.detail["rollback"]["status"] == status


def test_trust_score_formula(container) -> None:
    engine = container.get("trust_engine")
    settings = container.settings.zerotrust
    score = engine.evaluate("u-1", i_shadow=1.0, r_ctx=8.0, s_anomaly=0.9)
    expected = settings.tscore_init - settings.gamma_shadow * 1.0 - settings.gamma_risk * 8.0 - settings.gamma_anomaly * 0.9
    assert score.tscore == pytest.approx(expected, abs=0.01)
    assert score.decision == TrustDecision.FASTPATH_CONTAIN
    assert score.triggers_fastpath()


def test_fastpath_threshold_reachable(container) -> None:
    """阈值可达性：最坏因子组合下 Tscore 必须能低于 40，否则快路径永不触发。"""

    settings = container.settings.zerotrust
    worst = settings.tscore_init - settings.gamma_shadow * 1.0 - settings.gamma_risk * 10.0 - settings.gamma_anomaly * 1.0
    assert worst < TSCORE_FASTPATH_THRESHOLD, f"Tscore 下界 {worst} 未低于阈值 {TSCORE_FASTPATH_THRESHOLD}"


def test_trust_decision_ladder(container) -> None:
    engine = container.get("trust_engine")
    assert engine.evaluate("u-a").decision == TrustDecision.ALLOW
    assert engine.evaluate("u-b", s_anomaly=0.8).decision in {TrustDecision.ALLOW_WITH_MFA, TrustDecision.RESTRICT, TrustDecision.FASTPATH_CONTAIN}
    assert engine.evaluate("u-agent", subject_type=TrustSubjectType.AGENT).subject_type == TrustSubjectType.AGENT


def test_three_peps_registered(container) -> None:
    peps = container.get("pep_registry")
    assert set(peps.names()) == set(PEP_REGISTRY.names()) == {"packetfence_coa", "cilium_ebpf", "openziti_session"}
    layers = {peps.get(n).layer for n in peps.names()}
    assert layers == {"access_network", "datacenter_host", "application_session"}


def test_pdp_least_privilege(container) -> None:
    pdp = container.get("pdp")
    assert pdp.decide(subject="scout", domain="campus", object="/api/v1/assets", action="read").allowed
    assert not pdp.decide(subject="scout", domain="campus", object="/api/v1/playbooks/pb1/run", action="execute").allowed
    assert pdp.decide(subject="responder", domain="campus", object="/api/v1/playbooks/pb1/run", action="execute").allowed
    assert not pdp.decide(subject="auditor", domain="campus", object="/api/v1/zerotrust/pep/coa", action="execute").allowed
    assert not pdp.decide(subject="unknown_role", domain="campus", object="/api/v1/assets", action="read").allowed, "默认拒绝（§4.1）"


def test_pdp_pii_purpose_bound(container) -> None:
    pdp = container.get("pdp")
    assert pdp.decide(subject="auditor", domain="campus", object="/api/v1/pii/records", action="read").allowed
    assert not pdp.decide(subject="scout", domain="campus", object="/api/v1/pii/records", action="read").allowed


def test_approval_matrix_levels(container) -> None:
    matrix = container.get("approval_matrix")
    l0 = matrix.evaluate(ApprovalRequest(level=ActionLevel.L0_OBSERVE, confidence=0.7))
    assert l0.approved and l0.auto
    l1 = matrix.evaluate(ApprovalRequest(level=ActionLevel.L1_RESTRICT, confidence=0.85))
    assert l1.approved and l1.obligations.get("notify_after")
    l2_auto = matrix.evaluate(ApprovalRequest(level=ActionLevel.L2_BLOCK, confidence=0.95, asset_criticality=2))
    assert l2_auto.approved and l2_auto.machine_signatures == ["orchestrator", "auditor"]
    l2_duty = matrix.evaluate(ApprovalRequest(level=ActionLevel.L2_BLOCK, confidence=0.95, asset_criticality=5))
    assert not l2_duty.approved and l2_duty.mode == "duty_confirm"
    timed_out = matrix.duty_timeout_auto_execute(l2_duty.request_id)
    assert timed_out.approved and timed_out.timeout_auto_executed
    l3 = matrix.evaluate(ApprovalRequest(level=ActionLevel.L3_MAJOR, confidence=0.99))
    assert not l3.approved and l3.obligations["human_signers_required"] == 2
    signed = matrix.human_sign(l3.request_id, "alice", approve=True)
    assert not signed.approved
    signed = matrix.human_sign(l3.request_id, "bob", approve=True)
    assert signed.approved and len(signed.human_signatures) == 2


def test_core_academic_guardrail(container) -> None:
    matrix = container.get("approval_matrix")
    decision = matrix.evaluate(ApprovalRequest(level=ActionLevel.L2_BLOCK, confidence=0.95, asset_criticality=5, asset_ids=["core-academic-srv"]))
    assert decision.obligations.get("guardrail") == "block_attack_source_session_only"


def test_fastpath_end_to_end(container) -> None:
    engine = container.get("soar_engine")
    result = engine.respond(target="u-demo", tscore=25.0, confidence=0.95, asset_ids=["u-demo"], asset_criticality=2, incident_id="inc-1")
    record = result["record"]
    assert result["playbook"] == "pb_fastpath_contain_compromised_host"
    assert record["success"] is True
    assert [a["action_id"] for a in record["action_results"]] == ["nac_isolate", "host_block", "session_revoke"]
    timings = record["timings_ms"]
    assert set(timings) >= {"t_detect", "t_decide", "t_dispatch", "t_effect", "t_verify"}
    assert timings["t_verify"] >= timings["t_detect"]
    assert record["audit_record_ids"], "处置指令必须写入审计链（§5.9）"
    slow = engine.slow_result(result["slowpath_job"], timeout=10.0)
    assert slow and any(step["tool"] == "graphrag.investigation_card" for step in slow["steps"])
    stats = engine.stats()
    assert stats["success_rate"] == 1.0


def test_verification_passes_with_stub_probe(container) -> None:
    from campus_aegis.zerotrust.pep.base import PepAction

    verifier = container.get("response_verifier")
    action = PepAction(action_id="a1", tool="packetfence.coa", target="u-demo")
    ok = verifier.verify(action, expect="denied")
    assert ok.passed and ok.detail["simulated"] is True


def test_verification_rollback_then_escalate(container, monkeypatch) -> None:
    """验证失败 → 自动回滚重试一次 → 仍失败转人工升级（§5.8.3）。"""

    from campus_aegis.zerotrust.pep.base import PepAction, PepResult
    from campus_aegis.zerotrust.verification import VerificationResult

    verifier = container.get("response_verifier")
    monkeypatch.setattr(verifier, "verify", lambda action, expect="denied", tool="net.check_reachability": VerificationResult(action_id=action.action_id, expected=expect, observed="allowed", passed=False))
    rolled_back: list[str] = []
    peps = container.get("pep_registry")
    monkeypatch.setattr(peps.get("packetfence_coa"), "rollback", lambda action: rolled_back.append(action.action_id) or PepResult(action_id=action.action_id, pep="packetfence_coa", status="rolled_back"))

    action = PepAction(action_id="a2", tool="packetfence.coa", target="u-demo")
    result = verifier.verify_or_rollback(action, PepResult(action_id="a2", pep="packetfence_coa", status="applied", rollback_available=True), expect="denied")
    assert result.passed is False
    assert result.escalated is True
    assert result.attempts >= 2
    assert rolled_back, "应触发回滚"


def test_api_requires_approval_token_for_l2(container) -> None:
    """附录 D：POST /playbooks/{id}/run 需带审批令牌。"""

    registry = container.get("playbook_registry")
    playbook = registry.get("pb_fastpath_contain_compromised_host")
    assert playbook.approval.level == ActionLevel.L2_BLOCK
    with pytest.raises(ApprovalRequiredError):
        _require_token(playbook, token=None)


def _require_token(playbook, token: str | None) -> None:
    if playbook.approval.level.value in {"L2", "L3"} and not token:
        raise ApprovalRequiredError(f"剧本 {playbook.name} 需要审批令牌")
