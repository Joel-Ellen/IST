"""风险补全：本地攻击图推理（MulVAL 子集）与无害验证三模块（§5.4.2/§5.4.3）。"""

from __future__ import annotations

import pytest

from campus_aegis.core.errors import ConfigurationError
from campus_aegis.models.risk import VerificationState
from campus_aegis.risk.harmless_verify import HarmlessVerificationStateMachine
from campus_aegis.risk.mulval import DatalogFact, MulValReasoner


def campus_facts() -> list[DatalogFact]:
    return [
        DatalogFact(predicate="attackerLocated", args=["internet"]),
        DatalogFact(predicate="hacl", args=["internet", "dmz", "tcp", "443"]),
        DatalogFact(predicate="hacl", args=["dmz", "datacenter", "tcp", "445"]),
        DatalogFact(predicate="inZone", args=["srv-jw", "datacenter"]),
        DatalogFact(predicate="inZone", args=["cam-lib", "dmz"]),
        DatalogFact(predicate="vulExists", args=["srv-jw", "CVE-2026-0001", "http"]),
        DatalogFact(predicate="vulExists", args=["cam-lib", "CVE-2026-0002", "http"]),
        DatalogFact(predicate="vulProperty", args=["CVE-2026-0001", "remote", "9.8"]),
        DatalogFact(predicate="vulProperty", args=["CVE-2026-0002", "remote", "6.0"]),
    ]


def test_attack_graph_builds_paths_ranked_by_reachability():
    reasoner = MulValReasoner()
    graph = reasoner.build_attack_graph(campus_facts())
    assert graph["engine"] == "local_graph_reasoner"
    assert len(graph["paths"]) == 2
    # dmz 摄像头比数据中心服务器更近 → 可达性更高
    assert graph["paths"][0]["hops"][0] == "internet"
    assert graph["paths"][0]["reachability"] >= graph["paths"][1]["reachability"]
    targets = {path["hops"][-1] for path in graph["paths"]}
    assert any("srv-jw" in target for target in targets)


def test_path_reachability_and_what_if_blocking():
    reasoner = MulValReasoner()
    facts = campus_facts()
    assert reasoner.path_reachability("internet", "datacenter", facts=facts) > 0
    assert reasoner.path_reachability("datacenter", "internet", facts=facts) == 0.0
    result = reasoner.what_if([("dmz", "datacenter")], "datacenter", facts=facts)
    assert result["baseline"] > 0 and result["after_block"] == 0.0 and result["delta"] > 0


def test_facts_for_asset_include_zone_mapping():
    facts = MulValReasoner().facts_for_asset("srv-1", ["CVE-2026-0001"], zone="datacenter")
    predicates = {fact.predicate for fact in facts}
    assert {"attackerLocated", "vulExists", "hacl", "inZone"} <= predicates


def test_harmless_verification_confirms_with_math_echo(container):
    machine = HarmlessVerificationStateMachine(container)
    record = machine.start(verification_id="vfy-00001", vuln_id="CVE-2026-0001", asset_id="srv-jw")
    context = {"expression_endpoint": "/calc", "ports": [80, 443]}
    plan = machine.reasoning(record, context)
    assert "math_echo" in plan["selected"] and "static_resource_diff" in plan["selected"]
    requests = machine.generation(record, plan, context=context)
    assert requests and all(request["method"] in {"GET", "DNS"} for request in requests)

    def executor(request):
        if request["primitive"] == "math_echo":
            return {"status_code": 200, "body": "2+2=4"}
        return {"status_code": 200, "body": "logo-bytes"}

    result = machine.parsing(record, [
        {"primitive": request["primitive"], **executor(request)} for request in requests
    ])
    assert result.state == VerificationState.CONFIRMED and result.confidence >= 0.9


def test_waf_page_is_rejected_as_false_positive(container):
    machine = HarmlessVerificationStateMachine(container)
    record = machine.start(verification_id="vfy-00002", vuln_id="CVE-2026-0002", asset_id="cam-lib")
    plan = machine.reasoning(record, {"ports": [443]})
    machine.generation(record, plan, context={"ports": [443]})
    result = machine.parsing(record, [
        {"primitive": "static_resource_diff", "status_code": 200, "body": "Access Denied by WAF"},
    ])
    assert result.state == VerificationState.REJECTED_FALSE_POSITIVE
    assert "WAF" in result.conclusion or "拦截" in result.conclusion


def test_inconclusive_and_destructive_payload_block(container):
    machine = HarmlessVerificationStateMachine(container)
    record = machine.start(verification_id="vfy-00003", vuln_id="CVE-2026-0003", asset_id="srv-x")
    machine.reasoning(record, {"ports": [443]})
    # 破坏性参数被拦截 → 无请求
    requests = machine.generation(record, {"selected": ["static_resource_diff"]},
                                  context={"static_path": "/x?cmd=rm -rf /data"})
    assert requests == [] and record.destructive_payload_blocked is True
    result = machine.parsing(record, [{"primitive": "static_resource_diff", "error": "timeout"}])
    assert result.state == VerificationState.INCONCLUSIVE and result.confidence < 0.5


def test_verify_requires_executor_and_audits(container):
    machine = HarmlessVerificationStateMachine(container)
    record = machine.start(verification_id="vfy-00004", vuln_id="CVE-2026-0004", asset_id="srv-y")
    with pytest.raises(ConfigurationError, match="只读执行器"):
        machine.verify(record, {"ports": [443]})

    result = machine.verify(record, {"ports": [443]}, executor=lambda request: {
        "primitive": request["primitive"], "status_code": 200, "body": "logo"})
    assert result.state == VerificationState.CONFIRMED
    assert result.audit_record_id is not None
    assert container.get("audit_chain").stats()["records"] >= 1
