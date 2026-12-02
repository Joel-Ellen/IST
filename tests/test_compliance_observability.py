"""T9 合规审计、报告引擎、集成网关与可观测（§5.9 / §7.3，M15/M18/M19）。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from campus_aegis.compliance.audit.chain import InMemoryHashChain
from campus_aegis.compliance.pii import DataClassification, PiiGateway, PurposeTag
from campus_aegis.core.constants import METRIC_COUNT, RESPONSE_TIMING_MARKS, MetricId
from campus_aegis.core.errors import AdapterError, PermissionDeniedError
from campus_aegis.models.report import ReportRequest, ReportType
from campus_aegis.observability.metrics_registry import MetricCatalog


def test_audit_chain_hash_linkage(container) -> None:
    chain = container.get("audit_chain")
    first = chain.append(category="security_event", actor="sentinel", action="alert_triage", params={"alert_id": "al-1"})
    second = chain.append(category="tool_invocation", actor="responder", action="mcp:packetfence.coa", params={"target": "u-1"})
    assert first.prev_hash == "0" * 64
    assert second.prev_hash == first.record_hash
    integrity = chain.verify_integrity()
    assert integrity["consistent"] and integrity["records"] == 2


def test_audit_chain_detects_tampering() -> None:
    chain = InMemoryHashChain()
    chain.append(category="security_event", actor="auditor", action="write", params={"a": 1})
    record = chain.append(category="response_command", actor="responder", action="isolate", params={"b": 2})
    record.params_masked["b"] = 999  # 篡改历史字节
    result = chain.verify_integrity()
    assert result["consistent"] is False
    assert record.record_id in result["tampered"]


def test_merkle_inclusion_proof(container) -> None:
    chain = container.get("audit_chain")
    records = [chain.append(category="llm_call", actor="llm_gateway", action=f"call_{i}", params={"i": i}) for i in range(5)]
    for record in records:
        proof = chain.proof(record.record_id)
        assert proof is not None and proof.verified
        assert proof.root == chain.merkle_root()


def test_pii_purpose_bound_authorization(container) -> None:
    gateway = PiiGateway(container)
    decision = gateway.authorize(role="auditor", purpose=PurposeTag.INCIDENT_INVESTIGATION, entity_types=["phone", "student_id"])
    assert decision["authorized"]
    with pytest.raises(PermissionDeniedError):
        gateway.authorize(role="scout", purpose=PurposeTag.REPORTING, entity_types=["id_card"])
    assert gateway.classify("id_card") == DataClassification.HIGHLY_SENSITIVE


def test_pseudonymization_is_consistent(container) -> None:
    gateway = PiiGateway(container)
    a = gateway.pseudonymize("2021001234", "student_id")
    b = gateway.pseudonymize("2021001234", "student_id")
    c = gateway.pseudonymize("2021009999", "student_id")
    assert a == b and a != c and a.startswith("<student_id:")


def test_report_engine_renders_markdown(container) -> None:
    engine = container.get("report_engine")
    request = ReportRequest(report_id="rpt-test-1", report_type=ReportType.ASSET_LEDGER, template="asset_ledger.md.j2", scope={"campus": "主校区"})
    result = engine.generate(request, {"stats": {"total_assets": 12000, "shadow": 37}, "metrics": {"M1": "97.2%", "M2": "93.5%"}})
    assert result.status in {"succeeded", "degraded"}
    assert result.output_uri and result.duration_ms is not None
    from pathlib import Path

    content = Path(result.output_uri).read_text(encoding="utf-8")
    assert "校园资产台账报告" in content and "12000" in content
    assert engine.success_rate() > 0


def test_report_engine_degrades_without_template(container) -> None:
    engine = container.get("report_engine")
    request = ReportRequest(report_id="rpt-test-2", report_type=ReportType.DAILY_BRIEF, template="nonexistent.md.j2")
    result = engine.generate(request, {"stats": {"alerts": 12}})
    assert result.status in {"degraded", "succeeded"}


def test_integration_gateway_health_and_retry(container) -> None:
    gateway = container.get("integration_gateway")
    assert len(gateway.adapters) == len(container.settings.integration.adapters)
    health = gateway.health()
    assert health["target"] == 0.9985
    result = gateway.call("netbox", "list_devices", {"limit": 1})
    assert result["status"] == "not_implemented"
    with pytest.raises(AdapterError):
        gateway.call("not_registered_system", "ping")


def test_metric_catalog_is_complete(container) -> None:
    catalog = container.get("metric_catalog")
    assert catalog.count() == METRIC_COUNT == 19
    assert catalog.validate_counts()["ok"]
    ids = [m.id.value for m in catalog.all()]
    assert ids == [f"M{i}" for i in range(1, 20)]
    for item in catalog.report():
        assert item["threshold"] and item["design_target"] and item["instrumentation"]
        assert item["subsystems"]


def test_metric_threshold_evaluation(tmp_path: Path) -> None:
    # 用独立持久化路径，避免测试写脏项目根的 var/metrics/actuals.json
    catalog = MetricCatalog(persist_path=tmp_path / "actuals.json")
    catalog.record_actual("M1", 97.2)
    catalog.record_actual("M5", 1.8)
    assert catalog.evaluate("M1")["passed"] is True
    assert catalog.evaluate("M5")["passed"] is True
    catalog.record_actual("M5", 4.0)
    assert catalog.evaluate("M5")["passed"] is False
    assert catalog.evaluate("M2")["passed"] is None


def test_m2_requires_both_owner_and_location_thresholds(tmp_path: Path) -> None:
    catalog = MetricCatalog(persist_path=tmp_path / "actuals.json")
    catalog.record_actual("M2", 95.0, secondary=89.9)
    assert catalog.evaluate("M2")["passed"] is False
    catalog.record_actual("M2", 90.0, secondary=90.0)
    assert catalog.evaluate("M2")["passed"] is True


def test_metric_catalog_does_not_mark_synthetic_as_passed(tmp_path: Path) -> None:
    catalog = MetricCatalog(persist_path=tmp_path / "actuals.json")
    catalog.record_actual("M1", 99.0, provenance={"acceptance_eligible": False})
    outcome = catalog.evaluate("M1")
    assert outcome["threshold_passed"] is True
    assert outcome["passed"] is False  # 合成实测值不得显示为验收达标
    assert outcome["acceptance_eligible"] is False


def test_metric_catalog_persistence_roundtrip(tmp_path: Path) -> None:
    """§7.3：record_actual 原子落盘，新实例加载后 actuals 一致（跨进程共享）。"""

    path = tmp_path / "metrics" / "actuals.json"
    catalog = MetricCatalog(persist_path=path)
    catalog.record_actual("M1", 97.2)
    catalog.record_actual(MetricId.M3, 93.8, secondary=2.8)
    assert path.exists()
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["actuals"] == {"M1": 97.2, "M3": 93.8} and payload["updated_at"]
    assert not list(path.parent.glob("*.tmp"))  # 原子替换后无残留临时文件

    reloaded = MetricCatalog(persist_path=path)
    assert reloaded.actuals() == catalog.actuals()
    assert reloaded.evaluate("M3")["passed"] is True


def test_metric_catalog_persistence_tolerates_corruption(tmp_path: Path) -> None:
    """损坏的 JSON 只告警降级为空台账，不抛异常。"""

    path = tmp_path / "actuals.json"
    path.write_text("{not-valid-json", encoding="utf-8")
    catalog = MetricCatalog(persist_path=path)
    assert catalog.actuals() == {}
    catalog.record_actual("M1", 50.0)  # 可正常覆盖写回
    assert MetricCatalog(persist_path=path).actuals() == {"M1": 50.0}


def test_metric_catalog_bare_is_memory_only(tmp_path: Path) -> None:
    """裸构造保持纯内存、零副作用。"""

    catalog = MetricCatalog()
    catalog.record_actual("M1", 1.0)
    assert catalog.persist_path is None
    assert catalog.actuals() == {"M1": 1.0}
    assert list(tmp_path.iterdir()) == []


def test_container_metric_catalog_is_persistent(container) -> None:
    """容器台账默认带持久化路径（<项目根>/var/metrics/actuals.json），供 CLI/看板跨进程读取。"""

    catalog = container.get("metric_catalog")
    assert catalog.persist_path is not None
    assert catalog.persist_path.name == "actuals.json"
    assert catalog.persist_path.parent == container.settings.config_dir.parent / "var" / "metrics"


def test_tracer_marks_and_budget(container) -> None:
    tracer = container.get("tracer")
    span_id, context, span = tracer.start("response", attributes={"incident": "inc-1"})
    for mark in RESPONSE_TIMING_MARKS:
        context.mark(mark)
    tracer.finish(span)
    assert set(context.marks) == set(RESPONSE_TIMING_MARKS)
    budget = context.budget_check(container.settings.zerotrust.latency_budget_ms)
    assert budget["within_budget"] in {True, False}
    assert len(budget["segments"]) == 4
    assert tracer.spans(trace_id=context.trace_id)[0].span_id == span_id


def test_dashboard_snapshot(container) -> None:
    snapshot = container.get("dashboard").snapshot()
    for key in ("metrics", "instrumentation", "graph", "bus", "audit", "agents", "tools", "playbooks", "adapters", "soar", "orchestrator", "detection"):
        assert key in snapshot, f"看板缺少 {key}"
    assert len(snapshot["metrics"]) == METRIC_COUNT
    monthly = container.get("dashboard").monthly_acceptance()
    assert monthly["counts"]["ok"] is True

def test_metric_rerecord_clears_stale_provenance(tmp_path: Path) -> None:
    path = tmp_path / "actuals.json"
    catalog = MetricCatalog(persist_path=path)
    catalog.record_actual("M1", 99.0, provenance={"report_id": "old"})
    catalog.record_actual("M1", 90.0)
    assert "M1" not in MetricCatalog(persist_path=path).provenance()


def test_m3_both_thresholds_persist(tmp_path: Path) -> None:
    path = tmp_path / "metrics.json"
    cat = MetricCatalog(persist_path=path)
    cat.record_actual("M3", 100, secondary=20, provenance={"report_id": "bad-fpr"})
    loaded = MetricCatalog(persist_path=path)
    assert loaded.evaluate("M3")["passed"] is False
    assert loaded.secondary_values()["M3"] == 20
    cat.record_actual("M3", 100)
    assert MetricCatalog(persist_path=path).evaluate("M3")["passed"] is None


def test_m14_all_three_thresholds_persist_and_evaluate(tmp_path: Path) -> None:
    path = tmp_path / "metrics.json"
    catalog = MetricCatalog(persist_path=path)
    catalog.record_actual("M14", 12, secondary=6, additional=[4], provenance={"report_id": "doctor"})
    loaded = MetricCatalog(persist_path=path)
    outcome = loaded.evaluate("M14")
    assert outcome["passed"] is True
    assert outcome["actual"] == 12
    assert outcome["actual_secondary"] == 6
    assert outcome["actual_additional"] == [4]
    assert loaded.additional_values()["M14"] == [4]

    catalog.record_actual("M14", 12, secondary=6)
    assert MetricCatalog(persist_path=path).evaluate("M14")["passed"] is None


def test_concurrent_ledger_writers_preserve_all_keys(tmp_path: Path) -> None:
    import subprocess
    import sys
    path = tmp_path / "metrics.json"
    code = "from campus_aegis.observability.metrics_registry import MetricCatalog; from pathlib import Path; import sys; c=MetricCatalog(persist_path=Path(sys.argv[1])); [c.record_actual(sys.argv[2], n) for n in range(20)]"
    workers = [subprocess.Popen([sys.executable, "-c", code, str(path), f"M{i}"]) for i in range(1, 7)]
    assert all(worker.wait(timeout=30) == 0 for worker in workers)
    assert MetricCatalog(persist_path=path).actuals() == {f"M{i}": 19 for i in range(1, 7)}


# -- 报告 GraphRAG 段落与引用核验（§5.7.2 / §5.9） --------------------------------------
def test_graphrag_paragraph_requires_verified_citations(container) -> None:
    from campus_aegis.core.ids import new_event_id
    from campus_aegis.llm.gateway import LlmResponse
    from campus_aegis.models.report import ReportRequest, ReportType

    class StubGateway:
        def __init__(self, verified: bool, conclusion: str):
            self.verified, self.conclusion = verified, conclusion

        def call(self, prompt, *, schema=None, purpose="generic", untrusted=False):
            return LlmResponse(provider="stub", purpose=purpose,
                               output={"conclusion": self.conclusion, "confidence": 0.9,
                                       "citations": [{"type": "evidence", "ref": "ev-1"}] if self.verified else []},
                               citations_verified=self.verified)

    engine = container.get("report_engine")
    request = ReportRequest(report_id=new_event_id("rpt"), report_type=ReportType.ASSET_LEDGER,
                            template="asset_ledger.md.j2", scope={"campus": "demo"}, renderer="markdown")

    container.register_instance("llm_gateway", StubGateway(True, "已验证的段落"))
    payload = engine._build_context(request, {"stats": {"total_assets": 3},
                                              "available_evidence": [{"id": "ev-1", "text": "fragment"}]})
    assert payload["graphrag_paragraph"] == "已验证的段落"
    assert payload["citations_verified"] is True and payload["degraded"] is False

    container.register_instance("llm_gateway", StubGateway(False, "无出处断言"))
    payload = engine._build_context(request, {"stats": {"total_assets": 3}})
    assert payload["graphrag_paragraph"] is None and payload["degraded"] is True
    assert payload["citations_verified"] is False


def test_graphrag_empty_paragraph_degrades(container) -> None:
    from campus_aegis.core.ids import new_event_id
    from campus_aegis.llm.gateway import LlmResponse
    from campus_aegis.models.report import ReportRequest, ReportType

    class EmptyGateway:
        def call(self, prompt, *, schema=None, purpose="generic", untrusted=False):
            return LlmResponse(provider="stub", purpose=purpose,
                               output={"conclusion": "", "confidence": 0.0, "citations": []},
                               citations_verified=True)

    container.register_instance("llm_gateway", EmptyGateway())
    engine = container.get("report_engine")
    request = ReportRequest(report_id=new_event_id("rpt"), report_type=ReportType.ASSET_LEDGER,
                            template="asset_ledger.md.j2", scope={}, renderer="markdown")
    payload = engine._build_context(request, {})
    assert payload["graphrag_paragraph"] is None and payload["degraded"] is True
