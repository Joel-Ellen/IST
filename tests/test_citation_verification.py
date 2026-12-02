"""引用核验：证据存在/摘要完好/摘录匹配/规则存在；外部原文只做结构校验（§5.7.2）。"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from campus_aegis.core.errors import ConflictError
from campus_aegis.llm.safety.citation import CitationVerifier
from campus_aegis.platform.database import connect

UTC = timezone.utc


@pytest.fixture()
def registered_evidence(container):
    store = container.get("evidence_store")
    record = store.register(
        source="zeek", source_record_id="conn-1",
        payload={"src_ip": "10.1.2.3", "dst_port": 443, "note": "beacon-like"},
        captured_at=datetime(2026, 11, 18, tzinfo=UTC), actor="collector",
    )
    return container, record


def test_evidence_citation_verified_with_matching_excerpt(registered_evidence):
    container, record = registered_evidence
    report = CitationVerifier(container).verify({
        "conclusion": "存在周期性外联",
        "citations": [{"type": "evidence", "ref": record["id"], "excerpt": "beacon-like"}],
    })
    assert report["verified"] is True
    assert report["citations"][0]["status"] == "verified"


def test_missing_evidence_fails(registered_evidence):
    container, _ = registered_evidence
    report = CitationVerifier(container).verify({
        "conclusion": "x", "citations": [{"type": "evidence", "ref": "ev-not-exist"}],
    })
    assert report["verified"] is False
    assert report["citations"][0]["status"] == "missing"


def test_excerpt_mismatch_fails(registered_evidence):
    container, record = registered_evidence
    report = CitationVerifier(container).verify({
        "conclusion": "x", "citations": [{"type": "evidence", "ref": record["id"], "excerpt": "fabricated quote"}],
    })
    assert report["verified"] is False
    assert report["citations"][0]["status"] == "excerpt_mismatch"


def test_tampered_evidence_raises_integrity_error(registered_evidence):
    container, record = registered_evidence
    with connect(container.get("evidence_store").target) as db:
        db.execute("UPDATE evidence_records SET record=? WHERE id=?", ('{"tampered": true}', record["id"]))
    with pytest.raises(ConflictError, match="integrity"):
        CitationVerifier(container).verify({
            "conclusion": "x", "citations": [{"type": "evidence", "ref": record["id"]}],
        })


def test_rule_citation_requires_existing_rule(container):
    library = container.get("fingerprint_library")
    rules = library.rules(enabled_only=False)
    assert rules, "指纹库应有内置规则"
    good = CitationVerifier(container).verify({
        "conclusion": "x", "citations": [{"type": "rule", "ref": rules[0].rule_id}],
    })
    assert good["verified"] is True
    bad = CitationVerifier(container).verify({
        "conclusion": "x", "citations": [{"type": "rule", "ref": "rule-does-not-exist"}],
    })
    assert bad["verified"] is False and bad["citations"][0]["status"] == "missing"


def test_log_and_fragment_are_structural_with_excerpt(container):
    ok = CitationVerifier(container).verify({
        "conclusion": "x",
        "citations": [
            {"type": "log", "ref": "suricata:alert-1", "excerpt": "ET SCAN"},
            {"type": "fragment", "ref": "kb:SOP-3", "excerpt": "隔离流程第 2 步"},
        ],
    })
    assert ok["verified"] is True
    assert all(c["status"] == "structural" for c in ok["citations"])

    missing_excerpt = CitationVerifier(container).verify({
        "conclusion": "x", "citations": [{"type": "log", "ref": "suricata:alert-2"}],
    })
    assert missing_excerpt["verified"] is False


def test_conclusion_without_citations_fails(container):
    report = CitationVerifier(container).verify({"conclusion": "无出处的断言"})
    assert report["verified"] is False and report["reason"] == "no_source_assertion"


def test_invalid_shapes_and_limits(container):
    verifier = CitationVerifier(container)
    assert verifier.verify({"citations": "not-a-list"})["verified"] is False
    assert verifier.verify({"citations": [{"type": "evidence"}]})["verified"] is False  # 缺 ref
    assert verifier.verify({"citations": [{"type": "unknown", "ref": "x"}]})["verified"] is False
    too_many = {"citations": [{"type": "log", "ref": f"l{i}", "excerpt": "e"} for i in range(51)]}
    assert verifier.verify(too_many)["reason"] == "too_many_citations"


def test_verification_is_audited(registered_evidence):
    container, record = registered_evidence
    chain = container.get("audit_chain")
    before = chain.stats()["records"]
    CitationVerifier(container).verify({
        "conclusion": "x", "citations": [{"type": "evidence", "ref": record["id"]}],
    })
    after = chain.stats()["records"]
    assert after >= before + 1
    actions = [r.action for r in chain.records(limit=10)]
    assert "evidence.citation_verify" in actions
