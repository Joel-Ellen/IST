"""设备侧处置回执（§5.8.2 / M11）：持久化、幂等、防篡改与对账。"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from campus_aegis.zerotrust.receipts import ReceiptStore


def _record(store: ReceiptStore, action_id: str = "act-1", **kwargs):
    payload = {
        "action_id": action_id,
        "pep": "packetfence_coa",
        "tool": "packetfence.coa",
        "target": "AA:BB:CC:DD:EE:01",
        "status": "applied",
        "record_id": "rsp-1",
        "approval_id": "apr-1",
        "layer": "access_network",
        "latency_ms": 12.5,
        "detail": {"vlan": "isolation", "original_vlan": "100"},
    }
    payload.update(kwargs)
    return store.record(**payload)


def test_receipt_store_is_idempotent_and_chained(tmp_path: Path) -> None:
    store = ReceiptStore(tmp_path / "receipts.sqlite3")
    first = _record(store)
    duplicate = _record(store)
    assert duplicate["receipt_id"] == first["receipt_id"] and duplicate["duplicate"] is True
    assert store.stats()["total"] == 1

    second = _record(store, action_id="act-2", status="simulated", pep="cilium_ebpf",
                     tool="cilium.ebpf_policy", layer="datacenter_host",
                     detail={"policy": "deny-smb"})
    assert second["receipt_id"] != first["receipt_id"]
    chain = store.verify_chain()
    assert chain["consistent"] is True and chain["checked"] == 2
    assert store.stats()["simulated"] == 1


def test_receipt_chain_detects_tampering(tmp_path: Path) -> None:
    path = tmp_path / "receipts.sqlite3"
    store = ReceiptStore(path)
    first = _record(store)
    _record(store, action_id="act-2")

    with sqlite3.connect(path) as db:
        db.execute("UPDATE pep_receipts SET detail=? WHERE receipt_id=?",
                   ('{"vlan":"trusted","original_vlan":"100"}', first["receipt_id"]))
        db.commit()

    chain = store.verify_chain()
    assert chain["consistent"] is False and chain["broken_at"] == first["receipt_id"]
    assert chain["reason"] == "detail_digest_mismatch"


def test_receipt_reconcile_reports_missing(tmp_path: Path) -> None:
    store = ReceiptStore(tmp_path / "receipts.sqlite3")
    _record(store, action_id="act-1")
    result = store.reconcile(expected_action_ids=["act-1", "act-2"], record_id="rsp-1")
    assert result["consistent"] is False and result["missing"] == ["act-2"]
    assert result["chain_consistent"] is True

    result = store.reconcile(expected_action_ids=["act-1"], record_id="rsp-1")
    assert result["consistent"] is True


def test_changed_retry_appends_attempt_not_silent_overwrite(tmp_path: Path) -> None:
    store = ReceiptStore(tmp_path / "receipts.sqlite3")
    first = _record(store, status="failed", detail={"error": "timeout"})
    retry = _record(store, status="applied", detail={"vlan": "isolation"})
    assert retry["duplicate"] is False and retry["attempt"] == 2
    assert retry["receipt_id"] != first["receipt_id"]
    assert store.stats()["total"] == 2 and store.stats()["retries"] == 1
    assert store.verify_chain()["consistent"] is True


def test_fastpath_writes_device_receipts(container, tmp_path: Path) -> None:
    container.settings.zerotrust.receipt_database_path = str(tmp_path / "receipts.sqlite3")
    container.settings.zerotrust.approval_database_path = str(tmp_path / "approvals.sqlite3")
    engine = container.get("soar_engine")
    response = engine.respond(
        target="dev-receipt-1",
        tscore=30.0,
        confidence=0.95,
        asset_ids=["dev-receipt-1"],
        playbook_name="pb_fastpath_contain_compromised_host",
        run_slow_path=False,
    )
    record = response["record"]
    assert record["success"] is True

    store = container.get("receipt_store")
    receipts = store.list(record_id=record["record_id"], limit=100)
    enforce = [r for r in receipts if r["phase"] == "enforce"]
    assert {r["pep"] for r in enforce} == {"packetfence_coa", "cilium_ebpf", "openziti_session"}
    assert all(r["simulated"] for r in enforce)
    assert all(r["execution_mode"] == "stub" for r in enforce)
    assert all(r["approval_id"] for r in enforce)
    verify = [r for r in receipts if r["phase"] == "verify"]
    assert verify and all(r["status"] == "passed" for r in verify)
    assert all(r["simulated"] for r in verify)  # 反探针为模拟，不得冒称真实验证

    chain = store.verify_chain()
    assert chain["consistent"] is True
    reconcile = store.reconcile(expected_action_ids=[r["action_id"] for r in enforce], record_id=record["record_id"])
    assert reconcile["consistent"] is True

    audit_records = container.get("audit_chain").records(limit=100)
    anchor = next(item for item in audit_records if item.params_masked.get("record_id") == record["record_id"])
    assert anchor.params_masked["receipt_chain_head"] == chain["head_hash"]
    assert set(anchor.params_masked["receipt_ids"]) == {r["receipt_id"] for r in receipts}
