"""人工响应耗时（§5.8.3 / M12–M13）：审批队列到裁定的人工/自动/超时分组统计。"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from campus_aegis.zerotrust.approval import ApprovalDecision, ApprovalRequest
from campus_aegis.zerotrust.approval_store import ApprovalStore

BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _request(store: ApprovalStore, request_id: str, created_at: datetime) -> None:
    store.save_request(ApprovalRequest(request_id=request_id, created_at=created_at))


def test_latency_report_groups_human_auto_timeout_and_pending(tmp_path: Path) -> None:
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    _request(store, "apr-human", BASE)
    store.save_decision(ApprovalDecision(request_id="apr-human", approved=True, auto=False, mode="dual_human_sign",
                                         human_signatures=["alice", "bob"], decided_at=BASE + timedelta(seconds=90)),
                        decided_by="bob")
    _request(store, "apr-auto", BASE)
    store.save_decision(ApprovalDecision(request_id="apr-auto", approved=True, auto=True, mode="auto",
                                         decided_at=BASE + timedelta(seconds=2)))
    _request(store, "apr-timeout", BASE)
    store.save_decision(ApprovalDecision(request_id="apr-timeout", approved=True, auto=True,
                                         mode="duty_confirm_timeout", timeout_auto_executed=True,
                                         decided_at=BASE + timedelta(seconds=30)))
    _request(store, "apr-pending", BASE)
    store.save_decision(ApprovalDecision(request_id="apr-pending", approved=False, auto=False,
                                         mode="dual_human_sign", decided_at=BASE))
    _request(store, "apr-denied", BASE)
    store.save_decision(ApprovalDecision(request_id="apr-denied", approved=False, auto=False, mode="denied",
                                         human_signatures=["carol"], decided_at=BASE + timedelta(seconds=120)),
                        decided_by="carol")

    report = store.latency_report()
    assert report["requests"] == 5 and report["pending"] == 1
    assert report["groups"]["human"]["count"] == 1
    assert report["groups"]["human"]["p50_s"] == 90.0
    assert report["groups"]["auto"]["p50_s"] == 2.0
    assert report["groups"]["timeout_auto"]["p50_s"] == 30.0
    assert report["groups"]["denied"]["p50_s"] == 120.0
    assert report["by_mode"]["duty_confirm_timeout"] == 1


def test_partial_l3_signature_stays_pending_not_denied(tmp_path: Path) -> None:
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    _request(store, "apr-partial", BASE)
    store.save_decision(ApprovalDecision(request_id="apr-partial", approved=False, auto=False,
                                         mode="dual_human_sign", human_signatures=["alice"],
                                         decided_at=BASE + timedelta(seconds=10)),
                        decided_by="alice")
    report = store.latency_report()
    assert report["pending"] == 1
    assert report["groups"]["denied"]["count"] == 0
    assert report["groups"]["human"]["count"] == 0


def test_latency_report_empty_store(tmp_path: Path) -> None:
    report = ApprovalStore(tmp_path / "approvals.sqlite3").latency_report()
    assert report["requests"] == 0 and report["pending"] == 0
    assert all(group["count"] == 0 for group in report["groups"].values())


def test_latency_api_route_is_not_shadowed(api_client) -> None:
    response = api_client.get("/api/v1/approvals/latency")
    assert response.status_code == 200
    assert "groups" in response.json()
