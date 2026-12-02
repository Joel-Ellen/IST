"""连续运行对账与验收规模测量（本机合成；小规模回归）。"""

from __future__ import annotations

import json
from pathlib import Path

from campus_aegis.observability.acceptance import run_acceptance_scale
from campus_aegis.observability.continuous import run_continuous_reconciliation


def test_continuous_reconciliation_small(container, tmp_path: Path) -> None:
    out = tmp_path / "reconcile"
    result = run_continuous_reconciliation(container, cycles=1, devices_per_cycle=20, out_dir=out)
    summary = result["summary"]
    assert summary["cycles"] == 1
    assert summary["api_failures"] == 0
    assert summary["report_failures"] == 0
    assert summary["audit_failures"] == 0
    assert summary["receipt_failures"] == 0
    assert summary["api_success_rate"] == 1.0
    assert summary["report_success_rate"] == 1.0
    assert summary["audit_completeness"] == 1.0
    assert summary["response_success_rate"] == 1.0
    assert all(summary["metric_gates"].values())
    assert summary["all_cycles_consistent"] is True
    assert result["acceptance_eligible"] is False

    cycle = result["cycles"][0]
    assert cycle["patrol"]["probed"] == 20
    assert cycle["patrol"]["consistent"] is True
    assert cycle["response"]["receipt_reconcile"]["consistent"] is True
    assert cycle["audit"]["integrity"]["consistent"] is True
    assert (out / "continuous_reconciliation.json").exists()
    assert (out / "continuous_reconciliation.md").exists()
    assert (out / "history.jsonl").exists() and (out / "SHA256SUMS").exists()
    payload = json.loads((out / "continuous_reconciliation.json").read_text(encoding="utf-8"))
    assert payload["summary"]["all_cycles_consistent"] is True
    assert payload["summary"]["unique_probed_targets"] == 20


def test_continuous_reconciliation_detects_injected_failure(container) -> None:
    result = run_continuous_reconciliation(container, cycles=1, devices_per_cycle=5, inject_failure=True)
    assert result["summary"]["injected_failure_detected"] is True
    assert result["summary"]["all_cycles_consistent"] is True  # 注入被预期检出


def test_acceptance_scale_small(container, tmp_path: Path) -> None:
    out = tmp_path / "acceptance"
    result = run_acceptance_scale(container, devices=20, events=50, responses=3, out_dir=out)
    patrol, events, response = result["suites"]["patrol"], result["suites"]["events"], result["suites"]["response"]
    assert result["synthetic"] is True and result["acceptance_eligible"] is False
    assert patrol["devices"] == 20 and patrol["consistent"] is True
    assert events["offered"] == 50 and events["consistent"] is True
    assert events["unique_event_ids"] == events["accepted"]
    assert response["responses"] == 3 and response["success_rate"] == 1.0
    assert response["within_5s"] is True
    assert result["summary"]["all_local_checks_passed"] is True
    assert (out / "acceptance_scale.json").exists() and (out / "acceptance_scale.md").exists()
    assert (out / "history.jsonl").exists() and (out / "SHA256SUMS").exists()
