from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from campus_aegis.eval.human_baseline import (
    REQUIRED_COLUMNS,
    HumanBaselineError,
    evaluate_human_baseline,
    write_human_baseline_template,
)


def _write_study(path: Path, *, responders: int = 3, simulated: str = "false", auto_total: int = 40) -> None:
    started = datetime(2026, 11, 29, 8, 0, tzinfo=timezone.utc)
    rows = []
    for scenario in ("scenario-01", "scenario-02"):
        rows.append(
            {
                "experiment_id": "field-1",
                "scenario_id": scenario,
                "run_mode": "automated",
                "responder_id": "platform",
                "data_origin": "real",
                "simulated": simulated,
                "scenario_started_at": started.isoformat(),
                "detected_at": (started + timedelta(seconds=10)).isoformat(),
                "verified_at": (started + timedelta(seconds=auto_total)).isoformat(),
                "notes": "",
            }
        )
        for index in range(responders):
            rows.append(
                {
                    "experiment_id": "field-1",
                    "scenario_id": scenario,
                    "run_mode": "human",
                    "responder_id": f"human-{index + 1}",
                    "data_origin": "real",
                    "simulated": simulated,
                    "scenario_started_at": started.isoformat(),
                    "detected_at": (started + timedelta(seconds=100)).isoformat(),
                    "verified_at": (started + timedelta(seconds=400)).isoformat(),
                    "notes": "",
                }
            )
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=REQUIRED_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)


def test_real_three_responder_study_passes_all_m13_gates(tmp_path: Path) -> None:
    path = tmp_path / "study.csv"
    _write_study(path)
    result = evaluate_human_baseline(path)
    assert result["acceptance_eligible"] is True
    assert result["passed"] is True
    assert result["scenario_count"] == 2
    assert result["summary"]["mttd"]["reduction_pct"] == 90.0
    assert result["summary"]["mttr"]["reduction_pct"] == 90.0
    assert result["summary"]["total"]["reduction_pct"] == 90.0


def test_study_rejects_simulated_rows(tmp_path: Path) -> None:
    path = tmp_path / "study.csv"
    _write_study(path, simulated="true")
    with pytest.raises(HumanBaselineError, match="simulated"):
        evaluate_human_baseline(path)


def test_study_requires_three_human_responders_per_scenario(tmp_path: Path) -> None:
    path = tmp_path / "study.csv"
    _write_study(path, responders=2)
    with pytest.raises(HumanBaselineError, match="响应者不足"):
        evaluate_human_baseline(path)


def test_completed_but_slow_automation_fails_threshold(tmp_path: Path) -> None:
    path = tmp_path / "study.csv"
    _write_study(path, auto_total=200)
    result = evaluate_human_baseline(path)
    assert result["passed"] is False
    assert result["gate"]["mttr_passed"] is False
    assert result["gate"]["total_passed"] is False


def test_template_is_blank_and_cannot_claim_a_result(tmp_path: Path) -> None:
    path = write_human_baseline_template(tmp_path / "template.csv", scenarios=2, responders=3)
    rows = list(csv.DictReader(path.open(encoding="utf-8-sig")))
    assert len(rows) == 8
    assert all(not row["scenario_started_at"] and not row["data_origin"] for row in rows)
    with pytest.raises(HumanBaselineError, match="data_origin"):
        evaluate_human_baseline(path)
