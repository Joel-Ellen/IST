"""M13 模拟推演（tabletop rehearsal）：确定性画像 × 真实编排实测的对照口径。

自动化侧真实管线用例只跑一次（devices=60，SQLite 图存储逐条 upsert 较慢），
其余用例以固定夹具替换 `_scenario_alerts`，保持全量回归时长可控。
"""

from __future__ import annotations

import csv
from pathlib import Path

import pytest

from campus_aegis.eval.human_baseline import REQUIRED_COLUMNS

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "eval_m13_tabletop_sim.py"

#: 与脚本自动化侧输出同构的固定夹具（不含真实管线）。
FIXTURE_AUTOMATION = [
    {
        "seed": 42,
        "incident_id": "inc-fixture000001",
        "alerts": 6,
        "chains": 1,
        "apt_qualified": True,
        "automation_response_success": True,
        "automation_t_verify_ms": 1850.0,
        "automation_record": {},
    }
]


def _load_module():
    import importlib.util

    spec = importlib.util.spec_from_file_location("eval_m13_tabletop_sim", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run_with_fixture(tmp_path: Path, *, scenarios: int = 2, seed: int = 7) -> dict:
    """替换真实管线探针为固定夹具：只测画像推演与判定口径，不测编排。"""

    module = _load_module()
    original = module._scenario_alerts

    def fake_alerts(*, devices: int, seed: int) -> list[dict]:
        return [dict(FIXTURE_AUTOMATION[0])]

    module._scenario_alerts = fake_alerts
    try:
        return module.run_tabletop(
            scenarios=scenarios, devices=60, seed=seed,
            out_dir=tmp_path / "m13-sim", minimum_reduction=80.0,
        )
    finally:
        module._scenario_alerts = original


def test_tabletop_marks_all_rows_simulated(tmp_path: Path) -> None:
    result = _run_with_fixture(tmp_path)
    assert result["synthetic"] is True
    assert result["acceptance_eligible"] is False
    assert result["data_origin"] == "simulated"
    with open(result["input_csv"], encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert rows and all(row["simulated"] == "true" for row in rows)
    assert all(row["data_origin"] == "simulated" for row in rows)
    assert all(row["run_mode"] in {"human", "automated"} for row in rows)
    assert set(REQUIRED_COLUMNS) == set(rows[0])


def test_tabletop_three_responder_profiles_and_pairing(tmp_path: Path) -> None:
    result = _run_with_fixture(tmp_path)
    evaluation = result["evaluation"]
    assert len(evaluation["responders"]) == 3
    assert evaluation["scenario_count"] == 2
    assert evaluation["observation_count"] == 2 * 4  # 每场景 1 自动化 + 3 人工
    for item in evaluation["scenario_results"]:
        assert item["automated_runs"] == 1 and item["human_runs"] == 3
        assert item["human_total_s"] > item["automated_total_s"] > 0


def test_tabletop_reduction_math_and_gate(tmp_path: Path) -> None:
    result = _run_with_fixture(tmp_path)
    summary = result["evaluation"]["summary"]
    for field in ("mttd", "mttr", "total"):
        item = summary[field]
        expected = (1.0 - item["automated_median_s"] / item["human_median_s"]) * 100.0
        assert abs(item["reduction_pct"] - expected) < 0.01
        assert item["human_median_s"] >= 300  # 画像推演不会给出不合理的人工耗时
    gate = result["evaluation"]["gate"]
    assert gate["mttd_passed"] is True and gate["mttr_passed"] is True and gate["total_passed"] is True
    assert result["evaluation"]["simulated_reduction_passed"] is True


@pytest.mark.slow
def test_tabletop_automation_side_uses_real_orchestration(tmp_path: Path) -> None:
    """唯一跑真实管线的用例：自动化侧必须来自真实编排代码（60 台，单场景）。"""

    module = _load_module()
    result = module.run_tabletop(
        scenarios=1, devices=60, seed=7,
        out_dir=tmp_path / "m13-real", minimum_reduction=80.0,
    )
    assert len(result["automation_side"]) == 1
    run = result["automation_side"][0]
    assert run["response_success"] is True
    assert run["t_verify_ms"] > 0
    assert run["incident_id"].startswith("inc-")
    assert run["alerts"] == 6 and run["chains"] >= 1
    assert result["evaluation"]["simulated_reduction_passed"] is True
