"""M4/M6/M8 端到端评测（真实风险/检测流水线 + 合成夹具）。"""

from __future__ import annotations

from pathlib import Path

from campus_aegis.eval.dataset import load_dataset, save_dataset
from campus_aegis.eval.endtoend_fixtures import attach_endtoend_fixtures
from campus_aegis.eval.runner import EvaluationRunner
from campus_aegis.eval.synthetic import generate_synthetic_dataset


def _dataset():
    dataset = generate_synthetic_dataset(devices=12, seed=5)
    return attach_endtoend_fixtures(dataset, assets=24)


def test_m4_m6_m8_run_through_production_pipelines(container) -> None:
    dataset = _dataset()
    report = EvaluationRunner(container).run(
        dataset, predictors=("oracle",), metrics=("M4", "M5", "M6", "M8"), split="test", record=False,
    )
    m4 = report.outcome("M4")
    m5 = report.outcome("M5")
    m6 = report.outcome("M6")
    m8 = report.outcome("M8")
    assert m4 is not None and m4.status == "evaluated"
    assert m4.samples == 24
    assert m4.primary_value == 100.0  # 版本区间夹具：可检出 24 对、已修补 0 对
    assert m4.detail["fp"] == 0 and m4.detail["fn"] == 0
    assert m4.detail["dataset_acceptance_eligible"] is False
    assert m5 is not None and m5.primary_value == 0.0
    assert m5.detail["fp"] == 0 and m5.detail["tn"] > 0

    assert m6 is not None and m6.status == "evaluated"
    assert m6.samples == 16
    assert m6.primary_value == 100.0
    assert m6.detail["within_one"] == 16
    assert m6.detail["calibration_samples"] == 8
    assert m6.detail["dataset_acceptance_eligible"] is False

    assert m8 is not None and m8.status == "evaluated"
    # 跨设备剧本通过共享 trace/战役指标补链，20 个金标准剧本均应命中。
    assert m8.primary_value == 100.0
    assert m8.detail["truth_chains"] == 20 and m8.detail["matched"] == 20
    fragmented = next(item for item in m8.detail["details"] if item["scenario_id"] == "scenario-fragmented-chain")
    assert fragmented["matched"] is True and fragmented["predicted_chains"] == 1
    assert m8.detail["apt_agreement"] == 1.0


def test_endtoend_fixtures_survive_dataset_roundtrip(container, tmp_path: Path) -> None:
    dataset = _dataset()
    path = save_dataset(dataset, tmp_path / "ds")
    loaded = load_dataset(path)
    assert len(loaded.assets) == 24 and len(loaded.vulnerabilities) == 4
    assert len(loaded.risk_truth) == 24 and len(loaded.attack_scenarios) == 20
    assert sum(len(v) for v in loaded.vuln_truth.values()) == 24
    assert loaded.manifest.acceptance_eligible is False


def test_missing_fixtures_are_not_evaluated(container) -> None:
    dataset = generate_synthetic_dataset(devices=8, seed=3)
    report = EvaluationRunner(container).run(
        dataset, predictors=("oracle",), metrics=("M4", "M6", "M8"), split="test", record=False,
    )
    for metric in ("M4", "M6", "M8"):
        outcome = report.outcome(metric)
        assert outcome is not None and outcome.status == "not_evaluated"
        assert "需要" in (outcome.error or "")
