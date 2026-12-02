"""离线评测体系（§7.1 测试集 / §7.2 阈值 / §7.3 CI 门禁）。"""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from campus_aegis.cli import app
from campus_aegis.eval.dataset import load_dataset, save_dataset
from campus_aegis.eval.gate import evaluate_gate, parse_thresholds
from campus_aegis.eval.loaders import (
    build_dataset_from_flows,
    flows_to_observation,
    group_flows_by_device,
    normalize_flow_row,
)
from campus_aegis.eval.metrics import (
    attribution_report,
    binary_report,
    confusion_matrix,
    multiclass_report,
    shadow_report,
)
from campus_aegis.eval.predictors import (
    LayeredFusionPredictor,
    MajorityPredictor,
    OraclePredictor,
    RuleLibraryPredictor,
    build_predictors,
)
from campus_aegis.eval.report import load_report, write_report
from campus_aegis.eval.runner import EvaluationRunner
from campus_aegis.eval.synthetic import generate_synthetic_dataset

runner = CliRunner()


@pytest.fixture(scope="module")
def small_dataset():
    return generate_synthetic_dataset(devices=60, shadow_ratio=0.1, seed=7)


# --- 指标计算 ---------------------------------------------------------------------------
def test_confusion_matrix_and_accuracy() -> None:
    y_true = ["a", "a", "b", "b", "c"]
    y_pred = ["a", "b", "b", None, "c"]
    matrix = confusion_matrix(y_true, y_pred)
    assert matrix["a"]["a"] == 1 and matrix["a"]["b"] == 1
    assert matrix["b"]["__unresolved__"] == 1
    report = multiclass_report(y_true, y_pred)
    assert report.samples == 5 and report.correct == 3
    assert report.accuracy == pytest.approx(0.6)
    assert report.unresolved == 1 and report.unresolved_rate == pytest.approx(0.2)
    assert report.primary_value() == 60.0


def test_binary_and_shadow_reports() -> None:
    binary = binary_report([True, True, False, False], [True, False, True, False])
    assert (binary.tp, binary.fn, binary.fp, binary.tn) == (1, 1, 1, 1)
    assert binary.accuracy == 0.5 and binary.false_positive_rate == 0.5

    shadow = shadow_report(["s1", "s2"], ["s1", "f1"], all_devices=["s1", "s2", "n1", "n2", "f1"])
    assert (shadow.tp, shadow.fp, shadow.fn, shadow.tn) == (1, 1, 1, 2)
    assert shadow.recall == 0.5
    assert shadow.false_positive_rate == pytest.approx(1 / 3, abs=1e-4)  # FP/(FP+TN)
    assert shadow.false_discovery_rate == 0.5
    assert shadow.missed == ["s2"] and shadow.false_alarms == ["f1"]


def test_attribution_report_top1_top3() -> None:
    predictions = [
        {"owner_candidates": ["org-a", "org-b"], "space_candidates": ["sp-1"], "confidence": 0.95},
        {"owner_candidates": ["org-x", "org-a"], "space_candidates": ["sp-9"], "confidence": 0.4},
        {"owner_candidates": [], "space_candidates": [], "confidence": 0.0},
    ]
    truth = [
        {"owner_org_id": "org-a", "space_id": "sp-1"},
        {"owner_org_id": "org-a", "space_id": "sp-2"},
        {"owner_org_id": "org-c", "space_id": "sp-3"},
    ]
    report = attribution_report(predictions, truth)
    assert report.owner_accuracy == pytest.approx(1 / 3, abs=1e-4)
    assert report.owner_top3_accuracy == pytest.approx(2 / 3, abs=1e-4)
    assert report.location_accuracy == pytest.approx(1 / 3, abs=1e-4)
    assert report.unresolved == 1 and report.needs_confirmation == 1
    assert report.primary_value() == pytest.approx(33.333, abs=0.01)


# --- 数据集 ----------------------------------------------------------------------------
def test_synthetic_dataset_is_deterministic() -> None:
    a = generate_synthetic_dataset(devices=40, seed=99)
    b = generate_synthetic_dataset(devices=40, seed=99)
    assert [s.device_uuid for s in a.samples] == [s.device_uuid for s in b.samples]
    assert len(a.labels()) == 10
    assert len(a.shadow_ids()) == max(1, int(40 * 0.05))


def test_dataset_roundtrip(tmp_path: Path, small_dataset) -> None:
    path = save_dataset(small_dataset, tmp_path / "ds")
    loaded = load_dataset(path)
    assert loaded.manifest.name == small_dataset.manifest.name
    assert len(loaded.samples) == len(small_dataset.samples)
    assert loaded.shadow_ids() == small_dataset.shadow_ids()
    assert set(loaded.ledger) == set(small_dataset.ledger)
    assert loaded.manifest.device_count == len(small_dataset.samples)
    assert loaded.manifest.class_distribution == small_dataset.class_distribution()
    first = loaded.samples[0]
    assert first.observation.sessions and first.truth.true_type


def test_load_dataset_requires_manifest(tmp_path: Path) -> None:
    from campus_aegis.core.errors import NotFoundError

    with pytest.raises(NotFoundError):
        load_dataset(tmp_path)


# --- 预测器 ----------------------------------------------------------------------------
def test_oracle_predictor_is_perfect(container, small_dataset) -> None:
    predictor = OraclePredictor(container)
    samples = small_dataset.samples
    report = multiclass_report([s.truth.true_type for s in samples], [p.label for p in predictor.predict_batch(samples)])
    assert report.accuracy == 1.0 and report.unresolved == 0


def test_majority_predictor_matches_mode(container, small_dataset) -> None:
    predictor = MajorityPredictor(container)
    predictor.warmup(small_dataset)
    assert predictor.majority in small_dataset.class_distribution()
    assert all(p.label == predictor.majority for p in predictor.predict_batch(small_dataset.samples[:5]))


def test_rule_and_fusion_predictors_run(container, small_dataset) -> None:
    samples = small_dataset.split("test") or small_dataset.samples
    for predictor in (RuleLibraryPredictor(container), LayeredFusionPredictor(container)):
        predictions = predictor.predict_batch(samples)
        assert len(predictions) == len(samples)
        assert all(p.label is None or p.label in small_dataset.labels() for p in predictions)


def test_unknown_predictor_rejected(container) -> None:
    with pytest.raises(ValueError):
        build_predictors(["nope"], container)


def test_trained_predictor_executes_training(container, small_dataset) -> None:
    predictor = build_predictors(["trained"], container)["trained"]
    predictor.warmup(small_dataset)
    predictions = predictor.predict_batch(small_dataset.samples[:5])
    assert len(predictions) == 5
    assert predictor.n_train_samples == len(small_dataset.split("train"))


# --- Runner 与门禁 ----------------------------------------------------------------------
def test_runner_produces_m1_m2_m3(container, small_dataset) -> None:
    report = EvaluationRunner(container).run(
        small_dataset, predictors=("oracle", "fusion"), metrics=("M1", "M2", "M3"), split="test", record=False
    )
    ids = {(o.metric_id, o.predictor) for o in report.outcomes}
    assert ("M1", "oracle") in ids and ("M1", "fusion") in ids
    assert ("M2", "han_metapath") in ids and ("M3", "five_way_diff") in ids
    oracle = report.outcome("M1", "oracle")
    assert oracle is not None and oracle.primary_value == 100.0
    m2 = report.outcome("M2")
    assert m2 is not None and m2.detail["graph_seed"]["nodes"] > 0
    m3 = report.outcome("M3")
    assert m3 is not None and m3.detail["true_shadow"] >= 1
    assert report.duration_ms > 0


def test_m2_location_is_inferable(container, small_dataset) -> None:
    """物理元路径（Asset→SwitchPort→Space）应能定位到房间。"""

    outcome = EvaluationRunner(container).evaluate_m2(small_dataset, split=None)
    assert outcome.detail["location_top1_accuracy"] > 0.8


def test_m3_recall_on_preplanted_shadows(container) -> None:
    dataset = generate_synthetic_dataset(devices=120, shadow_ratio=0.1, seed=11)
    outcome = EvaluationRunner(container).evaluate_m3(dataset)
    assert outcome.detail["tp"] >= 10
    assert outcome.detail["recall"] >= 0.9
    assert outcome.detail["false_positive_rate"] <= 0.05


def test_synthetic_generator_supports_an_isolated_large_test_split() -> None:
    dataset = generate_synthetic_dataset(
        devices=80,
        seed=7,
        split_weights=(0.0, 0.0, 1.0, 0.0),
    )
    assert len(dataset.split("test")) == 80
    with pytest.raises(ValueError, match="之和必须为 1"):
        generate_synthetic_dataset(devices=10, split_weights=(0.5, 0.5, 0.5, 0.0))


def test_m3_confirm_window_reduces_false_alarms(container) -> None:
    dataset = generate_synthetic_dataset(devices=120, shadow_ratio=0.1, seed=11)
    evaluator = EvaluationRunner(container)
    immediate = evaluator.evaluate_m3(dataset)
    confirmed = evaluator.evaluate_m3(dataset, confirm_days=8)
    assert confirmed.detail["confirm_days"] == 8
    assert confirmed.detail["detected"] <= immediate.detail["detected"]


def test_acceptance_guard_rejects_synthetic_dataset(container, small_dataset) -> None:
    report = EvaluationRunner(container).run(
        small_dataset, predictors=("oracle",), metrics=("M1",), split="test", record=False,
    )
    result = evaluate_gate(report, predictor="oracle", metrics=("M1",), acceptance=True)
    assert result.passed is False
    assert any("acceptance_eligible" in failure for failure in result.failures)


def test_gate_threshold_parsing() -> None:
    assert parse_thresholds("≥95%") == [(">=", 95.0)]
    assert parse_thresholds("≥90% / ≤5%") == [(">=", 90.0), ("<=", 5.0)]
    assert parse_thresholds("≤5s") == [("<=", 5.0)]
    assert parse_thresholds("≥10 万条") == [(">=", 10.0)]


def test_gate_threshold_units() -> None:
    from campus_aegis.eval.gate import parse_thresholds_units

    assert parse_thresholds_units("≤5s", "ms") == [("<=", 5000.0)]
    assert parse_thresholds_units("≥10 万条", "count") == [(">=", 100000.0)]
    assert parse_thresholds_units("≥1 万台设备", "count") == [(">=", 10000.0)]
    assert parse_thresholds_units("≥95%", "percent") == [(">=", 95.0)]


def test_gate_uses_task_book_by_default_and_design_target_when_strict(container, small_dataset) -> None:
    report = EvaluationRunner(container).run(small_dataset, predictors=("fusion",), metrics=("M3",), split="test", record=False)
    normal = evaluate_gate(report, predictor="fusion")
    assert normal.threshold_source == "task_book"
    strict = evaluate_gate(report, predictor="fusion", strict=True)
    assert strict.threshold_source == "design_target"


def test_gate_passes_for_oracle_m1(container, small_dataset) -> None:
    report = EvaluationRunner(container).run(small_dataset, predictors=("oracle",), metrics=("M1",), split="test", record=False)
    result = evaluate_gate(report, metrics=["M1"], predictor="oracle")
    assert result.passed is True
    assert result.rows[0].margins[0] == pytest.approx(5.0)


def test_unimplemented_metric_marked(container, small_dataset) -> None:
    report = EvaluationRunner(container).run(small_dataset, predictors=("fusion",), metrics=("M7",), split="test", record=False)
    outcome = report.outcome("M7")
    assert outcome is not None and outcome.status == "not_evaluated"


def test_report_written_and_reloaded(container, small_dataset, tmp_path: Path) -> None:
    report = EvaluationRunner(container).run(small_dataset, predictors=("fusion",), metrics=("M1", "M3"), split="test", record=False)
    paths = write_report(report, tmp_path)
    json_path = Path(paths["json"])
    md_path = Path(paths["markdown"])
    assert json_path.exists() and md_path.exists()
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["dataset"] == small_dataset.manifest.name
    markdown = md_path.read_text(encoding="utf-8")
    assert "指标结论" in markdown and "M1" in markdown
    reloaded = load_report(json_path)
    assert reloaded.report_id == report.report_id
    assert {o.metric_id for o in reloaded.outcomes} == {"M1", "M3"}


# --- 实测值入台账（§7.3）-----------------------------------------------------------------
def test_runner_records_actuals_to_catalog(container) -> None:
    """run(record=True) 应把 M1（fusion 准确率）与 M3（召回率）写入所给台账。

    catalog 显式注入时优先于容器台账（fusion 预测器需要 container，但实测值只进内存 cat）。
    """

    from campus_aegis.observability.metrics_registry import MetricCatalog

    dataset = generate_synthetic_dataset(devices=60, seed=3)
    cat = MetricCatalog()
    report = EvaluationRunner(container, catalog=cat).run(dataset, predictors=("fusion",), metrics=("M1", "M3"))
    actuals = cat.actuals()
    assert {"M1", "M3"} <= set(actuals)
    assert 0.0 <= actuals["M1"] <= 100.0 and 0.0 <= actuals["M3"] <= 100.0
    assert actuals["M1"] == pytest.approx(report.outcome("M1", "fusion").primary_value)
    assert actuals["M3"] == pytest.approx(report.outcome("M3").primary_value)


def test_runner_record_false_leaves_catalog_empty(container) -> None:
    from campus_aegis.observability.metrics_registry import MetricCatalog

    dataset = generate_synthetic_dataset(devices=40, seed=5)
    cat = MetricCatalog()
    EvaluationRunner(container, catalog=cat).run(dataset, predictors=("fusion",), metrics=("M1",), record=False)
    assert cat.actuals() == {}


def test_runner_missing_platform_predictor_does_not_record(container) -> None:
    """平台预测器缺失时不登记 M1，并明确说明原因。"""

    from campus_aegis.observability.metrics_registry import MetricCatalog

    dataset = generate_synthetic_dataset(devices=40, seed=5)
    cat = MetricCatalog()
    report = EvaluationRunner(container, catalog=cat).run(
        dataset, predictors=("oracle", "rule"), metrics=("M1",), platform_predictor="fusion"
    )
    assert any("M1 实测值未登记" in note for note in report.notes)
    assert "M1" not in cat.actuals()


# --- 真实数据加载 ------------------------------------------------------------------------
def test_normalize_flow_row_aliases() -> None:
    zeek = normalize_flow_row({"id_orig_h": "10.0.0.5", "id_resp_h": "1.1.1.1", "id_resp_p": "443", "proto": "tcp", "duration": "1.5", "orig_bytes": "900", "service": "ssl"})
    assert zeek["src_ip"] == "10.0.0.5" and zeek["dst_port"] == 443 and zeek["duration_s"] == 1.5 and zeek["app"] == "ssl"
    eve = normalize_flow_row({"src_ip": "10.0.0.6", "dest_ip": "2.2.2.2", "dest_port": 80, "app_proto": "http"})
    assert eve["dst_ip"] == "2.2.2.2" and eve["app"] == "http"
    unsw = normalize_flow_row({"Src_IP_Address": "10.0.0.7", "Dst_IP_Address": "3.3.3.3", "Dst_Port": 5683, "Protocol": "udp"})
    assert unsw["src_ip"] == "10.0.0.7" and unsw["protocol"] == "udp"


def test_build_dataset_from_flows(tmp_path: Path) -> None:
    flows = tmp_path / "conn.jsonl"
    rows = []
    for index in range(3):
        device_ip = f"10.0.0.{index + 10}"
        for i in range(20):
            rows.append(
                {
                    "ts": float(i * 2),
                    "id_orig_h": device_ip,
                    "id_resp_h": "8.8.8.8",
                    "id_resp_p": 443,
                    "proto": "tcp",
                    "duration": 1.0,
                    "orig_bytes": 500,
                    "resp_bytes": 900,
                }
            )
    flows.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")

    labels = tmp_path / "labels.csv"
    with labels.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=["device_uuid", "true_type", "owner_org_id", "space_id", "is_shadow"])
        writer.writeheader()
        writer.writerow({"device_uuid": "10.0.0.10", "true_type": "security_camera", "owner_org_id": "org-保卫处", "space_id": "sp-1", "is_shadow": "false"})
        writer.writerow({"device_uuid": "10.0.0.11", "true_type": "lab_instrument", "owner_org_id": "org-物理学院", "space_id": "sp-2", "is_shadow": "true"})
    dataset = build_dataset_from_flows(flows_path=flows, labels_path=labels, name="flows-demo")
    assert len(dataset.samples) == 2
    assert dataset.shadow_ids() == {"10.0.0.11"}
    observation = dataset.sample("10.0.0.10").observation
    assert len(observation.sessions) == 20 and observation.peer_stats

    grouped = group_flows_by_device([json.loads(line) for line in flows.read_text(encoding="utf-8").splitlines()])
    assert set(grouped) == {"10.0.0.10", "10.0.0.11", "10.0.0.12"}
    assert flows_to_observation("10.0.0.12", [normalize_flow_row(r) for r in grouped["10.0.0.12"]]).sessions


# --- CLI -------------------------------------------------------------------------------
def test_cli_eval_synth_run_gate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import yaml

    # 实测值持久化重定向到 tmp（CLI 内 EvaluationRunner 经容器台账默认 record=True，
    # 避免测试把合成小样本数字写进项目根的 var/metrics/actuals.json）
    actuals_path = tmp_path / "actuals.json"
    monkeypatch.setenv("AEGIS__OBSERVABILITY__METRICS_PERSIST_PATH", str(actuals_path))

    out = tmp_path / "ds"
    result = runner.invoke(app, ["eval", "synth", "--devices", "60", "--out", str(out), "--seed", "5"])
    assert result.exit_code == 0, result.output
    manifest = yaml.safe_load((out / "manifest.yaml").read_text(encoding="utf-8"))
    assert manifest["device_count"] == 60 and manifest["asset_classes"] == 10

    report_dir = tmp_path / "eval"
    run = runner.invoke(
        app,
        ["eval", "run", "--dataset", str(out), "--split", "test", "--predictors", "oracle,fusion", "--metrics", "M1,M3", "--report-dir", str(report_dir)],
    )
    assert run.exit_code == 0, run.output
    report_path = report_dir / "latest.json"
    assert report_path.exists()
    payload = json.loads(report_path.read_text(encoding="utf-8"))
    assert {o["metric_id"] for o in payload["outcomes"]} >= {"M1", "M3"}
    assert (report_dir / "latest.md").read_text(encoding="utf-8").startswith("# CampusAegis 离线评测报告")

    # 平台口径（fusion）M1 与 M3 实测值已跨进程持久化（§7.3）
    actuals = json.loads(actuals_path.read_text(encoding="utf-8"))
    assert {"M1", "M3"} <= set(actuals["actuals"]) and actuals["updated_at"]
    fusion_m1 = next(o for o in payload["outcomes"] if o["metric_id"] == "M1" and o["predictor"] == "fusion")
    assert actuals["actuals"]["M1"] == pytest.approx(fusion_m1["primary_value"])

    gate_fail = runner.invoke(app, ["eval", "gate", str(report_path), "--metrics", "M1", "--predictor", "fusion"])
    assert gate_fail.exit_code == 1
    gate_pass = runner.invoke(app, ["eval", "gate", str(report_path), "--metrics", "M1", "--predictor", "oracle"])
    assert gate_pass.exit_code == 0, gate_pass.output


def test_cli_eval_datasets_lists_synthetic() -> None:
    result = runner.invoke(app, ["eval", "datasets", "--root", "datasets"])
    assert result.exit_code == 0, result.output
    assert "synthetic" in result.output

def test_m2_and_m3_ledger_provenance_matches_evaluation(container) -> None:
    from campus_aegis.observability.metrics_registry import MetricCatalog
    cat = MetricCatalog()
    report = EvaluationRunner(container, catalog=cat).run(
        generate_synthetic_dataset(devices=60, seed=42), predictors=("rule",), metrics=("M2", "M3")
    )
    assert cat.actuals()["M2"] == report.outcome("M2").primary_value
    assert cat.secondary_values()["M2"] == report.outcome("M2").secondary_value
    assert cat.provenance()["M2"]["split"] == "test"
    assert cat.provenance()["M3"]["split"] == "all"
    assert cat.provenance()["M2"]["report_id"] == report.report_id
def test_m2_gate_requires_location_and_m1_requires_selected_predictor(container, small_dataset):
    report = EvaluationRunner(container).run(
        small_dataset, predictors=("oracle",), metrics=("M1", "M2"), split="test", record=False,
    )
    assert evaluate_gate(report, metrics=["M1"], predictor="trained").missing == ["M1"]
    outcome = report.outcome("M2")
    outcome.primary_value = 100
    outcome.secondary_value = 100  # location top-1 (legacy reports are normalized from detail below)
    outcome.detail["location_top1_accuracy"] = 0.89
    assert not evaluate_gate(report, metrics=["M2"]).passed
    outcome.detail["location_top1_accuracy"] = 0.90
    assert evaluate_gate(report, metrics=["M2"]).passed
    del outcome.detail["location_top1_accuracy"]
    assert not evaluate_gate(report, metrics=["M2"]).passed
