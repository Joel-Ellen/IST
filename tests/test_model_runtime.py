"""Persisted L1 models: process isolation, frozen evaluation and runtime gating."""
import json
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from campus_aegis.cli import app
from campus_aegis.core.errors import ValidationError
from campus_aegis.eval.predictors import TrainedFusionPredictor
from campus_aegis.eval.synthetic import generate_synthetic_dataset
from campus_aegis.fingerprint.fusion import FusionLayer, LayeredFusion
from campus_aegis.fingerprint.model_artifact import load_model, save_model


@pytest.fixture(scope="module")
def artifact(tmp_path_factory):
    dataset = generate_synthetic_dataset(devices=120, seed=42)
    predictor = TrainedFusionPredictor()
    predictor.warmup(dataset)
    path = tmp_path_factory.mktemp("model") / "version-1"
    save_model(predictor, path, dataset="synthetic", train_digest="test-train", rule_digest="test-rules")
    return path, dataset, predictor


def test_new_process_predicts_identically(artifact, tmp_path: Path) -> None:
    path, dataset, predictor = artifact
    samples = dataset.split("test")[:10]
    source = tmp_path / "observations.json"
    source.write_text(json.dumps([s.observation.model_dump(mode="json") for s in samples]), encoding="utf-8")
    code = """import json,sys
from pathlib import Path
from campus_aegis.fingerprint.model_artifact import load_model
from campus_aegis.fingerprint.modalities import Observation
p=load_model(Path(sys.argv[1]))
rows=json.loads(Path(sys.argv[2]).read_text(encoding='utf-8'))
print(json.dumps([{'label':r.label,'confidence':r.confidence,'scores':r.extra['top_scores']} for r in [p.predict_observation(Observation.model_validate(o)) for o in rows]]))
"""
    result = subprocess.run([sys.executable, "-c", code, str(path), str(source)], capture_output=True, text=True, check=True)
    expected = []
    for sample in samples:
        prediction = predictor.predict(sample)
        expected.append({"label": prediction.label, "confidence": prediction.confidence, "scores": prediction.extra["top_scores"]})
    assert json.loads(result.stdout) == expected


def test_loaded_model_never_retrains(artifact, monkeypatch) -> None:
    path, dataset, _ = artifact
    loaded = load_model(path)
    monkeypatch.setattr(loaded, "_build_model", lambda: pytest.fail("loaded model attempted training"))
    test_only = dataset.model_copy(update={"samples": dataset.split("test")})
    loaded.warmup(test_only)
    assert loaded.n_train_samples == len(dataset.split("train"))
    assert loaded.predict(test_only.samples[0]).extra["model_type"]


def test_runtime_uses_same_l1_scores_and_preserves_l0(artifact, container) -> None:
    path, dataset, _ = artifact
    container.settings.fingerprint.model_path = str(path)
    container.settings.fingerprint.zeroshot_enabled = False
    engine = LayeredFusion(container)
    l0 = l1 = 0
    for sample in dataset.split("test"):
        result = engine.identify(sample.observation)
        if result.layer == FusionLayer.L0_RULE:
            l0 += 1
            assert result.evidence_ids[0].startswith("model:") is False
            continue
        prediction = engine.trained.predict(sample)
        assert result.label_scores == prediction.extra["top_scores"]
        assert result.confidence == prediction.confidence
        if prediction.label:
            assert result.asset_type.value == prediction.label
            assert result.layer == FusionLayer.L1_GATED_FUSION
            l1 += 1
        else:
            assert result.asset_type is None and result.needs_human_review
    assert l0 and l1


def test_runtime_low_confidence_requires_review(artifact, container) -> None:
    path, dataset, _ = artifact
    container.settings.fingerprint.model_path = str(path)
    container.settings.fingerprint.zeroshot_enabled = False
    engine = LayeredFusion(container, tau=1.01)
    checked = 0
    for sample in dataset.split("test"):
        result = engine.identify(sample.observation)
        if result.layer == FusionLayer.L0_RULE:
            continue
        assert result.layer == FusionLayer.L3_HUMAN
        assert result.label_scores  # Preserve model candidates for human review.
        assert result.asset_type is None and result.needs_human_review
        checked += 1
    assert checked


def test_model_checksum_and_overwrite_guard(artifact, tmp_path: Path) -> None:
    path, _, predictor = artifact
    with pytest.raises(ValidationError, match="already exists"):
        save_model(predictor, path, dataset="other", train_digest="x", rule_digest="x")
    broken = tmp_path / "broken"
    broken.mkdir()
    (broken / "manifest.json").write_bytes((path / "manifest.json").read_bytes())
    (broken / "model.pkl").write_bytes((path / "model.pkl").read_bytes() + b"corrupt")
    with pytest.raises(ValidationError, match="checksum"):
        load_model(broken)


def test_ingest_returns_asset_identifications(artifact) -> None:
    path, _, _ = artifact
    result = CliRunner().invoke(app, ["ingest", "file", "--path", "tests/fixtures/zeek/conn.log.jsonl", "--model-path", str(path)])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert len(payload["identifications"]) == payload["devices_anchored"] == 9
    assert all(row["layer"] in {layer.value for layer in FusionLayer} for row in payload["identifications"])
