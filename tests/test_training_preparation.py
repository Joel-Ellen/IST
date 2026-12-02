"""Preparation contract tests use tiny fixtures, never replacement training corpora."""

import csv
import hashlib
import io
import json
import zipfile

import pytest

from campus_aegis.core.errors import ValidationError
from campus_aegis.eval.dataset import load_dataset
from campus_aegis.training.features import export_features
from campus_aegis.training.prepare import device_splits, prepare


@pytest.fixture
def source(tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    labels = []
    packets = []
    for category, label in enumerate(["security_camera", "office_mobile_terminal"]):
        for index in range(3):
            mac = f"02:00:00:00:{category:02x}:{index:02x}"
            labels.append({"mac": mac, "true_type": label, "physical_group": f"group-{category}-{index}"})
            for packet in range(8):
                packets.append(
                    {
                        "TIME": str(1474552800 + packet),
                        "Size": "100",
                        "eth.src": mac,
                        "eth.dst": "ff:ff:ff:ff:ff:ff",
                        "IP.src": "10.0.0.1",
                        "IP.dst": "8.8.8.8",
                        "IP.proto": "17",
                        "port.src": "12345",
                        "port.dst": "53",
                    }
                )
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(packets[0]))
    writer.writeheader()
    writer.writerows(packets)
    archive = raw / "capture.csv.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("capture.csv", buffer.getvalue())
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (raw / "download_manifest.json").write_text(
        json.dumps({"files": [{"name": archive.name, "sha256": digest}]}), encoding="utf-8"
    )
    with (tmp_path / "labels.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(labels[0]))
        writer.writeheader()
        writer.writerows(labels)
    config = {
        "raw_root": "raw",
        "labels": "labels.csv",
        "output": "prepared",
        "dataset_name": "fixture-only",
        "window_seconds": 900,
        "max_packets_per_window": 4,
        "max_flows_per_window": 4,
        "minimum_packets_per_window": 8,
        "split_seed": "test",
        "license": "test-fixture",
    }
    path = tmp_path / "config.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    return tmp_path, path, labels, archive


def test_real_preparation_contract_and_train_only_feature_schema(source):
    root, config, labels, _ = source
    report = prepare(config, root)
    assert report["samples"] == 6
    assert report["split_samples"] == {"train": 2, "dev": 2, "test": 2}
    groups = json.loads((root / "prepared/physical_groups.json").read_text())
    assert not set(groups["train"]) & set(groups["test"])
    assert not set(groups["dev"]) & set(groups["test"])
    dataset = load_dataset(root / "prepared")
    assert all(len(s.observation.packets) == 4 for s in dataset.samples)
    assert all(s.observation.meta["packet_sample_truncated"] for s in dataset.samples)
    features = export_features(root / "prepared")
    assert features["finite"] and features["shape"][0] == 6
    assert features["schema_fitted_on"] == "train_only"
    with pytest.raises(ValidationError, match="exists"):
        prepare(config, root)
    with pytest.raises(ValidationError, match="exists"):
        export_features(root / "prepared")


def test_source_checksum_mismatch_stops_preparation(source):
    root, config, _, archive = source
    with archive.open("ab") as f:
        f.write(b"corruption")
    with pytest.raises(ValidationError, match="checksum"):
        prepare(config, root)
    assert not (root / "prepared").exists()


def test_group_labels_cannot_conflict(source):
    _, _, labels, _ = source
    duplicate = {**labels[0], "true_type": "generic_iot_sensor"}
    with pytest.raises(ValidationError, match="conflicting classes"):
        device_splits(labels + [duplicate], "seed")


def test_balanced_training_option_is_applied(source):
    from campus_aegis.eval.predictors import TrainedFusionPredictor

    root, config, _, _ = source
    prepare(config, root)
    dataset = load_dataset(root / "prepared")
    predictor = TrainedFusionPredictor()
    predictor.class_weight = "balanced"
    predictor.warmup(dataset)
    assert predictor.model.get_params()["class_weight"] == "balanced"


def test_preflight_catches_ground_truth_changes(source):
    from campus_aegis.training.validate import validate

    root, config, _, _ = source
    prepare(config, root)
    export_features(root / "prepared")
    assert validate(root / "prepared")["ready_for_exploratory_m1"]
    with (root / "prepared/ground_truth.csv").open("a", encoding="utf-8") as stream:
        stream.write("\n")
    with pytest.raises(ValidationError, match="ground_truth"):
        validate(root / "prepared")
