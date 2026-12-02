"""Freeze a training-only feature contract and export actual observed features."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from campus_aegis.core.errors import ValidationError
from campus_aegis.eval.dataset import load_dataset
from campus_aegis.eval.predictors import TrainedFusionPredictor


def export_features(root: Path):
    import numpy as np

    target = root / "features.npz"
    if target.exists():
        raise ValidationError("Feature artifact exists; use a new dataset version")
    dataset = load_dataset(root)
    extractor = TrainedFusionPredictor()
    train = dataset.split("train")
    if not train:
        raise ValidationError("No training partition")
    names = sorted({key for sample in train for key in extractor._flat_features(sample.observation)})
    rows = []
    for sample in dataset.samples:
        flat = extractor._flat_features(sample.observation)
        rows.append([flat.get(name, 0.0) for name in names])
    matrix = np.asarray(rows, dtype=np.float64)
    if not np.isfinite(matrix).all():
        raise ValidationError("Nonfinite model feature value")
    np.savez_compressed(
        target,
        X=matrix,
        y=np.asarray([s.label for s in dataset.samples]),
        split=np.asarray([s.split for s in dataset.samples]),
        sample_id=np.asarray([s.device_uuid for s in dataset.samples]),
        feature_names=np.asarray(names),
    )
    with (root / "samples.jsonl").open("rb") as stream:
        source_digest = hashlib.file_digest(stream, "sha256").hexdigest()
    with target.open("rb") as stream:
        artifact_digest = hashlib.file_digest(stream, "sha256").hexdigest()
    with (root / "ground_truth.csv").open("rb") as stream:
        truth_digest = hashlib.file_digest(stream, "sha256").hexdigest()
    report = {
        "shape": list(matrix.shape),
        "finite": True,
        "feature_names": names,
        "schema_fitted_on": "train_only",
        "missing_numeric_feature_policy": "zero_fill; unavailable modalities recorded separately",
        "samples_sha256": source_digest,
        "ground_truth_sha256": truth_digest,
        "feature_artifact_sha256": artifact_digest,
        "contains_identifiers_in_X": False,
        "api_required": False,
    }
    (root / "feature_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    args = parser.parse_args()
    report = export_features(args.dataset)
    print(json.dumps({k: report[k] for k in ("shape", "finite", "schema_fitted_on", "api_required")}))


if __name__ == "__main__":
    main()
