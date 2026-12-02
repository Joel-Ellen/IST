"""Offline preflight: evidence checksums, labels, finite features and device separation."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import defaultdict
from pathlib import Path

from campus_aegis.core.errors import ValidationError
from campus_aegis.eval.dataset import load_dataset


def validate(root: Path):
    import numpy as np

    report = json.loads((root / "feature_report.json").read_text(encoding="utf-8"))
    for name, key in [
        ("samples.jsonl", "samples_sha256"),
        ("ground_truth.csv", "ground_truth_sha256"),
        ("features.npz", "feature_artifact_sha256"),
    ]:
        with (root / name).open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        if actual != report.get(key):
            raise ValidationError(f"Prepared artifact checksum mismatch: {name}")
    dataset = load_dataset(root)
    groups = defaultdict(set)
    for sample in dataset.samples:
        group = sample.observation.meta.get("physical_group")
        if not group:
            raise ValidationError("Missing physical group")
        groups[sample.split].add(group)
    if any(groups[a] & groups[b] for a, b in (("train", "dev"), ("train", "test"), ("dev", "test"))):
        raise ValidationError("Physical device crosses split boundary")
    with np.load(root / "features.npz", allow_pickle=False) as data:
        if data["X"].shape != tuple(report["shape"]) or not np.isfinite(data["X"]).all():
            raise ValidationError("Invalid feature matrix")
        if (
            data["y"].tolist() != [s.label for s in dataset.samples]
            or data["split"].tolist() != [s.split for s in dataset.samples]
            or data["sample_id"].tolist() != [s.device_uuid for s in dataset.samples]
        ):
            raise ValidationError("Feature/label/sample alignment mismatch")
    return {"ready_for_exploratory_m1": True, "samples": len(dataset.samples), "api_required": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(validate(args.dataset)))


if __name__ == "__main__":
    main()
