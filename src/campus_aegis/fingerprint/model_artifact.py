"""Versioned local L1 artifacts. Load only artifacts produced by trusted training jobs."""
from __future__ import annotations

import hashlib
import importlib.metadata
import json
import pickle
import platform
from contextlib import suppress
from pathlib import Path

from campus_aegis.core.errors import ValidationError

SCHEMA_VERSION = 1


def save_model(predictor, directory: Path, *, dataset: str, train_digest: str, rule_digest: str) -> dict:
    if predictor.model is None:
        raise ValidationError("Train the L1 model before saving")
    if directory.exists():
        raise ValidationError(f"Model version already exists: {directory}")
    payload = pickle.dumps(predictor.model, protocol=pickle.HIGHEST_PROTOCOL)
    packages = {}
    for name in ("scikit-learn", "lightgbm", "numpy"):
        with suppress(importlib.metadata.PackageNotFoundError):
            packages[name] = importlib.metadata.version(name)
    metadata = {"schema_version": SCHEMA_VERSION, "model_version": directory.name,
                "model_type": predictor.model_type, "trained_at": predictor.trained_at,
                "feature_names": predictor.feature_names, "labels": predictor.label_to_index,
                "tau": predictor.tau, "n_train_samples": predictor.n_train_samples,
                "dataset": dataset, "train_sha256": train_digest, "rules_sha256": rule_digest,
                "python": platform.python_version(), "packages": packages,
                "training_config": predictor.model.get_params(),
                "extractor_sha256": hashlib.sha256((Path(__file__).parent / "modalities.py").read_bytes()).hexdigest(),
                "model_sha256": hashlib.sha256(payload).hexdigest()}
    directory.mkdir(parents=True)
    (directory / "model.pkl").write_bytes(payload)
    # Manifest written last: an incomplete artifact cannot be loaded.
    (directory / "manifest.json").write_text(json.dumps(metadata, ensure_ascii=False, indent=2), encoding="utf-8")
    return metadata


def load_model(directory: Path, container=None, *, tau: float | None = None):
    from campus_aegis.eval.predictors import TrainedFusionPredictor
    try:
        metadata = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
        payload = (directory / "model.pkl").read_bytes()
        if metadata["schema_version"] != SCHEMA_VERSION:
            raise ValueError("unsupported model schema")
        if hashlib.sha256(payload).hexdigest() != metadata["model_sha256"]:
            raise ValueError("model checksum mismatch")
        expected_extractor = metadata.get("extractor_sha256")
        if expected_extractor and expected_extractor != hashlib.sha256((Path(__file__).parent / "modalities.py").read_bytes()).hexdigest():
            raise ValueError("feature extractor changed; retrain the artifact")
        features = metadata["feature_names"]
        labels = metadata["labels"]
        if not features or features != sorted(set(features)) or sorted(labels.values()) != list(range(len(labels))):
            raise ValueError("invalid feature or label mapping")
        predictor = TrainedFusionPredictor(container)
        predictor.model = pickle.loads(payload)
        if predictor.model.n_features_in_ != len(features) or list(predictor.model.classes_) != list(range(len(labels))):
            raise ValueError("model dimensions differ from manifest")
        predictor.feature_names = features
        predictor.label_to_index = labels
        predictor.index_to_label = {v: k for k, v in labels.items()}
        predictor.model_type = metadata["model_type"]
        predictor.n_train_samples = metadata["n_train_samples"]
        predictor.trained_at = metadata["trained_at"]
        predictor.tau = float(tau if tau is not None else metadata["tau"])
        predictor.artifact_metadata = metadata
        return predictor
    except (OSError, ValueError, KeyError, TypeError, AttributeError, pickle.UnpicklingError) as exc:
        raise ValidationError(f"Invalid L1 artifact {directory}: {exc}") from exc
