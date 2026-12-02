"""跨来源特征契约门控：缺失特征、非有限值、类间方向反转（§7.1/§7.3）。"""

from __future__ import annotations

import json

import numpy as np
import pytest

from campus_aegis.core.errors import NotFoundError, ValidationError
from campus_aegis.training.contract import (
    check_contract,
    direction_consistency,
    domain_shift,
    evaluate,
    load_features,
    load_model_features,
)


def write_dataset(root, names, rows, labels):
    root.mkdir(parents=True, exist_ok=True)
    np.savez(root / "features.npz", X=np.array(rows, dtype=float),
             y=np.array(labels), split=np.array(["train"] * len(labels)),
             feature_names=np.array(names))
    return root


def write_model(root, names):
    root.mkdir(parents=True, exist_ok=True)
    (root / "manifest.json").write_text(json.dumps({"feature_names": names}), encoding="utf-8")
    return root


def make_sets(tmp_path, *, flip: bool):
    names = ["f_disc", "f_noise"]
    # 参考：A 类 f_disc 高、B 类低
    ref_rows = [[10.0 + i, 1.0] for i in range(5)] + [[0.0 + i, 1.0] for i in range(5)]
    ref_labels = ["A"] * 5 + ["B"] * 5
    # 目标：方向相同或反转
    if flip:
        tgt_rows = [[0.0 + i, 1.0] for i in range(5)] + [[10.0 + i, 1.0] for i in range(5)]
    else:
        tgt_rows = [[10.0 + i, 1.0] for i in range(5)] + [[0.0 + i, 1.0] for i in range(5)]
    ref = write_dataset(tmp_path / "ref", names, ref_rows, ref_labels)
    tgt = write_dataset(tmp_path / "tgt", names, tgt_rows, ref_labels)
    model = write_model(tmp_path / "model", names)
    return model, ref, tgt


def test_contract_missing_and_nonfinite(tmp_path):
    target = load_features(write_dataset(tmp_path / "t", ["a"], [[1.0], [float("nan")]], ["x", "x"]))
    report = check_contract(["a", "b"], target)
    assert report["missing"] == ["b"] and report["contract_ok"] is False
    assert report["nonfinite_count"] == 1


def test_direction_flip_is_detected(tmp_path):
    model, ref, tgt = make_sets(tmp_path, flip=True)
    reference = load_features(ref)
    target = load_features(tgt)
    result = direction_consistency(reference, target, ["f_disc", "f_noise"])
    assert "f_disc" in result["flipped"]
    assert "f_noise" not in result["flipped"]

    report = evaluate(model, tgt, ref)
    assert report["ok"] is False
    assert any("方向反转" in reason for reason in report["reasons"])


def test_consistent_direction_passes(tmp_path):
    model, ref, tgt = make_sets(tmp_path, flip=False)
    report = evaluate(model, tgt, ref)
    assert report["ok"] is True and report["reasons"] == []
    assert report["direction"]["flipped"] == []


def test_domain_shift_metrics(tmp_path):
    model, ref, tgt = make_sets(tmp_path, flip=False)
    shift = domain_shift(load_features(ref), load_features(tgt), ["f_disc", "f_noise"])
    by_name = {item["feature"]: item for item in shift["top"]}
    assert by_name["f_noise"]["median_abs_z"] == 0.0


def test_homemole_json_loader(tmp_path):
    payload = {
        "source_sha256": "0" * 64, "window_seconds": 900,
        "windows": [
            {"sample_id": "w1", "device_mac": "aa", "function_mapping": "security_camera",
             "features": {"xstat.a": 1.0, "gcorr.available": 1.0}},
            {"sample_id": "w2", "device_mac": "bb", "function_mapping": "office_mobile_terminal",
             "features": {"xstat.a": 2.0, "gcorr.available": 1.0}},
        ],
    }
    path = tmp_path / "hm.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    features = load_features(path)
    assert features.names == ["xstat.a", "gcorr.available"]
    assert features.labels == ["security_camera", "office_mobile_terminal"]
    assert features.notes["window_seconds"] == 900


def test_loader_and_manifest_errors(tmp_path):
    with pytest.raises(NotFoundError, match="features.npz"):
        load_features(tmp_path)
    with pytest.raises(NotFoundError, match="manifest.json"):
        load_model_features(tmp_path)
    bad = write_model(tmp_path / "bad-model", [])
    with pytest.raises(ValidationError, match="feature_names"):
        load_model_features(bad)
    empty = tmp_path / "empty.json"
    empty.write_text("{}", encoding="utf-8")
    with pytest.raises(ValidationError, match="windows"):
        load_features(empty)
