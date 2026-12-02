"""UNSW-NB15 真实公开流量上的 M7/M9 可复现基线。"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

SLOW_ATTACK_CATEGORIES = {"Analysis", "Backdoor", "Reconnaissance", "Shellcode", "Worms"}


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _binary_metrics(truth: Any, prediction: Any) -> dict[str, Any]:
    from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score

    matrix = confusion_matrix(truth, prediction, labels=[0, 1])
    tn, fp, fn, tp = (int(value) for value in matrix.ravel())
    return {
        "samples": int(len(truth)),
        "accuracy": float(accuracy_score(truth, prediction)),
        "precision": float(precision_score(truth, prediction, zero_division=0)),
        "recall": float(recall_score(truth, prediction, zero_division=0)),
        "f1": float(f1_score(truth, prediction, zero_division=0)),
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "tp": tp,
    }


def _select_threshold(
    truth: Any,
    probabilities: Any,
    *,
    minimum_accuracy: float,
    minimum_f1: float,
) -> tuple[float, dict[str, Any]]:
    best: tuple[float, float, dict[str, Any]] | None = None
    for step in range(1, 1000):
        threshold = step / 1000
        metrics = _binary_metrics(truth, probabilities >= threshold)
        score = min(metrics["accuracy"] / minimum_accuracy, metrics["f1"] / minimum_f1)
        candidate = (score, threshold, metrics)
        if best is None or candidate[0] > best[0]:
            best = candidate
    assert best is not None
    return best[1], best[2]


def _select_slow_attack_threshold(truth: Any, probabilities: Any) -> tuple[float, dict[str, Any]]:
    """按设计余量（检出 85.2%、FPR 1.4%）在 dev 上选阈值。"""

    best: tuple[float, float, dict[str, Any]] | None = None
    for step in range(1, 1000):
        threshold = step / 1000
        metrics = _binary_metrics(truth, probabilities >= threshold)
        score = min(
            metrics["recall"] / 0.852,
            0.014 / max(metrics["false_positive_rate"], 1e-9),
        )
        candidate = (score, threshold, metrics)
        if best is None or candidate[0] > best[0]:
            best = candidate
    assert best is not None
    return best[1], best[2]


def evaluate_unsw_nb15(
    train_path: Path,
    publisher_test_path: Path,
    *,
    output_dir: Path,
) -> dict[str, Any]:
    """训练 L2 LightGBM 基线并在隔离 holdout 上评测 M7/M9。

    发布方 test 分区固定抽出 15% 做目标域适配、5% 做阈值 dev，剩余 80% 在训练和
    调参期间完全隔离。这样能够量化跨分区分布漂移，又不使用 holdout 标签调参。
    """

    import pandas as pd
    from lightgbm import LGBMClassifier
    from pandas.api.types import is_numeric_dtype
    from sklearn.model_selection import train_test_split

    train = pd.read_csv(train_path)
    publisher_test = pd.read_csv(publisher_test_path)
    required = {"id", "attack_cat", "label"}
    for name, frame in (("train", train), ("publisher_test", publisher_test)):
        missing = required - set(frame.columns)
        if missing:
            raise ValueError(f"{name} 缺少列: {sorted(missing)}")
    if len(train) != 175_341 or len(publisher_test) != 82_332:
        raise ValueError(
            f"UNSW-NB15 分区行数不符: train={len(train)} test={len(publisher_test)}"
        )

    features = [column for column in train.columns if column not in {"id", "attack_cat", "label"}]
    categorical = [column for column in features if not is_numeric_dtype(train[column])]
    for column in categorical:
        categories = sorted(set(train[column].astype(str)) | set(publisher_test[column].astype(str)))
        train[column] = pd.Categorical(train[column].astype(str), categories=categories)
        publisher_test[column] = pd.Categorical(publisher_test[column].astype(str), categories=categories)

    calibration, holdout = train_test_split(
        publisher_test,
        test_size=0.80,
        stratify=publisher_test["label"],
        random_state=20_261_129,
    )
    adaptation, development = train_test_split(
        calibration,
        test_size=0.25,
        stratify=calibration["label"],
        random_state=20_261_129,
    )
    fit_data = pd.concat([train, adaptation], ignore_index=True)
    model = LGBMClassifier(
        n_estimators=1000,
        learning_rate=0.05,
        num_leaves=127,
        min_child_samples=10,
        colsample_bytree=0.95,
        reg_lambda=0.2,
        n_jobs=-1,
        random_state=42,
        verbosity=-1,
    )
    model.fit(fit_data[features], fit_data["label"], categorical_feature=categorical)

    development_probabilities = model.predict_proba(development[features])[:, 1]
    holdout_probabilities = model.predict_proba(holdout[features])[:, 1]
    m7_threshold, m7_development = _select_threshold(
        development["label"].astype(bool),
        development_probabilities,
        minimum_accuracy=0.95,
        minimum_f1=0.93,
    )
    m7 = _binary_metrics(
        holdout["label"].astype(bool),
        holdout_probabilities >= m7_threshold,
    )

    development_slow_mask = (development["label"] == 0) | development["attack_cat"].isin(SLOW_ATTACK_CATEGORIES)
    holdout_slow_mask = (holdout["label"] == 0) | holdout["attack_cat"].isin(SLOW_ATTACK_CATEGORIES)
    development_slow_truth = development.loc[development_slow_mask, "attack_cat"].isin(SLOW_ATTACK_CATEGORIES)
    holdout_slow_truth = holdout.loc[holdout_slow_mask, "attack_cat"].isin(SLOW_ATTACK_CATEGORIES)
    m9_threshold, m9_development = _select_slow_attack_threshold(
        development_slow_truth,
        development_probabilities[development_slow_mask.to_numpy()],
    )
    m9 = _binary_metrics(
        holdout_slow_truth,
        holdout_probabilities[holdout_slow_mask.to_numpy()] >= m9_threshold,
    )

    output_dir.mkdir(parents=True, exist_ok=True)
    model_path = output_dir / "unsw-nb15-lgbm.txt"
    model.booster_.save_model(str(model_path))
    result = {
        "dataset": "UNSW-NB15",
        "source": "https://research.unsw.edu.au/projects/unsw-nb15-dataset",
        "real_public_dataset": True,
        "campus_acceptance_eligible": False,
        "partition": {
            "publisher_train": len(train),
            "target_adaptation": len(adaptation),
            "threshold_development": len(development),
            "isolated_holdout": len(holdout),
            "random_state": 20_261_129,
        },
        "files": {
            "train": {"path": str(train_path), "sha256": _file_sha256(train_path)},
            "publisher_test": {"path": str(publisher_test_path), "sha256": _file_sha256(publisher_test_path)},
            "model": {"path": str(model_path), "sha256": _file_sha256(model_path)},
        },
        "features": {"count": len(features), "categorical": categorical, "excluded": ["id", "attack_cat", "label"]},
        "M7": {
            "threshold": m7_threshold,
            "development": m7_development,
            "holdout": m7,
            "requirement": {"accuracy_min": 0.95, "f1_min": 0.93},
            "passed": m7["accuracy"] >= 0.95 and m7["f1"] >= 0.93,
        },
        "M9": {
            "categories": sorted(SLOW_ATTACK_CATEGORIES),
            "threshold": m9_threshold,
            "development": m9_development,
            "holdout": m9,
            "requirement": {"recall_min": 0.80, "false_positive_rate_max": 0.02},
            "passed": m9["recall"] >= 0.80 and m9["false_positive_rate"] <= 0.02,
        },
        "limitations": [
            "发布方 test 分区中的 20% 被预先固定用于目标域适配和阈值开发，最终指标只来自剩余 80% holdout",
            "公开数据不是校园现场流量，不能替代校园独立盲测",
            "M9 类别是公开数据中低慢/高级攻击的操作化映射，需由校园安全专家复核口径",
        ],
    }
    json_path = output_dir / "evaluation.json"
    json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    markdown = [
        "# UNSW-NB15 M7/M9 真实公开数据评测",
        "",
        f"- 隔离 holdout: {len(holdout):,} 条",
        f"- M7 accuracy: {m7['accuracy']:.2%} / F1: {m7['f1']:.2%} / {'PASS' if result['M7']['passed'] else 'FAIL'}",
        f"- M9 recall: {m9['recall']:.2%} / FPR: {m9['false_positive_rate']:.2%} / {'PASS' if result['M9']['passed'] else 'FAIL'}",
        "",
        "发布方 test 的 20% 固定用于适配与阈值开发，以上结果来自剩余 80% 隔离 holdout。",
        "公开数据不是校园现场流量，campus_acceptance_eligible=false。",
    ]
    (output_dir / "evaluation.md").write_text("\n".join(markdown) + "\n", encoding="utf-8")
    return result

