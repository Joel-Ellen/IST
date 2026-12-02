from __future__ import annotations

import numpy as np

from campus_aegis.eval.unsw_nb15 import _binary_metrics, _select_slow_attack_threshold, _select_threshold


def test_binary_threshold_selection_uses_development_labels_only() -> None:
    truth = np.array([0, 0, 0, 1, 1, 1], dtype=bool)
    probabilities = np.array([0.01, 0.10, 0.20, 0.80, 0.90, 0.99])
    threshold, development = _select_threshold(
        truth,
        probabilities,
        minimum_accuracy=0.95,
        minimum_f1=0.93,
    )
    assert 0.20 < threshold <= 0.80
    assert development["accuracy"] == 1.0
    assert _binary_metrics(truth, probabilities >= threshold)["f1"] == 1.0


def test_slow_attack_threshold_respects_false_positive_budget() -> None:
    truth = np.array([0] * 100 + [1] * 20, dtype=bool)
    probabilities = np.array([0.01] * 99 + [0.92] + [0.95] * 18 + [0.10] * 2)
    threshold, metrics = _select_slow_attack_threshold(truth, probabilities)
    assert 0.01 < threshold <= 0.95
    assert metrics["false_positive_rate"] <= 0.014
    assert metrics["recall"] >= 0.852
