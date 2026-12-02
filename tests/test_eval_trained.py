"""TrainedFusionPredictor（L1 LightGBM/RF 训练基线）测试（§5.1.2 / §7.2 M1）。

全部使用内存合成数据集（不读写 datasets/synthetic，避免与并行任务冲突）。
"""

from __future__ import annotations

import pytest

from campus_aegis.core.errors import ValidationError
from campus_aegis.eval.dataset import Dataset, DatasetManifest
from campus_aegis.eval.predictors import TrainedFusionPredictor
from campus_aegis.eval.report import EvaluationReport
from campus_aegis.eval.runner import EvaluationRunner
from campus_aegis.eval.synthetic import generate_synthetic_dataset
from campus_aegis.fingerprint.fusion import FusionLayer


@pytest.fixture(scope="module")
def dataset() -> Dataset:
    return generate_synthetic_dataset(devices=150, seed=7)


@pytest.fixture(scope="module")
def report(dataset: Dataset) -> EvaluationReport:
    """trained 与 majority 同场对照（M1，test split）；模块级共享，只训练一次。"""

    return EvaluationRunner().run(dataset, predictors=("trained", "majority"), metrics=("M1",), split="test")


def _resplit(dataset: Dataset, split: str) -> Dataset:
    """把全部样本复制到同一 split（内存操作，不落盘）。"""

    samples = [s.model_copy(deep=True, update={"split": split}) for s in dataset.samples]
    return Dataset(manifest=dataset.manifest.model_copy(deep=True), samples=samples)


# --- (a) M1 基线：trained 显著优于 majority -------------------------------------------
def test_trained_m1_beats_majority_by_15pp(report: EvaluationReport) -> None:
    trained = report.outcome("M1", "trained")
    majority = report.outcome("M1", "majority")
    assert trained is not None and majority is not None
    assert trained.status == "evaluated" and trained.samples > 0
    assert trained.primary_value is not None and majority.primary_value is not None
    assert trained.primary_value >= majority.primary_value + 15.0, (
        f"L1 训练基线应显著优于多数类下界: trained={trained.primary_value} majority={majority.primary_value}"
    )
    # describe() 元信息随 M1 报告可见（模型/特征/训练样本/类别/τ）
    detail = trained.detail["predictor"]
    assert detail["model_type"] in {"lightgbm", "random_forest"}
    assert detail["n_features"] >= 38  # 至少 xstat 全维
    assert detail["n_train_samples"] > 0
    assert len(detail["classes"]) >= 2
    assert detail["tau"] > 0


# --- (b) 决策层级分布：τ 门控后有样本走 L1 --------------------------------------------
def test_layer_distribution_contains_l1_gated_fusion(report: EvaluationReport) -> None:
    distribution = report.layer_distribution["trained"]
    assert distribution.get(FusionLayer.L1_GATED_FUSION.value, 0) > 0
    # 层级取值只能是 L1（过 τ）或 L3（未过 τ，仍返回 Top-1）
    allowed = {FusionLayer.L1_GATED_FUSION.value, FusionLayer.L3_HUMAN.value}
    assert set(distribution) <= allowed


# --- (c) 泄漏对抗：test 真值被改成训练中不存在的类别，评测应正常且准确率≈0 --------------
def test_no_truth_leakage_poisoned_labels(dataset: Dataset) -> None:
    poisoned = dataset.model_copy(deep=True)
    for sample in poisoned.split("test"):
        sample.truth.true_type = "zzz_unknown"  # 训练标签集中不存在的类别
    report = EvaluationRunner().run(poisoned, predictors=("trained",), metrics=("M1",), split="test")
    outcome = report.outcome("M1", "trained")
    assert outcome is not None and outcome.status == "evaluated"
    assert outcome.samples > 0
    # 预测标签只可能来自训练标签集合 → 与被篡改的真值全不匹配（若 predict 偷看 truth 则不会为 0）
    assert outcome.primary_value is not None and outcome.primary_value <= 5.0
    # 即使真值未知，Top-1 仍全部给出（不因低置信丢弃标签）
    assert outcome.detail["unresolved_rate"] == 0.0


# --- (d) 只含 test 样本的数据集调 warmup → 明确报错并给出指引 --------------------------
def test_warmup_without_train_split_raises(dataset: Dataset) -> None:
    test_only = _resplit(dataset, "test")
    predictor = TrainedFusionPredictor()
    with pytest.raises(ValidationError, match="train"):
        predictor.warmup(test_only)


def test_warmup_with_single_class_raises(dataset: Dataset) -> None:
    label = dataset.samples[0].label
    single_class = [s.model_copy(deep=True, update={"split": "train"}) for s in dataset.samples if s.label == label][:4]
    one_class_dataset = Dataset(manifest=DatasetManifest(name="single-class"), samples=single_class)
    with pytest.raises(ValidationError, match="类别"):
        TrainedFusionPredictor().warmup(one_class_dataset)


# --- 契约与行为 -------------------------------------------------------------------------
def test_predict_before_warmup_raises(dataset: Dataset) -> None:
    predictor = TrainedFusionPredictor()
    with pytest.raises(ValidationError, match="warmup"):
        predictor.predict(dataset.samples[0])


def test_predict_contract_and_tau_gating(dataset: Dataset) -> None:
    predictor = TrainedFusionPredictor()
    predictor.warmup(dataset)
    assert predictor.tau == TrainedFusionPredictor.DEFAULT_TAU  # 无容器 → 默认 τ
    train_labels = set(predictor.label_to_index)
    samples = dataset.split("test")[:8]
    for sample in samples:
        prediction = predictor.predict(sample)
        assert prediction.device_uuid == sample.device_uuid
        assert prediction.label in train_labels
        assert 0.0 <= prediction.confidence <= 1.0
        expected_layer = FusionLayer.L1_GATED_FUSION.value if prediction.confidence >= predictor.tau else FusionLayer.L3_HUMAN.value
        assert prediction.layer == expected_layer
        assert prediction.extra["passed_tau"] is (prediction.confidence >= predictor.tau)
        assert len(prediction.extra["top_scores"]) >= 1


def test_feature_order_is_frozen_and_isomorphic(dataset: Dataset) -> None:
    """训练时冻结的特征名顺序，预测时必须严格同构（维度一致、缺失填 0）。"""

    predictor = TrainedFusionPredictor()
    predictor.warmup(dataset)
    frozen = list(predictor.feature_names)
    assert frozen == sorted(frozen)  # 稳定排序
    assert sum(1 for name in frozen if name.startswith("xstat.")) >= 38  # xstat 全维在列
    sample = dataset.split("test")[0]
    flat = predictor._flat_features(sample.observation)
    vector = [flat.get(name, 0.0) for name in frozen]
    assert len(vector) == len(frozen)
    assert all(isinstance(v, float) for v in vector)


def test_all_predictions_below_tau_are_unresolved(dataset: Dataset) -> None:
    predictor = TrainedFusionPredictor()
    predictor.warmup(dataset)
    predictor.tau = 1.01
    for sample in dataset.split("test"):
        prediction = predictor.predict(sample)
        assert prediction.label is None
        assert prediction.layer == FusionLayer.L3_HUMAN.value
        assert prediction.extra["top_scores"]
