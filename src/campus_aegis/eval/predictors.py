"""可插拔预测器（设计方案 §5.1.2 分层融合的评测适配层）。

阶梯式基线（避免一上来就深度模型，见 docs/roadmap.md）：
  oracle  → harness 正确性上界（必须 100%）
  majority→ 朴素下界（多数类）
  rule    → L0 规则库直判（当前指纹库覆盖度的真实体现）
  fusion  → L0→L1→L2→L3 完整分层融合（框架当前实现）
  trained → L1 门控融合训练基线（LightGBM/RF；深度模型路线见类内 TODO §5.1.2）
"""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from collections import Counter
from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING, Any

from pydantic import Field

from campus_aegis.core.errors import ValidationError
from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.eval.dataset import Dataset, SampleRecord
from campus_aegis.fingerprint.fusion import FusionLayer
from campus_aegis.fingerprint.modalities import XSTAT_FEATURE_NAMES, Observation
from campus_aegis.models.base import AegisModel

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class Prediction(AegisModel):
    """单样本预测结果。"""

    device_uuid: str
    label: str | None = None  # None = 未识别（转人工）
    confidence: float = 0.0
    layer: str = "none"
    owner_candidates: list[str] = Field(default_factory=list)
    space_candidates: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0
    extra: dict[str, Any] = Field(default_factory=dict)


class AssetPredictor(ABC):
    """资产类型预测器接口。"""

    name: str = "abstract"
    design_ref: str = "§5.1.2"

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container

    def warmup(self, dataset: Dataset) -> None:
        """训练/拟合钩子（默认无操作；`TrainedFusionPredictor` 在此训练 L1 模型）。"""

        return None

    @abstractmethod
    def predict(self, sample: SampleRecord) -> Prediction: ...

    def predict_batch(self, samples: Iterable[SampleRecord]) -> list[Prediction]:
        return [self.predict(s) for s in samples]

    def describe(self) -> dict[str, Any]:
        return {"name": self.name, "design_ref": self.design_ref, "class": type(self).__name__}


class OraclePredictor(AssetPredictor):
    """上界校验：直接返回 ground truth（用于验证 harness 本身无 bug）。"""

    name = "oracle"
    design_ref = "§7.1 ground-truth"

    def predict(self, sample: SampleRecord) -> Prediction:
        return Prediction(
            device_uuid=sample.device_uuid,
            label=sample.truth.true_type,
            confidence=1.0,
            layer="oracle",
            owner_candidates=[sample.truth.owner_org_id] if sample.truth.owner_org_id else [],
            space_candidates=[sample.truth.space_id] if sample.truth.space_id else [],
        )


class MajorityPredictor(AssetPredictor):
    """下界基线：预测训练集中出现最多的类别。"""

    name = "majority"
    design_ref = "§7.2 基线对照"

    def __init__(self, container: ServiceContainer | None = None) -> None:
        super().__init__(container)
        self.majority: str | None = None

    def warmup(self, dataset: Dataset) -> None:
        pool = dataset.split("train")
        if not pool:
            # 无 train 划分时退化为在被评测集合本身上拟合（transductive，下界基线被抬高）；
            # 与 TrainedFusionPredictor 的显式报错不同，这里保留可用性但必须告警说明口径。
            logger.warning(
                "MajorityPredictor: 数据集无 split=='train' 样本，退化为在全量样本（含被评测集）上拟合多数类；"
                "该数字为 transductive 下界，仅供对照，不可与训练集口径直接比较"
            )
            pool = dataset.samples
        counts = Counter(s.label for s in pool)
        self.majority = counts.most_common(1)[0][0] if counts else None
        logger.info("MajorityPredictor 拟合完成: %s", self.majority)

    def predict(self, sample: SampleRecord) -> Prediction:
        return Prediction(device_uuid=sample.device_uuid, label=self.majority, confidence=0.3, layer="majority")


class RuleLibraryPredictor(AssetPredictor):
    """L0 规则直判基线（§5.1.2；反映当前指纹库覆盖度）。"""

    name = "rule"
    design_ref = "§5.1.2 L0 / §5.1.4"

    def __init__(self, container: ServiceContainer | None = None, *, min_confidence: float = 0.9) -> None:
        super().__init__(container)
        self.min_confidence = min_confidence
        self.extractors = container.get("modality_extractors") if container is not None else None
        self.library = container.get("fingerprint_library") if container is not None else None
        if self.extractors is None or self.library is None:
            from campus_aegis.fingerprint.library import FingerprintLibrary
            from campus_aegis.fingerprint.modalities import build_extractors

            self.extractors = self.extractors or build_extractors()
            self.library = self.library or FingerprintLibrary()

    def predict(self, sample: SampleRecord) -> Prediction:
        started = time.perf_counter()
        features = {name: extractor.extract(sample.observation) for name, extractor in self.extractors}
        hits = self.library.match(features)
        best = next((h for h in hits if h.confidence >= self.min_confidence), None)
        return Prediction(
            device_uuid=sample.device_uuid,
            label=best.asset_type if best else None,
            confidence=best.confidence if best else 0.0,
            layer="L0_rule" if best else "none",
            evidence_ids=[best.rule_id] if best else [],
            latency_ms=round((time.perf_counter() - started) * 1000, 3),
            extra={"rule_hits": len(hits)},
        )


class LayeredFusionPredictor(AssetPredictor):
    """完整分层融合（L0 规则 → L1 门控 → L2 零样本 → L3 人在环，§5.1.2）。"""

    name = "fusion"
    design_ref = "§5.1.2"

    def __init__(self, container: ServiceContainer | None = None) -> None:
        super().__init__(container)
        if container is None:
            raise ValueError("LayeredFusionPredictor 需要 ServiceContainer")
        self.fusion = container.get("fusion_engine")

    def describe(self) -> dict[str, Any]:
        return {**super().describe(), "artifact": self.fusion.trained.artifact_metadata if self.fusion.trained else None}

    def predict(self, sample: SampleRecord) -> Prediction:
        started = time.perf_counter()
        result = self.fusion.identify(sample.observation.model_copy(deep=True, update={"device_uuid": sample.device_uuid}))
        label = result.asset_type.value if result.asset_type else None
        if label is None and result.label_scores:
            # L1 可能产出非 AssetType 的提示键，评测中记为未识别但保留证据
            label = None
        return Prediction(
            device_uuid=sample.device_uuid,
            label=label,
            confidence=result.confidence,
            layer=result.layer.value,
            evidence_ids=list(result.evidence_ids),
            latency_ms=round((time.perf_counter() - started) * 1000, 3),
            extra={
                "needs_human_review": result.needs_human_review,
                "gate_weights": result.gate_weights,
                "modality_availability": result.modality_availability,
                "label_scores": dict(sorted(result.label_scores.items(), key=lambda kv: kv[1], reverse=True)[:5]),
                "passed_tau": result.passed_tau,
                "layer_enum": FusionLayer(result.layer).value if isinstance(result.layer, str) else result.layer.value,
            },
        )


class TrainedFusionPredictor(AssetPredictor):
    """训练后的 L1 门控多模态融合 —— 阶梯式训练基线（§5.1.2）。

    当前实现为 L1 的阶梯式基线（先拿数字，再逐步替换为深度模型）：
      - 复用四模态抽取器（§5.1.1）把观测扁平化为定长特征向量：
        xstat 全 38 维 + xfreq 频谱特征 + xprobe/gcorr 数值特征，
        并附加各模态 available/quality 门控信号（缺失模态维度填 0.0）；
      - 特征名在 `warmup()` 时冻结（稳定排序），训练/预测严格同构；
      - 模型首选 LightGBM，未安装时降级 sklearn RandomForest；
      - 置信度 ≥ τ（与 `LayeredFusionPredictor` 同源读取，读不到默认 0.6）→ L1_gated_fusion
        输出 Top-1；否则转 L3_human_in_loop 且 **label=None**（与 fusion 及 §7.2 M1 严格口径
        「未识别/转人工计为错误」一致，保证预测器间 M1 可比），Top-1 保留在
        `extra["top1_label"]` / `extra["top_scores"]` 供人工复核参考。

    TODO(§5.1.2): 深度模型路线（在基线数字之上逐个替换）——
      h(xstat)/h(xfreq) → 1D-CNN 或 Transformer 编码器；h(Gcorr) → GCN 编码相关性子图；
      门控权重 αi 随模态缺失自适应；Wcls 分类头 + Softmax；
      月度全量回归防漂移（§7.5），离线评测入 CI 门禁（§7.3）。
    """

    name = "trained"
    design_ref = "§5.1.2 L1 门控多模态注意力融合"

    #: 读不到容器配置 fingerprint.confidence_tau 时的默认 τ
    DEFAULT_TAU: float = 0.6

    def __init__(self, container: ServiceContainer | None = None) -> None:
        super().__init__(container)
        self.tau = self._resolve_tau(container)
        self.extractors = container.get("modality_extractors") if container is not None else None
        self.model: Any | None = None
        self.model_type: str | None = None  # lightgbm / random_forest
        self.feature_names: list[str] = []
        self.label_to_index: dict[str, int] = {}
        self.index_to_label: dict[int, str] = {}
        self.class_weight: str | None = None
        self.n_train_samples: int = 0
        self.trained_at: str | None = None
        self.artifact_metadata: dict[str, Any] | None = None

    # -- 训练 ---------------------------------------------------------------------------
    def warmup(self, dataset: Dataset) -> None:
        """在 split=='train' 样本上训练 L1 分类器（不触碰 dev/test/blind，§7.1）。"""

        if self.artifact_metadata is not None:
            return  # Frozen artifact: evaluation never retrains on the supplied dataset.
        pool = dataset.split("train")
        if not pool:
            raise ValidationError(
                "TrainedFusionPredictor.warmup: 数据集中没有 split=='train' 的样本，无法训练 L1 模型。"
                "请用 `aegis eval synth` 生成含 train/dev/test/blind 划分的数据集，"
                "或检查 samples.jsonl 的 split 字段（§7.1 数据集契约）。"
            )
        labels = sorted({s.label for s in pool})
        if len(labels) < 2:
            raise ValidationError(
                f"TrainedFusionPredictor.warmup: 训练集仅含 {len(labels)} 个类别 {labels}，"
                "无法训练判别式分类器；请补充 ≥2 类资产的标注样本（§7.1 标注规范：双人独立标注 + 仲裁）。"
            )

        self.label_to_index = {label: index for index, label in enumerate(labels)}
        self.index_to_label = {index: label for label, index in self.label_to_index.items()}

        rows = [self._flat_features(s.observation) for s in pool]
        # 特征名冻结：训练集出现过的全部特征名稳定排序，预测时严格按此顺序取向量（缺失填 0.0）
        self.feature_names = sorted({key for row in rows for key in row})
        x = [[row.get(name, 0.0) for name in self.feature_names] for row in rows]
        y = [self.label_to_index[s.label] for s in pool]

        self.model, self.model_type = self._build_model()
        if self.class_weight is not None:
            self.model.set_params(class_weight=self.class_weight)
        self.model.fit(x, y)
        self.n_train_samples = len(pool)
        self.trained_at = utcnow().isoformat()
        logger.info(
            "TrainedFusionPredictor 训练完成: model=%s 样本=%d 特征=%d 类别=%d τ=%.2f",
            self.model_type,
            self.n_train_samples,
            len(self.feature_names),
            len(labels),
            self.tau,
        )

    @staticmethod
    def _build_model() -> tuple[Any, str]:
        """首选 LightGBM；未安装时降级 sklearn RandomForest（阶梯式基线，避免过早深度模型）。"""

        try:
            from lightgbm import LGBMClassifier

            model: Any = LGBMClassifier(n_estimators=300, learning_rate=0.05, num_leaves=31, random_state=42, verbosity=-1)
            return model, "lightgbm"
        except ImportError:  # pragma: no cover - 取决于运行环境是否安装 lightgbm
            from sklearn.ensemble import RandomForestClassifier

            logger.warning("lightgbm 不可用，降级为 sklearn RandomForestClassifier")
            return RandomForestClassifier(n_estimators=300, random_state=42, n_jobs=-1), "random_forest"

    # -- 推理 ---------------------------------------------------------------------------
    def predict(self, sample: SampleRecord) -> Prediction:
        return self.predict_observation(sample.observation, device_uuid=sample.device_uuid)

    def predict_observation(self, observation: Observation, *, device_uuid: str | None = None) -> Prediction:
        if self.model is None or not self.feature_names:
            raise ValidationError(
                "TrainedFusionPredictor 尚未训练：请先调用 warmup(dataset)"
                "（数据集需含 split=='train' 且 ≥2 类的样本，见 §7.1）。"
            )
        started = time.perf_counter()
        # 数据泄漏红线：只读 sample.observation（四模态观测），绝不触碰 sample.truth
        flat = self._flat_features(observation)
        vector = [[flat.get(name, 0.0) for name in self.feature_names]]
        proba = [float(p) for p in self.model.predict_proba(vector)[0]]
        best_index = max(range(len(proba)), key=lambda i: proba[i])
        confidence = round(proba[best_index], 4)
        passed_tau = confidence >= self.tau
        top_label = self.index_to_label[best_index]
        top_scores = {
            self.index_to_label[i]: round(p, 4)
            for i, p in sorted(enumerate(proba), key=lambda kv: kv[1], reverse=True)[:3]
        }
        return Prediction(
            device_uuid=device_uuid or observation.device_uuid or "unknown",
            # 严格口径（与 fusion/M1 文档一致）：低于 τ 转人工 → label=None 计为未识别；
            # Top-1 移入 extra 供人工复核，不再直接充当识别结论
            label=top_label if passed_tau else None,
            confidence=confidence,
            layer=FusionLayer.L1_GATED_FUSION.value if passed_tau else FusionLayer.L3_HUMAN.value,
            latency_ms=round((time.perf_counter() - started) * 1000, 3),
            extra={
                "model_type": self.model_type,
                "tau": self.tau,
                "passed_tau": passed_tau,
                "needs_human_review": not passed_tau,
                "top1_label": top_label,
                "top_scores": top_scores,
                "n_features": len(self.feature_names),
            },
        )

    # -- 特征与配置 ---------------------------------------------------------------------
    def _flat_features(self, observation: Observation) -> dict[str, float]:
        """观测 → 扁平特征字典（xstat 强制全 38 维；缺失维由调用方统一填 0.0）。"""

        flat: dict[str, float] = {}
        for modality, extractor in self._ensure_extractors():
            vector = extractor.extract(observation)
            flat[f"{modality}.available"] = 1.0 if vector.available else 0.0
            flat[f"{modality}.quality"] = float(vector.quality)
            if modality == "xstat":
                # 模态一必须始终以 38 维定长呈现（§5.1.1），不可用模态补零
                for feature_name in XSTAT_FEATURE_NAMES:
                    flat[f"xstat.{feature_name}"] = float(vector.values.get(feature_name, 0.0))
            for key, value in vector.values.items():
                flat[f"{modality}.{key}"] = float(value)
        return flat

    def _ensure_extractors(self) -> Any:
        if self.extractors is None:
            from campus_aegis.fingerprint.modalities import build_extractors

            self.extractors = build_extractors()
        return self.extractors

    @staticmethod
    def _resolve_tau(container: ServiceContainer | None) -> float:
        """τ 与 LayeredFusionPredictor 同源（container.settings.fingerprint.confidence_tau）；读不到时默认 0.6。"""

        if container is not None:
            try:
                return float(container.settings.fingerprint.confidence_tau)
            except (AttributeError, TypeError, ValueError):  # pragma: no cover - 配置异常兜底
                logger.warning("无法读取 fingerprint.confidence_tau，使用默认 τ=%.2f", TrainedFusionPredictor.DEFAULT_TAU)
        return TrainedFusionPredictor.DEFAULT_TAU

    def describe(self) -> dict[str, Any]:
        return {
            **super().describe(),
            "artifact": self.artifact_metadata,
            "model_type": self.model_type,
            "n_features": len(self.feature_names),
            "n_train_samples": self.n_train_samples,
            "classes": sorted(self.label_to_index),
            "tau": self.tau,
        }


PREDICTORS: dict[str, type[AssetPredictor]] = {
    "oracle": OraclePredictor,
    "majority": MajorityPredictor,
    "rule": RuleLibraryPredictor,
    "fusion": LayeredFusionPredictor,
    "trained": TrainedFusionPredictor,
}


def build_predictors(names: Sequence[str], container: ServiceContainer | None = None) -> dict[str, AssetPredictor]:
    """按名称构造预测器（未知名称抛错，避免静默降级）。"""

    unknown = [n for n in names if n not in PREDICTORS]
    if unknown:
        raise ValueError(f"未知预测器: {unknown}（可选: {sorted(PREDICTORS)}）")
    instances = {name: PREDICTORS[name](container) for name in names}
    if "trained" in instances and container and container.settings.fingerprint.model_path:
        from pathlib import Path

        from campus_aegis.fingerprint.model_artifact import load_model
        path = Path(container.settings.fingerprint.model_path).expanduser()
        if not path.is_absolute():
            path = container.settings.config_dir.parent / path
        instances["trained"] = load_model(path, container, tau=container.settings.fingerprint.confidence_tau)
    return instances


def layer_distribution(predictions: Iterable[Prediction]) -> dict[str, int]:
    """决策层级分布（L0/L1/L2/L3 占比，§5.1.2 四级结构可观测）。"""

    return dict(sorted(Counter(p.layer for p in predictions).items()))