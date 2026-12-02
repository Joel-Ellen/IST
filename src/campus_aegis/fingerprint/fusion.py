"""分层融合决策（设计方案 §5.1.2）：L0 规则直判 → L1 门控多模态注意力融合 → L2 零样本兜底 → L3 人在环。

    P(y|x) = Softmax( Wcls · [ a1*h(xstat) ⊕ a2*h(xfreq) ⊕ a3*h(xprobe) ⊕ a4*GCN(Gcorr) ] )

框架阶段：门控权重 a_i 随模态缺失自适应（可运行），h(·) 编码器与 Wcls 分类头为占位
（TODO：1D-CNN/Transformer 编码器 + GCN 编码相关性子图 + 训练流水线）。
"""

from __future__ import annotations

import math
from enum import Enum
from typing import TYPE_CHECKING, Any

from campus_aegis.core.constants import FUSION_CONFIDENCE_TAU
from campus_aegis.core.logging import get_logger
from campus_aegis.fingerprint.library import FingerprintLibrary, RuleHit
from campus_aegis.fingerprint.modalities import FeatureVector, Observation
from campus_aegis.models.asset import AssetType
from campus_aegis.models.base import AegisModel

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)

#: 模态先验权重（门控基线；缺失模态权重置 0 并按比例重分配，§5.1.2）
MODALITY_PRIOR_WEIGHTS: dict[str, float] = {"xstat": 0.25, "xfreq": 0.20, "xprobe": 0.40, "gcorr": 0.15}


class FusionLayer(str, Enum):
    """决策层级（§5.1.2）。"""

    L0_RULE = "L0_rule"
    L1_GATED_FUSION = "L1_gated_fusion"
    L2_ZEROSHOT = "L2_zeroshot"
    L3_HUMAN = "L3_human_in_loop"


class FusionResult(AegisModel):
    """识别结论（M1 打点对象）。"""

    device_uuid: str | None = None
    asset_type: AssetType | None = None
    vendor: str | None = None
    model_hint: str | None = None
    confidence: float = 0.0
    layer: FusionLayer = FusionLayer.L3_HUMAN
    tau: float = FUSION_CONFIDENCE_TAU
    gate_weights: dict[str, float] = {}
    modality_availability: dict[str, bool] = {}
    rule_hits: list[RuleHit] = []
    label_scores: dict[str, float] = {}
    hints: dict[str, str] = {}
    evidence_ids: list[str] = []
    needs_human_review: bool = False
    zeroshot_prompt_digest: str | None = None
    notes: list[str] = []

    @property
    def passed_tau(self) -> bool:
        return self.confidence >= self.tau


class GatedMultimodalFusion:
    """L1 门控多模态注意力融合（编码器占位，门控与融合可运行）。"""

    def __init__(self, *, prior_weights: dict[str, float] | None = None) -> None:
        self.prior_weights = prior_weights or dict(MODALITY_PRIOR_WEIGHTS)

    def gate_weights(self, features: dict[str, FeatureVector]) -> dict[str, float]:
        """按模态可用性与质量计算门控权重 a_i（静默设备无探针回显时 a_probe→0）。"""

        raw: dict[str, float] = {}
        for name, prior in self.prior_weights.items():
            vector = features.get(name)
            raw[name] = 0.0 if (vector is None or not vector.available) else prior * max(vector.quality, 0.05)
        total = sum(raw.values())
        if total <= 0:
            return {k: 0.0 for k in self.prior_weights}
        return {k: round(v / total, 4) for k, v in raw.items()}

    def encode(self, modality: str, vector: FeatureVector) -> dict[str, float]:
        """h(·) 编码器占位。

        TODO(§5.1.2): xstat/xfreq → 1D-CNN 或 Transformer 编码器；gcorr → GCN；
                      输出统一维度的隐向量并与 Wcls 分类头联合训练。
        """

        return dict(vector.values)

    @staticmethod
    def collect_hints(features: dict[str, FeatureVector]) -> dict[str, str]:
        """收集模态三/四的语义提示（管理页标题、Server 头、SNMP SysDescr 等），供零样本 Prompt 与人工复核使用。"""

        hints: dict[str, str] = {}
        for name, vector in features.items():
            if not vector.available:
                continue
            for key in ("http.title", "http.server_header", "app.product", "snmp.sys_descr", "onvif.device_info", "tls.cert_subject_ou"):
                value = vector.raw.get(key)
                if isinstance(value, str) and value:
                    hints[f"{name}:{key}"] = value[:120]
        return hints

    def fuse(self, features: dict[str, FeatureVector], rule_hits: list[RuleHit] | None = None) -> dict[str, float]:
        """融合各模态对候选类别的支持度，返回 Softmax 归一化分布。

        框架实现：以规则命中的 (asset_type, confidence) 为弱监督先验，按门控权重加权聚合；
        生产实现替换为学习到的 Wcls 分类头。
        """

        weights = self.gate_weights(features)
        scores: dict[str, float] = {}
        for hit in rule_hits or []:
            modality_weight = weights.get(hit.modality, 0.0)
            scores[hit.asset_type] = scores.get(hit.asset_type, 0.0) + hit.confidence * (0.35 + modality_weight)
        if not scores:
            return {}
        return _softmax(scores)


class RuleDirectJudge:
    """L0 规则直判（可解释、零算力）。"""

    def __init__(self, library: FingerprintLibrary, *, min_confidence: float = 0.9) -> None:
        self.library = library
        self.min_confidence = min_confidence

    def judge(self, features: dict[str, FeatureVector]) -> RuleHit | None:
        hits = self.library.match(features)
        for hit in hits:
            if hit.confidence >= self.min_confidence:
                return hit
        return None


class ZeroShotFallback:
    """L2 LLM 零样本兜底（§5.1.1 模态四 / §5.7.3 护栏）。

    三路置信度 < τ=0.85 时，将管理页标题 / TLS 证书 OU / MAC OUI / DNS 域名组为结构化 Prompt
    交本地 LLM 零样本推理；高置信结果反哺指纹库（走 `FingerprintLibrary.propose_learned_rule`）。
    """

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container

    def build_prompt(self, features: dict[str, FeatureVector], observation: Observation | None = None) -> dict[str, Any]:
        probe = features.get("xprobe")
        raw = probe.raw if probe else {}
        oui = (observation.meta.get("mac_oui") if observation else None) or raw.get("mac_oui")
        return {
            "task": "asset_type_zero_shot_classification",
            "candidate_labels": [t.value for t in AssetType],
            "evidence": {
                "http_title": raw.get("http.title"),
                "tls_cert_ou": raw.get("tls.cert_subject_ou"),
                "mac_oui": oui,
                "dns_domains": (observation.dns_queries[:20] if observation else []),
                "snmp_sysdescr": raw.get("snmp.sys_descr"),
                "onvif_device_info": raw.get("onvif.device_info"),
                "periodicity": features.get("xfreq").values if features.get("xfreq") else {},
            },
            "output_schema": {"label": "string", "confidence": "number", "reasoning": "string", "citations": "array"},
        }

    def classify(self, features: dict[str, FeatureVector], observation: Observation | None = None) -> dict[str, Any]:
        prompt = self.build_prompt(features, observation)
        if self.container is None:
            return {"label": None, "confidence": 0.0, "reasoning": "no_llm_gateway", "prompt": prompt}
        gateway = self.container.get("llm_gateway")
        response = gateway.complete_json(prompt, schema=prompt["output_schema"], purpose="fingerprint_zeroshot")
        return {**response, "prompt": prompt}


class LayeredFusion:
    """四级融合编排：规则优先 → 门控融合 → 零样本兜底 → 人在环（M1 主保障）。"""

    def __init__(self, container: ServiceContainer | None = None, *, tau: float | None = None) -> None:
        self.container = container
        self.tau = tau if tau is not None else (container.settings.fingerprint.confidence_tau if container else FUSION_CONFIDENCE_TAU)
        self.library: FingerprintLibrary = container.get("fingerprint_library") if container else FingerprintLibrary()
        self.extractors = container.get("modality_extractors") if container else None
        self.rule_judge = RuleDirectJudge(self.library)
        self.gated = GatedMultimodalFusion()
        self.zeroshot = ZeroShotFallback(container)
        self.trained = None
        configured = container.settings.fingerprint.model_path if container else None
        if configured:
            from pathlib import Path

            from campus_aegis.fingerprint.model_artifact import load_model
            path = Path(configured).expanduser()
            if not path.is_absolute():
                path = container.settings.config_dir.parent / path
            self.trained = load_model(path, container, tau=self.tau)

    # -- 主流程 -----------------------------------------------------------------------
    def identify(self, observation: Observation) -> FusionResult:
        features = self.extract_features(observation)
        return self.fuse(features, observation)

    def extract_features(self, observation: Observation) -> dict[str, FeatureVector]:
        if self.extractors is None:
            from campus_aegis.fingerprint.modalities import build_extractors

            self.extractors = build_extractors()
        return {name: extractor.extract(observation) for name, extractor in self.extractors}

    def fuse(self, features: dict[str, FeatureVector], observation: Observation | None = None) -> FusionResult:
        device_uuid = observation.device_uuid if observation else None
        result = FusionResult(
            device_uuid=device_uuid,
            hints=self.gated.collect_hints(features),
            tau=self.tau,
            gate_weights=self.gated.gate_weights(features),
            modality_availability={k: v.available for k, v in features.items()},
        )

        # L0 规则直判
        hit = self.rule_judge.judge(features)
        result.rule_hits = self.library.match(features)
        if hit is not None:
            result.layer = FusionLayer.L0_RULE
            result.confidence = hit.confidence
            result.asset_type = _to_asset_type(hit.asset_type)
            result.vendor = hit.vendor
            result.model_hint = hit.model_hint
            result.evidence_ids = [hit.rule_id]
            result.notes.append(f"L0 规则直判命中 {hit.rule_id}（{hit.modality}）")
            return result

        # L1 门控融合
        if self.trained is not None and observation is not None:
            prediction = self.trained.predict_observation(observation)
            result.label_scores = prediction.extra["top_scores"]
            result.confidence = prediction.confidence
            result.evidence_ids = [f"model:{self.trained.artifact_metadata['model_version']}"]
            result.notes.append("L1 persisted model inference")
            if prediction.label and _to_asset_type(prediction.label) is not None:
                result.asset_type = _to_asset_type(prediction.label)
                result.layer = FusionLayer.L1_GATED_FUSION
                return result
        else:
            result.notes.append("L1 unavailable: no trained model configured")

        # L2 零样本兜底
        if self.container is not None and self.container.settings.fingerprint.zeroshot_enabled:
            zs = self.zeroshot.classify(features, observation)
            result.zeroshot_prompt_digest = str(hash(str(zs.get("prompt"))))[:12]
            if zs.get("label"):
                result.layer = FusionLayer.L2_ZEROSHOT
                result.asset_type = _to_asset_type(str(zs["label"]))
                result.confidence = float(zs.get("confidence") or 0.0)
                result.notes.append(f"L2 LLM 零样本推理: {zs.get('reasoning', '')[:120]}")
                if result.confidence >= self.tau:
                    return result

        # L3 人在环
        result.layer = FusionLayer.L3_HUMAN
        result.asset_type = None
        result.needs_human_review = True
        result.notes.append("置信度低于 τ，进入人工标注工作台（标注结果回流增量训练）")
        return result


def _to_asset_type(value: str) -> AssetType | None:
    try:
        return AssetType(value)
    except ValueError:
        return None


def _softmax(scores: dict[str, float], temperature: float = 1.0) -> dict[str, float]:
    if not scores:
        return {}
    scaled = {k: v / temperature for k, v in scores.items()}
    top = max(scaled.values())
    exps = {k: math.exp(v - top) for k, v in scaled.items()}
    total = sum(exps.values()) or 1.0
    return {k: round(v / total, 4) for k, v in exps.items()}