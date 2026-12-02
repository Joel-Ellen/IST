"""L3 资产识别与建模层（设计方案 §5.1 T1：四模态指纹 + 分层融合 + 影子发现）。"""

from campus_aegis.fingerprint.fusion import FusionResult, LayeredFusion
from campus_aegis.fingerprint.library import FingerprintLibrary, FingerprintRule
from campus_aegis.fingerprint.modalities import (
    FeatureVector,
    GcorrExtractor,
    ModalityExtractor,
    XFreqExtractor,
    XProbeExtractor,
    XStatExtractor,
    build_extractors,
)
from campus_aegis.fingerprint.shadow import FiveWayDiffEngine, ShadowCandidate

__all__ = [
    "FeatureVector",
    "ModalityExtractor",
    "XStatExtractor",
    "XFreqExtractor",
    "XProbeExtractor",
    "GcorrExtractor",
    "build_extractors",
    "LayeredFusion",
    "FusionResult",
    "FingerprintLibrary",
    "FingerprintRule",
    "FiveWayDiffEngine",
    "ShadowCandidate",
]