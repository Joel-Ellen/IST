"""T5 跨域异常行为检测与攻击链关联分析（设计方案 §5.5，M7/M8/M9）。"""

from campus_aegis.detection.apt_hunting import BeaconDetector, SlowAttackHunter
from campus_aegis.detection.attack_chain import AttackChainCorrelator, TacticMapper
from campus_aegis.detection.l1_signature import SignatureLayer
from campus_aegis.detection.l2_behavior import (
    BehaviorLayer,
    BiGruTrafficModel,
    DeviceAutoEncoder,
    UebaBaseline,
)
from campus_aegis.detection.l3_provenance import (
    CaptainAdaptive,
    HolmesHsg,
    KairosTgn,
    ProvenanceGraph,
    UnicornSketch,
)
from campus_aegis.detection.pipeline import DetectionPipeline

__all__ = [
    "SignatureLayer",
    "BehaviorLayer",
    "BiGruTrafficModel",
    "DeviceAutoEncoder",
    "UebaBaseline",
    "ProvenanceGraph",
    "UnicornSketch",
    "KairosTgn",
    "HolmesHsg",
    "CaptainAdaptive",
    "AttackChainCorrelator",
    "TacticMapper",
    "BeaconDetector",
    "SlowAttackHunter",
    "DetectionPipeline",
]