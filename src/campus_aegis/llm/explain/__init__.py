"""可解释预警（设计方案 §5.7.2：四段式卡片 + 机器可读六元组 + 置信度校准）。"""

from campus_aegis.llm.explain.calibration import ConfidenceCalibrator, IsotonicRegression
from campus_aegis.llm.explain.card import ExplainCardBuilder
from campus_aegis.llm.explain.six_tuple import SixTupleBuilder

__all__ = ["ExplainCardBuilder", "SixTupleBuilder", "ConfidenceCalibrator", "IsotonicRegression"]