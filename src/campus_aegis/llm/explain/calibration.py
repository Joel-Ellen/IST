"""置信度校准（设计方案 §5.7.2：历史确认率 isotonic 温度校准）。

框架实现：PAVA（Pool Adjacent Violators）保序回归 + 温度缩放，纯 stdlib，可离线拟合。
"""

from __future__ import annotations

import math
from collections.abc import Sequence

from campus_aegis.core.logging import get_logger
from campus_aegis.models.base import AegisModel

logger = get_logger(__name__)


class IsotonicRegression:
    """保序回归（PAVA 算法）。"""

    def __init__(self) -> None:
        self._xs: list[float] = []
        self._ys: list[float] = []
        self.fitted = False

    def fit(self, scores: Sequence[float], labels: Sequence[int | bool]) -> IsotonicRegression:
        if len(scores) != len(labels):
            raise ValueError("scores 与 labels 长度不一致")
        pairs = sorted(zip([float(s) for s in scores], [1.0 if bool(lab) else 0.0 for lab in labels], strict=False), key=lambda p: p[0])
        if not pairs:
            return self
        # PAVA
        blocks: list[list[float]] = [[x, y, 1.0] for x, y in pairs]
        merged = True
        while merged:
            merged = False
            for i in range(len(blocks) - 1):
                if blocks[i][1] / blocks[i][2] > blocks[i + 1][1] / blocks[i + 1][2]:
                    blocks[i] = [blocks[i][0], blocks[i][1] + blocks[i + 1][1], blocks[i][2] + blocks[i + 1][2]]
                    del blocks[i + 1]
                    merged = True
                    break
        self._xs, self._ys = [], []
        for block in blocks:
            self._xs.append(block[0])
            self._ys.append(block[1] / block[2])
        self.fitted = True
        logger.info("isotonic 校准拟合完成: %d 样本 → %d 段", len(pairs), len(blocks))
        return self

    def predict(self, score: float) -> float:
        if not self.fitted or not self._xs:
            return score
        if score <= self._xs[0]:
            return self._ys[0]
        if score >= self._xs[-1]:
            return self._ys[-1]
        for i in range(len(self._xs) - 1):
            if self._xs[i] <= score <= self._xs[i + 1]:
                span = self._xs[i + 1] - self._xs[i] or 1e-9
                ratio = (score - self._xs[i]) / span
                return round(self._ys[i] + ratio * (self._ys[i + 1] - self._ys[i]), 4)
        return self._ys[-1]


class CalibrationReport(AegisModel):
    samples: int = 0
    before_ece: float = 0.0
    after_ece: float = 0.0
    temperature: float = 1.0
    segments: int = 0


class ConfidenceCalibrator:
    """温度缩放 + 保序回归双阶段校准。"""

    def __init__(self) -> None:
        self.isotonic = IsotonicRegression()
        self.temperature = 1.0
        self.fitted = False

    def fit(self, scores: Sequence[float], labels: Sequence[int | bool], *, bins: int = 10) -> CalibrationReport:
        before = self.expected_calibration_error(scores, labels, bins=bins)
        self.temperature = self._fit_temperature(scores, labels)
        scaled = [self._scale(s) for s in scores]
        self.isotonic.fit(scaled, labels)
        after = self.expected_calibration_error(scaled, [1 if lab else 0 for lab in labels], bins=bins)
        self.fitted = True
        return CalibrationReport(
            samples=len(scores),
            before_ece=round(before, 4),
            after_ece=round(after, 4),
            temperature=round(self.temperature, 4),
            segments=len(self.isotonic._xs),  # noqa: SLF001 - 同模块内部结构
        )

    def calibrate_one(self, score: float) -> float:
        if not self.fitted:
            return round(score, 4)
        return self.isotonic.predict(self._scale(score))

    def calibrate(self, scores: Sequence[float]) -> list[float]:
        return [self.calibrate_one(s) for s in scores]

    def _scale(self, score: float) -> float:
        """温度缩放（logit 空间）。"""

        if self.temperature == 1.0:
            return score
        p = min(max(score, 1e-6), 1 - 1e-6)
        logit = math.log(p / (1 - p)) / self.temperature
        return 1.0 / (1.0 + math.exp(-logit))

    @staticmethod
    def _fit_temperature(scores: Sequence[float], labels: Sequence[int | bool], *, steps: int = 40) -> float:
        best_t, best_nll = 1.0, float("inf")
        for i in range(1, steps + 1):
            t = i / 8.0
            nll = 0.0
            for score, label in zip(scores, labels, strict=False):
                p = min(max(score, 1e-6), 1 - 1e-6)
                logit = math.log(p / (1 - p)) / t
                prob = 1.0 / (1.0 + math.exp(-logit))
                nll -= math.log(prob if label else (1 - prob))
            if nll < best_nll:
                best_nll, best_t = nll, t
        return best_t

    @staticmethod
    def expected_calibration_error(scores: Sequence[float], labels: Sequence[int | bool], *, bins: int = 10) -> float:
        if not scores:
            return 0.0
        buckets: dict[int, list[tuple[float, float]]] = {}
        for score, label in zip(scores, labels, strict=False):
            index = min(bins - 1, int(float(score) * bins))
            buckets.setdefault(index, []).append((float(score), 1.0 if bool(label) else 0.0))
        total = len(scores)
        ece = 0.0
        for items in buckets.values():
            avg_conf = sum(s for s, _ in items) / len(items)
            avg_acc = sum(lab for _, lab in items) / len(items)
            ece += abs(avg_conf - avg_acc) * (len(items) / total)
        return ece