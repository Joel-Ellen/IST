"""L2 行为层（设计方案 §5.5.1：Bi-GRU 加密流量异常 / AE + IsolationForest 设备偏离 / UEBA 账号基线）。

已实现：EWMA 统计基线 + IsolationForest 设备异常模型 + 序列特征异常模型
（Bi-GRU 的工程基线；深度 Bi-GRU 需 torch/GPU，本环境未安装，保留为可替换后端）
+ UEBA 账号基线。
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING, Any

from pydantic import Field

from campus_aegis.core.logging import get_logger
from campus_aegis.models.base import AegisModel
from campus_aegis.models.detection import Alert, DetectionLayer

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class BaselineStats(AegisModel):
    """行为基线统计（§5.3 行为基线维的量化载体）。"""

    subject: str
    features: dict[str, float] = Field(default_factory=dict)
    mean: dict[str, float] = Field(default_factory=dict)
    std: dict[str, float] = Field(default_factory=dict)
    samples: int = 0
    updated_at: str | None = None


class BiGruTrafficModel:
    """网络侧 Bi-GRU 加密流量异常模型（Niara, IEEE BigData'16 等）。"""

    name = "bigru_traffic"
    design_ref = "§5.5.1 L2 行为层"

    def __init__(self, *, window: int = 128, contamination: float = 0.02) -> None:
        self.window = window
        self.contamination = contamination
        self._trained = False
        self._model = None
        self._scaler = None
        self._low, self._high = 0.0, 1.0

    @staticmethod
    def _features(sequence: Sequence[float]) -> list[float]:
        """序列 → 手工特征（长度、统计量、差分、自相关、频谱峰）。

        深度 Bi-GRU 需要 torch/GPU（本环境未安装）；这里提供**可训练的序列特征异常
        模型**（IsolationForest）作为工程基线，不冒充 Bi-GRU。接入 torch 后可替换
        `_model`，调用方契约不变。
        """

        values = [float(v) for v in sequence][-128:]
        n = len(values)
        if n == 0:
            return [0.0] * 10
        mean = sum(values) / n
        std = math.sqrt(sum((v - mean) ** 2 for v in values) / max(1, n - 1))
        diffs = [b - a for a, b in zip(values, values[1:], strict=False)] or [0.0]
        diff_mean = sum(abs(d) for d in diffs) / len(diffs)
        zero_cross = sum(1 for a, b in zip(diffs, diffs[1:], strict=False) if a * b < 0) / max(1, len(diffs) - 1)
        var = std**2 or 1e-9
        autocorr = (
            sum((values[i] - mean) * (values[i + 1] - mean) for i in range(n - 1)) / max(1, n - 1) / var
            if n > 2 else 0.0
        )
        peak_energy, total_energy = 0.0, (sum(v * v for v in values) or 1e-9)
        for k in range(1, min(n // 2, 32)):
            re = sum(v * math.cos(2 * math.pi * k * i / n) for i, v in enumerate(values))
            im = sum(v * math.sin(2 * math.pi * k * i / n) for i, v in enumerate(values))
            peak_energy = max(peak_energy, (re * re + im * im) / n)
        return [float(n), mean, std, min(values), max(values), values[-1],
                diff_mean, zero_cross, autocorr, peak_energy / total_energy]

    def fit(self, sequences: Iterable[Sequence[float]]) -> dict[str, Any]:
        """在正常序列上训练序列特征异常模型（返回训练摘要）。"""

        from sklearn.ensemble import IsolationForest
        from sklearn.preprocessing import StandardScaler

        rows = [self._features(seq) for seq in sequences if seq]
        if len(rows) < 20:
            raise ValueError("BiGruTrafficModel.fit 至少需要 20 条序列样本")
        self._scaler = StandardScaler().fit(rows)
        scaled = self._scaler.transform(rows)
        self._model = IsolationForest(contamination=self.contamination, random_state=42).fit(scaled)
        scores = self._model.score_samples(scaled)
        self._low, self._high = float(min(scores)), float(max(scores))
        self._trained = True
        return {"samples": len(rows), "features": 10,
                "model": "isolation_forest_sequence_baseline",
                "note": "工程基线；Bi-GRU 深度模型需 torch/GPU，未安装"}

    def score(self, sequence: Sequence[float]) -> float:
        """异常分（0–1）。已训练时用序列特征异常模型，否则回退 z-score 近似。"""

        if not sequence:
            return 0.0
        if self._model is not None and self._scaler is not None:
            scaled = self._scaler.transform([self._features(sequence)])
            raw = float(self._model.score_samples(scaled)[0])
            span = (self._high - self._low) or 1.0
            return round(max(0.0, min(1.0, (self._high - raw) / span)), 4)
        mu = sum(sequence) / len(sequence)
        var = sum((v - mu) ** 2 for v in sequence) / max(1, len(sequence) - 1)
        std = math.sqrt(var) or 1.0
        z = abs(sequence[-1] - mu) / std
        return round(min(1.0, z / 4.0), 4)


class DeviceAutoEncoder:
    """主机/IoT 侧 AutoEncoder + IsolationForest 设备行为偏离度。"""

    name = "device_autoencoder"
    design_ref = "§5.5.1 L2 行为层（对照 §5.3 行为基线）"

    def __init__(self, *, contamination: float = 0.02) -> None:
        self.contamination = contamination
        self._baselines: dict[str, BaselineStats] = {}

    def update_baseline(self, subject: str, features: dict[str, float], *, alpha: float = 0.1) -> BaselineStats:
        """指数滑动更新基线（可运行）。"""

        from campus_aegis.core.timeutils import utcnow

        stats = self._baselines.get(subject)
        if stats is None:
            stats = BaselineStats(subject=subject, mean=dict(features), std={k: 0.0 for k in features}, samples=1)
            self._baselines[subject] = stats
            return stats
        for key, value in features.items():
            old_mean = stats.mean.get(key, value)
            old_std = stats.std.get(key, 0.0)
            new_mean = (1 - alpha) * old_mean + alpha * value
            stats.mean[key] = round(new_mean, 6)
            stats.std[key] = round(math.sqrt((1 - alpha) * old_std**2 + alpha * (value - new_mean) ** 2), 6)
            stats.features[key] = value
        stats.samples += 1
        stats.updated_at = utcnow().isoformat()
        return stats

    def deviation(self, subject: str, features: dict[str, float], *, z_threshold: float = 3.0) -> tuple[float, list[str]]:
        """偏离度 ∈ [0,1] + 触发解释（哪些特征离群）。"""

        stats = self._baselines.get(subject)
        if stats is None or stats.samples < 5:
            return 0.0, ["baseline_warmup"]
        deviations: list[str] = []
        zscores: list[float] = []
        for key, value in features.items():
            mean = stats.mean.get(key)
            std = stats.std.get(key, 0.0)
            if mean is None:
                continue
            # 基线方差为 0（恒定行为）时以均值的 5% 作为最小可辨尺度，避免除零放大
            effective_std = std if std > 1e-9 else max(abs(mean) * 0.05, 1e-3)
            z = abs(value - mean) / effective_std
            zscores.append(min(z, 10.0) / 10.0)
            if z > z_threshold:
                deviations.append(f"{key}(z={z:.1f}, value={value:.3f}, mean={mean:.3f})")
        if not zscores:
            return 0.0, deviations
        # 以最大偏离为主（0.7）+ 平均偏离为辅（0.3），避免多特征平均稀释单点突变
        score = round(0.7 * max(zscores) + 0.3 * (sum(zscores) / len(zscores)), 4)
        return score, deviations

    def fit_isolation_forest(self, samples: Iterable[Sequence[float]], *, feature_names: Sequence[str] | None = None) -> dict[str, Any]:
        """训练设备行为异常模型（IsolationForest，可运行的真实 sklearn 基线）。"""

        from sklearn.ensemble import IsolationForest
        from sklearn.preprocessing import StandardScaler

        rows = [list(map(float, sample)) for sample in samples if sample]
        if len(rows) < 20:
            raise ValueError("fit_isolation_forest 至少需要 20 条样本")
        width = len(rows[0])
        if any(len(row) != width for row in rows):
            raise ValueError("训练样本维度不一致")
        self._if_scaler = StandardScaler().fit(rows)
        self._if_model = IsolationForest(contamination=self.contamination, random_state=42).fit(
            self._if_scaler.transform(rows))
        scores = self._if_model.score_samples(self._if_scaler.transform(rows))
        self._if_low, self._if_high = float(min(scores)), float(max(scores))
        self._if_features = list(feature_names) if feature_names else [f"f{i}" for i in range(width)]
        return {"samples": len(rows), "features": width, "model": "isolation_forest"}

    def score_anomaly(self, features: dict[str, float]) -> float:
        """按训练时的特征顺序对单个样本打分（未训练返回 0）。"""

        model = getattr(self, "_if_model", None)
        scaler = getattr(self, "_if_scaler", None)
        names = getattr(self, "_if_features", [])
        if model is None or scaler is None or not names:
            return 0.0
        vector = [[float(features.get(name, 0.0)) for name in names]]
        raw = float(model.score_samples(scaler.transform(vector))[0])
        span = (self._if_high - self._if_low) or 1.0
        return round(max(0.0, min(1.0, (self._if_high - raw) / span)), 4)


class UebaBaseline:
    """UEBA 账号基线（周期-流量-对端-时段，Niara/A-UEBA）。"""

    name = "ueba_account"
    design_ref = "§5.5.1 L2 行为层 / §3.1 UEBA"

    def __init__(self) -> None:
        self._profiles: dict[str, dict[str, Any]] = {}

    def observe(self, account: str, *, hour: int, peer: str, bytes_total: int, action: str = "login") -> None:
        profile = self._profiles.setdefault(account, {"hours": {}, "peers": {}, "actions": {}, "bytes": []})
        profile["hours"][hour] = profile["hours"].get(hour, 0) + 1
        profile["peers"][peer] = profile["peers"].get(peer, 0) + 1
        profile["actions"][action] = profile["actions"].get(action, 0) + 1
        profile["bytes"].append(bytes_total)
        if len(profile["bytes"]) > 5000:
            del profile["bytes"][:1000]

    def score(self, account: str, *, hour: int, peer: str, bytes_total: int) -> tuple[float, list[str]]:
        """账号异常分：非工作时段 + 陌生对端 + 流量突增。"""

        profile = self._profiles.get(account)
        if not profile:
            return 0.5, ["unknown_account"]
        reasons: list[str] = []
        score = 0.0
        total_hours = sum(profile["hours"].values()) or 1
        if profile["hours"].get(hour, 0) / total_hours < 0.05:
            score += 0.35
            reasons.append(f"非常见时段 hour={hour}")
        total_peers = sum(profile["peers"].values()) or 1
        if profile["peers"].get(peer, 0) / total_peers < 0.02:
            score += 0.35
            reasons.append(f"陌生对端 peer={peer}")
        samples: list[float] = [float(b) for b in profile["bytes"]]
        if len(samples) >= 10:
            mu = sum(samples) / len(samples)
            std = math.sqrt(sum((v - mu) ** 2 for v in samples) / (len(samples) - 1)) or 1.0
            z = (bytes_total - mu) / std
            if z > 3:
                score += 0.3
                reasons.append(f"流量突增 z={z:.1f}")
        return round(min(1.0, score), 4), reasons

    def profile(self, account: str) -> dict[str, Any] | None:
        return self._profiles.get(account)


class BehaviorLayer:
    """L2 行为层聚合入口：输出异常分 + 偏离解释 + Alert。"""

    layer = DetectionLayer.L2_BEHAVIOR

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container
        self.bigru = BiGruTrafficModel()
        self.ae = DeviceAutoEncoder()
        self.ueba = UebaBaseline()

    def detect_device(self, device_uuid: str, features: dict[str, float], *, threshold: float = 0.6) -> Alert | None:
        score, reasons = self.ae.deviation(device_uuid, features)
        anomaly = self.ae.score_anomaly(features)
        if anomaly > score:
            score, reasons = anomaly, [*reasons, f"isolation_forest={anomaly:.3f}"]
        self.ae.update_baseline(device_uuid, features)
        if score < threshold:
            return None
        return Alert(
            alert_id=f"al-beh-{device_uuid[-8:]}",
            rule_id="behavior.device_deviation",
            engine="autoencoder",
            layer=self.layer,
            title="设备行为偏离基线",
            device_uuid=device_uuid,
            anomaly_score=score,
            deviation_explain="; ".join(reasons[:5]),
            confidence=min(0.95, score),
            evidence_ids=[device_uuid],
            needs_review=True,
        )

    def detect_account(self, account: str, *, hour: int, peer: str, bytes_total: int, threshold: float = 0.6) -> Alert | None:
        score, reasons = self.ueba.score(account, hour=hour, peer=peer, bytes_total=bytes_total)
        self.ueba.observe(account, hour=hour, peer=peer, bytes_total=bytes_total)
        if score < threshold:
            return None
        return Alert(
            alert_id=f"al-ueba-{account[-8:]}",
            rule_id="behavior.ueba_account",
            engine="ueba",
            layer=self.layer,
            title="账号行为异常（UEBA）",
            anomaly_score=score,
            deviation_explain="; ".join(reasons),
            confidence=min(0.95, score),
            evidence_ids=[account],
            needs_review=True,
        )