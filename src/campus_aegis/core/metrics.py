"""指标打点采集（§7.3 全链路打点 / §9 可观测）。

框架阶段：内存聚合 + Prometheus  exposition 占位；生产接 OpenTelemetry + Prometheus + Grafana。
19 项指标的台账定义见 `campus_aegis.observability.metrics_registry`。
"""

from __future__ import annotations

import threading
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from campus_aegis.core.timeutils import utcnow


@dataclass(slots=True)
class MetricPoint:
    """一次打点。

    Attributes:
        name: 指标点名（如 `m12.response_latency_ms`）。
        value: 数值。
        labels: 维度标签（campus/domain/agent/level 等）。
        trace_id: 关联链路。
        unit: 单位（percent/ms/count/eps）。
    """

    name: str
    value: float
    labels: dict[str, str] = field(default_factory=dict)
    unit: str = "count"
    trace_id: str | None = None
    ts: datetime = field(default_factory=utcnow)

    def label_key(self) -> str:
        return ",".join(f"{k}={self.labels[k]}" for k in sorted(self.labels))


class MetricsCollector:
    """线程安全的内存指标聚合器（框架默认实现）。"""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._count: dict[str, int] = defaultdict(int)
        self._sum: dict[str, float] = defaultdict(float)
        self._min: dict[str, float] = {}
        self._max: dict[str, float] = {}
        self._samples: dict[str, list[MetricPoint]] = defaultdict(list)
        self._keep_samples = 1000

    def record(self, point: MetricPoint) -> None:
        key = f"{point.name}|{point.label_key()}"
        with self._lock:
            self._count[key] += 1
            self._sum[key] += point.value
            self._min[key] = min(self._min.get(key, point.value), point.value)
            self._max[key] = max(self._max.get(key, point.value), point.value)
            bucket = self._samples[point.name]
            bucket.append(point)
            if len(bucket) > self._keep_samples:
                del bucket[: len(bucket) - self._keep_samples]

    def emit(self, name: str, value: float, *, unit: str = "count", labels: dict[str, str] | None = None, trace_id: str | None = None) -> MetricPoint:
        point = MetricPoint(name=name, value=value, labels=labels or {}, unit=unit, trace_id=trace_id)
        self.record(point)
        return point

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            series = []
            for key in sorted(self._count):
                name, labels = key.split("|", 1)
                series.append(
                    {
                        "name": name,
                        "labels": labels,
                        "count": self._count[key],
                        "sum": round(self._sum[key], 6),
                        "min": self._min[key],
                        "max": self._max[key],
                        "avg": round(self._sum[key] / self._count[key], 6),
                    }
                )
            return {"series": series, "total_points": sum(self._count.values())}

    def names(self) -> Iterable[str]:
        with self._lock:
            return sorted({k.split("|", 1)[0] for k in self._count})

    def reset(self) -> None:
        with self._lock:
            self._count.clear()
            self._sum.clear()
            self._min.clear()
            self._max.clear()
            self._samples.clear()


# 进程级默认采集器（可被 platform.container 替换）
DEFAULT_COLLECTOR = MetricsCollector()


def emit(name: str, value: float, *, unit: str = "count", labels: dict[str, str] | None = None, trace_id: str | None = None) -> MetricPoint:
    """全局打点入口。"""

    return DEFAULT_COLLECTOR.emit(name, value, unit=unit, labels=labels, trace_id=trace_id)