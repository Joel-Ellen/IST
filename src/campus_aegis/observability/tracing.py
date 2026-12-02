"""链路追踪与处置时延打点（设计方案 §7.3：trace_id 贯穿 t0–t4）。

生产：OpenTelemetry + Prometheus + Grafana；框架阶段：内存 Span 记录 + 打点导出。
"""

from __future__ import annotations

import time
from typing import Any

from pydantic import Field

from campus_aegis.core.config import Settings
from campus_aegis.core.constants import RESPONSE_TIMING_MARKS
from campus_aegis.core.ids import new_trace_id
from campus_aegis.core.logging import bind_context
from campus_aegis.core.metrics import emit as emit_metric
from campus_aegis.core.timeutils import utcnow
from campus_aegis.models.base import AegisModel


class Span(AegisModel):
    """一段追踪区间。"""

    span_id: str
    trace_id: str
    name: str
    start_ms: float
    end_ms: float | None = None
    attributes: dict[str, Any] = Field(default_factory=dict)
    status: str = "ok"

    @property
    def duration_ms(self) -> float | None:
        return None if self.end_ms is None else round(self.end_ms - self.start_ms, 3)


class TraceContext:
    """单次响应链路的 t0–t4 打点（M12）。"""

    def __init__(self, trace_id: str | None = None) -> None:
        self.trace_id = trace_id or new_trace_id()
        self._t0 = time.perf_counter()
        self.marks: dict[str, float] = {}
        bind_context(trace_id=self.trace_id)

    def mark(self, name: str) -> float:
        """记录打点（名称取自 `RESPONSE_TIMING_MARKS`）。"""

        elapsed = (time.perf_counter() - self._t0) * 1000
        self.marks[name] = round(elapsed, 3)
        emit_metric(f"m12.timing.{name}", elapsed, unit="ms", labels={"mark": name}, trace_id=self.trace_id)
        return elapsed

    def latency_ms(self) -> float | None:
        if "t_detect" in self.marks and "t_verify" in self.marks:
            return round(self.marks["t_verify"] - self.marks["t_detect"], 3)
        return None

    def budget_check(self, budget_ms: dict[str, int]) -> dict[str, Any]:
        """对照 §5.8.2 时延预算检查各段是否超标。"""

        order = list(RESPONSE_TIMING_MARKS)
        segments = {"detect_decide": ("t_detect", "t_decide"), "dispatch": ("t_decide", "t_dispatch"), "effect": ("t_dispatch", "t_effect"), "verify": ("t_effect", "t_verify")}
        report: dict[str, Any] = {"trace_id": self.trace_id, "segments": {}, "within_budget": True}
        for segment, (start, end) in segments.items():
            if start in self.marks and end in self.marks:
                elapsed = self.marks[end] - self.marks[start]
                limit = budget_ms.get(segment)
                ok = limit is None or elapsed <= limit
                report["segments"][segment] = {"elapsed_ms": round(elapsed, 3), "budget_ms": limit, "ok": ok}
                report["within_budget"] = report["within_budget"] and ok
        report["marks_order"] = order
        return report


class Tracer:
    """追踪器（内存 Span 存储；OTel 导出为占位）。"""

    def __init__(self, settings: Settings | None = None, *, keep_spans: int = 5000) -> None:
        self.settings = settings
        self.otel_endpoint = settings.observability.otel_endpoint if settings else ""
        self.keep_spans = keep_spans
        self._spans: list[Span] = []

    def start(self, name: str, *, trace_id: str | None = None, attributes: dict[str, Any] | None = None) -> tuple[str, TraceContext, Span]:
        context = TraceContext(trace_id)
        span = Span(
            span_id=f"sp-{len(self._spans) + 1:06d}",
            trace_id=context.trace_id,
            name=name,
            start_ms=time.perf_counter() * 1000,
            attributes=attributes or {},
        )
        self._spans.append(span)
        if len(self._spans) > self.keep_spans:
            del self._spans[: self.keep_spans // 4]
        return span.span_id, context, span

    def finish(self, span: Span, *, status: str = "ok") -> Span:
        span.end_ms = time.perf_counter() * 1000
        span.status = status
        emit_metric("trace.span_duration_ms", span.duration_ms or 0.0, unit="ms", labels={"name": span.name, "status": status}, trace_id=span.trace_id)
        return span

    def export(self) -> dict[str, Any]:
        """OTel 导出（占位）。

        TODO(§7.3 / §9): OpenTelemetry Collector 导出（`observability.otel_endpoint`）。
        """

        return {"endpoint": self.otel_endpoint or "not_configured", "spans": len(self._spans), "exported_at": utcnow().isoformat()}

    def spans(self, *, trace_id: str | None = None, limit: int = 100) -> list[Span]:
        pool = [s for s in self._spans if trace_id is None or s.trace_id == trace_id]
        return pool[-limit:]

    def stats(self) -> dict[str, Any]:
        return {"spans": len(self._spans), "otel_endpoint": self.otel_endpoint or "not_configured", "timing_marks": list(RESPONSE_TIMING_MARKS)}