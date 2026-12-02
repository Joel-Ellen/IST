"""报告引擎（设计方案 §5.9，M18 ≥99%）。

Jinja2 标准模板 + GraphRAG 动态段落填充 + Headless Chromium/Markdown 双渲染；
大模型高负载时自动降级为结构化统计模板渲染；失败重试 3 次后转人工模板；成功率对账入看板。
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from campus_aegis.compliance.reports.renderers import ChromiumRenderer, MarkdownRenderer, Renderer
from campus_aegis.core.errors import CampusAegisError
from campus_aegis.core.ids import new_event_id
from campus_aegis.core.logging import get_logger
from campus_aegis.core.metrics import emit as emit_metric
from campus_aegis.core.timeutils import Stopwatch, utcnow
from campus_aegis.models.report import ReportRequest, ReportResult, ReportType

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)

#: 报告类型 → 默认标题
DEFAULT_TITLES: dict[str, str] = {
    ReportType.ASSET_LEDGER.value: "校园资产台账报告",
    ReportType.RISK_ASSESSMENT.value: "校园资产风险评估报告",
    ReportType.INCIDENT_INVESTIGATION.value: "安全事件调查报告",
    ReportType.METRIC_ACCEPTANCE.value: "CampusAegis 指标验收月报",
    ReportType.COMPLIANCE_AUDIT.value: "合规审计报告",
    ReportType.DAILY_BRIEF.value: "安全日报",
}

#: 报告类型 → 模板文件名
DEFAULT_TEMPLATES: dict[str, str] = {
    ReportType.ASSET_LEDGER.value: "asset_ledger.md.j2",
    ReportType.INCIDENT_INVESTIGATION.value: "incident_investigation.md.j2",
    ReportType.METRIC_ACCEPTANCE.value: "metric_acceptance.md.j2",
    ReportType.RISK_ASSESSMENT.value: "asset_ledger.md.j2",
    ReportType.COMPLIANCE_AUDIT.value: "metric_acceptance.md.j2",
    ReportType.DAILY_BRIEF.value: "asset_ledger.md.j2",
}


class ReportEngine:
    """报告生成引擎（含降级与重试）。"""

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container
        settings = container.settings if container is not None else None
        self.template_dir = Path(settings.reports.template_dir if settings else "config/report_templates")
        if not self.template_dir.is_absolute() and settings is not None:
            self.template_dir = settings.config_dir.parent / self.template_dir
        self.renderers: dict[str, Renderer] = {
            "markdown": MarkdownRenderer(template_dir=str(self.template_dir)),
            "chromium": ChromiumRenderer(),
        }
        self.max_retry = settings.reports.max_retry if settings else 3
        self.degrade_enabled = settings.reports.degrade_to_stat_template if settings else True
        self._results: list[ReportResult] = []

    # -- 生成 -------------------------------------------------------------------------
    def generate(self, request: ReportRequest, context: dict[str, Any] | None = None) -> ReportResult:
        result = ReportResult(report_id=request.report_id, status="rendering")
        watch = Stopwatch()
        template = self._resolve_template(request)
        payload = self._build_context(request, context or {})
        order = self._renderer_order(request)

        for renderer_name in order:
            renderer = self.renderers.get(renderer_name)
            if renderer is None:
                continue
            for attempt in range(1, self.max_retry + 1):
                result.attempts = attempt
                try:
                    content, ext = renderer.render(str(template), payload)
                    output_uri = self._save(request.report_id, content, ext)
                    result.status = "succeeded"
                    result.renderer_used = renderer_name
                    result.output_uri = output_uri
                    result.duration_ms = round(watch.elapsed_ms(), 3)
                    self._finish(result, request)
                    return result
                except CampusAegisError as exc:
                    logger.warning("渲染失败 renderer=%s attempt=%d err=%s", renderer_name, attempt, exc)
                    result.error = str(exc)
                    break  # 能力未实现 → 直接切换下一渲染器
                except Exception as exc:  # noqa: BLE001
                    logger.warning("渲染异常 renderer=%s attempt=%d err=%s", renderer_name, attempt, exc)
                    result.error = f"{type(exc).__name__}: {exc}"

        # 降级：结构化统计模板（§5.9）
        if self.degrade_enabled:
            try:
                content = self._render_stat_fallback(request, payload)
                result.status = "degraded"
                result.degraded = True
                result.renderer_used = "markdown_stat_fallback"
                result.output_uri = self._save(request.report_id, content, "md")
                result.duration_ms = round(watch.elapsed_ms(), 3)
                self._finish(result, request)
                return result
            except Exception as exc:  # noqa: BLE001
                result.error = f"fallback_failed: {exc}"

        result.status = "manual_fallback"
        result.duration_ms = round(watch.elapsed_ms(), 3)
        self._finish(result, request)
        return result

    def generate_from_args(self, args: dict[str, Any]) -> ReportResult:
        """MCP 工具 `report.generate` 入口（附录 C slowpath）。"""

        report_type = ReportType(str(args.get("type", "asset_ledger")))
        request = ReportRequest(
            report_id=str(args.get("report_id") or new_event_id("rpt")),
            report_type=report_type,
            template=str(args.get("template") or DEFAULT_TEMPLATES[report_type.value]),
            scope=dict(args.get("scope", {})),
            renderer=args.get("renderer", "auto"),
            callback_url=args.get("callback_url"),
            trace_id=args.get("trace_id"),
        )
        return self.generate(request, args.get("context"))

    # -- 内部 -------------------------------------------------------------------------
    def _resolve_template(self, request: ReportRequest) -> Path:
        candidate = Path(request.template)
        if candidate.is_absolute() and candidate.exists():
            return candidate
        path = self.template_dir / candidate.name
        if path.exists():
            return path
        default = self.template_dir / DEFAULT_TEMPLATES.get(request.report_type.value, "asset_ledger.md.j2")
        if default.exists():
            return default
        raise FileNotFoundError(f"报告模板不存在: {request.template}（目录 {self.template_dir}）")

    def _renderer_order(self, request: ReportRequest) -> list[str]:
        if request.renderer != "auto":
            return [request.renderer]
        configured = list(self.container.settings.reports.renderers) if self.container else ["markdown", "chromium"]
        ordered = [r for r in configured if r in self.renderers]
        # 框架阶段优先 Markdown（Chromium 为占位实现）
        return sorted(ordered, key=lambda name: 0 if name == "markdown" else 1)

    def _build_context(self, request: ReportRequest, context: dict[str, Any]) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "report_id": request.report_id,
            "title": context.get("title") or DEFAULT_TITLES.get(request.report_type.value, request.report_type.value),
            "scope": request.scope,
            "generated_at": utcnow().isoformat(),
            "renderer": request.renderer,
            "degraded": False,
            "stats": context.get("stats", {}),
            "metrics": context.get("metrics", {}),
            "shadow_items": context.get("shadow_items", []),
            "incident": context.get("incident", {}),
            "incident_id": context.get("incident_id", request.scope.get("incident_id")),
            "card": context.get("card", {}),
            "chain": context.get("chain", {"tactic_phases": [], "alerts_by_phase": {}, "confidence_by_phase": {}}),
            "sextuple_json": context.get("sextuple_json", "{}"),
            "trace_id": request.trace_id,
            "citations": context.get("citations", []),
            "period": context.get("period", utcnow().strftime("%Y-%m")),
        }
        payload.update({k: v for k, v in context.items() if k not in payload})
        payload = self._fill_graphrag(payload, request)
        return payload

    def _fill_graphrag(self, payload: dict[str, Any], request: ReportRequest) -> dict[str, Any]:
        """GraphRAG 动态段落填充（§5.9）；引用未通过核验的 LLM 段落不得进入报告（§5.7.2）。"""

        if self.container is None or "graphrag_paragraph" in payload:
            return payload
        # 证据上下文：优先带原文（模型才能给出真实摘录），可仅有 ID 列表。
        # 注：小参数云端模型（如 spark-x2.6-4b 实测）只能稳定处理单条证据；
        # 多条证据时仅取首条交给模型，其余证据的结论由统计模板段落承担（文档已注明）。
        evidence_items = [item for item in (payload.get("available_evidence") or []) if isinstance(item, dict) and item.get("id")]
        if evidence_items:
            item = evidence_items[0]
            template = (
                '{"conclusion":"一句话分析结论","confidence":0.9,'
                '"citations":[{"type":"evidence","ref":"' + str(item["id"]) + '","excerpt":"证据原文片段"}]}'
            )
            prompt = f"请输出JSON：{template}。事实：{str(item.get('text', ''))[:500]}。"
        else:
            stats_text = "；".join(f"{k}={v}" for k, v in (payload.get("stats") or {}).items()) or "无统计数据"
            template = '{"conclusion":"一句话分析结论","confidence":0.9,"citations":[]}'
            prompt = f"请输出JSON：{template}。事实：{stats_text}。"
        try:
            gateway = self.container.get("llm_gateway")
            response = gateway.call(
                prompt,
                schema={"conclusion": None, "confidence": None, "citations": None},
                purpose="report_generation",
            )
        except Exception as exc:  # noqa: BLE001 - 高负载降级
            logger.warning("GraphRAG 段落生成失败，降级为统计模板: %s", exc)
            payload["graphrag_paragraph"] = None
            payload["degraded"] = True
            return payload
        if response.citations_verified is False:
            # 无出处/引用无法核实的断言不进入正式报告，降级为统计模板段落
            logger.warning("报告 LLM 段落引用核验未通过，已降级（§5.7.2）")
            payload["graphrag_paragraph"] = None
            payload["citations"] = []
            payload["citations_verified"] = False
            payload["degraded"] = True
            return payload
        output = response.output if isinstance(response.output, dict) else {}
        paragraph = str(output.get("conclusion") or "").strip()
        if not paragraph:
            # 空段落不进入报告（避免空白章节），按降级处理
            payload["graphrag_paragraph"] = None
            payload["citations_verified"] = response.citations_verified
            payload["degraded"] = True
            return payload
        payload["graphrag_paragraph"] = paragraph
        payload["citations"] = list(output.get("citations") or [])
        payload["citations_verified"] = response.citations_verified
        return payload

    def _render_stat_fallback(self, request: ReportRequest, payload: dict[str, Any]) -> str:
        """结构化统计模板（不依赖大模型）。"""

        lines = [
            f"# {request.report_type.value} 报告（统计降级模板）",
            f"- 报告编号：{request.report_id}",
            f"- 生成时间：{payload['generated_at']}",
            f"- 范围：{request.scope}",
            "",
            "## 统计摘要",
        ]
        stats = payload.get("stats") or {}
        if stats:
            lines += [f"- {k}: {v}" for k, v in stats.items()]
        else:
            lines.append("- （无统计数据）")
        metrics = payload.get("metrics") or {}
        if metrics:
            lines += ["", "## 指标", *[f"- {k}: {v}" for k, v in metrics.items()]]
        lines += ["", "> 本报告为高负载降级渲染结果（§5.9），大模型段落已省略。"]
        return "\n".join(lines)

    def _save(self, report_id: str, content: str, ext: str) -> str:
        out_dir = Path("var/reports")
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / f"{report_id}.{ext}"
        path.write_text(content, encoding="utf-8")
        return path.as_posix()

    def _finish(self, result: ReportResult, request: ReportRequest) -> None:
        self._results.append(result)
        emit_metric(
            "m18.report_success",
            1.0 if result.status in {"succeeded", "degraded"} else 0.0,
            labels={"type": request.report_type.value, "renderer": result.renderer_used or "-", "status": result.status},
            trace_id=request.trace_id,
        )
        logger.info("报告生成 %s type=%s status=%s uri=%s", result.report_id, request.report_type.value, result.status, result.output_uri)

    def success_rate(self) -> float:
        if not self._results:
            return 1.0
        ok = sum(1 for r in self._results if r.status in {"succeeded", "degraded"})
        return round(ok / len(self._results), 4)

    def stats(self) -> dict[str, Any]:
        return {
            "reports": len(self._results),
            "success_rate": self.success_rate(),
            "by_status": {s: sum(1 for r in self._results if r.status == s) for s in {r.status for r in self._results}},
            "template_dir": str(self.template_dir),
        }