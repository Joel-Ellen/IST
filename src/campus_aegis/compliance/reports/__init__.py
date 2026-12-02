"""高可靠报告引擎（设计方案 §5.9 / M18 ≥99%）。"""

from campus_aegis.compliance.reports.engine import ReportEngine
from campus_aegis.compliance.reports.renderers import ChromiumRenderer, MarkdownRenderer, Renderer

__all__ = ["ReportEngine", "Renderer", "MarkdownRenderer", "ChromiumRenderer"]