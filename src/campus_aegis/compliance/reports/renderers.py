"""双渲染引擎（设计方案 §5.9：Headless Chromium / Markdown）。"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from campus_aegis.core.errors import NotImplementedCapabilityError


class Renderer(ABC):
    """渲染器接口。"""

    name: str = "abstract"

    @abstractmethod
    def render(self, template_path: str, context: dict[str, Any]) -> tuple[str, str]:
        """返回 (内容, 建议扩展名)。"""


class MarkdownRenderer(Renderer):
    """Markdown 渲染（Jinja2，框架默认可用）。"""

    name = "markdown"

    def __init__(self, *, template_dir: str = "config/report_templates") -> None:
        self.template_dir = template_dir

    def render(self, template_path: str, context: dict[str, Any]) -> tuple[str, str]:
        from pathlib import Path

        from jinja2 import Environment, FileSystemLoader, StrictUndefined

        path = Path(template_path)
        base = path.parent if path.parent.exists() else Path(self.template_dir)
        env = Environment(loader=FileSystemLoader(str(base)), undefined=StrictUndefined, autoescape=False, trim_blocks=True, lstrip_blocks=True)
        template = env.get_template(path.name)
        return template.render(**context), "md"


class ChromiumRenderer(Renderer):
    """Headless Chromium 渲染 PDF（占位）。

    TODO(§5.9): Playwright/Chromium headless 渲染 HTML → PDF；失败重试 3 次后转人工模板。
    """

    name = "chromium"

    def render(self, template_path: str, context: dict[str, Any]) -> tuple[str, str]:
        raise NotImplementedCapabilityError("ChromiumRenderer.render", "§5.9 双渲染引擎")