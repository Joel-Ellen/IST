"""日志：统一格式 + trace_id 贯穿（§7.3）。

框架阶段使用标准库 logging；生产可替换为 structlog / OpenTelemetry Logs（§9 可观测）。
"""

from __future__ import annotations

import logging
import os
import sys
from contextvars import ContextVar
from typing import TextIO

TRACE_ID_VAR: ContextVar[str] = ContextVar("trace_id", default="-")
TASK_ID_VAR: ContextVar[str] = ContextVar("task_id", default="-")
AGENT_VAR: ContextVar[str] = ContextVar("agent", default="-")

_FORMAT = "%(asctime)s | %(levelname)-7s | %(name)s | trace=%(trace_id)s task=%(task_id)s agent=%(agent)s | %(message)s"


class _ContextFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.trace_id = TRACE_ID_VAR.get()  # type: ignore[attr-defined]
        record.task_id = TASK_ID_VAR.get()  # type: ignore[attr-defined]
        record.agent = AGENT_VAR.get()  # type: ignore[attr-defined]
        return True


def setup_logging(level: str = "INFO", *, stream: TextIO | None = None) -> None:
    """初始化根日志器（幂等）。"""

    handler = logging.StreamHandler(stream or sys.stdout)
    handler.setFormatter(logging.Formatter(_FORMAT))
    handler.addFilter(_ContextFilter())

    root = logging.getLogger()
    root.setLevel(os.getenv("AEGIS_LOG_LEVEL", level).upper())
    for existing in list(root.handlers):
        root.removeHandler(existing)
    root.addHandler(handler)
    logging.getLogger("uvicorn.access").handlers = [handler]


def get_logger(name: str) -> logging.Logger:
    logger = logging.getLogger(name)
    if not any(isinstance(f, _ContextFilter) for f in logger.filters):
        logger.addFilter(_ContextFilter())
    return logger


def bind_context(*, trace_id: str | None = None, task_id: str | None = None, agent: str | None = None) -> None:
    """绑定当前上下文（供日志与指标打点复用）。"""

    if trace_id is not None:
        TRACE_ID_VAR.set(trace_id)
    if task_id is not None:
        TASK_ID_VAR.set(task_id)
    if agent is not None:
        AGENT_VAR.set(agent)