"""通用文件源读取器（设计方案 §4.4 #1 镜像流量本地接入；P1-1c 真实链路验证）。

把本地 JSONL 文件（每行一个 JSON 对象，Zeek JSON 日志格式）读入为 `RawRecord`
供采集管道（§4.2 L2）消费。设计约束：

- 坏行**跳过并计数**（不中断批处理，§4.6 适配器容错语义）；
- 读取统计（lines_read/bad_lines/bad_files/files_seen/records）暴露给 CLI 与测试核查；
- 文件读取显式 ``encoding="utf-8-sig"`` + ``errors="replace"``：剥离 Windows 导出的 BOM 头、
  把非 UTF-8 字节（GBK 注释/二进制碎片）降级为坏行而非崩溃；
- 单个文件不可读（权限/IO 错误）计入 ``bad_files`` 并继续下一个文件，不中断目录批处理；
- 零外部依赖：纯本地文件即可跑通（runtime_profile: local）。
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from campus_aegis.core.errors import ValidationError
from campus_aegis.core.logging import get_logger
from campus_aegis.ingestion.base import RawRecord

logger = get_logger(__name__)

#: 目录递归时识别的日志文件后缀（Zeek JSON 日志惯例为 conn.log，故含 .log）
DEFAULT_SUFFIXES: tuple[str, ...] = (".jsonl", ".log", ".json")


class JsonFileSource:
    """JSONL 文件源：单文件或目录（递归），逐行产出 `RawRecord`。

    Args:
        path: 文件或目录路径；目录按 `suffixes` 递归匹配并排序（保证可复现）。
        source: `RawRecord.source`（通常取适配器注册名，§4.4）。
        suffixes: 目录递归时的后缀过滤（默认 ``.jsonl/.log/.json``）。
        limit: 最多产出记录数（``<=0`` 表示不限）。
        encoding: 文件编码（默认 ``utf-8-sig``：兼容 BOM 头，无 BOM 时与 utf-8 行为一致；
            解码失败字节以 ``errors="replace"`` 降级为坏行）。
    """

    def __init__(
        self,
        path: str | Path,
        *,
        source: str,
        suffixes: tuple[str, ...] = DEFAULT_SUFFIXES,
        limit: int = 0,
        encoding: str = "utf-8-sig",
    ) -> None:
        self.path = Path(path)
        self.source = source
        self.suffixes = tuple(s.lower() for s in suffixes)
        self.limit = limit
        self.encoding = encoding
        self._stats: dict[str, int] = {"lines_read": 0, "bad_lines": 0, "bad_files": 0, "files_seen": 0, "records": 0}

    # -- 文件发现 ---------------------------------------------------------------------
    def files(self) -> list[Path]:
        """待读取文件清单（单文件直接使用；目录递归匹配后缀并排序）。"""

        if not self.path.exists():
            raise ValidationError(
                f"文件源路径不存在: {self.path}（--path 应指向 Zeek JSONL 文件或其所在目录，"
                "样例见 datasets/raw/sample-zeek/conn.log.jsonl）"
            )
        if self.path.is_file():
            return [self.path]
        found = (p for p in self.path.rglob("*") if p.is_file() and p.suffix.lower() in self.suffixes)
        return sorted(found)

    # -- 读取 ---------------------------------------------------------------------------
    def records(self) -> Iterator[RawRecord]:
        """逐行读取并封装为 `RawRecord`；坏行跳过并计入 ``stats["bad_lines"]``。

        容错（§4.6）：``errors="replace"`` 把非 UTF-8 字节降级为坏行（同文件其余行继续）；
        权限/IO 错误使整个文件不可读时计入 ``stats["bad_files"]`` 并继续下一个文件。
        """

        emitted = 0
        for file in self.files():
            if self.limit > 0 and emitted >= self.limit:
                return  # 限额已在文件边界满足：不再打开下一个文件（files_seen 不虚高）
            self._stats["files_seen"] += 1
            try:
                with file.open("r", encoding=self.encoding, errors="replace") as fh:
                    for lineno, line in enumerate(fh, start=1):
                        if self.limit > 0 and emitted >= self.limit:
                            return
                        self._stats["lines_read"] += 1
                        text = line.strip()
                        if not text:
                            continue  # 空行：不计坏行
                        payload = self._parse_line(text, file, lineno)
                        if payload is None:
                            continue
                        emitted += 1
                        self._stats["records"] += 1
                        yield RawRecord(source=self.source, payload=payload)
            except OSError as exc:  # 权限不足/被占用/IO 错误：跳过该文件，不中断批处理
                self._stats["bad_files"] += 1
                logger.warning("文件不可读已跳过（继续批处理）: %s (%s: %s)", file, type(exc).__name__, exc)

    def _parse_line(self, text: str, file: Path, lineno: int) -> dict[str, Any] | None:
        """解析单行 JSON；失败或非对象（如顶层数组）计坏行并返回 None。"""

        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            self._stats["bad_lines"] += 1
            logger.debug("坏 JSON 行已跳过: %s:%d (%s)", file, lineno, exc)
            return None
        if not isinstance(payload, dict):
            self._stats["bad_lines"] += 1
            logger.debug("非 JSON 对象行已跳过: %s:%d (type=%s)", file, lineno, type(payload).__name__)
            return None
        return payload

    # -- 统计 ---------------------------------------------------------------------------
    def stats(self) -> dict[str, int]:
        """读取统计快照：lines_read / bad_lines / bad_files / files_seen / records。"""

        return dict(self._stats)
