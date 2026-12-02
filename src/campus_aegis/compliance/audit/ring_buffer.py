"""采集端本地磁盘 Ring-Buffer（设计方案 §5.9：零丢包 + Kafka 三副本 acks=all）。

真实实现（不再是内存 deque 占位）：

- **分段追加落盘**：每条记录序列化为一行 JSON 追加到 ``segment-<n>.jsonl``；
  写后 ``flush + fsync``（``sync_each_write=True`` 默认），断电/进程崩溃后可从磁盘恢复；
- **跨进程消费游标**：``cursor.json`` 记录 ``{segment, consumed}``，``drain()`` 按段读取、
  更新游标并删除已消费段，保证"已读取即不重复"；重启后从游标继续；
- **容量上限**：总字节超过 ``ring_buffer_max_mb`` 时删除最旧未消费段并计入 ``dropped``
  （环形语义：容量满时最旧数据被新数据覆盖），这是明确的容量约束而非静默丢包；
- 段大小默认 8 MiB（可配置 ``segment_bytes``），避免单文件过大影响读取与删除。

限制（文档注明）：单机本地磁盘缓冲；跨机高可用仍依赖 Kafka 三副本；磁盘写满/受损
时的行为需要现场演练（不在本组件内伪造成功）。
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from campus_aegis.core.config import Settings
from campus_aegis.core.errors import ValidationError
from campus_aegis.core.logging import get_logger

logger = get_logger(__name__)

CURSOR_FILE = "cursor.json"


class DiskRingBuffer:
    """定长分段 + 游标消费的磁盘环形缓冲。"""

    def __init__(self, settings: Settings | None = None, *, capacity: int = 100000,
                 segment_bytes: int | None = None, sync_each_write: bool = True) -> None:
        self.settings = settings
        base = Path(settings.compliance.ring_buffer_dir) if settings else Path("var/ring_buffer")
        if settings is not None and not base.is_absolute():
            base = settings.config_dir.parent / base
        self.dir = base
        self.max_mb = settings.compliance.ring_buffer_max_mb if settings else 2048
        self.max_bytes = max(1, int(self.max_mb * 1024 * 1024))
        self.capacity = capacity
        self.segment_bytes = segment_bytes or min(8 * 1024 * 1024, max(64 * 1024, self.max_bytes // 8))
        self.sync_each_write = sync_each_write
        self.dropped = 0
        self.dir.mkdir(parents=True, exist_ok=True)
        self._segments = self._scan_segments()
        self._bytes = self._total_bytes()
        self._cursor = self._load_cursor()
        if self._segments is None:  # pragma: no cover - 初始化顺序保护
            self._segments = []

    # -- 文件与游标 -------------------------------------------------------------------
    def _segment_path(self, index: int) -> Path:
        return self.dir / f"segment-{index:08d}.jsonl"

    def _scan_segments(self) -> list[int]:
        indexes = []
        for path in self.dir.glob("segment-*.jsonl"):
            try:
                indexes.append(int(path.stem.split("-")[1]))
            except (IndexError, ValueError):
                continue
        return sorted(indexes)

    def _load_cursor(self) -> dict[str, int]:
        path = self.dir / CURSOR_FILE
        if path.exists():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                return {"segment": int(data.get("segment", 0)), "consumed": int(data.get("consumed", 0))}
            except (ValueError, TypeError):
                logger.warning("环形缓冲游标损坏，按从头消费处理: %s", path)
        return {"segment": 0, "consumed": 0}

    def _save_cursor(self) -> None:
        path = self.dir / CURSOR_FILE
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(self._cursor), encoding="utf-8")
        temporary.replace(path)

    def _current_segment(self) -> int:
        return self._segments[-1] if self._segments else 1

    def _ensure_current(self) -> int:
        if not self._segments:
            self._segments = [1]
        return self._segments[-1]

    def _total_bytes(self) -> int:
        total = 0
        for index in self._segments:
            path = self._segment_path(index)
            if path.exists():
                total += path.stat().st_size
        return total

    # -- 写入 -------------------------------------------------------------------------
    def write(self, record: dict[str, Any]) -> None:
        if not isinstance(record, dict):
            raise ValidationError("环形缓冲只接受 JSON 对象记录")
        try:
            line = json.dumps(record, ensure_ascii=False, sort_keys=True, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValidationError("环形缓冲记录必须包含有限 JSON 值") from exc
        index = self._ensure_current()
        path = self._segment_path(index)
        with path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(line + "\n")
            fh.flush()
            if self.sync_each_write:
                os.fsync(fh.fileno())
        self._bytes += len(line.encode("utf-8")) + 1
        if path.stat().st_size >= self.segment_bytes:
            self._segments.append(index + 1)
        self._enforce_capacity()

    def write_many(self, records: Iterable[dict[str, Any]]) -> int:
        count = 0
        for record in records:
            self.write(record)
            count += 1
        return count

    def _enforce_capacity(self) -> None:
        """超出 max_bytes 时删除最旧未消费段（环形覆盖，计入 dropped）。"""

        while self._bytes > self.max_bytes and len(self._segments) > 1:
            oldest = self._segments[0]
            if oldest >= self._current_segment():
                break
            path = self._segment_path(oldest)
            size = path.stat().st_size if path.exists() else 0
            lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
            # 只删除完全未消费的旧段；若游标仍在其中，先推进游标
            if self._cursor["segment"] <= oldest:
                consumed = self._cursor["consumed"] if self._cursor["segment"] == oldest else 0
                self.dropped += max(0, len(lines) - consumed)
                self._cursor = {"segment": oldest + 1, "consumed": 0}
                self._save_cursor()
            path.unlink(missing_ok=True)
            self._segments.remove(oldest)
            self._bytes = max(0, self._bytes - size)

    # -- 读取 -------------------------------------------------------------------------
    def drain(self, limit: int = 1000) -> list[dict[str, Any]]:
        """按游标顺序读取至多 ``limit`` 条，并推进/删除已消费段。"""

        if limit <= 0:
            return []
        items: list[dict[str, Any]] = []
        for index in list(self._segments):
            path = self._segment_path(index)
            if not path.exists():
                continue
            if index < self._cursor["segment"]:
                self._bytes = max(0, self._bytes - (path.stat().st_size if path.exists() else 0))
                path.unlink(missing_ok=True)
                self._segments.remove(index)
                continue
            skip = self._cursor["consumed"] if index == self._cursor["segment"] else 0
            lines = path.read_text(encoding="utf-8").splitlines()
            position = skip
            while position < len(lines) and len(items) < limit:
                try:
                    items.append(json.loads(lines[position]))
                except json.JSONDecodeError:
                    logger.warning("环形缓冲损坏行已跳过: %s:%d", path, position + 1)
                position += 1
            if position >= len(lines):
                # 整段消费完：删除并推进游标（保留当前写入段，避免与新写入竞争）
                if index < self._current_segment():
                    self._bytes = max(0, self._bytes - (path.stat().st_size if path.exists() else 0))
                    path.unlink(missing_ok=True)
                    self._segments.remove(index)
                    self._cursor = {"segment": index + 1, "consumed": 0}
                else:
                    self._cursor = {"segment": index, "consumed": position}
            else:
                self._cursor = {"segment": index, "consumed": position}
            self._save_cursor()
            if len(items) >= limit:
                break
        return items

    def flush_to_disk(self) -> str:
        """显式同步当前段（写入默认已 fsync；此方法供批量写入后强制落盘）。"""

        path = self._segment_path(self._ensure_current())
        if path.exists():
            with path.open("ab") as fh:
                fh.flush()
                os.fsync(fh.fileno())
        return str(path)

    # -- 观测 -------------------------------------------------------------------------
    def stats(self) -> dict[str, Any]:
        return {
            "buffered": self._buffered_records(),
            "capacity": self.capacity,
            "dropped": self.dropped,
            "bytes": self._bytes,
            "max_bytes": self.max_bytes,
            "segments": len(self._segments),
            "cursor": dict(self._cursor),
            "dir": str(self.dir),
        }

    def _buffered_records(self) -> int:
        total = 0
        for index in self._segments:
            path = self._segment_path(index)
            if not path.exists():
                continue
            count = len(path.read_text(encoding="utf-8").splitlines())
            if index == self._cursor["segment"]:
                count = max(0, count - self._cursor["consumed"])
            total += count
        return total
