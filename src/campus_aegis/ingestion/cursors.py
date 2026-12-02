"""增量游标存储（设计方案 §4.6：每类真实服务连接需带增量游标，避免重复拉取与边界丢失）。

语义（at-least-once）：
- 游标在**一批记录完成解析与发布之后**才推进（由 :class:`PollingRunner` 编排），
  解析/发布失败不推进，下次重拉同一窗口；
- 时间戳类游标支持 ``overlap_seconds`` 重叠窗口（拉取 [value-overlap, now]，推进到批内
  最大时间戳），容忍边界时刻的记录迟到与时钟偏差；重叠导致的重复记录由下游质量稽核
  去重（§4.6 适配器容错语义）；
- 推进是单调的（时间戳/序列号只允许向前），回退需显式 ``allow_regression=True``
  （重放场景），并记录在案；
- 存储为 SQLite（与 jobs/consumer_inbox 同库模式），生产可换 PostgreSQL 业务库
  （与既有 migrate 机制一致，见 platform/database.py）。
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Literal

from pydantic import Field

from campus_aegis.core.errors import ConflictError, ValidationError
from campus_aegis.core.timeutils import utcnow
from campus_aegis.models.base import AegisModel
from campus_aegis.platform.database import connect, migrate

CursorKind = Literal["timestamp", "opaque", "sequence"]


class Cursor(AegisModel):
    """单个数据源的增量游标。

    - timestamp：ISO-8601 UTC 时间（``value`` 为 ``datetime.isoformat()``）；
    - opaque：外部 API 返回的任意游标串（分页 token / TAXII added_after / offset）；
    - sequence：单调递增序号（CDC 场景），``value`` 为十进制字符串。
    """

    source: str
    system: str
    kind: CursorKind
    value: str
    updated_at: datetime = Field(default_factory=utcnow)


class CursorStore:
    """SQLite 持久化游标存储（线程安全：每次操作独立短事务）。"""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        migrate(self.path, "ingestion_cursors", [[
            "CREATE TABLE IF NOT EXISTS cursors ("
            " source TEXT NOT NULL, system TEXT NOT NULL, kind TEXT NOT NULL,"
            " value TEXT NOT NULL, updated_at TEXT NOT NULL,"
            " PRIMARY KEY (source, system))",
        ]])

    # -- 读写 -------------------------------------------------------------------------
    def load(self, source: str, system: str = "") -> Cursor | None:
        with connect(self.path) as db:
            row = db.execute(
                "SELECT source, system, kind, value, updated_at FROM cursors WHERE source=? AND system=?",
                (source, system),
            ).fetchone()
        if row is None:
            return None
        return Cursor(
            source=row[0], system=row[1], kind=row[2], value=row[3],
            updated_at=datetime.fromisoformat(row[4]),
        )

    def save(self, cursor: Cursor, *, allow_regression: bool = False) -> bool:
        """保存并单调推进游标；返回是否发生了推进（False=未变化）。

        时间戳/序列号游标只允许向前（regression 需显式放行并用于重放）。
        """

        self._validate(cursor)
        previous = self.load(cursor.source, cursor.system)
        if previous is not None and not allow_regression and not self._ahead(cursor, previous):
            return False
        cursor = cursor.model_copy(deep=True, update={"updated_at": utcnow()})
        with connect(self.path) as db:
            db.execute(
                "INSERT OR REPLACE INTO cursors (source, system, kind, value, updated_at) VALUES (?, ?, ?, ?, ?)",
                (cursor.source, cursor.system, cursor.kind, cursor.value, cursor.updated_at.isoformat()),
            )
        return True

    def delete(self, source: str, system: str = "") -> bool:
        with connect(self.path) as db:
            db.execute("DELETE FROM cursors WHERE source=? AND system=?", (source, system))
            return db.total_changes > 0

    def list(self) -> list[Cursor]:
        with connect(self.path) as db:
            rows = db.execute(
                "SELECT source, system, kind, value, updated_at FROM cursors ORDER BY source, system"
            ).fetchall()
        return [
            Cursor(source=r[0], system=r[1], kind=r[2], value=r[3], updated_at=datetime.fromisoformat(r[4]))
            for r in rows
        ]

    def count(self) -> int:
        with connect(self.path) as db:
            return int(db.execute("SELECT COUNT(*) FROM cursors").fetchone()[0])

    # -- 内部 -------------------------------------------------------------------------
    @staticmethod
    def _ahead(candidate: Cursor, current: Cursor) -> bool:
        """判断候选游标是否严格前进（类型必须一致）。"""

        if candidate.kind != current.kind:
            raise ConflictError(
                f"游标类型不一致: {candidate.source}/{candidate.system} "
                f"现有 {current.kind}，提交 {candidate.kind}"
            )
        if candidate.kind == "timestamp":
            return _parse_ts(candidate.value) > _parse_ts(current.value)
        if candidate.kind == "sequence":
            return int(candidate.value) > int(current.value)
        return candidate.value != current.value  # opaque：内容变化即推进

    @staticmethod
    def _validate(cursor: Cursor) -> None:
        if not cursor.source or not isinstance(cursor.value, str) or not cursor.value:
            raise ValidationError("游标 source/value 必须为非空字符串")
        if cursor.kind == "timestamp":
            _parse_ts(cursor.value)
        elif cursor.kind == "sequence":
            try:
                int(cursor.value)
            except ValueError as exc:
                raise ValidationError(f"序列游标必须是十进制整数: {cursor.value!r}") from exc


def _parse_ts(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValidationError(f"时间戳游标必须是 ISO-8601: {value!r}") from exc
    if parsed.tzinfo is None:
        raise ValidationError(f"时间戳游标必须带时区（建议 UTC）: {value!r}")
    return parsed
