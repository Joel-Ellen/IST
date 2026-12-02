"""检查点（设计方案 §6.2：状态快照持久化于 Redis/Kafka Checkpointer，支持崩溃续跑）。"""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any

from pydantic import Field

from campus_aegis.core.config import Settings
from campus_aegis.core.errors import NotImplementedCapabilityError
from campus_aegis.core.timeutils import utcnow
from campus_aegis.models.base import AegisModel


class Checkpoint(AegisModel):
    """任务状态快照。"""

    checkpoint_id: str
    task_id: str
    state: str
    step_index: int = 0
    payload: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=utcnow)
    backend: str = "memory"


class Checkpointer(ABC):
    """检查点存储接口。"""

    backend: str = "abstract"

    @abstractmethod
    def save(self, checkpoint: Checkpoint) -> Checkpoint: ...

    @abstractmethod
    def latest(self, task_id: str) -> Checkpoint | None: ...

    @abstractmethod
    def history(self, task_id: str) -> list[Checkpoint]: ...


class InMemoryCheckpointer(Checkpointer):
    backend = "memory"

    def __init__(self) -> None:
        self._store: dict[str, list[Checkpoint]] = {}

    def save(self, checkpoint: Checkpoint) -> Checkpoint:
        self._store.setdefault(checkpoint.task_id, []).append(checkpoint)
        return checkpoint

    def latest(self, task_id: str) -> Checkpoint | None:
        items = self._store.get(task_id)
        return items[-1] if items else None

    def history(self, task_id: str) -> list[Checkpoint]:
        return list(self._store.get(task_id, []))


class SqliteCheckpointer(Checkpointer):
    """SQLite 持久化检查点（§6.2 崩溃续跑；进程重启后仍可恢复）。

    表按自增序号保存不可变快照；同一 ``checkpoint_id`` 以不同内容重复写入会抛
    ``ConflictError``（检查点不可被静默改写）。生产可平滑替换为 Redis/Kafka 后端。
    """

    backend = "sqlite"

    def __init__(self, settings: Settings) -> None:
        import json
        from pathlib import Path

        from campus_aegis.platform.database import migrate

        path = Path(settings.agents.checkpoint_database_path).expanduser()
        self.path = path if path.is_absolute() else settings.config_dir.parent / path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        migrate(self.path, "agent_checkpoints", [[
            "CREATE TABLE IF NOT EXISTS checkpoints("
            " seq INTEGER PRIMARY KEY AUTOINCREMENT, checkpoint_id TEXT UNIQUE NOT NULL,"
            " task_id TEXT NOT NULL, state TEXT NOT NULL, step_index INTEGER NOT NULL,"
            " payload TEXT NOT NULL, created_at TEXT NOT NULL, backend TEXT NOT NULL)",
            "CREATE INDEX IF NOT EXISTS checkpoints_task ON checkpoints(task_id, seq)",
        ]])
        self._json = json

    def _encode(self, checkpoint: Checkpoint) -> str:
        from campus_aegis.core.errors import ValidationError

        try:
            return self._json.dumps(checkpoint.payload, ensure_ascii=False, sort_keys=True, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValidationError("Checkpoint payload must contain finite JSON values") from exc

    def save(self, checkpoint: Checkpoint) -> Checkpoint:
        from campus_aegis.core.errors import ConflictError
        from campus_aegis.platform.database import connect

        payload = self._encode(checkpoint)
        checkpoint = checkpoint.model_copy(update={"backend": self.backend})
        with connect(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                "SELECT payload FROM checkpoints WHERE checkpoint_id=?", (checkpoint.checkpoint_id,)
            ).fetchone()
            if existing:
                if existing[0] != payload:
                    raise ConflictError("Checkpoint ID reused with different payload")
                return checkpoint
            db.execute(
                "INSERT INTO checkpoints(checkpoint_id,task_id,state,step_index,payload,created_at,backend)"
                " VALUES (?,?,?,?,?,?,?)",
                (checkpoint.checkpoint_id, checkpoint.task_id, checkpoint.state, checkpoint.step_index,
                 payload, checkpoint.created_at.isoformat(), self.backend),
            )
        return checkpoint

    def _decode(self, row) -> Checkpoint:
        return Checkpoint(
            checkpoint_id=row["checkpoint_id"], task_id=row["task_id"], state=row["state"],
            step_index=row["step_index"], payload=self._json.loads(row["payload"]),
            created_at=datetime.fromisoformat(row["created_at"]), backend=row["backend"],
        )

    def latest(self, task_id: str) -> Checkpoint | None:
        from campus_aegis.platform.database import connect

        with connect(self.path) as db:
            row = db.execute(
                "SELECT * FROM checkpoints WHERE task_id=? ORDER BY seq DESC LIMIT 1", (task_id,)
            ).fetchone()
        return self._decode(row) if row else None

    def history(self, task_id: str) -> list[Checkpoint]:
        from campus_aegis.platform.database import connect

        with connect(self.path) as db:
            rows = db.execute(
                "SELECT * FROM checkpoints WHERE task_id=? ORDER BY seq", (task_id,)
            ).fetchall()
        return [self._decode(row) for row in rows]

    def resumable_tasks(self) -> list[dict[str, Any]]:
        """每个任务的最后一个检查点（崩溃后扫描续跑入口）。"""

        from campus_aegis.platform.database import connect

        with connect(self.path) as db:
            rows = db.execute(
                "SELECT c.task_id, c.state, c.step_index, c.created_at FROM checkpoints c"
                " JOIN (SELECT task_id, MAX(seq) AS seq FROM checkpoints GROUP BY task_id) m"
                " ON c.task_id=m.task_id AND c.seq=m.seq ORDER BY c.created_at DESC"
            ).fetchall()
        return [
            {"task_id": row["task_id"], "state": row["state"], "step_index": row["step_index"],
             "created_at": row["created_at"]}
            for row in rows
        ]


class RedisCheckpointer(Checkpointer):
    """Redis 检查点（生产实现占位，§6.2）。"""

    backend = "redis"

    def __init__(self, settings: Settings) -> None:
        self.url = settings.storage.redis_url

    def save(self, checkpoint: Checkpoint) -> Checkpoint:
        raise NotImplementedCapabilityError("RedisCheckpointer.save", "§6.2 Checkpointer")

    def latest(self, task_id: str) -> Checkpoint | None:
        raise NotImplementedCapabilityError("RedisCheckpointer.latest", "§6.2 Checkpointer")

    def history(self, task_id: str) -> list[Checkpoint]:
        raise NotImplementedCapabilityError("RedisCheckpointer.history", "§6.2 Checkpointer")


class KafkaCheckpointer(Checkpointer):
    """Kafka 检查点主题（生产实现占位；附录 B `checkpoint: kafka:task-checkpoints/<task_id>`）。"""

    backend = "kafka"

    def __init__(self, settings: Settings) -> None:
        self.topic = settings.bus.topic_checkpoints

    def save(self, checkpoint: Checkpoint) -> Checkpoint:
        raise NotImplementedCapabilityError("KafkaCheckpointer.save", "§6.2 / 附录 B")

    def latest(self, task_id: str) -> Checkpoint | None:
        raise NotImplementedCapabilityError("KafkaCheckpointer.latest", "§6.2 / 附录 B")

    def history(self, task_id: str) -> list[Checkpoint]:
        raise NotImplementedCapabilityError("KafkaCheckpointer.history", "§6.2 / 附录 B")


def build_checkpointer(settings: Settings) -> Checkpointer:
    backend = settings.agents.checkpointer_backend
    if backend == "memory":
        return InMemoryCheckpointer()
    if backend == "sqlite":
        return SqliteCheckpointer(settings)
    if backend == "redis":
        return RedisCheckpointer(settings)
    if backend == "kafka":
        return KafkaCheckpointer(settings)
    raise NotImplementedCapabilityError(f"checkpointer_backend={backend}", "§6.2")