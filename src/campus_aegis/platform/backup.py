"""平台备份与恢复（设计方案 §7.5 备份演练 / §4.5 部署运维）。

范围（如实声明）：
- **SQLite 数据库**：任务队列、证据、审计、识别历史、采集游标、审批、会话（按当前配置路径）；
- **图谱**：sqlite 后端直接复制库文件；memory/nebula/neo4j 后端调用快照导出（`graph.snapshot_tool`）；
- **模型产物**：`var/models/` 下的模型版本目录（含 manifest 与哈希）；
- **配置**：`config/` 全目录（settings/部署模式/策略/模板/剧本/任务契约）。

不在范围（文档注明）：PostgreSQL 业务库（应使用数据库原生备份/时间点恢复）、MinIO/Kafka/NATS
外部中间件数据、运行中的进程状态。

一致性约束：
- 备份前应停止写入（API/worker 停机或维护窗口）；SQLite 复制使用只读连接 + 一致性事务快照；
- 恢复默认拒绝覆盖已存在的目标文件（必须显式 ``--force``）；恢复前逐条校验哈希，
  任一不符则中止且不落盘；
- 备份目录原子生成（临时目录 → rename），清单记录每个文件的 SHA-256 与字节数。
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from campus_aegis.core.config import Settings
from campus_aegis.core.errors import ConflictError, ValidationError
from campus_aegis.core.logging import get_logger
from campus_aegis.version import SCHEMA_REVISION, __version__

logger = get_logger(__name__)

BACKUP_SCHEMA = "campus_aegis.backup.v1"
MANIFEST_NAME = "manifest.json"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _project_root(settings: Settings) -> Path:
    return settings.config_dir.parent


def _resolve(settings: Settings, configured: str | Path | None, default: str) -> Path | None:
    value = configured or default
    if not value:
        return None
    path = Path(value).expanduser()
    return path if path.is_absolute() else _project_root(settings) / path


def database_paths(settings: Settings) -> dict[str, Path | None]:
    """当前配置下应备份的 SQLite 数据库（PostgreSQL 配置返回 None 并由调用方报告不支持）。"""

    postgres = bool(settings.storage.business_database_url) or bool(settings.jobs.database_url)
    ids_default = str(Path(settings.app.data_dir) / "identification" / "history.sqlite3")
    return {
        "jobs": None if settings.jobs.database_url else _resolve(settings, settings.jobs.database_path, ""),
        "evidence": None if postgres else _resolve(settings, settings.evidence.database_path, ""),
        "audit": _resolve(settings, settings.compliance.audit_database_path, ""),
        "identification": None if postgres else _resolve(settings, settings.fingerprint.identification_store_path, ids_default),
        "cursors": _resolve(settings, settings.ingestion.cursor_database_path, ""),
        "approvals": _resolve(settings, settings.zerotrust.approval_database_path, ""),
        "sessions": _resolve(settings, settings.api.session_database_path, ""),
        "consumer_inbox": _resolve(settings, settings.bus.consumer_state_path, ""),
    }


def _sqlite_snapshot(source: Path, destination: Path) -> None:
    """用 SQLite 在线备份 API 取一致性快照（写入方短暂只读锁，不破坏 WAL）。"""

    destination.parent.mkdir(parents=True, exist_ok=True)
    src = sqlite3.connect(f"file:{source}?mode=ro", uri=True, timeout=30)
    try:
        dst = sqlite3.connect(destination)
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()


class BackupManager:
    """创建 / 校验 / 恢复平台备份。"""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.root = _project_root(settings)

    # -- 创建 -------------------------------------------------------------------------
    def create(self, target_dir: str | Path) -> dict[str, Any]:
        target = Path(target_dir).expanduser().resolve()
        if target.exists() and any(target.iterdir()):
            raise ConflictError(f"备份目标目录非空: {target}")
        target.parent.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix="aegis-backup-", dir=str(target.parent)))
        try:
            entries: list[dict[str, Any]] = []
            warnings: list[str] = []

            for name, path in database_paths(self.settings).items():
                if path is None:
                    warnings.append(f"{name}: 使用 PostgreSQL，需用数据库原生备份（本工具不覆盖）")
                    continue
                if not path.exists():
                    warnings.append(f"{name}: 数据库不存在，已跳过（{path}）")
                    continue
                relative = Path("databases") / f"{name}.sqlite3"
                _sqlite_snapshot(path, staging / relative)
                entries.append(self._entry(staging, relative, kind="database", source=str(path)))

            graph_backend = self.settings.graph.backend
            if graph_backend == "sqlite":
                graph_path = _resolve(self.settings, self.settings.graph.sqlite_path, "")
                if graph_path and graph_path.exists():
                    relative = Path("graph") / "graph.sqlite3"
                    _sqlite_snapshot(graph_path, staging / relative)
                    entries.append(self._entry(staging, relative, kind="graph", source=str(graph_path)))
            elif graph_backend in {"nebula", "neo4j"}:
                try:
                    from campus_aegis.graph.snapshot_tool import export

                    result = export(self._graph_store(), staging / "graph")
                    entries.append(self._entry(staging, Path("graph") / Path(result["file"]).name,
                                               kind="graph_snapshot", source=result["file"]))
                except Exception as exc:  # 图后端不可达不阻断其他数据的备份，但必须报告
                    warnings.append(f"graph: {graph_backend} 快照导出失败（{type(exc).__name__}: {exc}）")
            else:
                warnings.append(f"graph: {graph_backend} 为内存后端，无持久数据可备份")

            models_dir = _resolve(self.settings, None, str(Path(self.settings.app.data_dir) / "models"))
            if models_dir and models_dir.exists():
                for model_dir in sorted(p for p in models_dir.iterdir() if p.is_dir()):
                    for file in sorted(model_dir.rglob("*")):
                        if file.is_file():
                            relative = Path("models") / model_dir.name / file.relative_to(model_dir)
                            self._copy(file, staging / relative)
                            entries.append(self._entry(staging, relative, kind="model", source=str(file)))

            config_dir = self.settings.config_dir
            if config_dir.exists():
                for file in sorted(config_dir.rglob("*")):
                    if file.is_file() and "__pycache__" not in file.parts:
                        relative = Path("config") / file.relative_to(config_dir)
                        self._copy(file, staging / relative)
                        entries.append(self._entry(staging, relative, kind="config", source=str(file)))

            manifest = {
                "schema": BACKUP_SCHEMA,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "app_version": __version__,
                "schema_revision": SCHEMA_REVISION,
                "deployment_mode": self.settings.app.deployment_mode.value,
                "runtime_profile": self.settings.app.runtime_profile,
                "entries": entries,
                "warnings": warnings,
            }
            (staging / MANIFEST_NAME).write_text(json.dumps(manifest, ensure_ascii=False, indent=1), encoding="utf-8")
            if target.exists():
                target.rmdir()  # 空目录已确认
            staging.rename(target)
        except Exception:
            shutil.rmtree(staging, ignore_errors=True)
            raise
        logger.info("备份完成: %s（%d 个文件，%d 条警告）", target, len(entries), len(warnings))
        return {"target": str(target), "files": len(entries), "warnings": warnings,
                "created_at": manifest["created_at"]}

    # -- 校验 -------------------------------------------------------------------------
    def verify(self, backup_dir: str | Path) -> dict[str, Any]:
        manifest = self._load_manifest(Path(backup_dir).expanduser().resolve())
        problems: list[dict[str, str]] = []
        for entry in manifest["entries"]:
            path = Path(backup_dir) / entry["path"]
            if not path.exists():
                problems.append({"path": entry["path"], "problem": "missing"})
                continue
            if path.stat().st_size != entry["bytes"]:
                problems.append({"path": entry["path"], "problem": "size_mismatch"})
                continue
            if _sha256(path) != entry["sha256"]:
                problems.append({"path": entry["path"], "problem": "hash_mismatch"})
        return {"ok": not problems, "files": len(manifest["entries"]), "problems": problems,
                "created_at": manifest.get("created_at"), "app_version": manifest.get("app_version")}

    # -- 恢复 -------------------------------------------------------------------------
    def restore(self, backup_dir: str | Path, *, force: bool = False) -> dict[str, Any]:
        backup = Path(backup_dir).expanduser().resolve()
        manifest = self._load_manifest(backup)
        if manifest.get("schema") != BACKUP_SCHEMA:
            raise ValidationError(f"备份清单 schema 不受支持: {manifest.get('schema')}")
        verification = self.verify(backup)
        if not verification["ok"]:
            raise ValidationError(f"备份校验失败，拒绝恢复: {verification['problems'][:5]}")

        plan: list[tuple[Path, Path, dict[str, Any]]] = []
        for entry in manifest["entries"]:
            relative = Path(entry["path"])
            destination = self._destination_for(relative)
            if destination is None:
                continue
            plan.append((backup / relative, destination, entry))

        conflicts = [str(dst) for _src, dst, _e in plan if dst.exists() and not force]
        if conflicts:
            raise ConflictError(f"目标文件已存在，需显式 --force 覆盖: {conflicts[:5]}")

        restored = 0
        for source, destination, _entry in plan:
            destination.parent.mkdir(parents=True, exist_ok=True)
            temporary = destination.with_suffix(destination.suffix + ".restore-tmp")
            shutil.copyfile(source, temporary)
            temporary.replace(destination)
            restored += 1
        logger.info("恢复完成: %d 个文件（来源 %s）", restored, backup)
        return {"restored": restored, "backup": str(backup), "forced": force,
                "warnings": manifest.get("warnings", [])}

    # -- 内部 -------------------------------------------------------------------------
    @staticmethod
    def _load_manifest(backup: Path) -> dict[str, Any]:
        path = backup / MANIFEST_NAME
        if not path.exists():
            raise ValidationError(f"备份目录缺少 {MANIFEST_NAME}: {backup}")
        try:
            manifest = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValidationError("备份清单不是合法 JSON") from exc
        if not isinstance(manifest, dict) or not isinstance(manifest.get("entries"), list):
            raise ValidationError("备份清单结构非法")
        return manifest

    def _destination_for(self, relative: Path) -> Path | None:
        """把备份内相对路径映射回当前配置对应的目标位置（防目录穿越）。"""

        if relative.is_absolute() or ".." in relative.parts:
            raise ValidationError(f"备份条目路径非法: {relative}")
        parts = relative.parts
        if not parts:
            return None
        if parts[0] == "config":
            return self.settings.config_dir / Path(*parts[1:])
        if parts[0] == "databases" and len(parts) == 2:
            name = Path(parts[1]).stem
            path = database_paths(self.settings).get(name)
            if path is None:
                return None  # PostgreSQL 配置下跳过
            return path
        if parts[0] == "graph" and len(parts) == 2:
            if parts[1].startswith("graph-snapshot-") or parts[1].endswith(".json"):
                return None  # 快照文件仅作为原始资料保留，恢复走 snapshot_tool restore
            return _resolve(self.settings, self.settings.graph.sqlite_path, "")
        if parts[0] == "models":
            models_dir = _resolve(self.settings, None, str(Path(self.settings.app.data_dir) / "models"))
            return models_dir / Path(*parts[1:]) if models_dir else None
        return None

    @staticmethod
    def _copy(source: Path, destination: Path) -> None:
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)

    @staticmethod
    def _entry(root: Path, relative: Path, *, kind: str, source: str) -> dict[str, Any]:
        path = root / relative
        return {"path": relative.as_posix(), "kind": kind, "sha256": _sha256(path),
                "bytes": path.stat().st_size, "source": source}

    def _graph_store(self):
        from campus_aegis.platform.container import ServiceContainer

        return ServiceContainer(self.settings).get("graph_store")
