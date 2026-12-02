"""备份与恢复：一致性快照、清单哈希、篡改拒绝、恢复冲突与强制覆盖（§7.5）。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import ConflictError, ValidationError
from campus_aegis.platform.backup import BackupManager
from campus_aegis.platform.container import build_container


def isolated_settings(tmp_path: Path):
    """把全部 SQLite 路径指向 tmp 项目根，模拟一套完整部署。"""

    root = tmp_path / "project"
    (root / "config").mkdir(parents=True)
    # 复制一份最小配置，供备份覆盖 config 资产
    source = Path(__file__).resolve().parents[1] / "config"
    for relative in ("policies", "report_templates", "playbooks", "tasks"):
        src_dir = source / relative
        if src_dir.exists():
            import shutil

            shutil.copytree(src_dir, root / "config" / relative)
    (root / "config" / "settings.yaml").write_text("app:\n  name: Test\n", encoding="utf-8")

    settings = load_settings()
    settings.config_dir = root / "config"
    settings.app.data_dir = Path("var")
    settings.jobs.database_path = str(root / "var/jobs/jobs.sqlite3")
    settings.evidence.database_path = str(root / "var/evidence/evidence.sqlite3")
    settings.compliance.audit_database_path = str(root / "var/audit/audit.sqlite3")
    settings.fingerprint.identification_store_path = str(root / "var/identification/history.sqlite3")
    settings.ingestion.cursor_database_path = str(root / "var/ingestion/cursors.sqlite3")
    settings.zerotrust.approval_database_path = str(root / "var/zerotrust/approvals.sqlite3")
    settings.api.session_database_path = str(root / "var/auth/sessions.sqlite3")
    settings.bus.consumer_state_path = str(root / "var/bus/consumer.sqlite3")
    settings.graph.backend = "sqlite"
    settings.graph.sqlite_path = str(root / "var/graph/graph.sqlite3")
    settings.storage.business_database_url = None
    settings.jobs.database_url = None
    return settings, root


def seed_databases(settings, root: Path) -> None:
    """通过真实服务写入数据，确保备份确有内容。"""

    container = build_container(settings)
    container.get("approval_matrix").stats()  # 触发审批库建表
    from campus_aegis.core.constants import ActionLevel
    from campus_aegis.zerotrust.approval import ApprovalRequest

    container.get("approval_matrix").evaluate(
        ApprovalRequest(level=ActionLevel.L3_MAJOR, playbook="isolate_vlan", asset_ids=["a"], reason="backup test")
    )
    container.get("graph_store")  # 触发图库建表
    assert (root / "var/graph/graph.sqlite3").exists()


def test_backup_create_verify_and_manifest(settings, tmp_path):
    settings, root = isolated_settings(tmp_path)
    seed_databases(settings, root)
    manager = BackupManager(settings)
    target = tmp_path / "backups" / "b1"
    result = manager.create(target)
    assert result["files"] > 0
    manifest = json.loads((target / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["schema"] == "campus_aegis.backup.v1"
    kinds = {entry["kind"] for entry in manifest["entries"]}
    assert {"database", "config", "graph"} <= kinds
    verification = manager.verify(target)
    assert verification["ok"] is True and verification["files"] == result["files"]


def test_backup_tamper_detected(settings, tmp_path):
    settings, root = isolated_settings(tmp_path)
    seed_databases(settings, root)
    manager = BackupManager(settings)
    target = tmp_path / "backups" / "b2"
    manager.create(target)
    database_file = next((target / "databases").glob("*.sqlite3"))
    with database_file.open("ab") as fh:
        fh.write(b"tamper")
    verification = manager.verify(target)
    assert verification["ok"] is False
    assert any(p["problem"] in {"size_mismatch", "hash_mismatch"} for p in verification["problems"])


def test_restore_refuses_existing_without_force(settings, tmp_path):
    settings, root = isolated_settings(tmp_path)
    seed_databases(settings, root)
    manager = BackupManager(settings)
    target = tmp_path / "backups" / "b3"
    manager.create(target)
    with pytest.raises(ConflictError, match="--force"):
        manager.restore(target)


def test_restore_with_force_roundtrip(settings, tmp_path):
    settings, root = isolated_settings(tmp_path)
    seed_databases(settings, root)
    manager = BackupManager(settings)
    target = tmp_path / "backups" / "b4"
    manager.create(target)

    approvals = root / "var/zerotrust/approvals.sqlite3"
    approvals.unlink()  # 模拟数据丢失
    result = manager.restore(target, force=True)
    assert result["restored"] > 0 and approvals.exists()
    # 恢复后的审批数据仍在
    from campus_aegis.zerotrust.approval_store import ApprovalStore

    store = ApprovalStore(approvals)
    assert store.list()


def test_restore_rejects_tampered_backup(settings, tmp_path):
    settings, root = isolated_settings(tmp_path)
    seed_databases(settings, root)
    manager = BackupManager(settings)
    target = tmp_path / "backups" / "b5"
    manager.create(target)
    config_file = next((target / "config").rglob("*.yaml"))
    config_file.write_text("tampered: true\n", encoding="utf-8")
    with pytest.raises(ValidationError, match="校验失败"):
        manager.restore(target, force=True)


def test_backup_into_non_empty_target_rejected(settings, tmp_path):
    settings, root = isolated_settings(tmp_path)
    target = tmp_path / "backups" / "b6"
    target.mkdir(parents=True)
    (target / "leftover.txt").write_text("x", encoding="utf-8")
    with pytest.raises(ConflictError, match="非空"):
        BackupManager(settings).create(target)
