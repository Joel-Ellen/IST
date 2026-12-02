"""测试夹具：容器、配置、API 客户端（全部使用内存/桩实现，无需外部中间件）。"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from campus_aegis.core.config import Settings, load_settings

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG_DIR = REPO_ROOT / "config"


@pytest.fixture(autouse=True)
def isolate_evidence_database(tmp_path: Path, monkeypatch):
    """CLI-created containers must not write test records to the workspace database."""
    monkeypatch.setenv("AEGIS__EVIDENCE__DATABASE_PATH", str(tmp_path / "evidence.sqlite3"))
    monkeypatch.setenv("AEGIS__BUS__CONSUMER_STATE_PATH", str(tmp_path / "consumer.sqlite3"))


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]):
    """`slow` 标记默认跳过（长耗时实验）；`--slow` 或 `-m slow` 显式启用。"""

    marker_expr = config.getoption("-m") or ""
    if config.getoption("--slow", default=False) or "slow" in marker_expr:
        return
    skip_slow = pytest.mark.skip(reason="slow 实验用例默认跳过（用 --slow 或 -m slow 启用）")
    for item in items:
        if "slow" in item.keywords:
            item.add_marker(skip_slow)


def pytest_addoption(parser: pytest.Parser):
    parser.addoption("--slow", action="store_true", default=False, help="启用 slow 标记的长耗时实验用例")


@pytest.fixture(scope="session")
def settings() -> Settings:
    return load_settings(CONFIG_DIR)


@pytest.fixture()
def container(settings: Settings, tmp_path: Path) -> Any:
    from campus_aegis.platform.container import build_container

    isolated = settings.model_copy(deep=True)
    isolated.evidence.database_path = str(tmp_path / "evidence.sqlite3")
    isolated.zerotrust.approval_database_path = str(tmp_path / "approvals.sqlite3")
    isolated.zerotrust.receipt_database_path = str(tmp_path / "receipts.sqlite3")
    return build_container(isolated)


@pytest.fixture()
def api_client(container: Any) -> Any:
    from fastapi.testclient import TestClient

    from campus_aegis.api.app import create_app

    with TestClient(create_app(container=container)) as client:
        yield client


@pytest.fixture()
def task_files() -> list[Path]:
    return sorted((CONFIG_DIR / "tasks").glob("*.yaml"))


@pytest.fixture()
def playbook_files() -> list[Path]:
    return sorted((CONFIG_DIR / "playbooks").glob("*.yaml"))
