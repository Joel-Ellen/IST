"""NATS 低延迟指令通道接线（§6.2 / §5.8.2）。

覆盖 ``build_command_bus`` 三档构建、容器装配、``PlatformApp`` 生命周期与健康摘要、
``/ready`` 就绪门控以及 d1–d4 部署模式的 ``command_backend`` 接线。
"""

from __future__ import annotations

import sys

import pytest

from campus_aegis.core.config import load_settings
from campus_aegis.platform.bus import InMemoryEventBus, build_command_bus
from campus_aegis.platform.container import build_container
from campus_aegis.platform.nats_bus import NatsCommandBus
from conftest import CONFIG_DIR


def _settings_with_backend(settings, backend):
    isolated = settings.model_copy(deep=True)
    isolated.bus.command_backend = backend
    return isolated


def _client(container):
    from fastapi.testclient import TestClient

    from campus_aegis.api.app import create_app

    return TestClient(create_app(container=container))


# -- build_command_bus ----------------------------------------------------------------
def test_build_command_bus_none_returns_none(settings):
    assert build_command_bus(_settings_with_backend(settings, "none")) is None


def test_build_command_bus_memory_returns_in_memory(settings):
    bus = build_command_bus(_settings_with_backend(settings, "memory"))
    assert isinstance(bus, InMemoryEventBus)
    assert bus.backend == "memory"


def test_build_command_bus_nats_is_lazy_and_offline(settings):
    """构造 NatsCommandBus 不得联网，也不得导入 nats 客户端依赖。"""

    before = set(sys.modules)
    bus = build_command_bus(_settings_with_backend(settings, "nats"))
    assert isinstance(bus, NatsCommandBus)
    assert bus.backend == "nats"
    # 未 start()：无会话、未连接、未产生发布计数
    assert bus.ready() is False
    assert bus.stats()["published"] == 0
    assert bus.stats()["connected"] == 0
    imported = {name for name in set(sys.modules) - before if name == "nats" or name.startswith("nats.")}
    assert imported == set()


# -- 容器装配 -------------------------------------------------------------------------
def test_container_local_profile_has_no_command_bus(container):
    assert container.settings.bus.command_backend == "none"
    assert container.get("command_bus") is None


def test_container_memory_command_backend_builds_in_memory_bus(container):
    scoped = build_container(_settings_with_backend(container.settings, "memory"))
    assert isinstance(scoped.get("command_bus"), InMemoryEventBus)


# -- PlatformApp 生命周期与健康摘要 ---------------------------------------------------
def test_platform_app_memory_command_bus_starts_and_stops(container):
    from campus_aegis.platform.app import PlatformApp

    app = PlatformApp(settings=_settings_with_backend(container.settings, "memory"))
    app.start()
    try:
        assert isinstance(app.container.get("command_bus"), InMemoryEventBus)
        assert app.health()["command_bus"]["backend"] == "memory"
    finally:
        app.stop()


def test_platform_app_default_has_no_command_bus_and_keeps_fields(container):
    from campus_aegis.platform.app import PlatformApp

    app = PlatformApp(container=container)
    app.start()
    try:
        health = app.health()
        assert health["command_bus"] is None
        for key in ("version", "started", "deployment_mode", "env", "bus", "graph", "counts"):
            assert key in health
        assert health["started"] is True
        assert health["bus"]["backend"] == "memory"
        assert health["graph"]["backend"] == "memory"
    finally:
        app.stop()


# -- /ready 就绪门控 ------------------------------------------------------------------
class UnreadyBus(InMemoryEventBus):
    def ready(self):
        return False


class ReadyBus(InMemoryEventBus):
    def ready(self):
        return True


def test_ready_default_container_is_ok(container):
    with _client(container) as client:
        response = client.get("/ready")
    assert response.status_code == 200
    assert response.json()["ready"] is True
    assert response.json()["command_bus_ready"] is True


def test_ready_fails_when_command_bus_unready(container):
    container.register_instance("command_bus", UnreadyBus())
    with _client(container) as client:
        response = client.get("/ready")
    assert response.status_code == 503
    assert response.json()["ready"] is False
    assert response.json()["command_bus_ready"] is False


def test_ready_succeeds_with_ready_command_bus_stub(container):
    container.register_instance("command_bus", ReadyBus())
    with _client(container) as client:
        response = client.get("/ready")
    assert response.status_code == 200
    assert response.json()["command_bus_ready"] is True


# -- 部署模式接线 ---------------------------------------------------------------------
@pytest.mark.parametrize(
    "mode",
    ["d1_center_private_cloud", "d2_center_with_edge", "d3_hybrid_cloud", "d4_airgap"],
)
def test_deployment_modes_wire_nats_command_bus(monkeypatch, mode):
    monkeypatch.setenv("AEGIS__APP__RUNTIME_PROFILE", "production")
    configured = load_settings(CONFIG_DIR, mode=mode)
    assert configured.bus.command_backend == "nats"
    assert configured.bus.backend == "kafka"
