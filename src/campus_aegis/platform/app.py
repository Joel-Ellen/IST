"""平台应用引导：生命周期管理与健康摘要（§4.2 分层装配）。"""

from __future__ import annotations

from typing import Any

from campus_aegis.core.config import Settings, load_settings
from campus_aegis.core.errors import ConfigurationError
from campus_aegis.core.logging import get_logger, setup_logging
from campus_aegis.platform.container import ServiceContainer, build_container
from campus_aegis.version import __version__

logger = get_logger(__name__)


class PlatformApp:
    """平台运行时对象。

    生命周期：`bootstrap()` → `start()` → `stop()`。
    框架阶段仅装配内存实现；生产按 `Settings` 切换外部中间件。
    """

    def __init__(self, container: ServiceContainer | None = None, settings: Settings | None = None) -> None:
        self.container = container or build_container(settings or load_settings())
        self.settings = self.container.settings
        self._started = False

    @property
    def version(self) -> str:
        return __version__

    def bootstrap(self) -> PlatformApp:
        """预装配核心服务（总线 / 图存储 / 注册表 / 审计链）。"""

        setup_logging()
        try:
            self._enforce_production_graph_guardrail()
            if self.settings.app.runtime_profile == "production":
                self.container.get("masking_gateway")
            for name in ("event_bus", "graph_store", "adapter_registry", "tool_registry", "agent_registry", "playbook_registry", "audit_chain", "metric_catalog"):
                self.container.get(name)
        except Exception:
            # 装配失败不得泄漏此前已惰性创建的连接池/线程；释放失败也不能掩盖原始错误。
            try:
                self.container.close_resources()
            except Exception:
                logger.exception("bootstrap 失败后的资源释放失败")
            raise
        logger.info("bootstrap 完成: mode=%s services=%d", self.settings.app.deployment_mode.value, len(self.container.service_names()))
        return self

    def _enforce_production_graph_guardrail(self) -> None:
        """生产档必须使用持久化图后端（§5.2.3：亿边级图谱不可进程内易失存储）。

        放在 `bootstrap()`——它是 `create_app()` 与 `__enter__` 的最早生命周期入口，
        早于任何服务实例化；`start()` 也会调用，防止绕过 bootstrap 直接启动。
        真正的强制点是 `graph.store.build_graph_store`（构造 memory 后端时必然抛错）；
        这里保留重复检查只为让 bootstrap 在实例化任何服务之前尽早失败。
        """

        if self.settings.app.runtime_profile == "production" and self.settings.graph.backend == "memory":
            raise ConfigurationError(
                "Production profile requires a persistent graph backend (graph.backend=memory is not allowed)"
            )

    def start(self) -> PlatformApp:
        """启动事件总线、独立指令总线（若配置）与 CDC 图写入器。"""

        if self._started:
            return self
        self._enforce_production_graph_guardrail()
        bus = self.container.get("event_bus")
        command_bus = self.container.get("command_bus")
        if bus.backend == "kafka" and self.settings.graph.backend == "memory":
            raise ConfigurationError("Kafka graph consumption requires a persistent graph backend")
        cdc = self.container.get("graph_cdc")
        try:
            cdc.start()
            bus.start()
            if command_bus is not None and command_bus.backend != "memory":
                command_bus.start()
        except Exception:
            # 回滚失败不得掩盖原始启动错误；每一步独立兜底，保证 close_resources 必达。
            if command_bus is not None and command_bus.backend != "memory":
                try:
                    command_bus.stop()
                except Exception:
                    logger.exception("指令总线回滚失败")
            try:
                cdc.stop()
            except Exception:
                logger.exception("CDC 回滚失败")
            try:
                bus.stop()
            except Exception:
                logger.exception("事件总线回滚失败")
            try:
                self.container.close_resources()
            except Exception:
                logger.exception("启动失败后的资源释放失败")
            raise
        self._started = True
        logger.info("平台已启动 (%s)", self.version)
        return self

    def stop(self) -> None:
        if not self._started:
            # bootstrap 后未 start（或 start 已失败）也要释放已惰性创建的资源，
            # 否则连接池/文件句柄会泄漏到进程退出。
            self.container.close_resources()
            return
        try:
            self.container.get("graph_cdc").stop()
        finally:
            try:
                self.container.get("event_bus").stop()
            finally:
                try:
                    command_bus = self.container.get("command_bus")
                    if command_bus is not None and command_bus.backend != "memory":
                        command_bus.stop()
                finally:
                    try:
                        self.container.close_resources()
                    finally:
                        # 即使 close_resources 抛错也必须复位状态，避免僵尸“已启动”。
                        self._started = False
                        logger.info("平台已停止")

    def health(self) -> dict[str, Any]:
        """健康摘要（`aegis doctor` / `/health` 使用）。

        健康探针必须可降级：图统计（节点/边计数）失败时返回带 ``error`` 的 graph 段，
        不让整个探针抛异常（否则 `/health` 会 500，并触发误判的重启/摘流）。
        """

        bus = self.container.get("event_bus")
        command_bus = self.container.get("command_bus")
        graph_backend = self.settings.graph.backend
        store = None
        try:
            store = self.container.get("graph_store")
            graph_backend = store.backend
            graph = {"backend": graph_backend, "nodes": store.node_count(), "edges": store.edge_count()}
        except Exception as exc:  # noqa: BLE001 - 健康探针需汇总任意后端错误并降级
            if store is not None:
                graph_backend = getattr(store, "backend", graph_backend)
            graph = {"backend": graph_backend, "error": f"{type(exc).__name__}: {exc}"}
            logger.warning("图统计不可用，health 降级: %s", exc)
        return {
            "version": self.version,
            "started": self._started,
            "deployment_mode": self.settings.app.deployment_mode.value,
            "env": self.settings.app.env,
            "bus": {"backend": bus.backend, "stats": bus.stats()},
            "command_bus": None if command_bus is None else {"backend": command_bus.backend, "stats": command_bus.stats()},
            "graph": graph,
            "counts": {
                "adapters": self.container.get("adapter_registry").count(),
                "agents": self.container.get("agent_registry").count(),
                "mcp_tools": self.container.get("tool_registry").count(),
                "playbooks": self.container.get("playbook_registry").count(),
                "services": len(self.container.service_names()),
            },
        }

    def __enter__(self) -> PlatformApp:
        return self.bootstrap().start()

    def __exit__(self, *_exc: object) -> None:
        self.stop()
