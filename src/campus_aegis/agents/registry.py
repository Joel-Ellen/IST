"""智能体角色注册表（设计方案 §6.1：6 角色，满足 M14 ≥5）。"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from campus_aegis.agents.base import AgentBase
from campus_aegis.core.constants import AGENT_ROLE_COUNT, AgentRoleCode
from campus_aegis.core.errors import ConfigurationError
from campus_aegis.core.plugin import Registry

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

ROLE_CLASSES: Registry[type[AgentBase]] = Registry("agent_role")


def _register_builtin() -> None:
    from campus_aegis.agents.roles import (
        AssessorAgent,
        AuditorAgent,
        OrchestratorAgent,
        ResponderAgent,
        ScoutAgent,
        SentinelAgent,
    )

    for cls in (OrchestratorAgent, ScoutAgent, AssessorAgent, SentinelAgent, ResponderAgent, AuditorAgent):
        ROLE_CLASSES.register(cls.role.value, cls, override=True)


class AgentRegistry:
    """角色注册表 + 实例工厂（每角色独立服务账号与 ABAC，§6.4 第 1 项）。"""

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container
        self.classes: Registry[type[AgentBase]] = Registry("agent_role")
        for name, cls in ROLE_CLASSES:
            self.classes.register(name, cls)
        self._instances: dict[str, AgentBase] = {}

    def roles(self) -> list[str]:
        return self.classes.names()

    def count(self) -> int:
        return self.classes.count()

    def describe(self) -> list[dict[str, Any]]:
        return [self.classes.get(name).describe() for name in self.roles()]

    def instance(self, role: str | AgentRoleCode, container: ServiceContainer | None = None) -> AgentBase:
        """获取角色实例（按容器缓存，保证记忆与轨迹连续）。"""

        key = role.value if isinstance(role, AgentRoleCode) else str(role)
        if key not in self._instances:
            cls = self.classes.get(key)
            self._instances[key] = cls(container or self.container)
        return self._instances[key]

    def all_instances(self) -> dict[str, AgentBase]:
        return {role: self.instance(role) for role in self.roles()}


AGENTS: Registry[type[AgentBase]] = ROLE_CLASSES


def build_agent_registry(container: ServiceContainer | None = None) -> AgentRegistry:
    registry = AgentRegistry(container)
    if registry.count() != AGENT_ROLE_COUNT:
        raise ConfigurationError(f"智能体角色数量应为 {AGENT_ROLE_COUNT}（§6.1 / M14），实际 {registry.count()}")
    return registry


_register_builtin()