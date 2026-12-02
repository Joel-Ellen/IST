"""PEP 注册表（三执行点并行下发，§5.8.2）。"""

from __future__ import annotations

from typing import TYPE_CHECKING

from campus_aegis.core.plugin import Registry
from campus_aegis.zerotrust.pep.base import PepExecutor
from campus_aegis.zerotrust.pep.cilium import CiliumEbpfPolicy
from campus_aegis.zerotrust.pep.openziti import OpenZitiSessionRevoker
from campus_aegis.zerotrust.pep.packetfence import PacketFenceCoa

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

PEP_REGISTRY: Registry[type[PepExecutor]] = Registry("pep")
PEP_REGISTRY.register("packetfence_coa", PacketFenceCoa)
PEP_REGISTRY.register("cilium_ebpf", CiliumEbpfPolicy)
PEP_REGISTRY.register("openziti_session", OpenZitiSessionRevoker)

#: 剧本工具名 → PEP 名映射（附录 C `tool:` 字段）
TOOL_TO_PEP: dict[str, str] = {
    "packetfence.coa": "packetfence_coa",
    "packetfence.coa_restore": "packetfence_coa",
    "cilium.ebpf_policy": "cilium_ebpf",
    "cilium.ebpf_policy_restore": "cilium_ebpf",
    "wazuh.active_response": "cilium_ebpf",
    "openziti.revoke_token": "openziti_session",
    "openziti.shorten_session": "openziti_session",
}


def build_pep_registry(container: ServiceContainer | None = None) -> Registry[PepExecutor]:
    """按配置实例化启用的 PEP（stub/real 由 `zerotrust.pep.backend` 决定）。"""

    settings = container.settings if container is not None else None
    enabled = set(settings.zerotrust.peps) if settings else set(PEP_REGISTRY.names())
    stub = (settings.zerotrust.pep.backend == "stub") if settings else True
    instances: Registry[PepExecutor] = Registry("pep_instance")
    for name in enabled:
        if name in PEP_REGISTRY:
            instance = PEP_REGISTRY.get(name)(stub=stub, settings=settings)
            if name == "cilium_ebpf" and not stub and container is not None:
                audit = container.get("audit_chain")

                def checkpoint(action, phase, audit=audit):
                    audit.append(category="response_command", actor="responder", action=f"cilium:{phase}",
                                 target=action.target, params={"pep_action": action.to_json_dict(), "phase": phase},
                                 trace_id=action.trace_id)

                instance.checkpoint = checkpoint
            instances.register(name, instance)
    return instances
