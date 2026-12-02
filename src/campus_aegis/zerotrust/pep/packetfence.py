"""PEP 1：接入网层 PacketFence RADIUS CoA / VLAN 重分配（设计方案 §5.8.2）。

真实模式（``zerotrust.pep.backend=real``）调用 PacketFence REST API：

1. ``GET /api/v1/node/{mac}`` 读取节点当前 VLAN（作为回滚依据，缓存在进程内）；
2. ``POST /api/v1/node/{mac}/reassign_vlan`` 将终端切入隔离 VLAN；
3. ``verify`` 重新读取节点 VLAN 确认生效；``rollback`` 恢复原 VLAN。

边界：PacketFence 版本/插件差异可能改变端点或字段；未在真实 PacketFence 上验收。
原 VLAN 缓存在进程内，进程重启后回滚需显式传 ``restore_vlan``。
"""

from __future__ import annotations

import time
from urllib.parse import quote

from campus_aegis.core.logging import get_logger
from campus_aegis.zerotrust.pep.base import PepAction, PepExecutor, PepResult

logger = get_logger(__name__)


class PacketFenceCoa(PepExecutor):
    name = "packetfence_coa"
    layer = "access_network"
    design_ref = "§5.8.2 快路径 PEP1 / §4.4 #5"
    default_budget_ms = 800

    def __init__(self, *, stub: bool = True, settings=None) -> None:
        super().__init__(stub=stub, settings=settings)
        self._original: dict[str, str] = {}
        if not stub:
            self._require_config("packetfence_base_url", "packetfence_username", "packetfence_password")

    def _http(self):
        cfg = self.config
        auth = (cfg.packetfence_username, cfg.packetfence_password.get_secret_value())
        return self._client(auth=auth, headers={"Accept": "application/json"})

    def _node_url(self, target: str) -> str:
        return f"{self.config.packetfence_base_url.rstrip('/')}/api/v1/node/{quote(target, safe='')}"

    # -- 执行 -------------------------------------------------------------------------
    def enforce(self, action: PepAction) -> PepResult:
        started = time.perf_counter()
        if self.stub:
            result = PepResult(
                action_id=action.action_id, pep=self.name, status="simulated",
                latency_ms=round((time.perf_counter() - started) * 1000, 3),
                detail={"target": action.target,
                        "vlan": action.params.get("action", "quarantine_vlan"),
                        "allow": action.params.get("allow", [])},
                rollback_available=True,
            )
            logger.info("[模拟] PacketFence CoA 隔离 target=%s budget=%dms", action.target, self.default_budget_ms)
            return result
        client = self._http()
        try:
            node_response = client.get(self._node_url(action.target))
            if node_response.status_code != 200:
                return self._failed(action, started, f"读取节点失败 HTTP {node_response.status_code}", target=action.target)
            node = node_response.json() if node_response.content else {}
            original_vlan = None
            if isinstance(node, dict):
                original_vlan = node.get("vlan") or (node.get("node_info") or {}).get("vlan")
            if original_vlan not in (None, ""):
                self._original[action.action_id] = str(original_vlan)
            vlan = str(action.params.get("vlan") or self.config.packetfence_quarantine_vlan)
            response = client.post(
                f"{self._node_url(action.target)}/reassign_vlan",
                json={"vlan": vlan},
                headers={"Content-Type": "application/json"},
            )
            if response.status_code not in {200, 201, 202, 204}:
                return self._failed(action, started, f"reassign_vlan HTTP {response.status_code}",
                                    response=response.text[:200], target=action.target)
            return PepResult(
                action_id=action.action_id, pep=self.name, status="applied",
                latency_ms=round((time.perf_counter() - started) * 1000, 3),
                detail={"target": action.target, "vlan": vlan, "original_vlan": original_vlan,
                        "endpoint": self._node_url(action.target)},
                rollback_available=True,
            )
        except Exception as exc:  # noqa: BLE001 - 失败必须转为 failed 回执（快路径不中断）
            return self._failed(action, started, f"{type(exc).__name__}: {exc}", target=action.target)
        finally:
            client.close()

    # -- 回滚 / 验证 ------------------------------------------------------------------
    def rollback(self, action: PepAction) -> PepResult:
        started = time.perf_counter()
        if self.stub:
            return PepResult(action_id=action.action_id, pep=self.name, status="rolled_back",
                             detail={"target": action.target, "restored": True})
        vlan = self._original.get(action.action_id) or action.params.get("restore_vlan")
        if not vlan:
            return self._failed(action, started, "缺少原 VLAN（进程重启后需显式 restore_vlan）",
                                target=action.target)
        client = self._http()
        try:
            response = client.post(
                f"{self._node_url(action.target)}/reassign_vlan",
                json={"vlan": str(vlan)},
                headers={"Content-Type": "application/json"},
            )
            if response.status_code not in {200, 201, 202, 204}:
                return self._failed(action, started, f"恢复 VLAN HTTP {response.status_code}", target=action.target)
            return PepResult(
                action_id=action.action_id, pep=self.name, status="rolled_back",
                latency_ms=round((time.perf_counter() - started) * 1000, 3),
                detail={"target": action.target, "restored_vlan": str(vlan)},
            )
        except Exception as exc:  # noqa: BLE001
            return self._failed(action, started, f"{type(exc).__name__}: {exc}", target=action.target)
        finally:
            client.close()

    def verify(self, action: PepAction, *, expect: str = "denied") -> PepResult:
        started = time.perf_counter()
        if self.stub:
            return PepResult(action_id=action.action_id, pep=self.name, status="simulated",
                             detail={"observed": expect, "simulated": True})
        client = self._http()
        try:
            response = client.get(self._node_url(action.target))
            if response.status_code != 200:
                return self._failed(action, started, f"验证读取节点失败 HTTP {response.status_code}",
                                    target=action.target)
            node = response.json() if response.content else {}
            current = str((node or {}).get("vlan") or "") if isinstance(node, dict) else ""
            quarantine = str(action.params.get("vlan") or self.config.packetfence_quarantine_vlan)
            isolated = current == quarantine
            return PepResult(
                action_id=action.action_id, pep=self.name,
                status="applied" if isolated else "failed",
                latency_ms=round((time.perf_counter() - started) * 1000, 3),
                detail={"target": action.target, "current_vlan": current, "expected_vlan": quarantine,
                        "isolated": isolated},
            )
        except Exception as exc:  # noqa: BLE001
            return self._failed(action, started, f"{type(exc).__name__}: {exc}", target=action.target)
        finally:
            client.close()
