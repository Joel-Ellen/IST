"""PEP 2：数据中心/主机层 Cilium eBPF 网络策略（设计方案 §5.8.2）。

真实模式通过 Kubernetes API 管理 ``CiliumNetworkPolicy``（CRD）：

1. ``enforce``：GET 同名策略 → 存在则 PATCH ``spec``，不存在则 POST 创建；
   默认策略为"选中端点后仅允许 DNS 出向、拒绝其它入向/出向"（Cilium 语义下未列方向即拒绝）；
   可通过 ``params.policy_spec`` 显式覆盖，``params.deny``（CIDR 列表）只允许到这些 CIDR 的出向；
2. ``verify``：GET 策略确认存在；
3. ``rollback``：已有策略恢复原 spec；本次新建策略按 UID/资源版本前置条件删除。

边界：需要集群内 Cilium CRD 与具备最小权限的 ServiceAccount；未在真实 Cilium 集群验收。
"""

from __future__ import annotations

import hashlib
import time
from copy import deepcopy

from campus_aegis.core.logging import get_logger
from campus_aegis.zerotrust.pep.base import PepAction, PepExecutor, PepResult

logger = get_logger(__name__)

DEFAULT_DNS_EGRESS = [{
    "toEndpoints": [{"matchLabels": {"k8s-app": "kube-dns"}}],
    "toPorts": [{"ports": [{"port": "53", "protocol": "UDP"}, {"port": "53", "protocol": "TCP"}]}],
}]


class CiliumEbpfPolicy(PepExecutor):
    name = "cilium_ebpf"
    layer = "datacenter_host"
    design_ref = "§5.8.2 快路径 PEP2 / §5.8.1 微隔离"
    default_budget_ms = 1000

    def __init__(self, *, stub: bool = True, settings=None) -> None:
        super().__init__(stub=stub, settings=settings)
        self.checkpoint = None
        if not stub:
            self._require_config("cilium_api_server", "cilium_token")

    def _http(self):
        token = self.config.cilium_token.get_secret_value()
        return self._client(headers={"Authorization": f"Bearer {token}",
                                     "Accept": "application/json",
                                     "Content-Type": "application/json"})

    def _names(self, action: PepAction) -> tuple[str, str]:
        namespace = str(action.params.get("namespace") or self.config.cilium_namespace)
        raw = f"aegis-{action.target}".lower()
        safe = "".join(char if char.isalnum() or char == "-" else "-" for char in raw)
        digest = hashlib.sha256(action.target.encode()).hexdigest()[:6]
        name = f"{safe[:52].strip('-') or 'aegis'}-{digest}"
        return namespace, name

    def _collection_url(self, action: PepAction) -> str:
        namespace, _name = self._names(action)
        base = self.config.cilium_api_server.rstrip("/")
        return f"{base}/apis/cilium.io/v2/namespaces/{namespace}/ciliumnetworkpolicies"

    def _policy_body(self, action: PepAction) -> dict:
        namespace, name = self._names(action)
        selector = action.params.get("endpoint_selector") or {"matchLabels": {"app": action.target}}
        spec = action.params.get("policy_spec")
        if spec is None:
            deny = action.params.get("deny") or []
            egress = [{"toCIDR": [str(item) for item in deny]}] if deny else list(DEFAULT_DNS_EGRESS)
            spec = {"endpointSelector": selector, "ingress": [], "egress": egress}
        return {
            "apiVersion": "cilium.io/v2",
            "kind": "CiliumNetworkPolicy",
            "metadata": {"name": name, "namespace": namespace,
                         "labels": {"app.kubernetes.io/managed-by": "campus-aegis"}},
            "spec": spec,
        }

    # -- 执行 -------------------------------------------------------------------------
    def enforce(self, action: PepAction) -> PepResult:
        started = time.perf_counter()
        if self.stub:
            logger.info("[模拟] Cilium eBPF 策略下发 target=%s deny=%s", action.target, action.params.get("deny"))
            return PepResult(
                action_id=action.action_id, pep=self.name, status="simulated",
                latency_ms=round((time.perf_counter() - started) * 1000, 3),
                detail={"target": action.target, "deny": action.params.get("deny", [])},
                rollback_available=True,
            )
        client = self._http()
        try:
            collection = self._collection_url(action)
            body = self._policy_body(action)
            item_url = f"{collection}/{body['metadata']['name']}"
            existing = client.get(item_url)
            if existing.status_code == 200:
                original = existing.json()
                if "spec" not in original:
                    return self._failed(action, started, "Existing policy has no supported spec", target=action.target)
                if not action.params.get("cilium_created_policy"):
                    action.params.setdefault("cilium_original_spec", deepcopy(original["spec"]))
                if self.checkpoint is not None:
                    self.checkpoint(action, "prepared")
                patch = {"spec": body["spec"]}
                version = original.get("metadata", {}).get("resourceVersion")
                if version:
                    patch["metadata"] = {"resourceVersion": version}
                response = client.patch(item_url, json=patch,
                                        headers={"Content-Type": "application/merge-patch+json"})
                action_kind = "patched"
            elif existing.status_code == 404:
                action.params.setdefault("cilium_created_policy", True)
                if self.checkpoint is not None:
                    self.checkpoint(action, "prepared")
                response = client.post(collection, json=body)
                action_kind = "created"
            else:
                return self._failed(action, started, f"查询策略失败 HTTP {existing.status_code}",
                                    target=action.target)
            if response.status_code not in {200, 201, 202}:
                return self._failed(action, started, f"下发策略 HTTP {response.status_code}",
                                    response=response.text[:200], target=action.target)
            action.params["cilium_applied_spec"] = deepcopy(response.json().get("spec", body["spec"]))
            action.params["cilium_applied_uid"] = response.json().get("metadata", {}).get("uid")
            if self.checkpoint is not None:
                self.checkpoint(action, "applied")
            return PepResult(
                action_id=action.action_id, pep=self.name, status="applied",
                latency_ms=round((time.perf_counter() - started) * 1000, 3),
                detail={"target": action.target, "namespace": body["metadata"]["namespace"],
                        "policy": body["metadata"]["name"], "operation": action_kind,
                        "egress_rules": len(body["spec"].get("egress", []))},
                rollback_available=True,
            )
        except Exception as exc:  # noqa: BLE001
            return self._failed(action, started, f"{type(exc).__name__}: {exc}", target=action.target)
        finally:
            client.close()

    def rollback(self, action: PepAction) -> PepResult:
        started = time.perf_counter()
        if self.stub:
            return PepResult(action_id=action.action_id, pep=self.name, status="rolled_back",
                             detail={"target": action.target, "policy_removed": True})
        client = self._http()
        try:
            _namespace, name = self._names(action)
            if "cilium_original_spec" in action.params:
                if "cilium_applied_spec" not in action.params:
                    return self._failed(action, started, "Missing applied policy snapshot", target=action.target)
                operations = [{"op": "test", "path": "/spec", "value": action.params["cilium_applied_spec"]},
                              {"op": "replace", "path": "/spec", "value": action.params["cilium_original_spec"]}]
                if action.params.get("cilium_applied_uid"):
                    operations.insert(0, {"op": "test", "path": "/metadata/uid",
                                          "value": action.params["cilium_applied_uid"]})
                response = client.patch(
                    f"{self._collection_url(action)}/{name}",
                    json=operations,
                    headers={"Content-Type": "application/json-patch+json"},
                )
                if response.status_code != 200:
                    return self._failed(action, started, f"恢复策略 HTTP {response.status_code}", target=action.target)
                return PepResult(action_id=action.action_id, pep=self.name, status="rolled_back",
                                 detail={"target": action.target, "policy": name, "original_spec_restored": True})
            item_url = f"{self._collection_url(action)}/{name}"
            current = client.get(item_url)
            if current.status_code == 404:
                return PepResult(action_id=action.action_id, pep=self.name, status="rolled_back",
                                 detail={"target": action.target, "policy": name, "already_absent": True})
            if current.status_code != 200:
                return self._failed(action, started, f"查询策略 HTTP {current.status_code}", target=action.target)
            document = current.json()
            if not action.params.get("cilium_created_policy") or document.get("spec") != action.params.get("cilium_applied_spec"):
                return self._failed(action, started, "Policy ownership or content changed", target=action.target)
            metadata = document.get("metadata", {})
            if metadata.get("uid") != action.params.get("cilium_applied_uid"):
                return self._failed(action, started, "Policy object was replaced", target=action.target)
            if not metadata.get("uid") or not metadata.get("resourceVersion"):
                return self._failed(action, started, "Missing policy UID or resourceVersion", target=action.target)
            response = client.request("DELETE", item_url, json={"apiVersion": "v1", "kind": "DeleteOptions",
                "preconditions": {"uid": metadata["uid"], "resourceVersion": metadata["resourceVersion"]}})
            if response.status_code not in {200, 202, 204, 404}:
                return self._failed(action, started, f"删除策略 HTTP {response.status_code}",
                                    target=action.target)
            return PepResult(
                action_id=action.action_id, pep=self.name, status="rolled_back",
                latency_ms=round((time.perf_counter() - started) * 1000, 3),
                detail={"target": action.target, "policy": name,
                        "already_absent": response.status_code == 404},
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
            _namespace, name = self._names(action)
            response = client.get(f"{self._collection_url(action)}/{name}")
            present = response.status_code == 200
            return PepResult(
                action_id=action.action_id, pep=self.name,
                status="applied" if present else "failed",
                latency_ms=round((time.perf_counter() - started) * 1000, 3),
                detail={"target": action.target, "policy": name, "present": present},
            )
        except Exception as exc:  # noqa: BLE001
            return self._failed(action, started, f"{type(exc).__name__}: {exc}", target=action.target)
        finally:
            client.close()
