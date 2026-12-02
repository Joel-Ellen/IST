"""第三阶段：MulVAL 上下文风险定级（设计方案 §5.4.3，保 M6 ≥90%）。

把图谱中的 VLAN ACL 可达性、资产暴露面、CVE 属性与 BloodHound AD 权限关系转化为
Datalog 事实谓词（如 `hacl(zoneA, zoneB, tcp, 445)`、`vulExists(host, cve, service)`），
输入 MulVAL 逻辑推理机生成多跳攻击图，计算 PathReachability 参与 Rctx。

该式取代启发式加权，使"内网隔离区无可达路径的漏洞"不再被误排最高优先级。
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from pydantic import Field

from campus_aegis.core.logging import get_logger
from campus_aegis.models.base import AegisModel
from campus_aegis.models.graph import RelationType

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.graph.store import GraphStore
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class DatalogFact(AegisModel):
    """Datalog 事实谓词。"""

    predicate: str
    args: list[str] = Field(default_factory=list)

    def to_datalog(self) -> str:
        return f"{self.predicate}({', '.join(self.args)})."


#: MulVAL 常用谓词（§5.4.3）
PREDICATES: tuple[str, ...] = (
    "hacl",  # hacl(ZoneA, ZoneB, Proto, Port) 网络可达性
    "vulExists",  # vulExists(Host, CVE, Service)
    "vulProperty",  # vulProperty(CVE, Range, CVSS)
    "netInfo",  # netInfo(IP, Host, Interface)
    "privilegeLevel",  # privilegeLevel(Account, Priv)
    "hasAccount",  # hasAccount(Host, Account)
    "attackerLocated",  # attackerLocated(Zone)
    "canAccessHost",
    "execCode",  # 推理结论：获得执行权限
    "principalContains",  # AD 组关系（BloodHound）
)


@dataclass(slots=True)
class AttackPath:
    """攻击图路径（多跳）。"""

    hops: list[str]
    reachability: float
    rules_used: list[str] = field(default_factory=list)


class MulValReasoner:
    """MulVAL 事实生成与攻击图推理（推理机对接为占位）。"""

    def __init__(self, container: ServiceContainer | None = None, store: GraphStore | None = None) -> None:
        self.container = container
        self.store = store or (container.get("graph_store") if container else None)

    # -- 事实生成 ---------------------------------------------------------------------
    def facts_from_graph(self, *, zone_pairs: Iterable[tuple[str, str, str, int]] = ()) -> list[DatalogFact]:
        """从图谱与配置抽取 Datalog 事实。

        TODO(§5.4.3): 抽取 VLAN ACL / 防火墙策略（hacl）、CPE→CVE（vulExists）、
                      BloodHound AD 关系（principalContains / hasAccount）。
        """

        facts = [DatalogFact(predicate="hacl", args=[z1, z2, proto, str(port)]) for z1, z2, proto, port in zone_pairs]
        if self.store is not None:
            for edge in self.store.neighbors("", rel_types=[RelationType.IN_ZONE], direction="out", limit=0):
                facts.append(DatalogFact(predicate="netInfo", args=[edge.src_id, edge.dst_id, "graph"]))
        return facts

    def facts_for_asset(self, asset_id: str, cves: Iterable[str], *, zone: str = "unknown") -> list[DatalogFact]:
        facts = [DatalogFact(predicate="attackerLocated", args=["internet"])]
        facts += [DatalogFact(predicate="vulExists", args=[asset_id, cve, "service"]) for cve in cves]
        facts.append(DatalogFact(predicate="hacl", args=["internet", zone, "tcp", "443"]))
        # 主机所属分区：攻击图据此判断"分区可达 ⇒ 主机可达"
        facts.append(DatalogFact(predicate="inZone", args=[asset_id, zone]))
        return facts

    def to_datalog(self, facts: Iterable[DatalogFact]) -> str:
        return "\n".join(f.to_datalog() for f in facts)

    # -- 推理 -------------------------------------------------------------------------
    def build_attack_graph(self, facts: Iterable[DatalogFact]) -> dict[str, Any]:
        """由 Datalog 事实生成多跳攻击图（本地图推理；外部 MulVAL/XSB 未接入）。

        推理规则（MulVAL 核心子集）：
        - ``hacl(zoneA, zoneB, proto, port)``：攻击者可在分区间移动；
        - ``inZone(host, zone)``：分区可达 ⇒ 该分区内主机可达；
        - ``vulExists(host, cve, service)``：可达主机上的漏洞可被利用 → ``execCode``；
        - ``vulProperty(cve, range, cvss)``：按 CVSS 估计利用成功率（缺省 0.5）。

        返回 ``{engine, nodes, edges, paths, note}``；``paths`` 按可达性降序。
        """

        import networkx as nx

        zone_graph = nx.DiGraph()
        host_zone: dict[str, str] = {}
        vulns: dict[str, list[tuple[str, str]]] = {}
        vuln_cvss: dict[str, float] = {}
        attacker_zones: list[str] = []
        nodes: set[str] = set()
        edges: list[dict[str, Any]] = []

        for fact in facts:
            if fact.predicate == "hacl" and len(fact.args) >= 4:
                src, dst = fact.args[0], fact.args[1]
                zone_graph.add_edge(src, dst, proto=fact.args[2], port=fact.args[3])
                nodes.update({src, dst})
                edges.append({"source": src, "target": dst, "kind": "hacl",
                              "proto": fact.args[2], "port": fact.args[3]})
            elif fact.predicate == "inZone" and len(fact.args) >= 2:
                host_zone[fact.args[0]] = fact.args[1]
                nodes.add(fact.args[0])
            elif fact.predicate == "vulExists" and len(fact.args) >= 3:
                vulns.setdefault(fact.args[0], []).append((fact.args[1], fact.args[2]))
                nodes.add(fact.args[0])
            elif fact.predicate == "vulProperty" and len(fact.args) >= 3:
                try:
                    vuln_cvss[fact.args[0]] = float(fact.args[2]) / 10.0
                except ValueError:
                    continue
            elif fact.predicate == "attackerLocated" and fact.args:
                attacker_zones.append(fact.args[0])

        hosts_in_zone: dict[str, list[str]] = {}
        for host, zone in host_zone.items():
            hosts_in_zone.setdefault(zone, []).append(host)

        paths: list[AttackPath] = []
        for start in attacker_zones or ["internet"]:
            if start not in zone_graph:
                continue
            # BFS：分区级最短路径
            queue: list[tuple[str, list[str]]] = [(start, [start])]
            seen = {start}
            while queue:
                zone, hops = queue.pop(0)
                for host in hosts_in_zone.get(zone, ()):
                    for cve, service in vulns.get(host, ()):
                        success = vuln_cvss.get(cve, 0.5)
                        reach = round((1.0 / (1.0 + len(hops))) * success, 4)
                        paths.append(AttackPath(
                            hops=[*hops, host, f"execCode({host},{cve},{service})"],
                            reachability=reach,
                            rules_used=["hacl", "inZone", "vulExists", "execCode"],
                        ))
                        edges.append({"source": zone, "target": host, "kind": "reach_host"})
                for nxt in zone_graph.successors(zone):
                    if nxt not in seen:
                        seen.add(nxt)
                        queue.append((nxt, [*hops, nxt]))
        paths.sort(key=lambda p: p.reachability, reverse=True)
        return {
            "engine": "local_graph_reasoner",
            "note": "MulVAL 核心子集的本地图推理；外部 MulVAL/XSB Prolog 推理机未接入",
            "nodes": sorted(nodes | {p for path in paths for p in path.hops}),
            "edges": edges,
            "paths": [
                {"hops": path.hops, "reachability": path.reachability, "rules_used": path.rules_used}
                for path in paths
            ],
        }

    def path_reachability(self, source_zone: str, target_asset: str, *, facts: Iterable[DatalogFact] | None = None) -> float:
        """PathReachability ∈ [0,1]：源到目标的最优路径可达性（Rctx 因子 w3）。

        框架实现：基于 `hacl` 事实做可达性图搜索（BFS），按跳数衰减；
        生产实现应替换为 MulVAL 攻击图的路径概率乘积。
        """

        adjacency: dict[str, set[str]] = {}
        host_zone: dict[str, str] = {}
        for fact in facts or []:
            if fact.predicate == "hacl" and len(fact.args) >= 2:
                adjacency.setdefault(fact.args[0], set()).add(fact.args[1])
            elif fact.predicate == "inZone" and len(fact.args) >= 2:
                host_zone[fact.args[0]] = fact.args[1]
        if source_zone not in adjacency:
            return 0.0
        target_zone = host_zone.get(target_asset)
        visited = {source_zone}
        frontier = [(source_zone, 0)]
        best: float | None = None
        while frontier:
            node, depth = frontier.pop(0)
            # 目标可以是分区本身，或分区内的主机（MulVAL: inZone + hacl ⇒ 主机可达）
            if node == target_asset or (target_zone is not None and node == target_zone):
                score = 1.0 / (1.0 + depth)
                best = score if best is None else max(best, score)
                continue
            for nxt in adjacency.get(node, ()):  # noqa: PERF203
                if nxt not in visited:
                    visited.add(nxt)
                    frontier.append((nxt, depth + 1))
        return round(best or 0.0, 4)

    def what_if(self, blocked_edges: Iterable[tuple[str, str]], target_asset: str, *, facts: Iterable[DatalogFact]) -> dict[str, Any]:
        """MulVAL what-if：若阻断某边，攻击者是否仍可达核心资产（§5.7.2 卡片第③段）。"""

        base = self.path_reachability("internet", target_asset, facts=facts)
        blocked = set(blocked_edges)
        filtered = [f for f in facts if not (f.predicate == "hacl" and len(f.args) >= 2 and (f.args[0], f.args[1]) in blocked)]
        after = self.path_reachability("internet", target_asset, facts=filtered)
        return {"baseline": base, "after_block": after, "delta": round(base - after, 4), "blocked_edges": sorted(blocked)}