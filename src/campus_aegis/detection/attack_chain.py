"""攻击链关联分析（设计方案 §5.5.2，M8 召回 ≥85%）。

流程：告警 → ATT&CK 技术映射（规则 tag + AttacKG/LLM 抽取补标）→ KAIROS TGN 异常边
→ HOLMES HSG（≥3 战术阶段 + 威胁乘积 > Θapt）→ Louvain 社区发现输出精简攻击摘要图
→ 战役聚类（同 C2/凭据/手法）形成 Incident/Campaign → 输出"缺失环节假设"交 Sentinel 狩猎。
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING, Any

import networkx as nx

from campus_aegis.core.constants import MIN_TACTIC_PHASES_FOR_CHAIN
from campus_aegis.core.errors import NotImplementedCapabilityError
from campus_aegis.core.ids import new_event_id
from campus_aegis.core.logging import get_logger
from campus_aegis.models.detection import Alert, AttackChain, Incident, TacticPhase

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)

#: ATT&CK technique → 战术阶段（告警只带技术编号时的可运行基线；完整映射由 AttacKG/LLM 补标）
TECHNIQUE_TO_TACTIC: dict[str, TacticPhase] = {
    "T1190": TacticPhase.INITIAL_ACCESS,
    "T1566": TacticPhase.INITIAL_ACCESS,
    "T1078": TacticPhase.INITIAL_ACCESS,
    "T1059": TacticPhase.EXECUTION,
    "T1203": TacticPhase.EXECUTION,
    "T1053": TacticPhase.PERSISTENCE,
    "T1505": TacticPhase.PERSISTENCE,
    "T1068": TacticPhase.PRIVILEGE_ESCALATION,
    "T1548": TacticPhase.PRIVILEGE_ESCALATION,
    "T1021": TacticPhase.LATERAL_MOVEMENT,
    "T1210": TacticPhase.LATERAL_MOVEMENT,
    "T1071": TacticPhase.COMMAND_AND_CONTROL,
    "T1105": TacticPhase.COMMAND_AND_CONTROL,
    "T1572": TacticPhase.COMMAND_AND_CONTROL,
    "T1041": TacticPhase.EXFILTRATION,
    "T1048": TacticPhase.EXFILTRATION,
}

#: 规则 tag → 战术阶段（可运行基线；AttacKG/LLM 补标见 TODO）
TAG_TO_TACTIC: dict[str, TacticPhase] = {
    "phishing": TacticPhase.INITIAL_ACCESS,
    "external_ip": TacticPhase.INITIAL_ACCESS,
    "exploit": TacticPhase.EXECUTION,
    "cmd_exec": TacticPhase.EXECUTION,
    "webshell": TacticPhase.PERSISTENCE,
    "scheduled_task": TacticPhase.PERSISTENCE,
    "privilege": TacticPhase.PRIVILEGE_ESCALATION,
    "uac_bypass": TacticPhase.PRIVILEGE_ESCALATION,
    "lateral": TacticPhase.LATERAL_MOVEMENT,
    "smb": TacticPhase.LATERAL_MOVEMENT,
    "rdp_bruteforce": TacticPhase.LATERAL_MOVEMENT,
    "c2": TacticPhase.COMMAND_AND_CONTROL,
    "beacon": TacticPhase.COMMAND_AND_CONTROL,
    "dns_tunnel": TacticPhase.COMMAND_AND_CONTROL,
    "exfil": TacticPhase.EXFILTRATION,
    "large_upload": TacticPhase.EXFILTRATION,
}


class TacticMapper:
    """告警 → ATT&CK 技术/战术映射。"""

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container

    def map(self, alert: Alert) -> list[TacticPhase]:
        """规则 tag 优先；无 tag 时按标题关键词粗映射。"""

        if alert.tactic_phases:
            return list(alert.tactic_phases)
        phases: list[TacticPhase] = []
        tags = {str(t).lower() for t in (alert.evidence_ids or [])}
        text = f"{alert.title} {alert.rule_id}".lower()
        for tag, tactic in TAG_TO_TACTIC.items():
            if tag in tags or tag.replace("_", " ") in text or tag in text:
                phases.append(tactic)
        # 告警只带 ATT&CK 技术编号（Suricata/Wazuh/导入标签）时按技术基线补战术
        for technique in alert.attck_ids:
            tactic = TECHNIQUE_TO_TACTIC.get(str(technique).upper())
            if tactic is not None:
                phases.append(tactic)
        ordered = list(dict.fromkeys(phases))
        alert.tactic_phases = ordered
        return ordered

    def map_with_attackg(self, alert: Alert) -> list[str]:
        """AttacKG 知识图 + LLM 抽取补标（占位，人工抽检）。

        TODO(§5.5.2): 接 AttacKG 图匹配与 LLM 抽取，输出 ATT&CK technique_id 列表。
        """

        raise NotImplementedCapabilityError("TacticMapper.map_with_attackg", "§5.5.2 ATT&CK 映射")


class AttackChainCorrelator:
    """攻击链关联器。"""

    def __init__(self, container: ServiceContainer | None = None, *, theta_apt: float = 0.75, min_phases: int = MIN_TACTIC_PHASES_FOR_CHAIN) -> None:
        self.container = container
        self.theta_apt = theta_apt
        self.min_phases = min_phases
        self.tactic_mapper = TacticMapper(container)

    # -- 关联 -------------------------------------------------------------------------
    def correlate(self, alerts: Sequence[Alert], *, anomaly_edges: Iterable[dict[str, Any]] = ()) -> list[AttackChain]:
        """按实体连通性聚类告警 → 构建攻击链 → HSG 判定。"""

        if not alerts:
            return []
        for alert in alerts:
            self.tactic_mapper.map(alert)
        graph = self._build_graph(alerts)
        chains: list[AttackChain] = []
        for component in nx.connected_components(graph.to_undirected()):
            member_alerts = [a for a in alerts if _entity_key(a) in component]
            if not member_alerts:
                continue
            chain = self._make_chain(member_alerts, component, anomaly_edges)
            chains.append(chain)
        logger.info("攻击链关联: 告警 %d → 链 %d（θapt=%.2f, 最少阶段=%d）", len(alerts), len(chains), self.theta_apt, self.min_phases)
        return chains

    def _build_graph(self, alerts: Sequence[Alert]) -> nx.Graph:
        graph = nx.Graph()
        keys = [_entity_key(a) for a in alerts]
        for key in keys:
            graph.add_node(key)
        # 同实体 / 共享证据即视为连通（§5.5.2 连通子图判定）
        for i in range(len(alerts)):
            for j in range(i + 1, len(alerts)):
                if _related(alerts[i], alerts[j]):
                    graph.add_edge(keys[i], keys[j])
        return graph

    def _make_chain(self, alerts: Sequence[Alert], component: set[str], anomaly_edges: Iterable[dict[str, Any]]) -> AttackChain:
        phases: list[TacticPhase] = []
        threat_product = 1.0
        for alert in alerts:
            phases.extend(alert.tactic_phases)
            threat_product *= max(0.01, float(alert.confidence or 0.5))
        distinct = list(dict.fromkeys(phases))
        normalized = threat_product ** (1.0 / max(1, len(distinct)))
        # 确定性 chain_id：同一告警集合重复关联得到同一 ID，避免 API 读路径每次生成新事件
        digest = hashlib.sha256(",".join(sorted(alert.alert_id for alert in alerts)).encode()).hexdigest()[:16]
        chain = AttackChain(
            chain_id=f"chain-{digest}",
            tactic_phases=distinct,
            alert_ids=[a.alert_id for a in alerts],
            edge_ids=[e.get("event_id", "") for e in anomaly_edges][:50],
            threat_product=round(normalized, 6),
            theta_apt=self.theta_apt,
            domains=list(dict.fromkeys(a.domain for a in alerts)),
            confidence=round(max((a.confidence for a in alerts), default=0.0), 4),
            evidence_ids=[ev for a in alerts for ev in a.evidence_ids][:20],
        )
        chain.evaluate()
        chain.missing_links = self._missing_links(distinct)
        locations = sorted({a.context.space_id for a in alerts if a.context and a.context.space_id})
        buildings = sorted({a.context.building_id for a in alerts if a.context and a.context.building_id})
        owner_orgs = sorted({a.context.owner_org_id for a in alerts if a.context and a.context.owner_org_id})
        earliest = min(alerts, key=lambda alert: alert.created_at)
        chain.summary_graph = {
            "entities": sorted(component),
            "alerts": len(alerts),
            "phases": [p.value for p in distinct],
            "locations": locations,
            "buildings": buildings,
            "owner_orgs": owner_orgs,
            "patient_zero": earliest.device_uuid or earliest.asset_id,
        }
        return chain

    @staticmethod
    def _missing_links(phases: Sequence[TacticPhase]) -> list[str]:
        """输出缺失环节假设，交 Sentinel 发起假设驱动狩猎（§5.5.2 链完整性）。"""

        ordered = list(TacticPhase)
        present = set(phases)
        missing = [p.value for p in ordered if p not in present]
        return [f"missing_tactic:{m}" for m in missing]

    # -- 战役聚类 ---------------------------------------------------------------------
    def cluster_campaigns(self, chains: Iterable[AttackChain], *, key: str = "c2") -> dict[str, list[str]]:
        """同 C2/凭据/手法聚类形成 Campaign（§5.5.2）。"""

        campaigns: dict[str, list[str]] = {}
        for chain in chains:
            indicator = str(chain.summary_graph.get(key) or chain.chain_id)
            campaigns.setdefault(indicator, []).append(chain.chain_id)
        return campaigns

    def open_incident(self, chains: Sequence[AttackChain], *, title: str | None = None) -> Incident:
        """由攻击链生成 Incident（含跨域标注与 Patient Zero 占位）。"""

        alerts = [a for c in chains for a in c.alert_ids]
        domains = list({d for c in chains for d in c.domains})
        affected_assets = sorted({entity for c in chains for entity in (c.summary_graph.get("entities") or [])})
        affected_locations = sorted({location for c in chains for location in (c.summary_graph.get("locations") or [])})
        incident_id = new_event_id("inc")
        for chain in chains:
            chain.incident_id = incident_id
        patient_zero = next(
            (c.summary_graph.get("patient_zero") for c in chains if c.summary_graph.get("patient_zero")), None
        )
        return Incident(
            incident_id=incident_id,
            title=title or f"跨域攻击链事件（{len(chains)} 条链，{len(domains)} 个域）",
            chain_ids=[c.chain_id for c in chains],
            alert_ids=alerts,
            affected_assets=affected_assets,
            affected_locations=affected_locations,
            patient_zero=patient_zero,
            domains=domains,
            confidence=round(max((c.confidence for c in chains), default=0.0), 4),
            evidence_ids=[ev for c in chains for ev in c.evidence_ids][:20],
        )


def _entity_key(alert: Alert) -> str:
    return alert.device_uuid or alert.asset_id or alert.alert_id


def _shares_indicator(a: Alert, b: Alert) -> bool:
    return bool(set(a.evidence_ids) & set(b.evidence_ids))


def _related(a: Alert, b: Alert) -> bool:
    same_trace = bool(a.trace_id and b.trace_id and a.trace_id == b.trace_id)
    return _entity_key(a) == _entity_key(b) or _shares_indicator(a, b) or same_trace
