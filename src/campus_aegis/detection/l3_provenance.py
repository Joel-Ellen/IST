"""L3 因果层：溯源图四引擎（设计方案 §5.5.1，V1.1 融合四篇顶会论文）。

- UNICORN (NDSS'20)：WL 子树图草图流式溯源异常；
- KAIROS  (S&P'24) ：TGN 时序边重构误差（记忆模块更新节点时序嵌入，良性历史未见边获高异常分）；
- HOLMES  (S&P'19) ：HSG 战术阶段滤波（≥3 战术阶段 + 信息流威胁乘积 > Θapt）；
- CAPTAIN  (NDSS'25)：自适应规则。

溯源图统一编码：物理事件（DOOR_OPEN）、物联流（NET_FLOW）、主机 syscall（PROC_EXEC/FILE_WRITE）
经时间戳与 IP/MAC/房间实体对齐为有向时序异构图 Gprov=(V,E,T)。

框架阶段：WL 草图、KAIROS 未见边评分、HSG 阶段滤波为可运行的启发式实现；
真实模型（TGN 记忆模块、图草图流式合并）见各 TODO。
"""

from __future__ import annotations

import hashlib
import math
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta
from typing import Any

import networkx as nx
from pydantic import Field

from campus_aegis.core.constants import MIN_TACTIC_PHASES_FOR_CHAIN
from campus_aegis.core.errors import NotImplementedCapabilityError
from campus_aegis.core.logging import get_logger
from campus_aegis.models.base import AegisModel
from campus_aegis.models.detection import ProvenanceEvent, TacticPhase

logger = get_logger(__name__)


class ProvenanceGraph:
    """有向时序异构溯源图 Gprov=(V,E,T)。"""

    def __init__(self, *, max_events: int = 200000) -> None:
        self.graph = nx.MultiDiGraph()
        self._events: list[ProvenanceEvent] = []
        self.max_events = max_events

    def add_event(self, event: ProvenanceEvent) -> None:
        self._events.append(event)
        if len(self._events) > self.max_events:
            del self._events[: self.max_events // 4]
        if event.subject:
            self.graph.add_node(event.subject, domain=event.domain.value, kind="subject")
        if event.object:
            self.graph.add_node(event.object, domain=event.domain.value, kind="object")
        if event.subject and event.object:
            self.graph.add_edge(
                event.subject,
                event.object,
                key=event.event_id,
                event_type=event.event_type.value,
                ts=event.ts,
                domain=event.domain.value,
                device_uuid=event.device_uuid,
                room_id=event.room_id,
            )

    def add_many(self, events: Iterable[ProvenanceEvent]) -> int:
        count = 0
        for event in events:
            self.add_event(event)
            count += 1
        return count

    def window(self, start: datetime, end: datetime) -> list[ProvenanceEvent]:
        return [e for e in self._events if start <= e.ts <= end]

    def subgraph_around(self, node: str, *, hops: int = 2) -> nx.Graph:
        if node not in self.graph:
            return nx.Graph()
        radius = nx.ego_graph(self.graph.to_undirected(), node, radius=hops)
        return radius

    def stats(self) -> dict[str, Any]:
        by_type = Counter(e.event_type.value for e in self._events)
        by_domain = Counter(e.domain.value for e in self._events)
        return {
            "events": len(self._events),
            "nodes": self.graph.number_of_nodes(),
            "edges": self.graph.number_of_edges(),
            "by_type": dict(by_type),
            "by_domain": dict(by_domain),
        }


class UnicornSketch:
    """UNICORN：WL 子树图草图 + 流式异常检测（NDSS'20）。

    框架实现：WL 颜色精化 → 子树模式哈希直方图（草图）→ 与历史草图做卡方/余弦距离；
    新模式（历史未见子树）出现即提升异常分。
    TODO(§5.5.1): 接入真实 WL 子树草图流式合并与 sketch-based 频率估计。
    """

    name = "unicorn"
    design_ref = "§5.5.1 L3 / UNICORN NDSS 2020"

    def __init__(self, *, wl_rounds: int = 2) -> None:
        self.wl_rounds = wl_rounds
        self._history: Counter[str] = Counter()
        self._total = 0

    def wl_subtree_patterns(self, graph: nx.Graph) -> Counter[str]:
        """WL 颜色精化，返回子树模式频次。"""

        colors: dict[Any, str] = {n: str(graph.nodes[n].get("kind", "n")) for n in graph.nodes}
        patterns: Counter[str] = Counter()
        for _ in range(self.wl_rounds + 1):
            for node in graph.nodes:
                neighbors = sorted(colors.get(nb, "?") for nb in graph.neighbors(node))
                signature = f"{colors[node]}({','.join(neighbors)})"
                digest = hashlib.sha1(signature.encode()).hexdigest()[:12]
                patterns[digest] += 1
                colors[node] = digest
        return patterns

    def update(self, graph: nx.Graph) -> Counter[str]:
        patterns = self.wl_subtree_patterns(graph)
        self._history.update(patterns)
        self._total += sum(patterns.values())
        return patterns

    def score(self, graph: nx.Graph, *, novelty_weight: float = 1.0) -> tuple[float, list[str]]:
        """草图异常分：新颖子树模式占比。"""

        patterns = self.wl_subtree_patterns(graph)
        if not patterns:
            return 0.0, []
        novel = [p for p in patterns if self._history.get(p, 0) == 0]
        novelty = sum(patterns[p] for p in novel) / max(1, sum(patterns.values()))
        entropy = _entropy(list(patterns.values()))
        score = round(min(1.0, novelty_weight * novelty + 0.2 * min(1.0, entropy / 6.0)), 4)
        return score, novel[:10]


class KairosTgn:
    """KAIROS：TGN 时序边重构误差（S&P'24）。

    框架实现：以 (src,dst,event_type) 的历史出现频率与时间衰减构建"记忆"，
    良性历史未见边获得高异常分（与论文核心直觉一致）；
    TODO(§5.5.1): 接真实 TGN（记忆模块 + 时序消息传递）与离线评测门禁。
    """

    name = "kairos"
    design_ref = "§5.5.1 L3 / KAIROS IEEE S&P 2024"

    def __init__(self, *, decay_hours: float = 168.0) -> None:
        self.decay_hours = decay_hours
        self._memory: dict[tuple[str, str, str], list[datetime]] = defaultdict(list)

    def observe(self, event: ProvenanceEvent) -> None:
        if event.subject and event.object:
            self._memory[(event.subject, event.object, event.event_type.value)].append(event.ts)

    def anomaly_edges(self, events: Iterable[ProvenanceEvent], *, threshold: float = 0.7) -> list[dict[str, Any]]:
        """返回高异常分的时序边（供 HOLMES 关联与攻击链构建）。"""

        results: list[dict[str, Any]] = []
        for event in events:
            score = self.score_edge(event)
            if score >= threshold:
                results.append(
                    {
                        "event_id": event.event_id,
                        "src": event.subject,
                        "dst": event.object,
                        "event_type": event.event_type.value,
                        "ts": event.ts.isoformat(),
                        "anomaly_score": score,
                        "domain": event.domain.value,
                        "device_uuid": event.device_uuid,
                    }
                )
        return sorted(results, key=lambda item: item["anomaly_score"], reverse=True)

    def score_edge(self, event: ProvenanceEvent, *, now: datetime | None = None) -> float:
        if not event.subject or not event.object:
            return 0.0
        key = (event.subject, event.object, event.event_type.value)
        history = self._memory.get(key, [])
        moment = now or event.ts
        if not history:
            return 0.95  # 良性历史未见边 → 高异常分
        weight = 0.0
        for ts in history:
            age_h = max(0.0, (moment - ts).total_seconds() / 3600.0)
            weight += math.exp(-age_h / self.decay_hours)
        freq_score = 1.0 / (1.0 + weight)
        return round(min(0.99, freq_score), 4)

    def communities(self, graph: nx.Graph) -> dict[Any, int]:
        """Louvain 社区发现（输出精简攻击摘要图，§5.5.2）。"""

        if graph.number_of_nodes() == 0:
            return {}
        try:
            from networkx.algorithms.community import louvain_communities

            communities = louvain_communities(graph.to_undirected(), seed=42)
        except Exception as exc:  # pragma: no cover
            logger.warning("Louvain 社区发现失败: %s", exc)
            return {}
        return {node: idx for idx, members in enumerate(communities) for node in members}


class HolmesHsg:
    """HOLMES：HSG 高阶场景图 + 战术阶段滤波（S&P'19）。

    判定规则（§5.5.2）：连通子图至少跨越 3 个不同战术阶段，且累计信息流威胁乘积 > Θapt。
    """

    name = "holmes"
    design_ref = "§5.5.1 L3 / §5.5.2 / HOLMES IEEE S&P 2019"

    def __init__(self, *, theta_apt: float = 0.75, min_phases: int = MIN_TACTIC_PHASES_FOR_CHAIN) -> None:
        self.theta_apt = theta_apt
        self.min_phases = min_phases

    def filter_and_score(
        self, alerts: Sequence[Any], *, tactic_of: Any = None, threat_of: Any = None
    ) -> dict[str, Any]:
        """按战术阶段聚合并判定是否构成真实 APT/横向移动链。"""

        phases: dict[str, list[str]] = defaultdict(list)
        threat_product = 1.0
        for alert in alerts:
            tactic = tactic_of(alert) if tactic_of else _first_tactic(alert)
            threat = threat_of(alert) if threat_of else float(getattr(alert, "confidence", 0.5) or 0.5)
            if tactic is None:
                continue
            phases[str(tactic)].append(getattr(alert, "alert_id", str(alert)))
            threat_product *= max(0.01, threat)
        # 威胁乘积随阶段数归一（避免长链天然过小），再与 Θapt 比较
        normalized = threat_product ** (1.0 / max(1, len(phases)))
        qualifies = len(phases) >= self.min_phases and normalized > self.theta_apt
        return {
            "phases": dict(phases),
            "phase_count": len(phases),
            "threat_product": round(threat_product, 6),
            "threat_product_normalized": round(normalized, 4),
            "theta_apt": self.theta_apt,
            "min_phases": self.min_phases,
            "qualifies": qualifies,
        }


class CaptainAdaptive:
    """CAPTAIN：自适应规则（NDSS'25）。

    TODO(§5.5.1): 规则自适应生成与在线更新（结合校园误报预算 ≤200 条/日）。
    """

    name = "captain"
    design_ref = "§5.5.1 L3 / CAPTAIN NDSS 2025"

    def adapt(self, feedback: Iterable[dict[str, Any]]) -> dict[str, Any]:
        raise NotImplementedCapabilityError("CaptainAdaptive.adapt", self.design_ref)


class ProvenanceVerdict(AegisModel):
    """L3 输出：可疑场景子图 / 异常边流。"""

    window_start: datetime
    window_end: datetime
    unicorn_score: float = 0.0
    novel_patterns: list[str] = Field(default_factory=list)
    anomaly_edges: list[dict[str, Any]] = Field(default_factory=list)
    communities: dict[str, int] = Field(default_factory=dict)
    hsg: dict[str, Any] = Field(default_factory=dict)
    engine_versions: dict[str, str] = Field(default_factory=dict)


class ProvenanceLayer:
    """L3 因果层编排：四引擎串联输出 `ProvenanceVerdict`。"""

    def __init__(self, graph: ProvenanceGraph | None = None, *, theta_apt: float = 0.75) -> None:
        self.graph = graph or ProvenanceGraph()
        self.unicorn = UnicornSketch()
        self.kairos = KairosTgn()
        self.holmes = HolmesHsg(theta_apt=theta_apt)
        self.captain = CaptainAdaptive()

    def ingest(self, events: Iterable[ProvenanceEvent]) -> int:
        """写入溯源图（不立即更新 KAIROS 记忆：流式语义为"先判异常、后学习"）。"""

        return self.graph.add_many(list(events))

    def analyze(
        self,
        *,
        start: datetime,
        end: datetime | None = None,
        alerts: Sequence[Any] = (),
        focus_node: str | None = None,
    ) -> ProvenanceVerdict:
        moment = end or (start + timedelta(days=1))
        window_events = self.graph.window(start, moment)
        sub = self.graph.subgraph_around(focus_node, hops=2) if focus_node else self.graph.graph.to_undirected()
        if sub.number_of_nodes():
            unicorn_score, novel = self.unicorn.score(sub)
            self.unicorn.update(sub)
        else:
            unicorn_score, novel = 0.0, []
        anomaly_edges = self.kairos.anomaly_edges(window_events)
        for event in window_events:  # 判定后再纳入记忆（良性历史未见边获高异常分）
            self.kairos.observe(event)
        communities = {str(k): v for k, v in self.kairos.communities(sub).items()} if sub.number_of_nodes() else {}
        hsg = self.holmes.filter_and_score(alerts) if alerts else {}
        return ProvenanceVerdict(
            window_start=start,
            window_end=moment,
            unicorn_score=unicorn_score,
            novel_patterns=novel,
            anomaly_edges=anomaly_edges,
            communities=communities,
            hsg=hsg,
            engine_versions={e.name: e.design_ref for e in (self.unicorn, self.kairos, self.holmes, self.captain)},
        )


def _first_tactic(alert: Any) -> str | None:
    phases = getattr(alert, "tactic_phases", None)
    if phases:
        value = phases[0]
        return value.value if isinstance(value, TacticPhase) else str(value)
    return None


def _entropy(values: Sequence[float]) -> float:
    total = float(sum(values))
    if total <= 0:
        return 0.0
    return -sum((v / total) * math.log2(v / total) for v in values if v > 0)