"""未知/影子资产发现（设计方案 §5.1.3，M3：召回 ≥90% / 误报 ≤5%）。

五路差分：
  1) 台账差分  S_shadow = A_observed \\ A_ledger（Zeek 活跃实体 − NetBox 备案）
  2) 扫描差分  周期扫描 − 上期 − ITSM 变更工单（排除计划内上线）
  3) 私接 NAT 检测  IP ID 单调性 / TCP 时间戳斜率偏差 / TTL 跳数异常减 1
  4) rogue 服务/认证差分  未授权 DHCP、未注册 AP、802.1X 拒绝中的陌生 MAC/OUI 聚类
  5) FlowPrint 半监督簇过滤  与已走访客 Portal 认证的合法簇比对，过滤临时合法访客
误报控制：变更工单关联 + 7 天观察窗二次确认；候选经 Scout 低扰复核（L1 档 ≤50 pps）。
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
from typing import TYPE_CHECKING, Any

from pydantic import Field

from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.models.base import AegisModel

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class ShadowReason(str, Enum):
    LEDGER_DIFF = "ledger_diff"
    SCAN_DIFF = "scan_diff"
    ROGUE_NAT = "rogue_nat"
    ROGUE_SERVICE = "rogue_service"
    FLOWPRINT_CLUSTER = "flowprint_cluster"
    BEHAVIOR_OUTLIER = "behavior_outlier"  # JA4/通信周期与同房间资产群体离群（UEBA 辅助）


class CandidateStatus(str, Enum):
    NEW = "new"
    OBSERVING = "observing"  # 7 天观察窗
    CONFIRMED = "confirmed"  # 确认为影子资产 → 提交纳管工单
    EXPLAINED = "explained"  # 变更工单解释（计划内上线）
    DISMISSED = "dismissed"  # 合法访客簇过滤


class ShadowCandidate(AegisModel):
    """影子资产候选。"""

    candidate_id: str
    device_uuid: str | None = None
    mac: str | None = None
    ips: list[str] = Field(default_factory=list)
    oui: str | None = None
    reasons: list[ShadowReason] = Field(default_factory=list)
    confidence: float = 0.0
    status: CandidateStatus = CandidateStatus.NEW
    first_seen: datetime = Field(default_factory=utcnow)
    last_seen: datetime = Field(default_factory=utcnow)
    observation_deadline: datetime | None = None
    change_ticket_id: str | None = None
    evidence_ids: list[str] = Field(default_factory=list)
    switch_port: str | None = None
    room_hint: str | None = None
    nat_downstream_devices: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)

    def add_reason(self, reason: ShadowReason, evidence_id: str | None = None) -> None:
        if reason not in self.reasons:
            self.reasons.append(reason)
        if evidence_id and evidence_id not in self.evidence_ids:
            self.evidence_ids.append(evidence_id)


@dataclass(slots=True)
class NatSignals:
    """私接 NAT 检测信号（§5.1.3 第 3 路）。"""

    ip_id_monotonic_violation: float = 0.0  # IP ID 单调性违反比例
    tcp_timestamp_slope_dev: float = 0.0  # TCP 时间戳斜率偏差
    ttl_hop_anomaly_decrement: int = 0  # TTL 跳数异常减 1
    distinct_ttl_values: int = 0


class LedgerDiffDetector:
    """第 1 路：台账差分（A_observed − A_ledger）。"""

    name = ShadowReason.LEDGER_DIFF

    def detect(self, observed: Iterable[str], ledger: Iterable[str]) -> set[str]:
        return set(observed) - set(ledger)


class ScanDiffDetector:
    """第 2 路：扫描差分（本期 − 上期 − 变更工单）。"""

    name = ShadowReason.SCAN_DIFF

    def detect(
        self,
        current: Iterable[str],
        previous: Iterable[str],
        change_tickets: Iterable[str] | None = None,
        ledger: Iterable[str] | None = None,
    ) -> set[str]:
        """本期 − 上期 − 变更工单 − 已备案台账。

        说明：已在台账中的实体即使"本期新出现"也不属于影子资产（可能是新上线服务/端口变化），
        否则会显著抬高误报率（§5.1.3 第 2 路差分的口径澄清）。
        """

        tickets = set(change_tickets or [])
        registered = set(ledger or ())
        return (set(current) - set(previous)) - tickets - registered


class RogueNatDetector:
    """第 3 路：私接 NAT 检测（V1.1 新增）。"""

    name = ShadowReason.ROGUE_NAT

    def __init__(self, *, ip_id_threshold: float = 0.3, slope_threshold: float = 0.2) -> None:
        self.ip_id_threshold = ip_id_threshold
        self.slope_threshold = slope_threshold

    def detect(self, signals: NatSignals) -> bool:
        hits = 0
        if signals.ip_id_monotonic_violation > self.ip_id_threshold:
            hits += 1
        if signals.tcp_timestamp_slope_dev > self.slope_threshold:
            hits += 1
        if signals.ttl_hop_anomaly_decrement >= 1:
            hits += 1
        return hits >= 2  # 至少两项信号同时成立，压低误报

    @staticmethod
    def from_packets(packets: Sequence[dict[str, Any]]) -> NatSignals:
        """从被动报文序列估计 NAT 信号（框架实现：可直接运行的粗粒度统计）。"""

        ip_ids = [int(p.get("ip_id")) for p in packets if p.get("ip_id") is not None]
        violations = sum(1 for a, b in zip(ip_ids, ip_ids[1:], strict=False) if b < a)
        ttls = [int(p.get("ttl")) for p in packets if p.get("ttl") is not None]
        slopes = [
            float(p["tcp_ts"]) - float(q["tcp_ts"])
            for p, q in zip(packets, packets[1:], strict=False)
            if p.get("tcp_ts") is not None and q.get("tcp_ts") is not None
        ]
        slope_dev = 0.0
        if len(slopes) > 1:
            mean = sum(slopes) / len(slopes)
            slope_dev = sum(abs(s - mean) for s in slopes) / len(slopes) / (abs(mean) or 1.0)
        return NatSignals(
            ip_id_monotonic_violation=(violations / max(1, len(ip_ids) - 1)) if ip_ids else 0.0,
            tcp_timestamp_slope_dev=round(slope_dev, 4),
            ttl_hop_anomaly_decrement=max(0, (max(ttls) - min(ttls) - 1) if ttls else 0),
            distinct_ttl_values=len(set(ttls)),
        )


class RogueServiceDetector:
    """第 4 路：rogue 服务/认证差分（未授权 DHCP、未注册 AP、802.1X 拒绝陌生 MAC/OUI）。"""

    name = ShadowReason.ROGUE_SERVICE

    def detect(
        self,
        *,
        unauthorized_dhcp: Iterable[str] = (),
        unregistered_aps: Iterable[str] = (),
        rejected_mac_ouis: Iterable[str] = (),
    ) -> dict[str, set[str]]:
        return {
            "unauthorized_dhcp": set(unauthorized_dhcp),
            "unregistered_aps": set(unregistered_aps),
            "rejected_ouis": set(rejected_mac_ouis),
        }


class FlowPrintClusterFilter:
    """第 5 路：FlowPrint 半监督簇过滤（V1.1 新增）。

    TODO(§5.1.3): 用 FlowPrint 相关性图做半监督聚类；此处提供"合法访客簇白名单"过滤骨架。
    """

    name = ShadowReason.FLOWPRINT_CLUSTER

    def __init__(self, legit_guest_clusters: Iterable[str] = ()) -> None:
        self.legit_clusters = set(legit_guest_clusters)

    def is_legit_guest(self, cluster_id: str | None) -> bool:
        return bool(cluster_id) and cluster_id in self.legit_clusters

    def filter(self, candidates: Iterable[ShadowCandidate]) -> list[ShadowCandidate]:
        kept: list[ShadowCandidate] = []
        for candidate in candidates:
            cluster = candidate.notes and next((n for n in candidate.notes if n.startswith("cluster=")), None)
            cluster_id = cluster.split("=", 1)[1] if cluster else None
            if self.is_legit_guest(cluster_id):
                candidate.status = CandidateStatus.DISMISSED
                candidate.notes.append("命中已走访客 Portal 认证的合法簇，过滤（§5.1.3 第 5 路）")
            else:
                kept.append(candidate)
        return kept


class FiveWayDiffEngine:
    """五路差分引擎：汇聚候选 → 观察窗二次确认 → 输出影子事件（M3）。"""

    def __init__(self, container: ServiceContainer | None = None, *, observation_window_days: int = 7) -> None:
        self.container = container
        self.observation_window_days = observation_window_days
        self.ledger_diff = LedgerDiffDetector()
        self.scan_diff = ScanDiffDetector()
        self.rogue_nat = RogueNatDetector()
        self.rogue_service = RogueServiceDetector()
        self.cluster_filter = FlowPrintClusterFilter()
        self._candidates: dict[str, ShadowCandidate] = {}

    # -- 主流程 -----------------------------------------------------------------------
    def detect(
        self,
        *,
        observed: Iterable[str],
        ledger: Iterable[str],
        current_scan: Iterable[str] = (),
        previous_scan: Iterable[str] = (),
        change_tickets: Iterable[str] = (),
        nat_signals: dict[str, NatSignals] | None = None,
        rogue: dict[str, Iterable[str]] | None = None,
        now: datetime | None = None,
    ) -> list[ShadowCandidate]:
        """执行五路差分并返回候选列表。

        Args:
            observed: 被动流量中活跃实体（device_uuid 或 MAC）。
            ledger: NetBox/台账备案实体。
            current_scan/previous_scan: 本期与上期扫描结果。
            change_tickets: ITSM 变更工单覆盖的实体（计划内上线，需排除）。
            nat_signals: 按实体给出的私接 NAT 信号。
            rogue: `{"unauthorized_dhcp": [...], "unregistered_aps": [...], "rejected_mac_ouis": [...]}`。
        """

        moment = now or utcnow()
        tickets = set(change_tickets)
        candidates: dict[str, ShadowCandidate] = {}

        def _touch(key: str) -> ShadowCandidate:
            if key not in candidates:
                candidates[key] = self._get_or_create(key, moment)
            return candidates[key]

        # 1) 台账差分
        for key in self.ledger_diff.detect(observed, ledger):
            _touch(key).add_reason(ShadowReason.LEDGER_DIFF, evidence_id=f"ledger:{key}")

        # 2) 扫描差分（排除变更工单与已备案台账）
        for key in self.scan_diff.detect(current_scan, previous_scan, tickets, ledger):
            cand = _touch(key)
            cand.add_reason(ShadowReason.SCAN_DIFF, evidence_id=f"scan:{key}")

        # 3) 私接 NAT
        for key, signals in (nat_signals or {}).items():
            if self.rogue_nat.detect(signals):
                cand = _touch(key)
                cand.add_reason(ShadowReason.ROGUE_NAT, evidence_id=f"nat:{key}")
                cand.notes.append(
                    f"NAT 信号: ip_id_violation={signals.ip_id_monotonic_violation:.2f} "
                    f"ts_slope_dev={signals.tcp_timestamp_slope_dev:.2f} ttl_dec={signals.ttl_hop_anomaly_decrement}"
                )

        # 4) rogue 服务/认证差分
        rogue_findings = self.rogue_service.detect(**(rogue or {}))
        for kind, keys in rogue_findings.items():
            for key in keys:
                cand = _touch(key)
                cand.add_reason(ShadowReason.ROGUE_SERVICE, evidence_id=f"{kind}:{key}")

        # 5) FlowPrint 半监督簇过滤（过滤合法访客）
        merged = list(candidates.values())
        for cand in merged:
            if cand.change_ticket_id or cand.candidate_id in tickets:
                cand.status = CandidateStatus.EXPLAINED
                cand.notes.append("命中 ITSM 变更工单，计划内上线")
        kept = self.cluster_filter.filter([c for c in merged if c.status not in {CandidateStatus.EXPLAINED, CandidateStatus.DISMISSED}])

        # 置信度与观察窗
        for cand in kept:
            self._score(cand)
            if cand.status == CandidateStatus.NEW:
                cand.status = CandidateStatus.OBSERVING
                cand.observation_deadline = moment + timedelta(days=self.observation_window_days)
            self._candidates[cand.candidate_id] = cand
        logger.info("影子差分完成: 候选 %d，观察中 %d，已排除 %d", len(merged), len(kept), len(merged) - len(kept))
        return kept

    def confirm_after_observation(self, candidate_id: str, *, still_active: bool = True, now: datetime | None = None) -> ShadowCandidate:
        """观察窗到期后的二次确认（M3 误报 ≤5% 的关键控制）。"""

        cand = self.candidates().get(candidate_id)
        if cand is None:
            raise KeyError(f"候选不存在: {candidate_id}")
        moment = now or utcnow()
        if cand.observation_deadline and moment < cand.observation_deadline:
            return cand
        if still_active and not cand.change_ticket_id:
            cand.status = CandidateStatus.CONFIRMED
            cand.notes.append("观察窗内持续活跃且无变更工单解释 → 确认影子资产，提交纳管工单")
        else:
            cand.status = CandidateStatus.DISMISSED
            cand.notes.append("观察窗内未持续活跃或已由变更工单解释 → 撤销候选")
        return cand

    def candidates(self) -> dict[str, ShadowCandidate]:
        return dict(self._candidates)

    def low_disturbance_recheck(self, candidate: ShadowCandidate) -> dict[str, Any]:
        """Scout 低扰复核（L1 档 ≤50 pps），交由测绘调度执行。

        TODO(§5.1.3 / §5.2.1): 调用 `mapping.scheduler.MappingScheduler` 以 L1 档下发定向复核任务。
        """

        return {
            "candidate_id": candidate.candidate_id,
            "profile": "L1",
            "status": "not_implemented",
            "design_ref": "§5.1.3 / §5.2.1",
        }

    # -- 内部 -------------------------------------------------------------------------
    def _get_or_create(self, key: str, moment: datetime) -> ShadowCandidate:
        existing = self._candidates.get(key)
        if existing:
            existing.last_seen = moment
            return existing.model_copy(deep=True)
        return ShadowCandidate(candidate_id=key, device_uuid=key if key.startswith("u-") else None, mac=None if key.startswith("u-") else key)

    def _score(self, cand: ShadowCandidate) -> None:
        """按命中路数与信号强度打分（多路同时命中显著提升置信度）。"""

        base = {
            ShadowReason.LEDGER_DIFF: 0.35,
            ShadowReason.SCAN_DIFF: 0.30,
            ShadowReason.ROGUE_NAT: 0.30,
            ShadowReason.ROGUE_SERVICE: 0.25,
            ShadowReason.FLOWPRINT_CLUSTER: 0.20,
            ShadowReason.BEHAVIOR_OUTLIER: 0.15,
        }
        score = sum(base.get(r, 0.1) for r in cand.reasons)
        cand.confidence = round(min(0.99, score), 3)