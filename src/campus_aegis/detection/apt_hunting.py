"""APT / 慢速攻击长窗狩猎（设计方案 §5.5.3，M9 检出 ≥80% / 误报 ≤2%）。

30 天长窗：beacon 周期检测（间隔傅里叶/熵）、DNS/ICMP/HTTPS 隧道、低频小流量外联、
JA4 罕见客户端聚类；长窗溯源图压缩摘要（社区 + 关键路径）常驻，狩猎智能体跨月查询。
狩猎 SOP：ATT&CK 战术级假设库 → 自动取证查询（ClickHouse/ES/图，3 跳子图 ≤300ms）
→ 证据汇总 → 置信度评分 → 阈值转 Incident。
"""

from __future__ import annotations

import json
import math
from collections import Counter
from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING, Any

from campus_aegis.core.errors import NotImplementedCapabilityError
from campus_aegis.core.logging import get_logger
from campus_aegis.models.base import AegisModel
from campus_aegis.models.detection import HuntingHypothesis, TacticPhase

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class BeaconVerdict(AegisModel):
    """beacon（心跳回连）判定结果。"""

    subject: str
    peer: str | None = None
    interval_mean_s: float = 0.0
    interval_std_s: float = 0.0
    regularity: float = 0.0  # 1 - 变异系数
    entropy: float = 0.0
    is_beacon: bool = False
    confidence: float = 0.0
    samples: int = 0


class BeaconDetector:
    """beacon 周期检测（间隔傅里叶/熵）。"""

    design_ref = "§5.5.3"

    def __init__(self, *, regularity_threshold: float = 0.85, min_samples: int = 10) -> None:
        self.regularity_threshold = regularity_threshold
        self.min_samples = min_samples

    def analyze(self, subject: str, timestamps: Sequence[float], *, peer: str | None = None) -> BeaconVerdict:
        """输入 Unix 时间戳序列，判定是否规律心跳。"""

        if len(timestamps) < self.min_samples:
            return BeaconVerdict(subject=subject, peer=peer, samples=len(timestamps))
        ordered = sorted(float(t) for t in timestamps)
        intervals = [b - a for a, b in zip(ordered, ordered[1:], strict=False) if b > a]
        if not intervals:
            return BeaconVerdict(subject=subject, peer=peer, samples=len(ordered))
        mean = sum(intervals) / len(intervals)
        std = math.sqrt(sum((v - mean) ** 2 for v in intervals) / max(1, len(intervals) - 1))
        cv = std / mean if mean else 1.0
        regularity = max(0.0, 1.0 - cv)
        entropy = self.interval_entropy(intervals)
        is_beacon = regularity >= self.regularity_threshold
        confidence = round(min(0.99, regularity * 0.7 + max(0.0, 1.0 - entropy / 4.0) * 0.3), 4)
        return BeaconVerdict(
            subject=subject,
            peer=peer,
            interval_mean_s=round(mean, 3),
            interval_std_s=round(std, 3),
            regularity=round(regularity, 4),
            entropy=round(entropy, 4),
            is_beacon=is_beacon,
            confidence=confidence if is_beacon else round(confidence * 0.3, 4),
            samples=len(intervals),
        )

    @staticmethod
    def interval_entropy(intervals: Sequence[float], *, bins: int = 10) -> float:
        """间隔分布熵（越规律熵越低）。"""

        if not intervals:
            return 0.0
        lo, hi = min(intervals), max(intervals)
        if hi <= lo:
            return 0.0
        width = (hi - lo) / bins
        counts = Counter(min(bins - 1, int((v - lo) / width)) for v in intervals)
        total = sum(counts.values())
        return -sum((c / total) * math.log2(c / total) for c in counts.values())


class TunnelDetector:
    """DNS / ICMP / HTTPS 隧道检测（§5.5.3 启发式，可运行）。"""

    design_ref = "§5.5.3"

    #: 判定阈值（可调；真实误报率需在现场数据上校准）
    min_score = 0.6

    @staticmethod
    def _entropy(text: str) -> float:
        if not text:
            return 0.0
        counts = Counter(text)
        total = sum(counts.values())
        return -sum((c / total) * math.log2(c / total) for c in counts.values())

    def detect(self, sessions: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
        """对会话/查询记录做 DNS、ICMP、HTTPS 小包高频三类启发式检测。

        输入行字段（缺省容忍）：``subject/device_uuid/src_ip``、``peer/dst_ip``、``protocol``、
        ``dst_port``、``dns_query``、``query_type``、``bytes_total``、``duration_s``、``ts``。
        返回命中的可疑项：``{type, subject, peer, score, reasons, samples}``。
        """

        rows = [dict(row) for row in sessions if isinstance(row, dict)]
        findings: list[dict[str, Any]] = []
        findings.extend(self._dns(rows))
        findings.extend(self._icmp(rows))
        findings.extend(self._https(rows))
        return [item for item in findings if item["score"] >= self.min_score]

    @staticmethod
    def _key(row: dict[str, Any]) -> tuple[str, str]:
        subject = str(row.get("subject") or row.get("device_uuid") or row.get("src_ip") or "unknown")
        peer = str(row.get("peer") or row.get("dst_ip") or "unknown")
        return subject, peer

    def _dns(self, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for row in rows:
            query = row.get("dns_query") or row.get("qname")
            if not query:
                continue
            groups.setdefault(self._key(row), []).append(row)
        results = []
        for (subject, peer), items in groups.items():
            queries = [str(item.get("dns_query") or item.get("qname")) for item in items]
            labels = [q.split(".")[0] for q in queries if q]
            if not labels:
                continue
            mean_label = sum(len(label) for label in labels) / len(labels)
            entropy = sum(self._entropy(label) for label in labels) / len(labels)
            unique_ratio = len(set(queries)) / len(queries)
            txt_ratio = sum(1 for item in items if str(item.get("query_type", "")).upper() in {"TXT", "16"}) / len(items)
            reasons = []
            score = 0.0
            if mean_label >= 24:
                score += 0.3
                reasons.append(f"长子域 mean_label={mean_label:.1f}")
            if entropy >= 3.2:
                score += 0.25
                reasons.append(f"高熵子域 entropy={entropy:.2f}")
            if unique_ratio >= 0.8 and len(items) >= 10:
                score += 0.25
                reasons.append(f"唯一子域占比 {unique_ratio:.2f}（≥10 次查询）")
            if txt_ratio >= 0.3:
                score += 0.2
                reasons.append(f"TXT 占比 {txt_ratio:.2f}")
            if score:
                results.append({"type": "dns_tunnel", "subject": subject, "peer": peer,
                                "score": round(min(1.0, score), 4), "reasons": reasons,
                                "samples": len(items)})
        return results

    def _icmp(self, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for row in rows:
            if str(row.get("protocol", "")).lower() not in {"icmp", "1"}:
                continue
            groups.setdefault(self._key(row), []).append(row)
        results = []
        for (subject, peer), items in groups.items():
            sizes = [float(item.get("bytes_total") or item.get("size") or 0) for item in items]
            if len(items) < 10 or not any(sizes):
                continue
            mean = sum(sizes) / len(sizes)
            std = math.sqrt(sum((v - mean) ** 2 for v in sizes) / max(1, len(sizes) - 1))
            entropy = self._entropy("".join(str(int(v)) for v in sizes))
            reasons, score = [], 0.0
            if mean >= 120:
                score += 0.35
                reasons.append(f"ICMP 大包 mean={mean:.0f}B")
            if std <= mean * 0.15:
                score += 0.3
                reasons.append("包长高度一致（疑似固定载荷隧道）")
            if entropy >= 3.5:
                score += 0.2
                reasons.append(f"载荷长度分布高熵 entropy={entropy:.2f}")
            if score:
                results.append({"type": "icmp_tunnel", "subject": subject, "peer": peer,
                                "score": round(min(1.0, score), 4), "reasons": reasons,
                                "samples": len(items)})
        return results

    def _https(self, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for row in rows:
            port = row.get("dst_port") or row.get("id_resp_p")
            try:
                port = int(port)
            except (TypeError, ValueError):
                continue
            if port not in {80, 443, 8080, 8443}:
                continue
            groups.setdefault(self._key(row), []).append(row)
        results = []
        for (subject, peer), items in groups.items():
            if len(items) < 20:
                continue
            sizes = [float(item.get("bytes_total") or item.get("orig_bytes") or 0) for item in items]
            mean = sum(sizes) / len(sizes)
            durations = [float(item.get("duration_s") or 0) for item in items]
            mean_duration = sum(durations) / len(durations)
            reasons, score = [], 0.0
            if mean <= 512:
                score += 0.3
                reasons.append(f"会话平均字节小 mean={mean:.0f}B")
            if mean_duration <= 1.0:
                score += 0.25
                reasons.append(f"会话时长短 mean={mean_duration:.2f}s")
            if len(items) >= 50:
                score += 0.2
                reasons.append(f"同对端高频会话 {len(items)} 次")
            if score:
                results.append({"type": "https_tunnel", "subject": subject, "peer": peer,
                                "score": round(min(1.0, score), 4), "reasons": reasons,
                                "samples": len(items)})
        return results


class RareJa4Clusterer:
    """JA4 罕见客户端聚类（按指纹出现占比判定；阈值可调）。"""

    design_ref = "§5.5.3"

    def __init__(self, *, rare_share: float = 0.02) -> None:
        self.rare_share = rare_share

    def cluster(self, ja4_samples: Iterable[str]) -> dict[str, int]:
        counts = Counter(ja4_samples)
        total = sum(counts.values()) or 1
        return {ja4: count for ja4, count in counts.items() if count / total < self.rare_share}


class SlowAttackHunter:
    """狩猎智能体的假设驱动查询 SOP（§5.5.3）。"""

    design_ref = "§5.5.3"

    def __init__(self, container: ServiceContainer | None = None, *, long_window_days: int = 30,
                 max_connections: int = 200_000) -> None:
        self.container = container
        self.long_window_days = long_window_days
        self.beacon = BeaconDetector()
        self.tunnel = TunnelDetector()
        self.ja4 = RareJa4Clusterer()
        self.hypotheses: list[HuntingHypothesis] = []
        # 内存取证存储（长窗连接记录；生产由 ClickHouse/ES/图承担）
        self._connections: list[dict[str, Any]] = []
        self._max_connections = max_connections

    def record_connection(self, *, subject: str, peer: str, ts: float, bytes_total: int = 0,
                          duration_s: float = 0.0, dst_port: int | None = None, protocol: str = "tcp",
                          ja4: str | None = None, dns_query: str | None = None,
                          query_type: str | None = None, device_uuid: str | None = None) -> None:
        """记录一条长窗连接/查询（供 hypothesis 驱动取证；有界内存）。"""

        self._connections.append({
            "subject": subject, "device_uuid": device_uuid or subject, "peer": peer, "ts": float(ts),
            "bytes_total": int(bytes_total), "duration_s": float(duration_s), "dst_port": dst_port,
            "protocol": protocol, "ja4": ja4, "dns_query": dns_query, "query_type": query_type,
        })
        if len(self._connections) > self._max_connections:
            del self._connections[: len(self._connections) - self._max_connections]

    def connection_count(self) -> int:
        return len(self._connections)

    # -- 假设库 -----------------------------------------------------------------------
    def load_hypothesis_library(self) -> list[HuntingHypothesis]:
        """ATT&CK 战术级假设库（默认假设使用内存取证存储；ClickHouse/图查询为后续后端）。"""

        defaults = [
            HuntingHypothesis(
                hypothesis_id="hyp-beacon-c2",
                tactic=TacticPhase.COMMAND_AND_CONTROL,
                statement="存在低频规律外联的 beacon 主机（30 天长窗）",
                attck_ids=["T1071", "T1571"],
                queries=[{"store": "memory", "kind": "beacon"}],
            ),
            HuntingHypothesis(
                hypothesis_id="hyp-dns-tunnel",
                tactic=TacticPhase.EXFILTRATION,
                statement="DNS 隧道外传（高熵长子域 + TXT 占比异常）",
                attck_ids=["T1071.004"],
                queries=[{"store": "memory", "kind": "tunnel"}],
            ),
            HuntingHypothesis(
                hypothesis_id="hyp-rare-ja4",
                tactic=TacticPhase.COMMAND_AND_CONTROL,
                statement="罕见 JA4 客户端指纹聚集（加密 C2 工具特征）",
                attck_ids=["T1071.001"],
                queries=[{"store": "memory", "kind": "ja4"}],
            ),
            HuntingHypothesis(
                hypothesis_id="hyp-lateral-after-hours",
                tactic=TacticPhase.LATERAL_MOVEMENT,
                statement="非工作时段内网横向（SMB/RDP/WinRM）",
                attck_ids=["T1021.001", "T1021.002"],
                queries=[{"store": "memory", "kind": "off_hours", "ports": [445, 3389, 5985, 5986]}],
            ),
        ]
        self.hypotheses = defaults
        return defaults

    # -- 取证查询 ---------------------------------------------------------------------
    def run_forensic_queries(self, hypothesis: HuntingHypothesis) -> list[dict[str, Any]]:
        """自动取证查询（SOP 第 2 步）。

        支持 ``store=memory`` 的 ``beacon / tunnel / ja4 / off_hours`` 查询（基于
        :meth:`record_connection` 记录）。ClickHouse/ES/图执行器为后续后端：遇到未知
        store/kind 明确抛 `NotImplementedCapabilityError`，不返回伪造结果。
        """

        evidence: list[dict[str, Any]] = []
        for query in hypothesis.queries:
            store = str(query.get("store", "memory")).lower()
            kind = str(query.get("kind", "")).lower()
            if store != "memory":
                raise NotImplementedCapabilityError(
                    f"SlowAttackHunter.run_forensic_queries[{store}]", self.design_ref)
            if kind == "beacon":
                evidence.extend(self._query_beacon())
            elif kind == "tunnel":
                evidence.extend(self._query_tunnel())
            elif kind == "ja4":
                evidence.extend(self._query_ja4())
            elif kind == "off_hours":
                ports = {int(p) for p in query.get("ports", [])} or None
                evidence.extend(self._query_off_hours(ports))
            else:
                raise NotImplementedCapabilityError(
                    f"SlowAttackHunter.run_forensic_queries[kind={kind or 'empty'}]", self.design_ref)
        hypothesis.evidence = [json.dumps(item, ensure_ascii=False, sort_keys=True)[:500] for item in evidence]
        return evidence

    # -- 内存取证查询 -----------------------------------------------------------------
    def _query_beacon(self) -> list[dict[str, Any]]:
        groups: dict[tuple[str, str], list[float]] = {}
        for row in self._connections:
            groups.setdefault((str(row["subject"]), str(row["peer"])), []).append(float(row["ts"]))
        results = []
        for (subject, peer), timestamps in groups.items():
            verdict = self.beacon.analyze(subject, timestamps, peer=peer)
            if verdict.is_beacon:
                results.append({"type": "beacon", "subject": subject, "peer": peer,
                                "score": verdict.confidence, "interval_mean_s": verdict.interval_mean_s,
                                "regularity": verdict.regularity, "entropy": verdict.entropy,
                                "samples": verdict.samples})
        return results

    def _query_tunnel(self) -> list[dict[str, Any]]:
        return [dict(item) for item in self.tunnel.detect(self._connections)]

    def _query_ja4(self) -> list[dict[str, Any]]:
        fingerprints = [str(row["ja4"]) for row in self._connections if row.get("ja4")]
        rare = self.ja4.cluster(fingerprints)
        results = []
        for fingerprint, count in rare.items():
            subjects = sorted({str(row["subject"]) for row in self._connections if row.get("ja4") == fingerprint})
            results.append({"type": "rare_ja4", "ja4": fingerprint, "count": count,
                            "subjects": subjects[:5], "score": round(min(0.9, 0.5 + count / 100), 4)})
        return results

    def _query_off_hours(self, ports: set[int] | None) -> list[dict[str, Any]]:
        from datetime import datetime, timezone

        results: dict[tuple[str, str], int] = {}
        for row in self._connections:
            port = row.get("dst_port")
            try:
                port_int = int(port) if port is not None else None
            except (TypeError, ValueError):
                port_int = None
            if ports is not None and port_int not in ports:
                continue
            hour = datetime.fromtimestamp(float(row["ts"]), tz=timezone.utc).hour
            if 6 <= hour < 22:
                continue
            key = (str(row["subject"]), str(row["peer"]))
            results[key] = results.get(key, 0) + 1
        return [
            {"type": "off_hours_lateral", "subject": subject, "peer": peer, "samples": count,
             "score": round(min(0.95, 0.45 + 0.1 * count), 4)}
            for (subject, peer), count in results.items() if count >= 3
        ]

    def summarize_evidence(self, hypothesis: HuntingHypothesis, evidence: Iterable[dict[str, Any]]) -> dict[str, Any]:
        """证据汇总 → 置信度评分 → 阈值转 Incident（SOP 第 3–5 步）。

        置信度 = 最强证据分 + 佐证加成（多条独立命中，最多 +0.1），不按条数线性放大。
        """

        items = list(evidence)
        scores = [float(item.get("score", 0.0) or 0.0) for item in items]
        strongest = max(scores, default=0.0)
        corroboration = min(0.1, 0.05 * max(0, len(items) - 1))
        confidence = round(min(0.99, strongest + corroboration + (hypothesis.confidence or 0.0)), 4)
        return {
            "hypothesis_id": hypothesis.hypothesis_id,
            "tactic": hypothesis.tactic.value,
            "evidence_count": len(items),
            "confidence": confidence,
            "escalate_to_incident": confidence >= 0.75,
            "design_ref": self.design_ref,
        }

    def long_window_summary(self, provenance_stats: dict[str, Any]) -> dict[str, Any]:
        """长窗摘要：溯源图统计 + 内存取证存储规模（供跨月查询与容量观察）。"""

        by_domain = dict(provenance_stats.get("by_domain", {}))
        return {
            "window_days": self.long_window_days,
            "events": provenance_stats.get("events", 0),
            "nodes": provenance_stats.get("nodes", 0),
            "by_domain": by_domain,
            "connections_buffered": len(self._connections),
            "peers": len({(row["subject"], row["peer"]) for row in self._connections}),
            "status": "in_memory",  # 生产由 ClickHouse/ES/图承担（未接入）
            "design_ref": self.design_ref,
        }

    def hunt(self, hypothesis_id: str, *, incident_threshold: float = 0.75) -> dict[str, Any]:
        """执行单条假设的完整 SOP：取证 → 汇总 → 是否需要开启事件。"""

        if not self.hypotheses:
            self.load_hypothesis_library()
        hypothesis = next((h for h in self.hypotheses if h.hypothesis_id == hypothesis_id), None)
        if hypothesis is None:
            raise ValueError(f"未知假设: {hypothesis_id}")
        evidence = self.run_forensic_queries(hypothesis)
        summary = self.summarize_evidence(hypothesis, evidence)
        summary["escalate_to_incident"] = summary["confidence"] >= incident_threshold
        summary["evidence"] = evidence[:10]
        hypothesis.status = "confirmed" if summary["escalate_to_incident"] else "investigating"
        return summary

    def hunt_all(self, *, incident_threshold: float = 0.75) -> list[dict[str, Any]]:
        if not self.hypotheses:
            self.load_hypothesis_library()
        return [self.hunt(h.hypothesis_id, incident_threshold=incident_threshold) for h in self.hypotheses]