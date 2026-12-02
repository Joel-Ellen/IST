"""三级检测流水线（设计方案 §5.5.1，M7/M8/M9 责任子系统）。

L1 签名（高精确告警）→ L2 行为（异常分 + 偏离解释）→ L3 因果（溯源四引擎 → 可疑场景子图/异常边流）
→ 攻击链关联（§5.5.2）→ 误报预算控制（进入复核 ≤200 条/日）。
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from datetime import date, datetime, timedelta
from typing import TYPE_CHECKING, Any

from campus_aegis.core.constants import DAILY_REVIEW_ALERT_BUDGET
from campus_aegis.core.events import Event, EventBusTopic, EventType
from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.detection.attack_chain import AttackChainCorrelator
from campus_aegis.detection.context import AlertContextResolver
from campus_aegis.detection.l1_signature import SignatureLayer
from campus_aegis.detection.l2_behavior import BehaviorLayer
from campus_aegis.detection.l3_provenance import ProvenanceLayer, ProvenanceVerdict
from campus_aegis.models.detection import Alert, AttackChain, ProvenanceEvent

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class DetectionPipeline:
    """检测主编排（订阅事件总线，输出告警与攻击链）。"""

    def __init__(self, container: ServiceContainer | None = None, *, review_budget: int = DAILY_REVIEW_ALERT_BUDGET) -> None:
        self.container = container
        settings = container.settings if container else None
        self.review_budget = review_budget if settings is None else settings.detection.daily_review_alert_budget
        self.l1 = SignatureLayer(container)
        self.l2 = BehaviorLayer(container)
        self.l3 = ProvenanceLayer(theta_apt=settings.detection.theta_apt if settings else 0.75)
        self.correlator = AttackChainCorrelator(container, theta_apt=settings.detection.theta_apt if settings else 0.75)
        self.context_resolver = AlertContextResolver(container)
        self.bus = container.get("event_bus") if container else None
        self._alerts: list[Alert] = []
        self._review_counts: dict[date, int] = {}
        if self.bus is not None:
            self.bus.subscribe(EventBusTopic.RAW_INGEST.value, self.on_event)
            # ALERT_DETECTED 同时是 s07 IDS 适配器的输入主题；用来源标记区分外部告警与本流水线输出
            self.bus.subscribe(EventBusTopic.ALERT_DETECTED.value, self.on_alert_event)

    # -- 事件入口 ---------------------------------------------------------------------
    def on_event(self, event: Event) -> None:
        alerts = self.detect_event(event)
        for alert in alerts:
            self.publish_alert(alert)

    def on_alert_event(self, event: Event) -> None:
        """外部告警主题（s07 IDS）入检测；忽略本流水线自己发布的 ALERT_DETECTED 输出。"""

        if event.source == "detection.pipeline" or event.headers.get("aegis_origin") == "detection_pipeline":
            return
        self.on_event(event)

    def detect_event(self, event: Event) -> list[Alert]:
        """对单事件跑 L1（+ 可选 L2）。"""

        alerts = self.l1.detect(event)
        payload = event.payload.get("raw", event.payload)
        device = payload.get("device_uuid")
        if device and event.event_type == EventType.PASSIVE_FLOW:
            features = _flow_features(payload)
            behavioral = self.l2.detect_device(str(device), features)
            if behavioral:
                alerts.append(behavioral)
        # 真实定位/归属与攻击标签在检测出口统一接入（§5.5）
        for alert in alerts:
            if alert.engine == "suricata" and alert.attck_ids and alert.label_source is None:
                alert.label_source = "suricata"
            self.context_resolver.enrich(alert, payload=payload)
        accepted = self._apply_review_budget(alerts)
        self._alerts.extend(accepted)
        return accepted

    # -- 溯源与攻击链 -----------------------------------------------------------------
    def ingest_provenance(self, events: Iterable[ProvenanceEvent]) -> int:
        return self.l3.ingest(events)

    def analyze_provenance(self, *, start: datetime, end: datetime | None = None, focus_node: str | None = None) -> ProvenanceVerdict:
        return self.l3.analyze(start=start, end=end, alerts=self._alerts, focus_node=focus_node)

    def correlate_chains(
        self, alerts: Sequence[Alert] | None = None, *, verdict: ProvenanceVerdict | None = None,
        publish: bool = True,
    ) -> list[AttackChain]:
        """攻击链关联（M8）；``publish=False`` 供只读 API 查询避免读路径产生事件。"""

        pool = list(alerts if alerts is not None else self._alerts)
        anomaly_edges = verdict.anomaly_edges if verdict else []
        chains = self.correlator.correlate(pool, anomaly_edges=anomaly_edges)
        for chain in chains:
            if self.bus is not None and publish:
                self.bus.publish(
                    Event(
                        topic=EventBusTopic.ATTACK_CHAIN.value,
                        event_type=EventType.ATTACK_CHAIN_CORRELATED,
                        key=chain.chain_id,
                        payload={
                            "chain_id": chain.chain_id,
                            "phases": [p.value for p in chain.tactic_phases],
                            "qualifies_as_apt": chain.qualifies_as_apt,
                            "threat_product": chain.threat_product,
                            "missing_links": chain.missing_links,
                        },
                        source="detection.pipeline",
                    )
                )
        return chains

    # -- 输出 -------------------------------------------------------------------------
    def publish_alert(self, alert: Alert) -> None:
        if self.bus is None:
            return
        self.bus.publish(
            Event(
                topic=EventBusTopic.ALERT_DETECTED.value,
                event_type=EventType.ALERT,
                key=alert.device_uuid or alert.alert_id,
                payload={
                    "alert_id": alert.alert_id,
                    "rule_id": alert.rule_id,
                    "layer": alert.layer.value,
                    "severity": alert.severity.value,
                    "confidence": alert.confidence,
                    "device_uuid": alert.device_uuid,
                    "attck_ids": alert.attck_ids,
                    "tactics": [t.value for t in alert.tactic_phases],
                    "label_source": alert.label_source,
                    "label_confidence": alert.label_confidence,
                    "context": alert.context.to_json_dict() if alert.context else None,
                },
                source="detection.pipeline",
                headers={"aegis_origin": "detection_pipeline"},
                trace_id=alert.trace_id,
            )
        )

    def alerts(self, *, since: datetime | None = None) -> list[Alert]:
        if since is None:
            return list(self._alerts)
        return [a for a in self._alerts if a.created_at >= since]

    def apply_labels(self, labels: Iterable[Any], *, override: bool = False) -> Any:
        """把外部攻击标签匹配到已产生告警（导入标签不冒称平台检测能力）。"""

        from campus_aegis.detection.labels import apply_attack_labels

        return apply_attack_labels(self._alerts, labels, override=override)

    def _apply_review_budget(self, alerts: Sequence[Alert]) -> list[Alert]:
        """误报预算：进入复核 ≤200 条/日（§5.5.1，保 M9 误报 ≤2%）。"""

        today = utcnow().date()
        used = self._review_counts.get(today, 0)
        accepted: list[Alert] = []
        for alert in alerts:
            if alert.needs_review:
                if used >= self.review_budget:
                    # 超预算只取消人工复核排队，不丢弃告警（否则告警计数与检测结果被静默篡改）
                    alert.needs_review = False
                    alert.deviation_explain = (alert.deviation_explain or "") + " | suppressed_by_review_budget"
                else:
                    used += 1
            accepted.append(alert)
        self._review_counts[today] = used
        return accepted

    def stats(self) -> dict[str, Any]:
        today = utcnow().date()
        return {
            "alerts_total": len(self._alerts),
            "review_used_today": self._review_counts.get(today, 0),
            "review_budget": self.review_budget,
            "provenance": self.l3.graph.stats(),
            "window_ends_at": (utcnow() + timedelta(days=1)).isoformat(),
        }


def _flow_features(payload: dict[str, Any]) -> dict[str, float]:
    """从流量载荷提取 L2 基线特征（框架实现：可直接喂给 AutoEncoder 基线）。"""

    def _f(key: str) -> float:
        try:
            return float(payload.get(key) or 0.0)
        except (TypeError, ValueError):
            return 0.0

    return {
        "bytes_up": _f("bytes_up"),
        "bytes_down": _f("bytes_down"),
        "duration_s": _f("duration_s"),
        "packets": _f("packets_up") + _f("packets_down"),
        "dst_port": _f("dst_port"),
    }