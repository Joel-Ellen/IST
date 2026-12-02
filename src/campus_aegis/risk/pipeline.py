"""三阶评估流水线（设计方案 §5.4：无损优先检测 → 无害验证 → 上下文定级）。"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from typing import TYPE_CHECKING, Any

from campus_aegis.core.events import Event, EventBusTopic, EventType
from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.models.asset import Asset
from campus_aegis.models.risk import RiskAssessment, VerificationState, Vulnerability
from campus_aegis.risk.harmless_verify import HarmlessVerificationStateMachine
from campus_aegis.risk.mulval import MulValReasoner
from campus_aegis.risk.passive_cve import PassiveCveMatcher
from campus_aegis.risk.scoring import ContextRiskScorer
from campus_aegis.risk.targeted_nuclei import TargetedNucleiRunner

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)


class RiskAssessmentPipeline:
    """T4 主流程：M4 检出率、M5 误报率、M6 定级准确率的责任子系统。"""

    def __init__(self, container: ServiceContainer | None = None) -> None:
        self.container = container
        settings = container.settings if container else None
        self.passive = PassiveCveMatcher(container)
        self.nuclei = TargetedNucleiRunner(container, sandbox=bool(settings and settings.risk.nuclei_sandbox))
        self.verifier = HarmlessVerificationStateMachine(container)
        self.mulval = MulValReasoner(container)
        self.scorer = ContextRiskScorer(settings.risk.rctx_weights if settings else None)
        self.bus = container.get("event_bus") if container else None
        self.graph = container.get("graph_store") if container else None
        self.wazuh = None
        if settings is not None and settings.risk.wazuh_api_url:
            from campus_aegis.risk.wazuh import WazuhApiClient

            self.wazuh = WazuhApiClient(settings)

    def close(self) -> None:
        """Release the external client's pool during container shutdown."""
        if self.wazuh is not None:
            self.wazuh.close()

    # -- 阶段一 -----------------------------------------------------------------------
    def stage1_detect(self, asset: Asset) -> list[dict[str, Any]]:
        """无损优先检测：被动匹配 + （配置了 Wazuh 且资产带 agent_id 时）真实漏洞库。

        Wazuh 不可达时记录告警并继续。SCA 配置基线使用独立方法标记并保留空 CVE。
        """

        findings = self.passive.match_asset(asset)
        if not asset.software:
            logger.debug("资产 %s 无软件清单，转指纹定向 nuclei（占位）", asset.asset_id)
        agent_id = str((asset.profile or {}).get("wazuh_agent_id") or "").strip()
        if self.wazuh is not None and agent_id:
            from campus_aegis.models.risk import Vulnerability, VulnSource
            from campus_aegis.risk.wazuh import WazuhApiClient

            try:
                items = self.wazuh.vulnerabilities(agent_id, limit=200)
                for entity in WazuhApiClient.vulnerability_entities(agent_id, items):
                    vuln = Vulnerability(
                        vuln_id=entity["vuln_id"], cve=entity["cve"], title=entity.get("title"),
                        cvss_base=entity["cvss_base"], source=VulnSource.PASSIVE_MATCH,
                    )
                    findings.append({
                        "asset_id": asset.asset_id, "device_uuid": asset.device_uuid,
                        "software": entity.get("package"), "version": entity.get("version"),
                        "vuln": vuln, "method": "wazuh_vulnerability", "network_disturbance": False,
                    })
            except Exception as exc:  # noqa: BLE001 - 外部源故障降级，不阻断评估
                logger.warning("Wazuh 漏洞读取失败 asset=%s agent=%s err=%s", asset.asset_id, agent_id, exc)
            try:
                for entity in self.wazuh.sca_findings(agent_id):
                    identity = [agent_id, entity["policy_id"], entity["check_id"]]
                    digest = hashlib.sha256(json.dumps(identity).encode()).hexdigest()[:24]
                    vuln = Vulnerability(
                        vuln_id=f"wazuh-sca-{digest}", title=entity.get("title"),
                        cvss_base=entity["cvss_base"], source=VulnSource.PASSIVE_MATCH,
                    )
                    findings.append({
                        "asset_id": asset.asset_id, "device_uuid": asset.device_uuid,
                        "vuln": vuln, "method": "wazuh_sca", "network_disturbance": False,
                        "policy_id": entity["policy_id"], "check_id": entity["check_id"],
                        "remediation": entity.get("remediation"), "score_basis": "severity_approximation",
                    })
            except Exception as exc:  # noqa: BLE001 - Independent external source degradation.
                logger.warning("Wazuh SCA 读取失败 asset=%s agent=%s err=%s", asset.asset_id, agent_id, exc)
        return findings

    # -- 阶段二 -----------------------------------------------------------------------
    def stage2_verify(self, asset: Asset, vuln: Vulnerability) -> dict[str, Any]:
        """高危/超危自动二次验证（剔除虚假阳性，压 M5）。"""

        record = self.verifier.start(
            verification_id=f"vfy-{vuln.vuln_id}-{asset.asset_id}", vuln_id=vuln.vuln_id, asset_id=asset.asset_id
        )
        if vuln.cvss_base < 7.0:
            return {"required": False, "state": record.state.value, "reason": "仅高危/超危强制二次验证"}
        self.verifier.transition(record, VerificationState.REASONING)
        return {
            "required": True,
            "state": record.state.value,
            "verification_id": record.verification_id,
            "primitives": record.primitives_used,
            "design_ref": "§5.4.2",
        }

    # -- 阶段三 -----------------------------------------------------------------------
    def stage3_grade(
        self,
        asset: Asset,
        vuln: Vulnerability,
        *,
        zone: str = "unknown",
        path_reachability: float | None = None,
        graph_centrality: float = 1.0,
    ) -> RiskAssessment:
        """MulVAL 上下文定级 → Rctx → 五级等级。"""

        reach = path_reachability
        if reach is None:
            facts = self.mulval.facts_for_asset(asset.asset_id, [vuln.cve or vuln.vuln_id], zone=zone)
            reach = self.mulval.path_reachability("internet", asset.asset_id, facts=facts)
        return self.scorer.assess(
            risk_id=f"risk-{asset.asset_id}-{vuln.vuln_id}",
            asset_id=asset.asset_id,
            vuln=vuln,
            path_reachability=reach,
            asset_criticality=float(asset.criticality),
            graph_centrality=graph_centrality,
            exposure={"services": [s.port for s in asset.services], "zone": zone},
            evidence_ids=[vuln.vuln_id, asset.device_uuid],
        )

    # -- 编排 -------------------------------------------------------------------------
    def assess(self, assets: Iterable[Asset], *, zone: str = "unknown") -> list[RiskAssessment]:
        """对一批资产执行三阶评估并发布事件（供 ITSM 派单）。"""

        results: list[RiskAssessment] = []
        for asset in assets:
            findings = self.stage1_detect(asset)
            for item in findings:
                vuln: Vulnerability = item["vuln"]
                self.stage2_verify(asset, vuln)
                assessment = self.stage3_grade(asset, vuln, zone=zone)
                assessment.remediation = item.get("remediation")
                results.append(assessment)
                if self.bus is not None:
                    self.bus.publish(
                        Event(
                            topic=EventBusTopic.RISK_ASSESSED.value,
                            event_type=EventType.RISK_SCORED,
                            key=asset.device_uuid,
                            payload={
                                "risk_id": assessment.risk_id,
                                "asset_id": asset.asset_id,
                                "vuln_id": vuln.vuln_id,
                                "method": item.get("method"),
                                "score_basis": item.get("score_basis"),
                                "software": item.get("software"),
                                "version": item.get("version"),
                                "policy_id": item.get("policy_id"),
                                "check_id": item.get("check_id"),
                                "remediation": assessment.remediation,
                                "level": assessment.level.value,
                                "rctx": assessment.rctx,
                                "contributions": assessment.factors.contributions,
                                "ts": utcnow().isoformat(),
                            },
                            source="risk.pipeline",
                            trace_id=assessment.risk_id,
                        )
                    )
        logger.info("风险评估完成: %d 条", len(results))
        return results
