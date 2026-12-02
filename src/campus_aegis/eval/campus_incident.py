"""校园攻击剧本演练（模拟数据；验证 检测→事件→风险→处置→审计→报告 全链路）。

剧本（全部为**模拟**，不代表真实攻击或检测能力）：

1. 图书馆某安防摄像头被利用 Web 管理接口弱口令（T1190）→ 下发脚本（T1059）→ 计划任务持久化（T1053）；
2. 摄像头外联 C2（T1071）→ SMB 横向到数据中心教务服务器（T1021）→ 夜间大流量外传（T1041）；
3. 告警按共享战役证据聚类为一条 6 阶段攻击链（≥3 阶段、威胁乘积 > θapt → APT 判定）；
4. 对教务服务器做被动 CVE 匹配 + 无害验证状态机 + R_ctx 定级（模拟 CVE/EPSS）；
5. 信任评分下降 → L2 审批（机器双签）→ 快路径处置（PEP 为 stub/simulated）；
6. 审计链校验 + 事件调查报告（若配置真实 LLM，报告 GraphRAG 段落带引用核验）。

所有阶段输出带 ``simulation: true``，不得作为 M4–M8/M11/M12 验收证据。
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from campus_aegis.core.constants import ActionLevel
from campus_aegis.core.timeutils import utcnow
from campus_aegis.eval.campus_scenario import (
    SIMULATION_NOTICE,
    CampusScenario,
    _seed_campus_graph,
    generate_campus_dataset,
)
from campus_aegis.models.asset import Asset, AssetType
from campus_aegis.models.detection import Alert, DetectionLayer, TacticPhase
from campus_aegis.models.risk import Vulnerability, VulnSource

#: 模拟战役证据 ID（所有告警共享，用于攻击链连通性判定）
CAMPAIGN_EVIDENCE = "campaign-campus-sim-42"


def _alert(device: str, *, rule: str, title: str, phase: TacticPhase, tactic_id: str,
           confidence: float, severity: str, offset_s: int, engine: str = "suricata") -> Alert:
    from campus_aegis.core.constants import RiskLevel

    return Alert(
        alert_id=f"alert-{rule}-{offset_s}",
        rule_id=rule,
        engine=engine,
        layer=DetectionLayer.L1_SIGNATURE,
        title=title,
        severity=RiskLevel(severity),
        device_uuid=device,
        attck_ids=[tactic_id],
        tactic_phases=[phase],
        confidence=confidence,
        evidence_ids=[CAMPAIGN_EVIDENCE],
        raw_excerpt=f"simulated: {title}",
        created_at=utcnow() - timedelta(seconds=600 - offset_s),
    )


def _pick(scenario: CampusScenario, asset_type: AssetType, *, shadow: bool = False) -> dict[str, Any] | None:
    return next(
        (item for item in scenario.inventory
         if item["asset_type"] == asset_type.value and bool(item["is_shadow"]) == shadow),
        None,
    )


def run_campus_incident(container, *, devices: int = 200, seed: int = 42) -> dict[str, Any]:
    """执行校园攻击剧本演练（模拟数据）。"""

    scenario = generate_campus_dataset(devices=devices, seed=seed)
    store = container.get("graph_store")
    out: dict[str, Any] = {
        "simulation": True,
        "notice": SIMULATION_NOTICE,
        "campaign_evidence": CAMPAIGN_EVIDENCE,
        "stages": {},
    }
    out["stages"]["0_graph"] = _seed_campus_graph(store, scenario)

    camera = _pick(scenario, AssetType.SECURITY_CAMERA)
    server = _pick(scenario, AssetType.DC_SERVER)
    if camera is None or server is None:
        raise RuntimeError("校园模拟数据缺少摄像头或服务器样本（请增大 --devices）")
    patient_zero, server_id = camera["device_uuid"], server["device_uuid"]
    out["stages"]["0_graph"]["patient_zero"] = patient_zero
    out["stages"]["0_graph"]["server"] = server_id

    # 1) 告警序列（模拟 ATT&CK 战术链）
    detection = container.get("detection_pipeline")
    alerts = [
        _alert(patient_zero, rule="campus-weak-password", title="摄像头 Web 管理接口弱口令利用",
               phase=TacticPhase.INITIAL_ACCESS, tactic_id="T1190", confidence=0.92, severity="high", offset_s=0),
        _alert(patient_zero, rule="campus-malicious-script", title="摄像头下发恶意脚本",
               phase=TacticPhase.EXECUTION, tactic_id="T1059", confidence=0.9, severity="high", offset_s=60),
        _alert(patient_zero, rule="campus-scheduled-task", title="计划任务持久化",
               phase=TacticPhase.PERSISTENCE, tactic_id="T1053", confidence=0.87, severity="medium", offset_s=120),
        _alert(patient_zero, rule="campus-c2-beacon", title="周期性外联 C2（JA4 罕见客户端）",
               phase=TacticPhase.COMMAND_AND_CONTROL, tactic_id="T1071", confidence=0.95, severity="critical", offset_s=180),
        _alert(server_id, rule="campus-smb-lateral", title="SMB 横向移动到教务服务器",
               phase=TacticPhase.LATERAL_MOVEMENT, tactic_id="T1021", confidence=0.93, severity="critical", offset_s=240),
        _alert(server_id, rule="campus-exfil", title="夜间大流量外传教学数据",
               phase=TacticPhase.EXFILTRATION, tactic_id="T1041", confidence=0.91, severity="critical", offset_s=300),
    ]
    for alert in alerts:
        detection.publish_alert(alert)
    chains = detection.correlate_chains(alerts=alerts)
    incident = container.get("attack_chain_correlator").open_incident(
        chains, title=f"模拟：{camera['building']} 摄像头失陷横向至数据中心"
    )
    out["stages"]["1_detection"] = {
        "alerts": len(alerts),
        "phases": [p.value for p in dict.fromkeys(a.tactic_phases[0] for a in alerts)],
        "chains": len(chains),
        "apt_qualified": [c.qualifies_as_apt for c in chains],
        "incident_id": incident.incident_id,
        "incident_domains": [d.value for d in incident.domains],
        "note": "告警为模拟构造；真实签名/行为模型未接 Suricata/KAIROS 现场流量",
    }

    # 2) 风险评估：对教务服务器做被动 CVE 匹配 + 定级
    risk_pipeline = container.get("risk_pipeline")
    risk_pipeline.passive.register(Vulnerability(
        vuln_id="vuln-campus-sim-0001", cve="CVE-2026-0001",
        title="模拟：教学 Web 服务反序列化 RCE", cvss_base=9.8, epss=0.42, kev_bool=True,
        poc_public=True, affected_product="nginx", affected_cpe=["cpe:2.3:a:nginx:nginx:1.24.0:*"],
        source=VulnSource.PASSIVE_MATCH,
    ))
    asset = Asset(
        asset_id=server_id, device_uuid=server_id,
        name=f"{server['building']}-{server['room']}", type=AssetType.DC_SERVER,
        vendor="CampusVendor", model="R740", os="linux", criticality=5,
        zone_id="zone-datacenter", space_id=f"space-{server['building']}-{server['floor']}-{server['room']}",
        owner_org_id=server["org"],
        software=[{"software_id": "sw-nginx", "name": "nginx", "version": "1.24.0",
                   "cpe": "cpe:2.3:a:nginx:nginx:1.24.0:*", "sbom_source": "trivy"}],
    )
    assessments = risk_pipeline.assess([asset], zone="数据中心")
    out["stages"]["2_risk"] = {
        "assessments": len(assessments),
        "top": [{"vuln": a.vuln_id, "level": a.level.value, "rctx": a.rctx,
                 "contributions": a.factors.contributions} for a in assessments[:3]],
        "note": "CVE/EPSS 为模拟数据；真实漏洞库与 MulVAL 未接入",
    }

    # 3) 信任评分 → 审批 → 快路径处置
    trust = container.get("trust_engine")
    score = trust.evaluate(patient_zero, i_shadow=0.0, r_ctx=8.0, s_anomaly=0.95)
    from campus_aegis.zerotrust.approval import ApprovalRequest

    # 摄像头（重要度 3）：L2 机器双签自动隔离；教务服务器（重要度 5）：L3 双人审批待人工
    request = ApprovalRequest(
        level=ActionLevel.L2_BLOCK, playbook="pb_fastpath_contain_compromised_host",
        asset_ids=[patient_zero], asset_criticality=3, confidence=0.95,
        tscore=score.tscore, incident_id=incident.incident_id,
        reason="模拟：摄像头失陷（自动隔离攻击源会话）",
    )
    decision = container.get("approval_matrix").evaluate(request)
    server_request = ApprovalRequest(
        level=ActionLevel.L3_MAJOR, playbook="pb_l3_major_campus_wide",
        asset_ids=[server_id], asset_criticality=5, confidence=0.92,
        tscore=score.tscore, incident_id=incident.incident_id,
        reason="模拟：教务服务器横向失陷，需安全负责人双人审批",
    )
    server_decision = container.get("approval_matrix").evaluate(server_request)
    response = container.get("soar_engine").respond(
        target=patient_zero, tscore=score.tscore, confidence=0.95,
        playbook_name="pb_fastpath_contain_compromised_host", asset_ids=[patient_zero],
        incident_id=incident.incident_id,
    )
    record = response.get("record")
    playbook_success = record.get("success") if isinstance(record, dict) else getattr(record, "success", None)
    out["stages"]["3_response"] = {
        "tscore": score.tscore,
        "camera": {"target": patient_zero, "decision": decision.mode, "approved": decision.approved,
                   "playbook_success": playbook_success},
        "server": {"target": server_id, "decision": server_decision.mode,
                   "approved": server_decision.approved, "request_id": server_request.request_id},
        "note": "PEP stub/simulated；真实 PacketFence/Cilium/OpenZiti 未接入；服务器隔离等待人工双签",
    }

    # 4) 审计与事件调查报告
    chain = container.get("audit_chain")
    verify = chain.verify_integrity()
    from campus_aegis.compliance.reports.engine import DEFAULT_TEMPLATES
    from campus_aegis.models.report import ReportRequest, ReportType

    report = container.get("report_engine").generate(
        ReportRequest(report_id=f"rpt-campus-incident-{seed}", report_type=ReportType.INCIDENT_INVESTIGATION,
                      template=DEFAULT_TEMPLATES[ReportType.INCIDENT_INVESTIGATION.value],
                      scope={"campus": "模拟校区·东校区", "incident_id": incident.incident_id},
                      renderer="markdown"),
        {
            "incident": incident.model_dump(mode="json"),
            "incident_id": incident.incident_id,
            "response_path": "fastpath",
            "trace_id": f"campus-sim-{seed}",
            "card": {
                "attribution_evidence": (
                    f"模拟：6 条告警共享战役证据 {CAMPAIGN_EVIDENCE}；首告警来自 {camera['building']} "
                    f"{camera['room']}（{camera['switch_port']}）"
                ),
                "spatial_responsibility": (
                    f"摄像头位于 {camera['building']}-{camera['floor']}-{camera['room']}（{camera['zone']}）；"
                    f"横向目标为 {server['building']} 教务服务器"
                ),
                "attack_progression": "模拟 ATT&CK 链：T1190→T1059→T1053→T1071→T1021→T1041（MulVAL what-if 未接真实推理机）",
                "response_and_rollback": (
                    "摄像头自动隔离（L2 机器双签），回滚按剧本恢复；教务服务器隔离待安全负责人双人审批。"
                    "PEP 为 stub/simulated"
                ),
                "citation_verified": None,
            },
            "chain": {
                "tactic_phases": [p.value for p in dict.fromkeys(a.tactic_phases[0] for a in alerts)],
                "alerts_by_phase": {a.tactic_phases[0].value: a.title for a in alerts},
                "confidence_by_phase": {a.tactic_phases[0].value: a.confidence for a in alerts},
            },
            "sextuple_json": "{}",
            "audit_index": chain.stats()["records"],
            "audit_proof": {
                "merkle_root": chain.stats().get("merkle_root"),
                "head_hash": chain.stats().get("head_hash"),
            },
            "stats": {"alerts": len(alerts), "chains": len(chains),
                      "assessments": len(assessments), "tscore": score.tscore},
        },
    )
    out["stages"]["4_audit_report"] = {
        "audit_records": chain.stats()["records"],
        "audit_consistent": verify["consistent"],
        "report_status": report.status if isinstance(report.status, str) else report.status.value,
        "report_uri": report.output_uri,
    }
    return out
