"""M4/M6/M8 端到端评测的合成夹具（确定性；synthetic，不可作为现场验收）。

夹具刻意覆盖：
- 可检出（版本落在受影响区间）与不可检出（已修补版本）的漏洞对，避免"全正样本"；
- 专家定级表独立于平台 Rctx 公式（模拟真实校准前状态）；
- 攻击链既有共享战役证据的剧本，也有跨设备、共享采集 trace 的剧本，用于验证
  关联器能利用可观测的跨系统追踪标识补链，同时避免无证据合并。
"""

from __future__ import annotations

from typing import Any

from campus_aegis.eval.dataset import (
    AttackScenario,
    AttackScenarioAlert,
    AttackScenarioTruth,
    Dataset,
    EvalAsset,
    RiskTruth,
)
from campus_aegis.models.asset import Service, Software
from campus_aegis.models.detection import TacticPhase
from campus_aegis.models.risk import Vulnerability, VulnSource


def _vuln(vuln_id: str, *, cve: str | None, cvss: float, epss: float, product: str, version_range: str,
          kev: bool = False, title: str = "") -> Vulnerability:
    return Vulnerability(
        vuln_id=vuln_id, cve=cve, title=title or vuln_id, cvss_base=cvss, epss=epss,
        kev_bool=kev, affected_product=product, affected_version_range=version_range,
        source=VulnSource.PASSIVE_MATCH,
    )


CATALOG: tuple[Vulnerability, ...] = (
    _vuln("CVE-2026-1001", cve="CVE-2026-1001", cvss=9.8, epss=0.95, product="nginx",
          version_range="<1.25.0", kev=True, title="合成：nginx 反序列化 RCE"),
    _vuln("CVE-2026-1002", cve="CVE-2026-1002", cvss=7.5, epss=0.5, product="openssl",
          version_range="<3.0.8", kev=True, title="合成：OpenSSL 证书校验缺陷"),
    _vuln("CVE-2026-1003", cve="CVE-2026-1003", cvss=8.1, epss=0.1, product="apache_http_server",
          version_range="<2.4.58", title="合成：Apache 请求走私"),
    _vuln("CVE-2026-1004", cve="CVE-2026-1004", cvss=8.8, epss=0.2, product="camera_firmware",
          version_range="<2.2.0", title="合成：摄像头固件命令注入"),
)

#: 资产模式 → (软件清单, 是否含漏洞)；与 CATALOG 独立声明，便于发现匹配器实现错误
_PATTERNS: tuple[tuple[tuple[tuple[str, str], ...], bool], ...] = (
    ((("nginx", "1.24.0"), ("openssl", "3.0.7")), True),
    ((("nginx", "1.25.1"), ("openssl", "3.0.13")), False),
    ((("apache_http_server", "2.4.57"),), True),
    ((("camera_firmware", "2.1.0"),), True),
)

#: 专家定级表（合成；与 ContextRiskScorer 权重无耦合）
def expert_level(cvss: float, criticality: int, *, kev: bool) -> str:
    """合成专家表：CVSS 与资产重要度共同决定上下文等级（非平台 Rctx 公式）。"""

    if cvss >= 9.5 and criticality >= 5 and kev:
        return "critical"
    if (cvss >= 8.0 and criticality >= 3) or (cvss >= 7.0 and kev and criticality >= 3):
        return "high"
    if cvss >= 8.0 and criticality < 3:
        return "medium"  # 高分但低重要度设备：上下文降级
    if cvss >= 6.0:
        return "medium"
    if cvss >= 3.0:
        return "low"
    return "info"


def build_endtoend_fixtures(*, assets: int = 24) -> dict[str, Any]:
    """生成 M4/M6/M8 夹具（确定性，不依赖随机数）。"""

    eval_assets: list[EvalAsset] = []
    vuln_truth: dict[str, list[str]] = {}
    risk_truth: list[RiskTruth] = []
    by_product = {item.affected_product: item for item in CATALOG}
    criticalities = (5, 3, 4, 2)
    for index in range(assets):
        pattern, vulnerable = _PATTERNS[index % len(_PATTERNS)]
        device = f"eval-asset-{index:04d}"
        criticality = criticalities[index % len(criticalities)]
        software = [
            Software(software_id=f"sw-{device}-{name}", name=name, version=version)
            for name, version in pattern
        ]
        eval_assets.append(EvalAsset(
            device_uuid=device, type="dc_server" if "nginx" in str(pattern) else "generic_iot_sensor",
            vendor="Synthetic", model="Fixture", os="linux", criticality=criticality,
            zone_id="zone-datacenter" if index % 2 else "zone-campus",
            software=software,
            services=[Service(service_id=f"svc-{device}", port=443, protocol="tcp")],
        ))
        if not vulnerable:
            continue
        for name, _version in pattern:
            vulnerability = by_product.get(name)
            if vulnerability is None:
                continue
            vuln_truth.setdefault(device, []).append(vulnerability.vuln_id)
            risk_truth.append(RiskTruth(
                device_uuid=device, vuln_id=vulnerability.vuln_id,
                expected_level=expert_level(vulnerability.cvss_base, criticality, kev=vulnerability.kev_bool),
                expert="synthetic-expert-table-v1",
                notes="合成专家表；真实验收需安全专家独立标注",
            ))

    attack_scenarios = _attack_scenarios()
    return {
        "assets": eval_assets,
        "vulnerabilities": list(CATALOG),
        "vuln_truth": vuln_truth,
        "risk_truth": risk_truth,
        "attack_scenarios": attack_scenarios,
    }


def attach_endtoend_fixtures(dataset: Dataset, *, assets: int = 24) -> Dataset:
    """把 M4/M6/M8 夹具附加到已有数据集（保存/加载后可复现）。"""

    fixtures = build_endtoend_fixtures(assets=assets)
    dataset.assets = fixtures["assets"]
    dataset.vulnerabilities = fixtures["vulnerabilities"]
    dataset.vuln_truth = fixtures["vuln_truth"]
    dataset.risk_truth = fixtures["risk_truth"]
    dataset.attack_scenarios = fixtures["attack_scenarios"]
    return dataset


def _attack_scenarios() -> list[AttackScenario]:
    def alert(alert_id: str, device: str, phase: TacticPhase, evidence: str,
              technique: str, confidence: float = 0.92, trace_id: str | None = None) -> AttackScenarioAlert:
        return AttackScenarioAlert(
            alert_id=alert_id, rule_id=f"rule-{alert_id}", title=f"合成告警 {alert_id}",
            device_uuid=device, attck_ids=[technique], tactic_phases=[phase],
            confidence=confidence, evidence_ids=[evidence],
            trace_id=trace_id,
        )

    full = [
        alert("sc-a-1", "cam-1", TacticPhase.INITIAL_ACCESS, "campaign-a", "T1190"),
        alert("sc-a-2", "cam-1", TacticPhase.EXECUTION, "campaign-a", "T1059"),
        alert("sc-a-3", "cam-1", TacticPhase.PERSISTENCE, "campaign-a", "T1053"),
        alert("sc-a-4", "cam-1", TacticPhase.COMMAND_AND_CONTROL, "campaign-a", "T1071"),
        alert("sc-a-5", "srv-1", TacticPhase.LATERAL_MOVEMENT, "campaign-a", "T1021"),
        alert("sc-a-6", "srv-1", TacticPhase.EXFILTRATION, "campaign-a", "T1041"),
    ]
    short = [
        alert("sc-b-1", "printer-1", TacticPhase.INITIAL_ACCESS, "campaign-b", "T1190"),
        alert("sc-b-2", "printer-1", TacticPhase.EXECUTION, "campaign-b", "T1059"),
    ]
    single = [alert("sc-c-1", "kiosk-1", TacticPhase.INITIAL_ACCESS, "campaign-c", "T1078", 0.7)]
    # 三台设备的证据 ID 各不相同，但采集链路保留同一 trace，可用于跨设备关联。
    fragmented = [
        alert("sc-d-1", "lab-1", TacticPhase.INITIAL_ACCESS, "frag-1", "T1190", trace_id="trace-d"),
        alert("sc-d-2", "lab-2", TacticPhase.EXECUTION, "frag-2", "T1059", trace_id="trace-d"),
        alert("sc-d-3", "lab-3", TacticPhase.EXFILTRATION, "frag-3", "T1041", trace_id="trace-d"),
    ]
    scenarios = [
        AttackScenario(scenario_id="scenario-full-chain",
                       alerts=full,
                       truth=AttackScenarioTruth(chain_id="truth-a", alert_ids=[a.alert_id for a in full],
                                                 tactic_phases=[a.tactic_phases[0] for a in full], qualifies_as_apt=True)),
        AttackScenario(scenario_id="scenario-short-chain",
                       alerts=short,
                       truth=AttackScenarioTruth(chain_id="truth-b", alert_ids=[a.alert_id for a in short],
                                                 tactic_phases=[a.tactic_phases[0] for a in short], qualifies_as_apt=False)),
        AttackScenario(scenario_id="scenario-single-alert",
                       alerts=single,
                       truth=AttackScenarioTruth(chain_id="truth-c", alert_ids=[single[0].alert_id],
                                                 tactic_phases=[single[0].tactic_phases[0]], qualifies_as_apt=False)),
        AttackScenario(scenario_id="scenario-fragmented-chain",
                       alerts=fragmented,
                       truth=AttackScenarioTruth(chain_id="truth-d", alert_ids=[a.alert_id for a in fragmented],
                                                 tactic_phases=[a.tactic_phases[0] for a in fragmented], qualifies_as_apt=True)),
    ]
    phase_techniques = (
        (TacticPhase.INITIAL_ACCESS, "T1190"),
        (TacticPhase.EXECUTION, "T1059"),
        (TacticPhase.PERSISTENCE, "T1053"),
        (TacticPhase.PRIVILEGE_ESCALATION, "T1068"),
        (TacticPhase.LATERAL_MOVEMENT, "T1021"),
        (TacticPhase.COMMAND_AND_CONTROL, "T1071"),
        (TacticPhase.EXFILTRATION, "T1041"),
    )
    # 补足设计验证方法要求的 20 组剧本。四种关联形态循环覆盖：同资产、跨资产共享
    # 战役指标、跨资产共享采集 trace、指标与 trace 混合。每条链至少 3 个战术阶段，
    # 且告警 ID/证据/trace 彼此隔离，防止不同剧本之间意外串链。
    for number in range(5, 21):
        mode = number % 4
        count = 3 + number % 4
        campaign = f"campaign-{number:02d}"
        trace = f"trace-{number:02d}"
        generated: list[AttackScenarioAlert] = []
        for offset, (phase, technique) in enumerate(phase_techniques[:count], start=1):
            if mode == 0:
                device, evidence, trace_id = f"asset-{number:02d}", f"evidence-{number:02d}-{offset}", None
            elif mode == 1:
                device, evidence, trace_id = f"asset-{number:02d}-{offset}", campaign, None
            elif mode == 2:
                device, evidence, trace_id = f"asset-{number:02d}-{offset}", f"evidence-{number:02d}-{offset}", trace
            else:
                device = f"asset-{number:02d}-{offset % 2}"
                evidence = campaign if offset % 2 else f"evidence-{number:02d}-{offset}"
                trace_id = trace
            generated.append(
                alert(
                    f"sc-{number:02d}-{offset}",
                    device,
                    phase,
                    evidence,
                    technique,
                    confidence=0.9 + (offset % 3) * 0.02,
                    trace_id=trace_id,
                )
            )
        scenarios.append(
            AttackScenario(
                scenario_id=f"scenario-generated-{number:02d}",
                alerts=generated,
                truth=AttackScenarioTruth(
                    chain_id=f"truth-{number:02d}",
                    alert_ids=[item.alert_id for item in generated],
                    tactic_phases=[item.tactic_phases[0] for item in generated],
                    qualifies_as_apt=True,
                ),
            )
        )
    return scenarios
