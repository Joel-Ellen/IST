"""MCP 工具目录（设计方案 §6.1 各角色主要工具 / §6.3 工具注册表）。

命名规范：`<domain>.<action>`，与附录 B 任务契约、附录 C 剧本中的 `tool:` 字段一致。
`implemented=False` 表示框架阶段占位（调用返回 not_implemented 并在 dry-run 中模拟成功）。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from campus_aegis.agents.mcp.spec import McpToolSpec, RiskLevel

R = RiskLevel.READ
W = RiskLevel.WRITE
H = RiskLevel.HIGH_RISK

ALL_ROLES: list[str] = []
RESPONDER_ONLY = ["responder"]
AUDITOR_ONLY = ["auditor"]
SCOUT_ROLES = ["scout", "orchestrator"]
SENTINEL_ROLES = ["sentinel", "orchestrator"]
ASSESSOR_ROLES = ["assessor", "orchestrator"]


def _t(
    name: str,
    title: str,
    domain: str,
    *,
    risk: RiskLevel = R,
    roles: list[str] | None = None,
    sandbox: bool = False,
    untrusted: bool = False,
    implemented: bool = False,
    design_ref: str = "§6.3",
    quota: int = 600,
    input_schema: dict[str, Any] | None = None,
    description: str = "",
) -> McpToolSpec:
    return McpToolSpec(
        name=name,
        title=title,
        description=description or title,
        domain=domain,
        risk_level=risk,
        allowed_roles=roles or ALL_ROLES,
        sandbox_required=sandbox,
        untrusted_output=untrusted,
        implemented=implemented,
        design_ref=design_ref,
        rate_quota_per_min=quota,
        input_schema=input_schema or {"type": "object", "additionalProperties": True},
    )


TOOL_SPECS: dict[str, McpToolSpec] = {
    spec.name: spec
    for spec in [
        # --- 被动特征与识别（Scout / T1） ---
        _t("passive_features.pull", "拉取被动多模态特征", "passive", roles=SCOUT_ROLES, implemented=True, design_ref="§5.1.1"),
        _t("fingerprint.fuse", "四模态分层融合识别", "identification", roles=SCOUT_ROLES, implemented=True, design_ref="§5.1.2"),
        _t("llm.zeroshot_classify", "LLM 零样本资产分类兜底", "llm", roles=SCOUT_ROLES, implemented=True, design_ref="§5.1.1 模态四"),
        _t("ledger.diff", "台账差分（影子候选）", "identification", roles=SCOUT_ROLES, implemented=True, design_ref="§5.1.3"),
        _t("fingerprint.library.sync", "指纹库周同步与灰度", "identification", risk=W, design_ref="§5.1.4"),
        # --- 主动测绘（Scout / T2） ---
        _t("active_probe.run", "受控主动探测（档位约束）", "active_probe", risk=W, roles=SCOUT_ROLES, sandbox=True, design_ref="§5.1.1 模态三"),
        _t("mapping.plan_shards", "巡检分片规划", "active_probe", roles=SCOUT_ROLES, implemented=True, design_ref="§5.2.1"),
        _t("mapping.run_census", "普查层扫描（ZMap）", "active_probe", risk=W, roles=SCOUT_ROLES, sandbox=True, design_ref="§5.2.1"),
        _t("mapping.run_port_service", "端口服务层扫描（Naabu/Masscan/Nmap）", "active_probe", risk=W, roles=SCOUT_ROLES, sandbox=True, design_ref="§5.2.1"),
        _t("mapping.run_fingerprint", "指纹层探测（fingerprintx/nerva/ObserverWard）", "active_probe", risk=W, roles=SCOUT_ROLES, sandbox=True, design_ref="§5.2.1"),
        _t("packetfence.snmp", "网管 SNMP/LLDP 只读查询", "netmgmt", roles=SCOUT_ROLES, design_ref="§4.4 #2"),
        _t("netbox.api", "NetBox 台账读写（SSOT）", "netmgmt", risk=W, roles=SCOUT_ROLES, design_ref="§4.2 L3"),
        # --- 图谱（共享世界模型） ---
        _t("graph.upsert_asset", "写入/更新资产实体（Device_UUID 锚定）", "graph", risk=W, roles=SCOUT_ROLES, implemented=True, design_ref="§5.2.2"),
        _t("graph.subgraph_enrich", "N 跳子图富化（房间/责任人/CVE/门禁）", "graph", roles=SENTINEL_ROLES + SCOUT_ROLES, implemented=True, design_ref="§5.7.1"),
        _t("graph.write", "通用图写入（节点/时序边）", "graph", risk=W, roles=SCOUT_ROLES, implemented=True, design_ref="§5.2.3"),
        _t("cypher.query", "只读 openCypher 查询（配额控制）", "graph", roles=SENTINEL_ROLES + ASSESSOR_ROLES + AUDITOR_ONLY, design_ref="附录 D"),
        # --- 风险评估（Assessor / T4） ---
        _t("risk.preflight", "纳管前风险预检（默认口令/暴露面/私接NAT）", "risk", roles=ASSESSOR_ROLES + SCOUT_ROLES, implemented=True, design_ref="§4.3 闭环一"),
        _t("nuclei.sandbox", "指纹定向 nuclei 沙箱扫描", "risk", risk=W, roles=ASSESSOR_ROLES, sandbox=True, design_ref="§5.4.1"),
        _t("wazuh.sca", "Wazuh SCA 基线查询", "risk", roles=ASSESSOR_ROLES, design_ref="§5.4.1"),
        _t("trivy.scan", "Trivy 镜像/固件 SBOM 扫描", "risk", roles=ASSESSOR_ROLES, sandbox=True, design_ref="§5.4.1"),
        _t("pentest.verify", "只读无害验证（数学回显/DNSLog/静态资源差值）", "risk", risk=W, roles=ASSESSOR_ROLES, sandbox=True, design_ref="§5.4.2"),
        _t("mulval.reason", "MulVAL 攻击图推理与 Rctx 定级", "risk", roles=ASSESSOR_ROLES, implemented=True, design_ref="§5.4.3"),
        # --- 检测与狩猎（Sentinel / T5） ---
        _t("suricata.stream", "Suricata/Wazuh 告警流接口", "detection", roles=SENTINEL_ROLES, untrusted=True, design_ref="§5.5.1 L1"),
        _t("detection.attack_mapping", "告警 → ATT&CK 技术映射", "detection", roles=SENTINEL_ROLES, implemented=True, design_ref="§5.5.2"),
        _t("detection.hsg_correlate", "HOLMES HSG 战术阶段关联判定", "detection", roles=SENTINEL_ROLES, implemented=True, design_ref="§5.5.2"),
        _t("provenance.kairos_anomaly_edges", "KAIROS TGN 异常边检测", "detection", roles=SENTINEL_ROLES, implemented=True, design_ref="§5.5.1 L3"),
        _t("provenance.unicorn_sketch", "UNICORN WL 子图草图异常", "detection", roles=SENTINEL_ROLES, implemented=True, design_ref="§5.5.1 L3"),
        _t("hunting.query", "假设驱动取证查询（ClickHouse/ES/图）", "detection", roles=SENTINEL_ROLES, design_ref="§5.5.3"),
        _t("incident.report", "生成事件报告并推送", "detection", risk=W, roles=SENTINEL_ROLES + AUDITOR_ONLY, implemented=True, design_ref="§6.6"),
        # --- LLM / RAG（T7） ---
        _t("graphrag.investigation_card", "生成四段式可解释调查卡片", "llm", roles=SENTINEL_ROLES + AUDITOR_ONLY + ["responder"], implemented=True, design_ref="§5.7.2"),
        _t("graphrag.query", "Hybrid Cyber-GraphRAG 双通道检索", "llm", implemented=True, design_ref="§5.7.1"),
        _t("milvus.search", "向量检索（BGE-M3）", "llm", design_ref="§5.7.1"),
        _t("llm.complete", "模型网关调用（含护栏）", "llm", implemented=True, design_ref="§5.7.3"),
        # --- 处置与零信任（Responder / T8） ---
        _t("packetfence.coa", "RADIUS CoA 隔离 VLAN（快路径 800ms）", "response", risk=H, roles=RESPONDER_ONLY, design_ref="§5.8.2 PEP1"),
        _t("packetfence.coa_restore", "CoA 隔离回滚", "response", risk=H, roles=RESPONDER_ONLY, design_ref="§5.8.3"),
        _t("cilium.ebpf_policy", "eBPF 网络策略阻断/主机隔离", "response", risk=H, roles=RESPONDER_ONLY, design_ref="§5.8.2 PEP2"),
        _t("cilium.ebpf_policy_restore", "eBPF 策略回滚", "response", risk=H, roles=RESPONDER_ONLY, design_ref="§5.8.3"),
        _t("wazuh.active_response", "Wazuh 主动响应（进程阻断）", "response", risk=H, roles=RESPONDER_ONLY, design_ref="§5.8.2 PEP2"),
        _t("openziti.revoke_token", "吊销零信任会话令牌", "response", risk=H, roles=RESPONDER_ONLY, design_ref="§5.8.2 PEP3"),
        _t("openziti.shorten_session", "缩短会话 TTL", "response", risk=W, roles=RESPONDER_ONLY, design_ref="§5.8.3 L1"),
        _t("openziti.check_session_ttl", "校验会话 TTL 生效", "response", roles=RESPONDER_ONLY, design_ref="§5.8.3"),
        _t("keycloak.step_up_mfa", "发起 MFA 挑战", "response", risk=W, roles=RESPONDER_ONLY, design_ref="§5.8.3 L1"),
        _t("keycloak.revoke_mfa_challenge", "撤销 MFA 挑战", "response", risk=W, roles=RESPONDER_ONLY, design_ref="§5.8.3"),
        _t("keycloak.check_session_state", "校验会话状态", "response", roles=RESPONDER_ONLY, design_ref="§5.8.3"),
        _t("keycloak.freeze_account", "账号冻结", "response", risk=H, roles=RESPONDER_ONLY, design_ref="§5.8.3 L2"),
        _t("net.check_reachability", "反向探测确认隔离生效", "response", roles=RESPONDER_ONLY, implemented=True, design_ref="§5.8.3 处置验证"),
        _t("edr.check_policy", "校验主机策略已应用", "response", roles=RESPONDER_ONLY, design_ref="§5.8.3 处置验证"),
        _t("casbin.decide", "PDP 策略决策（ABAC）", "policy", implemented=True, design_ref="§5.8.1"),
        _t("trust.score", "持续信任评分 Tscore 查询/更新", "policy", implemented=True, design_ref="§5.8.1"),
        _t("shuffle.run", "Shuffle 剧本执行（快路径内核）", "response", risk=H, roles=RESPONDER_ONLY, design_ref="§5.8.2"),
        # --- 审计 / 报告 / 通知（Auditor / T9） ---
        _t("immudb.append_trajectory", "智能体轨迹写入 immudb 审计链", "audit", risk=W, implemented=True, design_ref="§5.9"),
        _t("audit.verify_chain", "审计链一致性校验（Merkle 证明）", "audit", roles=AUDITOR_ONLY, implemented=True, design_ref="§5.9 M19"),
        _t("presidio.mask", "PII 脱敏（入口强制）", "audit", implemented=True, design_ref="§5.9"),
        _t("report.generate", "报告生成（双渲染引擎 + 降级）", "report", risk=W, roles=AUDITOR_ONLY, implemented=True, design_ref="§5.9 M18"),
        _t("notify.post_brief", "推送通报（大屏/工作台/短信网关）", "notify", risk=W, implemented=True, design_ref="§4.6"),
        # --- 取证（L3 重大） ---
        _t("forensic.freeze_and_collect", "证据冻结与采集（司法取证）", "forensic", risk=H, roles=RESPONDER_ONLY + AUDITOR_ONLY, design_ref="§5.8.3 L3"),
        _t("forensic.check_chain_of_custody", "校验证据保管链", "forensic", roles=AUDITOR_ONLY, design_ref="§5.8.3 L3"),
        # --- 编排（Orchestrator） ---
        _t("task.dispatch", "下发智能体任务契约", "task", risk=W, roles=["orchestrator"], implemented=True, design_ref="§6.2"),
        _t("queue.priority", "优先级队列仲裁", "task", roles=["orchestrator"], design_ref="§6.2"),
        _t("memory.episodic.search", "情景记忆检索（历史事件与处置效果）", "task", implemented=True, design_ref="§6.3 三级记忆"),
    ]
}


def tool_names_referenced_in_configs(config_dir: str | Path) -> set[str]:
    """扫描 config/tasks 与 config/playbooks，收集被引用的工具名（一致性校验用）。"""

    root = Path(config_dir)
    names: set[str] = set()
    for pattern, key in (("tasks/*.yaml", "steps"), ("tasks/*.yml", "steps")):
        for path in root.glob(pattern):
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            for step in data.get(key, []) or []:
                if isinstance(step, dict) and step.get("tool"):
                    names.add(str(step["tool"]))
    for pattern in ("playbooks/*.yaml", "playbooks/*.yml"):
        for path in root.glob(pattern):
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            for action in data.get("parallel_actions", []) or []:
                if isinstance(action, dict) and action.get("tool"):
                    names.add(str(action["tool"]))
                for sub in ("verify", "rollback"):
                    if isinstance(action, dict) and isinstance(action.get(sub), dict) and action[sub].get("tool"):
                        names.add(str(action[sub]["tool"]))
            for step in data.get("slowpath_async", []) or []:
                if isinstance(step, dict) and step.get("tool"):
                    names.add(str(step["tool"]))
    return names