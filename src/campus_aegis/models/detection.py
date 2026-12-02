"""检测与事件模型（设计方案 §5.5 三级检测 / 攻击链 / 溯源图）。"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import Field

from campus_aegis.core.constants import ATTACK_TACTIC_PHASES, RiskLevel, SecurityDomain
from campus_aegis.core.types import Confidence, Json
from campus_aegis.models.base import AegisModel, EvidenceMixin, TimestampMixin


class DetectionLayer(str, Enum):
    """三级检测体系（§5.5.1）。"""

    L1_SIGNATURE = "L1_signature"
    L2_BEHAVIOR = "L2_behavior"
    L3_CAUSAL_PROVENANCE = "L3_provenance"


class TacticPhase(str, Enum):
    """核心战术阶段（§5.5.2，HOLMES HSG 7 阶段）。"""

    INITIAL_ACCESS = ATTACK_TACTIC_PHASES[0]
    EXECUTION = ATTACK_TACTIC_PHASES[1]
    PERSISTENCE = ATTACK_TACTIC_PHASES[2]
    PRIVILEGE_ESCALATION = ATTACK_TACTIC_PHASES[3]
    LATERAL_MOVEMENT = ATTACK_TACTIC_PHASES[4]
    COMMAND_AND_CONTROL = ATTACK_TACTIC_PHASES[5]
    EXFILTRATION = ATTACK_TACTIC_PHASES[6]


class ProvenanceEventType(str, Enum):
    """溯源图事件类型（§5.5.1 统一编码：物理事件 / 物联流 / 主机 syscall）。"""

    PROC_EXEC = "PROC_EXEC"
    FILE_WRITE = "FILE_WRITE"
    FILE_READ = "FILE_READ"
    NET_FLOW = "NET_FLOW"
    NET_CONNECT = "NET_CONNECT"
    DOOR_OPEN = "DOOR_OPEN"
    DOOR_FORCED = "DOOR_FORCED"
    CAMERA_STREAM = "CAMERA_STREAM"
    ICS_REGISTER_WRITE = "ICS_REGISTER_WRITE"
    LOGIN = "LOGIN"
    TOKEN_ISSUED = "TOKEN_ISSUED"


class ProvenanceEvent(AegisModel):
    """溯源图节点事件（对齐为有向时序异构图 Gprov=(V,E,T)）。"""

    event_id: str
    event_type: ProvenanceEventType
    ts: datetime
    domain: SecurityDomain = SecurityDomain.NETWORK
    subject: str | None = None  # 进程/账号/设备
    object: str | None = None  # 文件/对端/房间
    device_uuid: str | None = None
    host: str | None = None
    pid: int | None = None
    room_id: str | None = None
    attrs: Json = Field(default_factory=dict)
    taint: Literal["trusted", "untrusted"] = "trusted"


class AlertContext(AegisModel):
    """告警资产上下文（§5.5：真实定位与归属接入检测流）。

    由图谱中的可观测事实解析（资产属性 / CONNECTS_VIA→LOCATED_AT→PART_OF /
    OWNED_BY），随告警进入攻击链、事件与报告；缺失字段显式列入 ``unresolved``，
    不以未知值填充。
    """

    asset_id: str | None = None
    asset_type: str | None = None
    space_id: str | None = None
    building_id: str | None = None
    zone_id: str | None = None
    owner_org_id: str | None = None
    location_method: str | None = None  # asset_property / graph_topology / unavailable
    location_confidence: float | None = None
    as_of: str | None = None  # 解析所依据的告警时刻（时序边按此过滤）
    evidence_ids: list[str] = Field(default_factory=list)
    unresolved: list[str] = Field(default_factory=list)


class Alert(EvidenceMixin, TimestampMixin):
    """告警（L1/L2/L3 统一输出）。"""

    alert_id: str
    rule_id: str | None = None
    engine: str = "suricata"  # suricata / sigma / wazuh / bigru / autoencoder / ueba / unicorn / kairos / holmes / captain
    layer: DetectionLayer = DetectionLayer.L1_SIGNATURE
    title: str
    severity: RiskLevel = RiskLevel.MEDIUM
    domain: SecurityDomain = SecurityDomain.NETWORK
    device_uuid: str | None = None
    asset_id: str | None = None
    attck_ids: list[str] = Field(default_factory=list)
    tactic_phases: list[TacticPhase] = Field(default_factory=list)
    label_source: str | None = None  # rule_tag / suricata / event_payload / imported / scenario
    label_confidence: float | None = None
    context: AlertContext | None = None  # 资产定位与归属（§5.5 检测上下文）
    anomaly_score: float | None = None
    deviation_explain: str | None = None  # 偏离解释（L2 行为层输出）
    provenance_subgraph_id: str | None = None
    trace_id: str | None = None
    incident_id: str | None = None
    raw_excerpt: str | None = None  # untrusted 原文摘录，入提示需围栏
    needs_review: bool = False  # 受误报预算控制（§5.5.1，≤200 条/日）


class AttackChain(EvidenceMixin, TimestampMixin):
    """攻击链（§5.5.2：连通子图 ≥3 战术阶段且累计信息流威胁乘积 > Θapt）。"""

    chain_id: str
    incident_id: str | None = None
    tactic_phases: list[TacticPhase] = Field(default_factory=list)
    alert_ids: list[str] = Field(default_factory=list)
    edge_ids: list[str] = Field(default_factory=list)  # KAIROS TGN 异常边
    threat_product: float = 0.0
    theta_apt: float = 0.75
    qualifies_as_apt: bool = False
    community_id: str | None = None  # Louvain 社区
    summary_graph: Json = Field(default_factory=dict)  # 精简攻击摘要图
    missing_links: list[str] = Field(default_factory=list)  # 缺失环节假设 -> Sentinel 狩猎
    domains: list[SecurityDomain] = Field(default_factory=list)  # 跨域（网络/终端/身份/物理）

    def evaluate(self) -> bool:
        """按 §5.5.2 判定规则计算是否成立，并回写 `qualifies_as_apt`。"""

        distinct_phases = len(set(self.tactic_phases))
        self.qualifies_as_apt = distinct_phases >= 3 and self.threat_product > self.theta_apt
        return self.qualifies_as_apt


class Incident(EvidenceMixin, TimestampMixin):
    """安全事件（战役聚类：同 C2/凭据/手法，§5.5.2）。"""

    incident_id: str
    title: str
    severity: RiskLevel = RiskLevel.HIGH
    status: str = "open"  # open / triaged / contained / resolved / closed
    campaign_id: str | None = None
    chain_ids: list[str] = Field(default_factory=list)
    alert_ids: list[str] = Field(default_factory=list)
    affected_assets: list[str] = Field(default_factory=list)
    affected_locations: list[str] = Field(default_factory=list)  # 房间/楼宇（来自告警上下文）
    patient_zero: str | None = None
    domains: list[SecurityDomain] = Field(default_factory=list)
    trace_id: str | None = None
    tscore_at_open: float | None = None
    response_record_ids: list[str] = Field(default_factory=list)
    explain_card_id: str | None = None
    closed_at: datetime | None = None


class HuntingHypothesis(AegisModel):
    """威胁狩猎假设（§5.5.3 狩猎 SOP：ATT&CK 战术级假设库）。"""

    hypothesis_id: str
    tactic: TacticPhase
    statement: str
    attck_ids: list[str] = Field(default_factory=list)
    queries: list[Json] = Field(default_factory=list)  # ClickHouse / ES / 图查询
    confidence: Confidence = 0.0
    evidence: list[str] = Field(default_factory=list)
    status: str = "proposed"  # proposed / investigating / confirmed / dismissed