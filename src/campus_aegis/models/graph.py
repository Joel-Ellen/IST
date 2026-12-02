"""知识图谱模型（设计方案附录 A：18 实体 / 26 关系；§5.2.3 Schema 与存储）。

说明：附录 A 标题写"18 实体"，但正文表格实际枚举 19 类（含 `AgentTask`）。
本框架以枚举实际值为准（`len(NodeLabel) == 19`），并在 `docs/module_map.md` 标注待勘误。
关系类型附录 A 为"节选"，此处按 §5/§6 语义补齐至 26 类。
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import Field

from campus_aegis.core.timeutils import utcnow
from campus_aegis.core.types import Confidence, EvidenceId, Json
from campus_aegis.models.base import AegisModel


class NodeLabel(str, Enum):
    """图谱实体标签（附录 A）。"""

    ASSET = "Asset"
    IP_ADDRESS = "IPAddress"
    NETWORK_SESSION = "NetworkSession"  # V1.1 新增
    SECURITY_ZONE = "SecurityZone"  # V1.1 新增
    INTERFACE = "Interface"
    SERVICE = "Service"
    SOFTWARE = "Software"
    VULNERABILITY = "Vulnerability"
    ACCOUNT = "Account"
    PERSON = "Person"
    ORGANIZATION = "Organization"
    SPACE = "Space"
    SWITCH_PORT = "SwitchPort"
    ALERT = "Alert"
    INCIDENT = "Incident"
    INTEL = "Intel"
    TECHNIQUE = "Technique"
    PLAYBOOK = "Playbook"
    AGENT_TASK = "AgentTask"


class RelationType(str, Enum):
    """图谱关系类型（附录 A 26 类）。

    前 19 项为附录 A 明确列出者；后 7 项为按 §5.2/§5.3/§5.5/§6 语义补齐（附录 A 标注为"节选"）。
    """

    # --- 附录 A 明确列出 ---
    HAS_INTERFACE = "HAS_INTERFACE"  # Asset -> Interface
    RUNS_SERVICE = "RUNS_SERVICE"  # Asset -> Service
    INSTALLED = "INSTALLED"  # Asset -> Software
    AFFECTS = "AFFECTS"  # Vulnerability -> Software/Service/Asset
    BOUND_TO = "BOUND_TO"  # Asset -> Account（802.1X 实名绑定）
    OWNED_BY = "OWNED_BY"  # Asset -> Organization/Person
    LOCATED_AT = "LOCATED_AT"  # Asset -> Space
    CONNECTS_VIA = "CONNECTS_VIA"  # Asset -> SwitchPort
    ASSIGNED_IP = "ASSIGNED_IP"  # Asset -> IPAddress（时序边 [valid_from, valid_to]）
    IN_ZONE = "IN_ZONE"  # Asset -> SecurityZone
    SESSION_OF = "SESSION_OF"  # NetworkSession -> Asset
    COMMUNICATES_WITH = "COMMUNICATES_WITH"  # Asset -> Asset（带时间窗与流量统计）
    TRIGGERS = "TRIGGERS"  # Alert/Event -> Asset/Playbook
    MAPS_TO = "MAPS_TO"  # Alert -> Technique（ATT&CK 映射）
    MITIGATED_BY = "MITIGATED_BY"  # Technique/Vulnerability -> Playbook
    EXECUTED_BY = "EXECUTED_BY"  # Playbook/AgentTask -> Agent(role)
    CORRELATES_WITH = "CORRELATES_WITH"  # Alert -> Alert/Incident
    OBSERVED_AT = "OBSERVED_AT"  # 物理域事件 -> Space
    BELONGS_TO = "BELONGS_TO"  # SwitchPort -> Asset(access_switch)
    # --- 按语义补齐 ---
    MEMBER_OF = "MEMBER_OF"  # Person -> Organization
    PART_OF = "PART_OF"  # Space(room) -> Space(building)
    AUTHENTICATED_BY = "AUTHENTICATED_BY"  # Account -> Person
    ESCALATED_TO = "ESCALATED_TO"  # Alert -> Incident
    TARGETS = "TARGETS"  # Technique -> Asset
    REMEDIATED_BY = "REMEDIATED_BY"  # Vulnerability -> 工单/Playbook
    NEXT_STEP = "NEXT_STEP"  # AgentTask -> AgentTask（DAG）


class GraphNode(AegisModel):
    """图节点。所有节点带时序与置信度（附录 A）。"""

    node_id: str
    label: NodeLabel
    props: Json = Field(default_factory=dict)
    valid_from: datetime = Field(default_factory=utcnow)
    valid_to: datetime | None = None
    confidence: Confidence = 1.0
    evidence_ids: list[EvidenceId] = Field(default_factory=list)
    source: str = "unknown"


class GraphEdge(AegisModel):
    """图边（时序边：valid_to=None 表示当前有效）。"""

    edge_id: str
    rel_type: RelationType
    src_label: NodeLabel
    src_id: str
    dst_label: NodeLabel
    dst_id: str
    props: Json = Field(default_factory=dict)
    valid_from: datetime = Field(default_factory=utcnow)
    valid_to: datetime | None = None
    confidence: Confidence = 1.0
    evidence_ids: list[EvidenceId] = Field(default_factory=list)
    source: str = "unknown"

    @property
    def is_temporal(self) -> bool:
        return self.rel_type == RelationType.ASSIGNED_IP

    def close(self, at: datetime | None = None) -> None:
        """关闭时序边（IP 漂移/漫游场景，§5.2.2）。"""

        self.valid_to = at or utcnow()


class SubGraph(AegisModel):
    """子图（§5.7.1 局部子图通道：2 跳拓扑子图序列化为图上下文）。"""

    root_id: str
    hops: int = 2
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)
    extracted_at: datetime = Field(default_factory=utcnow)
    query_ms: float | None = None  # 3 跳子图查询预算 ≤300ms（§7.4）

    def to_prompt_context(self) -> str:
        """序列化为结构化图上下文（供 LLM/RAG 使用，外部内容需加围栏）。"""

        lines = [f"# SubGraph(root={self.root_id}, hops={self.hops})"]
        for node in self.nodes:
            lines.append(f"NODE {node.label.value}:{node.node_id} {node.props}")
        for edge in self.edges:
            lines.append(
                f"EDGE {edge.src_id} -[{edge.rel_type.value} conf={edge.confidence}]-> {edge.dst_id} {edge.props}"
            )
        return "\n".join(lines)


class GraphQuery(AegisModel):
    """只读图查询请求（附录 D `/api/v1/graph/query`，配额控制）。"""

    cypher: str
    parameters: Json = Field(default_factory=dict)
    purpose_tag: str | None = None  # 目的限定查询（§5.9）
    caller: str = "api"
    read_only: bool = True
    timeout_ms: int = 3000
    max_rows: int = 1000