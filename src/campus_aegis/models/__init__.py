"""领域模型（Pydantic v2）。

覆盖设计方案附录 A 的图谱实体、§5.1–§5.9 各子系统输入输出契约、附录 B 任务契约与附录 C 处置剧本。
"""

from campus_aegis.models.asset import Asset, AssetType, DeviceIdentity, Interface, Service, Software
from campus_aegis.models.audit import AgentTrajectory, AuditRecord, InclusionProof
from campus_aegis.models.detection import Alert, AttackChain, Incident, ProvenanceEvent, TacticPhase
from campus_aegis.models.graph import GraphEdge, GraphNode, NodeLabel, RelationType, SubGraph
from campus_aegis.models.identity import Account, Organization, Person
from campus_aegis.models.intelligence import IntelItem, Technique
from campus_aegis.models.network import (
    AccessPoint,
    IPAddress,
    NetworkSession,
    SecurityZone,
    Space,
    SwitchPort,
)
from campus_aegis.models.report import (
    ExplainCard,
    ExplainSection,
    MachineReadableSextuple,
    ReportRequest,
    ReportResult,
)
from campus_aegis.models.response import (
    ApprovalSpec,
    OnFailureSpec,
    Playbook,
    PlaybookAction,
    ResponseRecord,
    RollbackSpec,
    VerifySpec,
)
from campus_aegis.models.risk import ConfigBaselineCheck, ContextRiskFactors, RiskAssessment, Vulnerability
from campus_aegis.models.task import (
    AgentTaskContract,
    CheckpointRef,
    ReviewPolicy,
    SlaSpec,
    TaskConstraints,
    TaskOutputSpec,
    TaskState,
    TaskStep,
)
from campus_aegis.models.trust import TrustFactors, TrustScore

__all__ = [
    # asset
    "Asset",
    "AssetType",
    "DeviceIdentity",
    "Interface",
    "Service",
    "Software",
    # network
    "IPAddress",
    "NetworkSession",
    "SecurityZone",
    "SwitchPort",
    "Space",
    "AccessPoint",
    # identity
    "Account",
    "Person",
    "Organization",
    # graph
    "NodeLabel",
    "RelationType",
    "GraphNode",
    "GraphEdge",
    "SubGraph",
    # risk
    "Vulnerability",
    "RiskAssessment",
    "ContextRiskFactors",
    "ConfigBaselineCheck",
    # detection
    "Alert",
    "Incident",
    "AttackChain",
    "ProvenanceEvent",
    "TacticPhase",
    # task
    "AgentTaskContract",
    "TaskStep",
    "TaskConstraints",
    "ReviewPolicy",
    "TaskOutputSpec",
    "SlaSpec",
    "CheckpointRef",
    "TaskState",
    # response
    "Playbook",
    "PlaybookAction",
    "ApprovalSpec",
    "VerifySpec",
    "RollbackSpec",
    "OnFailureSpec",
    "ResponseRecord",
    # trust / intel / audit / report
    "TrustScore",
    "TrustFactors",
    "IntelItem",
    "Technique",
    "AuditRecord",
    "InclusionProof",
    "AgentTrajectory",
    "ExplainCard",
    "ExplainSection",
    "MachineReadableSextuple",
    "ReportRequest",
    "ReportResult",
]