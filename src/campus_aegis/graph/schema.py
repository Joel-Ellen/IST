"""图谱 Schema 定义与校验（设计方案 附录 A：18/19 实体、26 关系）。

约定：所有边带 `valid_from / valid_to / confidence / evidence_ids`（附录 A）。
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel

from campus_aegis.core.constants import GRAPH_ENTITY_COUNT, GRAPH_RELATION_COUNT
from campus_aegis.core.errors import ValidationError
from campus_aegis.models.graph import NodeLabel, RelationType


class NodeSchema(BaseModel):
    """实体 Schema：关键属性与主键。"""

    label: NodeLabel
    primary_key: str
    key_props: list[str]
    design_ref: str = "附录 A"
    description: str = ""


class EdgeSchema(BaseModel):
    """关系 Schema：端点类型、是否时序边、必备属性。"""

    rel_type: RelationType
    src_labels: list[NodeLabel]
    dst_labels: list[NodeLabel]
    temporal: bool = False  # 带 [valid_from, valid_to]
    required_props: list[str] = []
    description: str = ""


def _n(label: NodeLabel, pk: str, props: list[str], desc: str = "") -> NodeSchema:
    return NodeSchema(label=label, primary_key=pk, key_props=props, description=desc)


def _e(
    rel: RelationType,
    src: list[NodeLabel],
    dst: list[NodeLabel],
    *,
    temporal: bool = False,
    required: list[str] | None = None,
    desc: str = "",
) -> EdgeSchema:
    return EdgeSchema(rel_type=rel, src_labels=src, dst_labels=dst, temporal=temporal, required_props=required or [], description=desc)


A = NodeLabel.ASSET
IP = NodeLabel.IP_ADDRESS
NS = NodeLabel.NETWORK_SESSION
SZ = NodeLabel.SECURITY_ZONE
IF = NodeLabel.INTERFACE
SV = NodeLabel.SERVICE
SW = NodeLabel.SOFTWARE
VU = NodeLabel.VULNERABILITY
AC = NodeLabel.ACCOUNT
PE = NodeLabel.PERSON
OR = NodeLabel.ORGANIZATION
SP = NodeLabel.SPACE
PT = NodeLabel.SWITCH_PORT
AL = NodeLabel.ALERT
IN = NodeLabel.INCIDENT
IT = NodeLabel.INTEL
TC = NodeLabel.TECHNIQUE
PB = NodeLabel.PLAYBOOK
TK = NodeLabel.AGENT_TASK

NODE_SCHEMA: dict[NodeLabel, NodeSchema] = {
    ns.label: ns
    for ns in [
        _n(NodeLabel.ASSET, "device_uuid", ["device_uuid", "ips", "macs", "serial", "type", "vendor", "model", "os", "criticality", "status", "confidence"], "资产（NetBox SSOT）"),
        _n(NodeLabel.IP_ADDRESS, "ip", ["ip", "version", "slaac_bool"], "IP 地址（时序边载体）"),
        _n(NodeLabel.NETWORK_SESSION, "session_id", ["五元组", "ja4", "起止时间", "字节/包数", "周期特征"], "V1.1 新增"),
        _n(NodeLabel.SECURITY_ZONE, "zone_id", ["zone_id", "类型", "零信任策略组"], "V1.1 新增"),
        _n(NodeLabel.INTERFACE, "interface_id", ["name", "mac", "speed_mbps", "poe_watt"], "网络接口"),
        _n(NodeLabel.SERVICE, "service_id", ["port", "proto", "banner_hash", "version", "cpe"], "服务"),
        _n(NodeLabel.SOFTWARE, "software_id", ["name", "version", "cpe", "sbom_source"], "软件/固件"),
        _n(NodeLabel.VULNERABILITY, "vuln_id", ["cve", "cnnvd", "cvss4", "epss", "kev_bool", "poc_public"], "漏洞"),
        _n(NodeLabel.ACCOUNT, "account_id", ["sid", "role", "principal", "vlan"], "账号"),
        _n(NodeLabel.PERSON, "person_id", ["name_pseudo", "dept", "title"], "人员（脱敏）"),
        _n(NodeLabel.ORGANIZATION, "org_id", ["name", "parent_id", "org_type"], "组织"),
        _n(NodeLabel.SPACE, "space_id", ["building", "floor", "room", "lab_name"], "物理空间"),
        _n(NodeLabel.SWITCH_PORT, "port_id", ["switch", "port", "patch_panel", "poe_watt"], "接入交换机端口"),
        _n(NodeLabel.ALERT, "alert_id", ["rule_id", "attck_ids", "severity", "confidence", "trace_id"], "告警"),
        _n(NodeLabel.INCIDENT, "incident_id", ["title", "severity", "status", "campaign_id"], "安全事件"),
        _n(NodeLabel.INTEL, "intel_id", ["intel_type", "value", "source", "stix_id"], "威胁情报"),
        _n(NodeLabel.TECHNIQUE, "technique_id", ["attck_id", "tactic", "d3fend_ids"], "ATT&CK 技术"),
        _n(NodeLabel.PLAYBOOK, "playbook_id", ["name", "version", "mode", "approval_level"], "处置剧本"),
        _n(NodeLabel.AGENT_TASK, "task_id", ["type", "priority", "assignee", "state"], "智能体任务"),
    ]
}

EDGE_SCHEMA: dict[RelationType, EdgeSchema] = {
    es.rel_type: es
    for es in [
        _e(RelationType.HAS_INTERFACE, [A], [IF], desc="Asset -> Interface"),
        _e(RelationType.RUNS_SERVICE, [A], [SV], desc="Asset -> Service"),
        _e(RelationType.INSTALLED, [A], [SW], desc="Asset -> Software"),
        _e(RelationType.AFFECTS, [VU], [SW, SV, A], desc="Vulnerability -> Software/Service/Asset"),
        # 说明：valid_from/valid_to/confidence/evidence_ids 为边级属性，由 `GraphEdge` 模型强约束；
        #       required_props 仅声明语义上必须写入 props 的字段。
        _e(RelationType.BOUND_TO, [A], [AC], temporal=True, desc="设备-身份强绑定"),
        _e(RelationType.OWNED_BY, [A], [OR, PE], desc="归属（HAN 推理输出带 confidence）"),
        # 扩展：SwitchPort → Space（配线架/房间映射），承载 §5.3 物理定位链路
        _e(RelationType.LOCATED_AT, [A, PT], [SP], desc="位置（HAN 推理输出带 confidence）"),
        _e(RelationType.CONNECTS_VIA, [A], [PT], temporal=True, desc="Asset -> SwitchPort"),
        _e(RelationType.ASSIGNED_IP, [A], [IP], temporal=True, desc="时序边 [valid_from, valid_to]（§5.2.2）"),
        _e(RelationType.IN_ZONE, [A], [SZ], desc="Asset -> SecurityZone"),
        _e(RelationType.SESSION_OF, [NS], [A], desc="NetworkSession -> Asset"),
        _e(RelationType.COMMUNICATES_WITH, [A], [A], temporal=True, required=["window", "bytes"], desc="带时间窗与流量统计"),
        _e(RelationType.TRIGGERS, [AL, NS], [A, PB], desc="Alert/Session -> Asset/Playbook"),
        _e(RelationType.MAPS_TO, [AL], [TC], required=["method"], desc="ATT&CK 映射（规则 tag / AttacKG / LLM），method 必填"),
        _e(RelationType.MITIGATED_BY, [TC, VU], [PB], desc="缓解措施"),
        _e(RelationType.EXECUTED_BY, [PB, TK], [TK], desc="由智能体角色执行（props.agent_role）"),
        _e(RelationType.CORRELATES_WITH, [AL], [AL, IN], desc="告警关联"),
        _e(RelationType.OBSERVED_AT, [AL, NS], [SP], desc="物理域观测（OBSERVED_AT）"),
        _e(RelationType.BELONGS_TO, [PT], [A], desc="SwitchPort -> access_switch"),
        _e(RelationType.MEMBER_OF, [PE], [OR], desc="Person -> Organization"),
        _e(RelationType.PART_OF, [SP], [SP], desc="Room -> Building"),
        _e(RelationType.AUTHENTICATED_BY, [AC], [PE], desc="Account -> Person"),
        _e(RelationType.ESCALATED_TO, [AL], [IN], desc="告警升级为事件"),
        _e(RelationType.TARGETS, [TC], [A], desc="技术 targeting 资产"),
        _e(RelationType.REMEDIATED_BY, [VU], [PB], desc="漏洞修复工单/剧本"),
        _e(RelationType.NEXT_STEP, [TK], [TK], desc="任务 DAG（§5.6 巡检计划）"),
    ]
}


class GraphSchema:
    """Schema 访问与校验工具。"""

    nodes: dict[NodeLabel, NodeSchema] = NODE_SCHEMA
    edges: dict[RelationType, EdgeSchema] = EDGE_SCHEMA

    @classmethod
    def entity_count(cls) -> int:
        return len(cls.nodes)

    @classmethod
    def relation_count(cls) -> int:
        return len(cls.edges)

    @classmethod
    def validate_counts(cls) -> dict[str, Any]:
        """与设计常量对照（附录 A）。"""

        return {
            "entity_count": cls.entity_count(),
            "entity_count_expected": GRAPH_ENTITY_COUNT,
            "relation_count": cls.relation_count(),
            "relation_count_expected": GRAPH_RELATION_COUNT,
            "entity_ok": cls.entity_count() == GRAPH_ENTITY_COUNT,
            "relation_ok": cls.relation_count() == GRAPH_RELATION_COUNT,
        }

    @classmethod
    def validate_edge(cls, rel_type: RelationType, src_label: NodeLabel, dst_label: NodeLabel, props: dict[str, Any]) -> None:
        """校验边端点类型与必备属性。"""

        schema = cls.edges.get(rel_type)
        if schema is None:
            raise ValidationError(f"未定义的关系类型: {rel_type}")
        if src_label not in schema.src_labels:
            raise ValidationError(
                f"关系 {rel_type.value} 的源标签非法: {src_label.value}",
                detail={"allowed": [label.value for label in schema.src_labels]},
            )
        if dst_label not in schema.dst_labels:
            raise ValidationError(
                f"关系 {rel_type.value} 的目标标签非法: {dst_label.value}",
                detail={"allowed": [label.value for label in schema.dst_labels]},
            )
        missing = [p for p in schema.required_props if p not in props and not props.get(p)]
        if missing:
            raise ValidationError(f"关系 {rel_type.value} 缺少必备属性: {missing}")

    @classmethod
    def to_dict(cls) -> dict[str, Any]:
        return {
            "entities": [s.model_dump(mode="json") for s in cls.nodes.values()],
            "relations": [s.model_dump(mode="json") for s in cls.edges.values()],
            "counts": cls.validate_counts(),
        }