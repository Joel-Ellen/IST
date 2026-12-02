"""全局常量与枚举。

来源：设计方案 §1.2（技术方向 T1–T9）、§1.3（指标 M1–M19）、§4.4（12 类数据源）、
§4.5（3+1 部署模式）、§5.2.1（扫描策略档）、§5.8.3（处置分级）、§6.1（6 智能体角色）。
"""

from __future__ import annotations

from enum import Enum

# --- 规模常量（M14 / M17） -------------------------------------------------------------------
DATA_SOURCE_TYPE_COUNT = 12
AGENT_ROLE_COUNT = 6
DEPLOYMENT_MODE_COUNT = 4  # 3 + 1（D4 气隙）
GRAPH_ENTITY_COUNT = 19  # 附录 A 标题写 18 类，正文表格实际枚举 19 类（含 AgentTask）；以枚举为准，待设计文档勘误
GRAPH_RELATION_COUNT = 26
METRIC_COUNT = 19
TESTBED_ASSET_CLASSES = 10
TESTBED_DEVICE_COUNT = 12000


class TechDirection(str, Enum):
    """技术方向编号（§1.2）。"""

    T1 = "T1"  # 多模态资产自动识别与指纹建模 §5.1
    T2 = "T2"  # 网络空间资产测绘与动态知识图谱构建 §5.2
    T3 = "T3"  # 资产画像与关系推理 §5.3
    T4 = "T4"  # 漏洞与配置风险智能评估 §5.4
    T5 = "T5"  # 跨域异常行为检测与攻击链关联分析 §5.5
    T6 = "T6"  # 多智能体协同巡检与任务编排 §5.6 / §6
    T7 = "T7"  # 大模型/RAG 辅助决策与可解释预警 §5.7
    T8 = "T8"  # 零信任访问控制与自动化处置 §5.8
    T9 = "T9"  # 隐私合规、审计溯源与平台集成 §5.9


class MetricId(str, Enum):
    """验收指标编号（§1.3）。"""

    M1 = "M1"
    M2 = "M2"
    M3 = "M3"
    M4 = "M4"
    M5 = "M5"
    M6 = "M6"
    M7 = "M7"
    M8 = "M8"
    M9 = "M9"
    M10 = "M10"
    M11 = "M11"
    M12 = "M12"
    M13 = "M13"
    M14 = "M14"
    M15 = "M15"
    M16 = "M16"
    M17 = "M17"
    M18 = "M18"
    M19 = "M19"


class DeploymentMode(str, Enum):
    """部署模式（§4.5，"3+1"）。"""

    D1_CENTER_PRIVATE_CLOUD = "d1_center_private_cloud"
    D2_CENTER_WITH_EDGE = "d2_center_with_edge"
    D3_HYBRID_CLOUD = "d3_hybrid_cloud"
    D4_AIRGAP = "d4_airgap"


class ScanProfile(str, Enum):
    """测绘策略档（§5.2.1）。"""

    L0_SILENT = "L0"  # 仅被动
    L1_LOW = "L1"  # 低扰 <=50 pps
    L2_NORMAL = "L2"  # 常规 <=200 pps
    L3_FULL = "L3"  # 全速，仅维护窗


SCAN_PROFILE_MAX_PPS: dict[ScanProfile, int | None] = {
    ScanProfile.L0_SILENT: 0,
    ScanProfile.L1_LOW: 50,
    ScanProfile.L2_NORMAL: 200,
    ScanProfile.L3_FULL: None,
}


class ActionLevel(str, Enum):
    """处置分级（§5.8.3）。"""

    L0_OBSERVE = "L0"  # 观察：加密取证、加监控（自动）
    L1_RESTRICT = "L1"  # 限制：MFA 挑战、限速、会话缩短（自动+事后通报）
    L2_BLOCK = "L2"  # 阻断：隔离 VLAN、账号冻结、SDP 拒绝（自动/值班确认）
    L3_MAJOR = "L3"  # 重大：全校性策略、断网、司法取证（双人审批）


class AgentRoleCode(str, Enum):
    """智能体角色代号（§6.1）。"""

    ORCHESTRATOR = "orchestrator"
    SCOUT = "scout"
    ASSESSOR = "assessor"
    SENTINEL = "sentinel"
    RESPONDER = "responder"
    AUDITOR = "auditor"


class SecurityDomain(str, Enum):
    """跨域统一的四个安全域（§5.5.4）。"""

    NETWORK = "network"
    HOST = "host"
    IDENTITY = "identity"
    PHYSICAL = "physical"


class AssetStatus(str, Enum):
    """资产状态（附录 A：纳管/影子/隔离）。"""

    CANDIDATE = "candidate"  # 候选（待纳管）
    MANAGED = "managed"  # 已纳管
    SHADOW = "shadow"  # 影子资产
    ISOLATED = "isolated"  # 隔离观察
    RETIRED = "retired"  # 已退役


class RiskLevel(str, Enum):
    """风险五级（§5.4.3）。"""

    CRITICAL = "critical"  # 超危
    HIGH = "high"  # 高危
    MEDIUM = "medium"  # 中危
    LOW = "low"  # 低危
    INFO = "info"  # 信息


class Priority(str, Enum):
    """任务优先级（附录 B）。"""

    P0 = "P0"
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"


class ResponsePath(str, Enum):
    """快慢双路径（§5.8.2）。"""

    FAST = "fastpath"
    SLOW = "slowpath"


# 处置全链路打点（§7.3 / 附录 C metrics_hook）
RESPONSE_TIMING_MARKS: tuple[str, ...] = (
    "t_detect",
    "t_decide",
    "t_dispatch",
    "t_effect",
    "t_verify",
)

# 攻击链核心战术阶段（§5.5.2，HOLMES HSG 7 阶段）
ATTACK_TACTIC_PHASES: tuple[str, ...] = (
    "initial_access",
    "execution",
    "persistence",
    "privilege_escalation",
    "lateral_movement",
    "command_and_control",
    "exfiltration",
)

# 判定为真实 APT/横向移动链所需的最少战术阶段数（§5.5.2）
MIN_TACTIC_PHASES_FOR_CHAIN = 3

# 多模态融合置信度阈值 τ（§5.1.1 模态四）
FUSION_CONFIDENCE_TAU = 0.85

# 快路径信任评分触发阈值（§5.8.1）
TSCORE_FASTPATH_THRESHOLD = 40.0

# 误报预算：进入复核的告警上限（§5.5.1）
DAILY_REVIEW_ALERT_BUDGET = 200