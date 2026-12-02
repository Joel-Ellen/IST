"""6 类智能体角色（设计方案 §6.1，满足 M14 ≥5）。

| 代号 | 方案 B 别名 | 核心职责 |
|---|---|---|
| Scout | Asset & Profiling Agent | 扫描计划与执行、四模态识别、台账维护、影子发现 |
| Assessor | Vuln & Config Agent | 无损检测调度、无害验证、MulVAL 定级、修复建议 |
| Sentinel | Threat Hunting Agent | 告警分诊、异常复核、威胁狩猎、攻击链重建、定级 |
| Responder | Zero-Trust SOAR Agent | 方案生成、playbook 执行、验证回滚、复盘 |
| Auditor | RAG & Audit Agent | 审计对账、合规检查、报告生成、智能体行为监督 |
| Orchestrator | Supervisor Agent | 任务分解调度、资源仲裁、critic 复核、人在环升级 |
"""

from campus_aegis.agents.roles.assessor import AssessorAgent
from campus_aegis.agents.roles.auditor import AuditorAgent
from campus_aegis.agents.roles.orchestrator import OrchestratorAgent
from campus_aegis.agents.roles.responder import ResponderAgent
from campus_aegis.agents.roles.scout import ScoutAgent
from campus_aegis.agents.roles.sentinel import SentinelAgent

__all__ = [
    "ScoutAgent",
    "AssessorAgent",
    "SentinelAgent",
    "ResponderAgent",
    "AuditorAgent",
    "OrchestratorAgent",
]