# 面向AI智能体的校园资产识别与安全防护平台设计方案

**平台代号：CampusAegis（校园智盾）｜版本：V1.1（融合版）｜编制日期：2026-10-15**

> **编制依据**：① 项目任务书要求（问题域与预期指标，见第 1 章）；② GitHub 开源实现调研（第 2 章）；③ Google Scholar / arXiv / IEEE S&P / USENIX Security / NDSS / CCS / IEEE TMC / IEEE JSAC 高质量论文调研（第 3 章）；④ 外部方案《面向AI智能体的校园资产识别与安全防护平台设计方案》（PDF，15 页，下称"方案 B"）逐条比对融合——**融合清单与未采纳说明见附录 F**。
> **编制原则**：**优先复用、其次融合、最后自研**——凡有成熟开源实现或经同行评议的论文方法者，优先采纳并做校园场景适配；仅对"网络+物理+身份"三域融合的资产模型、多智能体协同闭环、指标导向的工程化部分进行自研。
> **V1.1 融合要点**：引入方案 B 的四模态指纹体系（Sivanathan 流统计 / AuDI 周期频谱 / FlowPrint 相关性图 / LLM 零样本兜底）、Device_UUID 复合实体锚定、HAN 元路径归属推理、MulVAL 上下文风险定级、KAIROS/UNICORN 时序溯源图检测、快慢双路径响应架构（P50 1.85s）、Presidio 脱敏与 immudb 防篡改审计、气隙离线部署模式，以及"设计目标值带余量"指标体系。

---

## 1. 需求解读与指标分解

### 1.1 问题域（任务书原文要点）

针对**校园网络与物理空间资产类型异构、设备接入频繁、资产台账动态变化、未知/影子资产发现难、漏洞与配置风险隐蔽、跨域攻击行为关联复杂、安全事件响应滞后、人工运维效率低**等问题，研究基于 AI 智能体的：多模态资产自动识别与指纹建模、网络空间资产测绘与动态知识图谱构建、资产画像与关系推理、漏洞与配置风险智能评估、跨域异常行为检测与攻击链关联分析、多智能体协同巡检与任务编排、大模型/RAG 辅助决策与可解释预警、零信任访问控制与自动化处置、隐私合规与审计溯源及平台集成等技术，提高校园资产识别的全面性、准确性，安全风险发现及时性和智能防护自动化水平。

### 1.2 技术方向编号（全文引用）

| 编号 | 技术方向 | 对应章节 |
|---|---|---|
| T1 | 多模态资产自动识别与指纹建模（AI 智能体驱动） | §5.1 |
| T2 | 网络空间资产测绘与动态知识图谱构建 | §5.2 |
| T3 | 资产画像与关系推理 | §5.3 |
| T4 | 漏洞与配置风险智能评估 | §5.4 |
| T5 | 跨域异常行为检测与攻击链关联分析 | §5.5 |
| T6 | 多智能体协同巡检与任务编排 | §5.6 / §6 |
| T7 | 大模型/RAG 辅助决策与可解释预警 | §5.7 |
| T8 | 零信任访问控制与自动化处置 | §5.8 |
| T9 | 隐私合规、审计溯源与平台集成 | §5.9 |

### 1.3 预期指标分解表（验收基线）

测试集约定：覆盖**有线/无线网络、服务器、终端、IoT 设备、摄像头、门禁、实验室设备**等不少于 3 类资产、不少于 1 万台设备的综合测试集（真实校园 + 仿真靶场混合，V1.1 扩充为 10 类资产 / 12,000 台，见 §7.1）。

| 编号 | 指标 | 目标值 | 责任子系统 | 关键技术手段 | 验证方法 |
|---|---|---|---|---|---|
| M1 | 资产类型识别准确率 | ≥95% | T1 四模态指纹融合引擎 | 规则库直判+门控多模态注意力融合(xstat/xfreq/xprobe/Gcorr)+LLM 零样本兜底 | 标注测试集离线评测+线上抽样复核 |
| M2 | 资产归属与位置识别准确率 | ≥90% | T2/T3 图谱推理 | Device_UUID 锚定+HAN 三元路径推理+网管/身份关联 | 与后勤/网管台账比对 |
| M3 | 未知/影子资产发现召回率 / 误报率 | ≥90% / ≤5% | T1/T2 差分发现 | 五路差分(含私接 NAT 检测)+FlowPrint 半监督簇过滤 | 预埋影子设备盲测 |
| M4 | 已知漏洞检出率 | ≥95% | T4 三阶评估 | 零扰动被动 CVE 匹配+指纹定向 nuclei 模板 | Vulhub/靶场已知漏洞集回放 |
| M5 | 高危漏洞误报率 | ≤3% | T4 复核链 | PentestGPT 只读无害验证原语+LLM 证据复核 | 人工金标准复判 |
| M6 | 风险等级评估准确率 | ≥90% | T4 风险评分模型 | MulVAL 攻击图 PathReachability×CVSS×EPSS×资产重要度 | 专家标注集回归 |
| M7 | 入侵与异常行为检测准确率 / F1 | ≥95% / ≥93% | T5 三级检测 | 签名+Bi-GRU/AE 行为基线+UNICORN/KAIROS 溯源图 | CICIDS/UNSW/校园回放混合测试集 |
| M8 | 攻击链关联分析召回率 | ≥85% | T5 攻击链引擎 | KAIROS TGN 异常边+HOLMES HSG(≥3 战术阶段) | Caldera/20 组跨域 APT 剧本回放 |
| M9 | APT/慢速攻击检出率 / 误报率 | ≥80% / ≤2% | T5 长窗狩猎 | 长窗图异常+beacon 检测+狩猎智能体假设驱动查询 | 低慢攻击剧本盲测 |
| M10 | 多智能体协同任务成功率 | ≥98% | T6 编排内核 | Checkpointer+3s 备用 Worker 切换+幂等工具+critic 复核 | 1000 并发任务×万次压测 |
| M11 | 自动化处置成功率 | ≥90% | T8 处置闭环 | 快路径预编译剧本+处置验证+自动回滚 | 处置演练+回滚演练 |
| M12 | 平均事件响应时间 | ≤5s | T6/T8 快慢双路径 | 快路径 P50 1.85s/P99 3.77s 三 PEP 并行 | 端到端打点计时 |
| M13 | 较人工基线缩短 | ≥80% | T6/T7 全流程自动化 | MTTD/MTTR 对照实验（人工 900–1800s vs 快路径秒级） | 平行对照实验 |
| M14 | 数据源/智能体角色/部署模式 | ≥10/≥5/≥3 | §4.4/§6/§4.5 | 12 类数据源、6 角色、3+1 部署模式 | 配置清单核查 |
| M15 | 接口调用成功率 | ≥99.5% | 平台集成层 | API 网关限流/熔断/重试/多活（设计目标 99.85%） | 混沌工程+长稳测试 |
| M16 | 日均处理安全事件 | ≥10 万条 | 数据与检测层 | Kafka 三副本+Flink（设计容量 ≥50 万条/日） | 峰值压力+故障注入 |
| M17 | 资产扫描与巡检覆盖 | ≥1 万台设备 | T2 分布式测绘 | 扫描引擎集群+分片调度（测试集 12,000 台） | 覆盖率报表对账 |
| M18 | 资产/安全报告自动生成成功率 | ≥99% | T9 报告引擎 | Jinja2+GraphRAG+双渲染引擎降级（设计目标 99.8%） | 月度统计 |
| M19 | 审计日志完整率 | ≥99.9% | T9 审计链 | Ring-Buffer+Kafka acks=all+immudb Merkle 证明（设计目标 99.99%） | 对账+篡改注入测试 |

### 1.4 八大痛点：传统运维局限 vs 本方案破局机制（V1.1 融合方案 B 表 1）

| 痛点 | 传统高校安全运维局限 | 本方案破局机制（开源底座+顶会算法） |
|---|---|---|
| 资产类型高度异构 | 传统扫描器仅识别标准 IT 设备 | Zeek/Cisco Mercury/nDPI 被动指纹 + Naabu/FingerprintHub 主动探针 + Sivanathan(TMC'19) 流统计 + AuDI(JSAC'19) 周期频谱，识别 8+ 类异构资产 |
| 设备接入频繁 | 定时轮询扫描漏报与状态滞后 | PacketFence 监听 802.1X/MAB/RADIUS/DHCP 流事件，触发智能体毫秒级增量识别 |
| 资产台账动态变化 | DHCP 租约/IPv6 临时地址漂移致 IP 台账失效 | NetBox 权威台账 + Device_UUID 复合锚定 + Cartography 式 CDC 时序图谱，MAC-IP-端口-责任人实时绑定 |
| 未知/影子资产发现难 | 私接路由/自购 IoT 无 Agent 且加密通信 | FlowPrint(NDSS'20) 半监督相关性图聚类 + LLDP/MAC 表差分 + 私接 NAT 特征检测 |
| 漏洞与配置风险隐蔽 | 强扫易致老旧仪器宕机；CVSS 缺上下文 | 零扰动被动匹配 + 指纹定向 Nuclei 分级探测 + PentestGPT 无害验证 + MulVAL 上下文定级 |
| 跨域攻击关联复杂 | 物理/物联/IT 网单点告警碎片化 | HOLMES(S&P'19)+UNICORN(NDSS'20)+KAIROS(S&P'24) 跨域时序溯源图重构攻击链 |
| 安全事件响应滞后 | 人工研判+手配 ACL 耗时 15–30 分钟 | NIST 800-207 零信任 + 快慢双路径：Shuffle/PacketFence CoA/Cilium eBPF/OpenZiti 秒级微隔离 |
| 人工运维效率低 | 日均 10 万+ 事件告警疲劳、缺证据链 | LangGraph 6 角色智能体 + GraphRAG 可解释决策与自动报告 |

---

## 2. GitHub 开源实现调研与选型

### 2.1 调研方法

在 GitHub 上以 `attack-surface-management / EASM / asset-discovery / fingerprinting / network-scanning / SIEM / SOAR / zero-trust / multi-agent / RAG / knowledge-graph / provenance` 等主题与关键词检索，并按方案 B 融合补充 `passive-fingerprint / DPI / NAC / policy-engine / immutable-ledger / PII-masking` 方向复核；按 Star 数、维护活跃度、License 兼容性、与校园场景匹配度四维筛选，共评估 50 余个项目，其中 36 个进入采纳清单。**结论：不存在可直接整体复用的"AI 智能体校园资产安全平台"，但各子系统均有高质量开源基座，应采用"组件级复用 + 平台级自研"路线。**

### 2.2 可复用开源组件清单（采纳矩阵，V1.1 扩充）

| 方向 | 项目（GitHub） | 许可证 | 可复用点 | 采纳策略 |
|---|---|---|---|---|
| 高速测绘扫描 | [zmap/zmap](https://github.com/zmap/zmap)、[robertdavidgraham/masscan](https://github.com/robertdavidgraham/masscan)、[RustScan/RustScan](https://github.com/RustScan/RustScan)、Nmap | Apache-2.0 / GPL 等 | 全网段高速探测引擎、异步探测架构 | **直接集成**，外包校园限速/时间窗策略 |
| 分布式测绘调度 | [hanc00l/nemo_go](https://github.com/hanc00l/nemo_go)、ScopeSentry | 开放 | 分布式 Worker 测绘任务调度、资产聚合 | **参考架构**（自研调度器吸收其分片/重试模型） |
| 资产侦察编排 | [Aabyss-Team/ARL](https://github.com/Aabyss-Team/ARL)（资产侦察灯塔） | 非商业许可 | 任务策略、周期任务、站点/资产库联动 | **参考架构**（许可证规避商用） |
| 协议/服务指纹 | [praetorian-inc/fingerprintx](https://github.com/praetorian-inc/fingerprintx)、[praetorian-inc/nerva](https://github.com/praetorian-inc/nerva) | Apache-2.0 | 51+/170+ 协议主动指纹引擎 | **直接集成**为 T1 模态三 |
| 被动指纹/DPI | [cisco/mercury](https://github.com/cisco/mercury)、[ntop/nDPI](https://github.com/ntop/nDPI) | Apache-2.0 / GPL | TLS/TCP/DHCP 被动指纹、300+ 应用与工控物联协议 DPI | **直接集成**（V1.1 新增），扩展 ONVIF/RTSP/BACnet/Modbus 校园插件 |
| Web 指纹 | [emo-crab/observer_ward](https://github.com/emo-crab/observer_ward)、[0x727/FingerprintHub](https://github.com/0x727/FingerprintHub)、[EdgeSecurityTeam/EHole](https://github.com/EdgeSecurityTeam/EHole) | MIT 等 | 社区 Web 指纹规则库与识别器 | **集成规则库** |
| Banner 规则库 | [rapid7/recog](https://github.com/rapid7/recog) | BSD | 数万条 banner/hostname 匹配规则 | **集成规则库** |
| TLS/TCP 被动指纹 | [FoxIO-LLC/ja4](https://github.com/FoxIO-LLC/ja4)（JA4+） | BSD-3 | 加密流量指纹标准 | **直接集成** |
| 资产台账/CMDB | [netbox-community/netbox](https://github.com/netbox-community/netbox) | Apache-2.0 | IPAM/DCIM 模型、API、权限；权威台账（SSOT） | **采纳数据模型+SSOT 定位** |
| 图同步框架 | CNCF [cartography](https://github.com/cartography-cncf/cartography) | Apache-2.0 | 资产→图数据库的 CDC 同步算子模式 | **参考算子模式**（自研图写入器对齐） |
| 终端资产清点 | [osquery/osquery](https://github.com/osquery/osquery)、[fleetdm/fleet](https://github.com/fleetdm/fleet)、[jubos/osctrl](https://github.com/jubos/osctrl) | Apache-2.0 | 终端 ground-truth 采集 | **直接集成** |
| 漏洞扫描 | [projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei) + nuclei-templates、[projectdiscovery/naabu](https://github.com/projectdiscovery/naabu)、[projectdiscovery/httpx](https://github.com/projectdiscovery/httpx) | MIT | 模板化 PoC、高速端口/HTTP 探针 | **直接集成** |
| 主机/容器基线 | [Greenbone/openvas](https://github.com/greenbone)、[aquasecurity/trivy](https://github.com/aquasecurity/trivy)、[CISOfy/lynis](https://github.com/CISOfy/lynis) | GPL/Apache | 漏洞与配置基线、SBOM | **集成** |
| 攻击图推理 | MulVAL 逻辑推理引擎（开源实现） | 开放 | Datalog 多跳攻击图、可达性分析 | **直接集成**为 T4 定级与 T7 推演算子 |
| NSM/检测 | [OISF/suricata](https://github.com/OISF/suricata)、[zeek/zeek](https://github.com/zeek/zeek)、[arkime/arkime](https://github.com/arkime/arkime)、[cisagov/Malcolm](https://github.com/cisagov/Malcolm) | GPL/BSD | IDS、协议日志、全包留存 | **直接集成** |
| SIEM/XDR | [wazuh/wazuh](https://github.com/wazuh/wazuh) | GPL-2.0 | 终端 Agent、eBPF 系统调用监控、SCA 基线、Active Response | **直接集成** |
| 检测规则库 | [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma)、[mitre/cti](https://github.com/mitre/cti) | 开放 | 通用检测规则、ATT&CK 数据 | **直接集成** |
| 威胁情报/图谱 | [OpenCTI](https://github.com/OpenCTI-Platform/opencti)、[MISP/MISP](https://github.com/MISP/MISP) | Apache-2.0 | STIX2 知识超图、IOC 管理 | **集成**为情报域 |
| AD 权限关系 | BloodHound（SpecterOps） | 开放 | 域权限可达性图（MulVAL 输入） | **参考/按需集成**（有 AD 域的学校） |
| SOAR/案件 | [shuffle/shuffle](https://github.com/shuffle/shuffle)、[TheHive-Project/TheHive](https://github.com/TheHive-Project/TheHive)、[dfir-iris/iris-web](https://github.com/dfir-iris/iris-web) | 开放 | playbook 引擎、连接器、案件协作 | **集成 Shuffle 内核** |
| NAC 准入联动 | [PacketFence/PacketFence](https://github.com/PacketFence/PacketFence) | GPL | 802.1X/MAB/RADIUS CoA、SNMP、DHCP 事件监听、隔离 VLAN 下发 | **直接集成**（V1.1 新增：采集+PEP 双角色） |
| 多智能体框架 | [langchain-ai/langgraph](https://github.com/langchain-ai/langgraph)、[microsoft/autogen](https://github.com/microsoft/autogen)、[crewAIInc/crewAI](https://github.com/crewAIInc/crewAI)、[FoundationAgents/MetaGPT](https://github.com/FoundationAgents/MetaGPT) | MIT 等 | 状态机编排、多智能体协作、角色化 SOP | **LangGraph 为主内核** |
| RAG/图谱 RAG | [infiniflow/ragflow](https://github.com/infiniflow/ragflow)、[microsoft/graphrag](https://github.com/microsoft/graphrag)、[langgenius/dify](https://github.com/langgenius/dify) | Apache-2.0 | 文档深度解析、Leiden 社区摘要、LLM 编排 | **RAGFlow+GraphRAG 混合** |
| 身份/策略引擎 | [keycloak/keycloak](https://github.com/keycloak/keycloak)、[casbin/casbin](https://github.com/casbin/casbin) | Apache-2.0 | 统一身份源、通用 PDP/ABAC 策略引擎 | **直接集成**（V1.1 新增） |
| 零信任/微隔离 | [openziti/ziti](https://github.com/openziti/ziti)、[pomerium/pomerium](https://github.com/pomerium/pomerium)、[cilium/cilium](https://github.com/cilium/cilium) | Apache-2.0 | SDP 隧道、身份代理、eBPF 网络策略 | **集成**为 T8 三 PEP 之一 |
| PII 脱敏 | [microsoft/presidio](https://github.com/microsoft/presidio) | MIT | PII 识别（正则+NER）、脱敏算子 | **直接集成**为脱敏网关（V1.1 新增） |
| 防篡改审计 | [codenotary/immudb](https://github.com/codenotary/immudb) | Apache-2.0 | 不可变数据库、Merkle 树包含证明 | **直接集成**为审计存储（V1.1 新增） |
| 对抗模拟/靶场 | [apache/caldera](https://github.com/apache/caldera)、[vulhub/vulhub](https://github.com/vulhub/vulhub) | Apache-2.0 / MIT | ATT&CK 剧本回放、漏洞环境 | **集成**为验证工具（§7） |
| AI-SOC 参考 | [M507/AI-SOC-Agent](https://github.com/M507/AI-SOC-Agent)、[oasm-platform/open-asm](https://github.com/oasm-platform/open-asm)、HexStrike AI MCP | 开放 | 智能体分诊闭环、AI ASM、安全工具 MCP 化范式 | **参考闭环与 MCP 化模式** |

### 2.3 选型结论与自研边界

- **检测与数据底座**：Wazuh + Suricata + Zeek + Mercury + nDPI + Sigma + Arkime（复用）；
- **测绘与指纹**：ZMap/Masscan/Naabu/Nmap + fingerprintx/nerva + ObserverWard/FingerprintHub/Recog/JA4（复用引擎与规则库），**自研**校园限速调度器与四模态融合识别模型；
- **台账与图谱**：NetBox（SSOT）+ Cartography 算子模式 + OpenCTI/ATT&CK 数据（复用），**自研**"网络-物理-身份"三域时序知识图谱（NebulaGraph 主、Neo4j 备）；
- **漏洞与风险**：nuclei + OpenVAS/Trivy/Lynis + MulVAL（复用），**自研** Rctx 上下文风险评分与 PentestGPT 复核链编排；
- **响应与处置**：Shuffle + PacketFence + Cilium + OpenZiti + Keycloak/Casbin（复用），**自研**快慢双路径编排、智能体编排内核与处置验证闭环；
- **智能体与 RAG**：LangGraph + RAGFlow + GraphRAG（复用框架），**自研** 6 角色、MCP 工具注册表与智能体安全护栏；
- **合规与审计**：Presidio + immudb（复用），**自研**分类分级策略与对账体系；
- **不整体采用开源 ASM/SIEM 套件的原因**：缺少物理空间资产与身份域建模、缺少智能体协同闭环、缺少面向任务书 19 项指标的端到端工程化设计。

---

## 3. 学术论文调研与方法融合（Google Scholar / arXiv / 顶会 / IEEE 期刊）

### 3.1 高质量论文采纳清单

| 方向 | 论文（出处/年份，被引量） | 核心方法 | 在本方案中的采纳点 |
|---|---|---|---|
| 网络空间测绘 | Durumeric et al., *ZMap*, USENIX Security 2013（被引 1457）；*Ten Years of ZMap*, IEEE S&P 2024 | 无状态高速扫描、限速伦理 | T2 测绘引擎架构、校园友好扫描策略 |
| IoT 流统计特征 | Sivanathan et al., *Classifying IoT Devices in Smart Environments Using Network Traffic Characteristics*, IEEE TMC 2019（被引 1000+） | 滑动窗流统计特征工程（流时长/上下行比/活跃休眠周期/端口耦合/DNS 熵/NTP 频率） | T1 模态一：38 维 xstat 流统计向量（V1.1 采纳） |
| 周期通信频谱 | Marchal et al., *AuDI: Toward Autonomous IoT Device-Type Identification Using Periodic Communication*, IEEE JSAC 2019（被引 200+） | 包到达时间序列 DFT/ACF → 主周期/谐波能量比/周期抖动 | T1 模态二：与加密算法无关的频域指纹 xfreq（摄像头/门禁/电表/恒温箱） |
| 加密流指纹/聚类 | van Ede et al., *FlowPrint: Semi-Supervised Mobile-App Fingerprinting on Encrypted Network Traffic*, NDSS 2020（被引 300+） | 半监督加密流指纹、时间相关性图聚类 | T1 模态四 Gcorr 子图 + §5.1.3 影子资产簇过滤（V1.1 采纳） |
| 设备识别综述/轻量模型 | Mir et al., *A Comprehensive Review of IoT Device Fingerprinting*, IEEE COMST 2025；Liu et al., *IDENTIFY*, 2025 | 流量侧指纹特征体系、轻量在线模型 | T1 边缘轻量模型与特征体系校对 |
| 设备类型识别闭环 | Miettinen et al., *IoT Sentinel*, ICDCS 2017（被引 1190） | 被动指纹+ML+策略强制闭环 | T1"识别→强制"闭环思想 |
| 安全知识图谱 | Zhao et al., *A Survey of KG Construction in Cybersecurity*, Computers & Security 2024（被引 106）；Li et al., *AttacKG*, ESORICS（被引 341）；Kaloroumakis & Robertson, *D3FEND KG*（被引 175） | 安全 KG 构建流水线、CTI→图抽取、对策图谱 | T2 schema 与抽取流水线；T8 措施对齐 D3FEND/ATT&CK |
| 异构图推理 | HAN（Heterogeneous Graph Attention Network, WWW'19）及元路径推理系列 | 元路径注意力聚合、缺失标签节点分类 | T3 归属/位置联合推理：三条元路径+HAN（V1.1 采纳，替代纯 GraphSAGE） |
| 攻击图/上下文风险 | Ou et al., *MulVAL: A Logic-based Network Security Analyzer*, USENIX Security 2005（被引 1000+） | Datalog 逻辑推理、多跳攻击图、可达性 | T4 Rctx 中 PathReachability 因子；T7 攻击演进推演（V1.1 采纳） |
| 攻击链/APT 检测 | Hossain et al., *SLEUTH*, USENIX Security 2017（被引 533）；Milajerdi et al., *HOLMES*, IEEE S&P 2019（被引 1015）；Han et al., *UNICORN*, NDSS 2020（被引 400+）；Cheng et al., *KAIROS: Practical Intrusion Detection and Investigation using Whole-system Provenance*, IEEE S&P 2024；*PIDS Survey*, ACM CSUR 2022；*CAPTAIN*, NDSS 2025 | 溯源因果图、HSG 高层场景图、WL 子树草图流式检测、TGN 时序图边重构+Louvain 摘要子图、自适应规则 | T5 因果层四引擎协同：UNICORN 流式草图 + KAIROS TGN 异常边 + HOLMES HSG 战术阶段滤波 + CAPTAIN 自适应规则（V1.1 扩充） |
| 漏洞优先级 | Jacobs et al., *EPSS*, arXiv:1908.04856 / FIRST（被引 314） | 利用概率预测 | T4 Rctx 中 EPSS 因子 |
| LLM 安全综述 | Xu et al., arXiv:2405.04760（被引 528）；Jaffal arXiv:2507.13629；Tian et al., arXiv:2504.15622 | LLM 攻防能力边界 | 界定 LLM"复核/解释/生成"定位 |
| LLM 智能体 SOC | Habibzadeh et al., arXiv:2509.10858（被引 52）；Srinivas et al., 2025（被引 72）；*CORTEX*, 2025；*AgentSOC*, 2026；*Reliable SOC LLM Agent*, ACM 2026 | 多智能体分诊/调查/报告闭环、工作流可靠性 | T6 编排与 Sentinel/Responder 设计 |
| LLM 渗透/攻击智能体 | Deng et al., *PentestGPT*, USENIX Security 2024（被引 476）；Xu et al., *AutoAttacker*, NDSS 2024（被引 231） | Reasoning-Generation-Parsing 三模块、渗透任务树 | T4 只读无害验证状态机（数学回显/DNSLog 带外/静态资源差值）；§7 红蓝验证 |
| SOAR+LLM | Ismail et al., 2025（被引 76）；Elastic *Agentic AI for SOC Triage*（分诊 60%→92%） | LLM playbook 生成/执行、智能体分诊实证 | T8 playbook 智能生成与审批分级 |
| RAG | Lewis et al., NeurIPS 2020；Edge et al., *GraphRAG*, arXiv:2404.16130（被引 3461） | 检索增强、Leiden 社区摘要全局问答 | T7 双通道 Hybrid Cyber-GraphRAG |
| 零信任 | NIST SP 800-207（被引 3650）；Google *BeyondCorp*, 2014 | PDP/PEP、持续信任评估 | T8 架构与 Tscore 模型 |
| UEBA | Niara et al., IEEE BigData 2016（被引 181）；Salitin 2018；*A-UEBA*, ACM 2026 | 实体行为基线与离群检测 | T5 行为层基线（Bi-GRU/AE/IsolationForest） |
| 智能体系统安全 | *Towards Secure Systems of Interacting AI Agents*, arXiv:2505.02077；*Seven Security Challenges in Cross-Domain Multi-Agent LLM Systems*, Nature 2026 | 智能体间攻击面、提示注入 | §6.4 护栏设计 |
| 多智能体框架理论 | Wu et al., *AutoGen*, arXiv:2308.08155；Hong et al., *MetaGPT*, ICLR 2024；Yao et al., *ReAct*, ICLR 2023 | 角色化协作、SOP、推理-行动交替 | §6 实现范式 |

### 3.2 工业界佐证

- Elastic 公开实践：智能体分诊使 SOC 分诊准确率由 60% 提升至 92%；
- Black Hat 2025《AI-SOC-Agent》验证"分诊→富化→调查→报告"智能体闭环工程可行性；
- 方案 B（融合来源）给出的设计目标余量体系（如识别 97.2% vs 阈值 95%）被本 V1.1 采纳为"设计目标值"列（§7.2），作为工程承诺而非实测值，验收仍以任务书阈值与 §7 验证流程为准。

### 3.3 差距分析（Gap Analysis）——为何仍需自研平台层

1. **资产模型缺口**：开源 ASM/CMDB 仅覆盖 IT 资产；校园摄像头、门禁、实验室设备、房间/楼宇物理空间与归属身份域缺少统一建模（M2 无现成方案）；
2. **闭环缺口**：开源工具"点状"分布，识别→图谱→风险→检测→处置→审计靠人工衔接，无法满足 M12（≤5s）与 M13（缩短 80%）；
3. **智能体缺口**：现有 AI-SOC 工作聚焦告警分诊，未覆盖资产巡检与零信任处置智能体，也缺少校园审批流与教学网保护约束；
4. **指标工程缺口**：19 项指标要求端到端测试集、打点与对账体系，任何单一开源项目均不提供。

**结论**：以第 2 章开源组件为"器官"、第 3 章论文方法为"神经"，自研 CampusAegis 平台层（三域图谱、智能体编排内核、零信任策略引擎、指标验证体系）作为"躯干"。

---

## 4. 总体架构设计

### 4.1 设计原则

1. **复用优先**：引擎与规则库全部来自第 2 章开源基座，自研代码聚焦融合与闭环；
2. **智能体原生**：一切能力以 MCP 工具形式注册（参考 HexStrike AI MCP 范式），人能用、智能体也能用；一切流程以任务契约描述，可编排、可回放、可审计；
3. **图谱中心**：资产、风险、事件、情报、处置统一落入时序知识图谱，作为智能体的共享世界模型；
4. **零信任默认**：平台自身与校园业务一律"默认不信任、持续验证、最小权限"；
5. **可解释 AI**：LLM 只产出"带证据链与置信度的建议"，高危动作必须可复核、可回滚、可追责；
6. **合规内建**：Presidio 脱敏、分类分级、immudb 审计哈希链在数据入口即生效；
7. **指标驱动**：19 项指标全部有打点、有对账、有看板，且设带余量的设计目标值（§7）。

### 4.2 分层总体架构

```mermaid
flowchart TB
  subgraph L1[L1 感知采集层]
    A1[主动探测集群<br/>ZMap/Masscan/Naabu/Nmap<br/>fingerprintx/nerva]
    A2[被动流量<br/>SPAN/ERSPAN + Zeek/Mercury/nDPI]
    A3[终端Agent<br/>osquery/Wazuh eBPF/EDR]
    A4[IoT与物理空间连接器<br/>ONVIF/RTSP/GB28181/门禁CDC<br/>Modbus/BACnet/OPC-UA/二维码RFID]
    A5[身份与网管连接器<br/>PacketFence 802.1X/RADIUS/DHCP<br/>WLC/SNMP/LLDP/CDP/Keycloak]
    A6[日志与情报<br/>安全设备syslog/CMDB/ITSM<br/>MISP/OpenCTI/CVE-NVD/EPSS]
  end
  subgraph L2[L2 数据与治理层]
    B1[Kafka事件总线 acks=all] --> B2[Flink流计算]
    B2 --> B3[数据湖<br/>ClickHouse+ES+MinIO]
    B3 --> B4[Presidio脱敏/ECS标准化/质量稽核]
  end
  subgraph L3[L3 资产识别与建模层 T1]
    C1[四模态指纹融合引擎<br/>xstat/xfreq/xprobe/Gcorr] --> C2[资产台账 NetBox SSOT]
    C1 --> C3[影子资产差分发现]
    C3 --> C2
  end
  subgraph L4[L4 知识图谱层 T2/T3]
    D1[NebulaGraph时序图谱<br/>Device_UUID锚定] --> D2[HAN元路径推理]
    D1 --> D3[GraphRAG社区摘要]
  end
  subgraph L5[L5 风险与检测层 T4/T5]
    E1[三阶漏洞评估<br/>nuclei/PentestGPT验证/MulVAL]
    E2[检测引擎<br/>Suricata/Sigma/Bi-GRU/UEBA]
    E3[溯源图四引擎<br/>UNICORN/KAIROS/HOLMES/CAPTAIN]
  end
  subgraph L6[L6 智能体协同层 T6/T7]
    F0[编排内核Orchestrator<br/>LangGraph状态机+Checkpointer] --> F1[Scout测绘]
    F0 --> F2[Assessor评估]
    F0 --> F3[Sentinel狩猎]
    F0 --> F4[Responder处置]
    F0 --> F5[Auditor审计]
    F1 & F2 & F3 & F4 & F5 --> F6[MCP工具注册表/记忆<br/>Hybrid Cyber-GraphRAG知识中枢]
  end
  subgraph L7[L7 处置与控制层 T8]
    G1[快慢双路径SOAR<br/>Shuffle内核] --> G2[零信任PDP Casbin/信任评分]
    G2 --> G3[PEP三执行点: PacketFence CoA<br/>Cilium eBPF/Wazuh AR / OpenZiti]
  end
  subgraph L8[L8 展示与服务层 T9]
    H1[态势感知大屏]
    H2[安全工作台/审批]
    H3[报告中心 双渲染引擎]
    H4[开放API网关]
  end
  L1 --> L2 --> L3 --> L4 --> L5 --> L6 --> L7 --> L8
  V1[安全与合规纵贯: Presidio脱敏/immudb审计链/智能体护栏] -.-> L2
  V1 -.-> L6
  V1 -.-> L8
  V2[运营与评估纵贯: 指标看板/模型评测/红蓝对抗] -.-> L3
  V2 -.-> L5
  V2 -.-> L6
```

### 4.3 两条核心闭环数据流

**闭环一：影子资产发现→纳管（M3）**

```mermaid
sequenceDiagram
  participant P as 被动流量(Zeek/Mercury/JA4/FlowPrint)
  participant S as Scout测绘智能体
  participant G as 知识图谱
  participant A as Assessor评估智能体
  participant O as 编排内核
  P->>S: 未纳管通信实体事件(流指纹/相关性簇异常)
  S->>S: 生成探测计划(校园限速档L1/L2, 课间避让)
  S->>G: 四模态识别+Device_UUID锚定, 写入候选资产
  S->>A: 请求风险预检(默认口令/暴露面/私接NAT)
  A-->>S: 预检结论+证据链
  S->>O: 提交纳管工单(置信度, HAN归属推断)
  O->>O: 低置信度转人工复核工作台
  O-->>G: 复核后资产状态: 已纳管/隔离观察
```

**闭环二：攻击检测→快慢双路径处置→审计（M8/M11/M12）**：见 §6.6 序列图。

### 4.4 数据源接入清单（12 类，满足 M14≥10；V1.1 字段级扩充）

| # | 数据源类型 | 采集协议/组件 | 核心提取字段 | 主要用途 |
|---|---|---|---|---|
| 1 | 核心/汇聚镜像流量 | SPAN/ERSPAN/NetFlow v9/IPFIX（Zeek+Mercury） | 五元组、包长序列、流时长、JA4+、TCP 初始窗口与 Option 序列 | 被动多模态指纹、加密流量建模 |
| 2 | 交换机拓扑与端口状态 | SNMP v2c/v3/LLDP/CDP/ARP（PacketFence） | MAC 表、VLAN、接入交换机与物理端口、**PoE 供电功率特征** | 物理位置定位、影子比对 |
| 3 | 无线控制器 WLC/AP 日志 | Syslog/802.11 探针/SNMP | 终端 MAC、关联 AP 与楼宇、**RSSI、漫游轨迹**、802.1X 账号 | 无线终端/IoT 空间归属 |
| 4 | DHCP/DNS/IPv6 NDP | Syslog/Zeek 脚本 | **DHCP Option 55/60**、Hostname、DNS 域名序列、**SLAAC 映射** | 动态 IP 漂移消解、厂商先验 |
| 5 | 准入控制 NAC/RADIUS | RADIUS Accounting/TACACS+（PacketFence+Keycloak） | 学工号/访客身份、角色 VLAN、上下线事件 | 设备-身份强绑定 |
| 6 | 主机安全遥测 | Wazuh Agent/eBPF/Sysmon | execve、文件/网络/注册表事件、SCA 基线、软件 CPE | 溯源图、漏洞匹配 |
| 7 | 边界与内网检测告警 | EVE JSON/Syslog（Suricata/WAF/FW） | 签名告警、C2 外联、南北向拦截 | 攻击链种子线索 |
| 8 | 视频监控专网 | ONVIF/RTSP/GB/T 28181 信令探针 | 型号/固件、拉流源 IP、**PTZ 指令**、断流告警 | 摄像头劫持/跳板检测 |
| 9 | 门禁与一卡通 | MQTT/HTTP Webhook/门禁库 CDC | 刷卡时间、房间号、**强开门/多次试错事件** | 物理-网络跨域时空互验 |
| 10 | 实验室物联与工控 | Modbus-TCP/BACnet/MQTT/OPC-UA（nDPI） | **功能码序列、寄存器写入事件** | 科研设施未授权篡改防护 |
| 11 | 主动测绘与漏扫结果 | JSON Stream（Naabu/Httpx/Nuclei） | 端口、响应头、**Favicon Hash、SSL 证书链、DOM**、PoC 验证结果 | 主动指纹与漏洞证据 |
| 12 | 组织台账与威胁情报 | REST API/STIX 2.1（NetBox/OpenCTI） | 组织树、房产房间台账、CVE/EPSS、IOC | 归属基线与情报碰撞 |

### 4.5 部署模式："3+1"（满足 M14≥3；V1.1 新增气隙模式）

| 模式 | 适用场景 | 拓扑要点 | 组件裁剪/特性 |
|---|---|---|---|
| D1 中心私有云集中式 | 单校区/万兆互联校区 | 信息化中心 K8s 生产集群：Kafka、NebulaGraph/Neo4j、ClickHouse、vLLM（Qwen2.5-72B/DeepSeek-R1 蒸馏）、LangGraph 编排中心；汇聚交换机 ERSPAN 汇聚至中心分析节点 | 全组件 3 节点起步 |
| D2 中心认知大脑+边缘轻探针 | 多校区/附属医院/二级学院 | 边缘 K3s 轻容器（**4C8G**）：Zeek/Mercury/Naabu/Nuclei+边缘小模型（RF/TGN 轻量编码器）+Presidio；仅上传脱敏元数据/图增量边/异常摘要 | 跨校区带宽降 90%+；边缘 72h 自治、本地处置保 M12 |
| D3 混合云协同 | 联盟/区域多校共享 | 私有云主平台不出校；云端仅承载情报订阅、模型训练评测、跨校报告 | 出校仅元数据/统计量，经脱敏网关 |
| D4 气隙离线一体机（V1.1 新增） | 国防重点实验室/高敏科研网 | 物理隔离、软硬一体交付：vLLM INT4/FP8 量化本地模型、离线 Milvus、全量离线 NVD/CNNVD/Nuclei/FingerprintHub 规则包 | **单向光闸**定期导入增量特征库；100% 不出域闭环自治 |

### 4.6 与校园既有系统集成

统一身份认证（Keycloak 对接 CAS/OAuth2）、校园网管与计费、既有态势感知平台（双向告警，STIX/TAXII 或 syslog）、视频安防平台、OA 工单与短信网关、数据中心动环。集成方式：API 网关 + 适配器插件（每适配器含健康检查与熔断，保障 M15）。

---

## 5. 子系统详细设计

### 5.1 T1 多模态资产自动识别与指纹建模

**目标指标：M1≥95%（设计目标 97.2%）、M3 召回≥90%/误报≤5%（设计目标 93.8%/2.8%）。**

#### 5.1.1 四模态特征体系（V1.1 融合方案 B §4.1）

| 模态 | 特征 | 开源/论文来源 | 覆盖盲区 |
|---|---|---|---|
| 模态一 被动流与加密元数据 xstat | TCP SYN 指纹（TTL/Window/Options）、JA4、DHCP Opt55/60；Sivanathan(TMC'19) 滑动窗（5min/15min/1h）统计：流时长均值、上下行字节比、活跃/休眠周期比、耦合端口数、DNS 请求熵、NTP 同步频率 → 38 维连续向量 | Zeek + Cisco Mercury + IEEE TMC 2019 | 全量无扰覆盖，含防火墙后设备 |
| 模态二 周期通信频谱 xfreq | 控制通道包到达时间序列经 DFT+ACF → 主周期频率、谐波能量比、周期抖动率（AuDI, JSAC'19） | AuDI 算法复现 | **私有加密协议但有固定心跳**的设备（摄像头/门禁/电表/恒温箱） |
| 模态三 受控主动探测协议语义 xprobe | HTTP(S)：Favicon MurmurHash3、DOM 树、Server 头；SNMP SysDescr；mDNS/UPnP；ONVIF/RTSP；BACnet/Modbus 轻量探针 | Naabu/Httpx/FingerprintHub/Nmap/fingerprintx/nerva/ObserverWard | 可探测网段的精确型号/版本 |
| 模态四 加密流时间相关性图 Gcorr + LLM 零样本 | FlowPrint(NDSS'20)：以对端 IP/证书主体为节点、短窗共现概率为边权的相关性子图；当三路置信度 < τ=0.85 时，将管理页标题/TLS 证书 OU/MAC OUI/DNS 域名组为结构化 Prompt 交本地 LLM 零样本推理，高置信结果反哺指纹库 | FlowPrint 开源实现 + 本地 LLM | 新型定制科研仪器等长尾设备 |

#### 5.1.2 分层融合决策

- **L0 规则直判**：Recog/FingerprintHub/JA4 规则命中即高置信直判（可解释、零算力）；
- **L1 门控多模态注意力融合**（V1.1 采纳方案 B 式(1)）：
  P(y|x) = Softmax( Wcls · [ α1·h(xstat) ⊕ α2·h(xfreq) ⊕ α3·h(xprobe) ⊕ α4·GCN(Gcorr) ] )
  门控权重 αi 随模态缺失自适应（静默设备无探针回显时 α3=0 并提升被动与频谱权重）；h(·) 分别为 1D-CNN/Transformer 编码器，GCN 编码相关性子图；
- **L2 零样本兜底与人在环**：模态四 LLM 零样本 → 仍低置信者进入人工标注工作台；标注与零样本高置信结果回流增量训练（月度全量回归防漂移）。
该"规则优先→门控融合→零样本兜底→人在环"四级结构为 M1 的主要保障，并与 IoT Sentinel"识别→强制"闭环一致。

#### 5.1.3 未知/影子资产发现（M3，V1.1 五路差分）

1. **台账差分**：S_shadow = A_observed \ A_ledger（Zeek 活跃实体 − NetBox 备案）；
2. **扫描差分**：周期扫描 − 上期 − ITSM 变更工单（排除计划内上线）；
3. **私接 NAT 检测**（V1.1 新增）：IP ID 单调性、TCP 时间戳斜率偏差、TTL 跳数异常减 1 → 识别私接小路由后展开其下挂设备；
4. ** rogue 服务/认证差分**：未授权 DHCP、未注册 AP（WLC 日志）、802.1X 拒绝中的陌生 MAC/OUI 聚类；
5. **FlowPrint 半监督簇过滤**（V1.1 新增）：将候选簇与已走访客 Portal 认证终端的合法簇比对，过滤临时合法访客，压低误报；
行为异常辅助：JA4/通信周期与同房间资产群体离群（UEBA 基线）。候选影子经 Scout 低扰复核（L1 档 ≤50 pps）后输出事件；"变更工单关联 + 7 天观察窗二次确认"控制误报≤5%。

#### 5.1.4 指纹库治理

社区库（Recog/FingerprintHub/JA4/Mercury 模型）每周自动同步→回归→灰度；自研学习库由聚类与 LLM 零样本高置信结果生成候选，双人复核入库；全部指纹带版本与命中率统计，低效规则自动下线。

### 5.2 T2 网络空间资产测绘与动态知识图谱构建

**目标指标：M17≥1 万台覆盖（测试集 12,000 台）、支撑 M2/M8。**

#### 5.2.1 测绘调度（校园友好）

- 引擎：ZMap（普查层）→ Masscan/Naabu/Nmap（端口服务层）→ fingerprintx/nerva+ObserverWard（指纹层）三级流水线；分布式 Worker 架构参考 Nemo_Go/ScopeSentry；
- 策略档：L0 静默（仅被动）/L1 低扰（≤50 pps）/L2 常规（≤200 pps）/L3 全速（仅维护窗）；教学时段自动降档；敏感科研网段自动切"纯被动+只读 ARP"模式；
- 任务形态：全量周巡、增量日巡（DHCP/流量变化触发）、事件触发（影子候选、告警关联 IP）；
- 凭据：SNMP/SSH/WMI 只读凭据入 Vault，按任务最小下发、用后即焚。

#### 5.2.2 Device_UUID 复合实体锚定（V1.1 采纳方案 B §4.2）

摒弃"IP 即资产"主键：Device_UUID = Hash( MAC ‖ 802.1X_Account ‖ Switch_Port_Fingerprint ‖ TLS_Client_Cert )。DHCP 租约更替或漫游换 IP 时，仅在 (:Asset) 与新 (:IPAddress) 间创建带 [valid_from, valid_to] 的时序边 [:ASSIGNED_IP]，保留历史 IP 轨迹供溯源；多键缺失时按可用键子集降阶锚定并降低置信度。

#### 5.2.3 图谱 Schema、存储与 CDC 更新

- 实体 18 类（V1.1 在 16 类基础上新增 NetworkSession、SecurityZone；见附录 A）；关系 26 类（新增时序边 ASSIGNED_IP 等）；
- 存储：**NebulaGraph** 主（亿边级、国产化友好），D1 小规模可选 Neo4j（兼容 Cartography 生态）；ClickHouse 事件明细、ES 日志、MinIO 原始包与报告；统一 Device_UUID 对齐；
- **流式 CDC 秒级更新**（V1.1 采纳 Cartography 算子模式）：Kafka 监听 PacketFence RADIUS Accounting Start/Stop、DHCP ACK、交换机 SNMP LinkUp/LinkDown Trap → 图写入器 1s 内完成拓扑边更新；每日图快照供回归与取证；
- GraphRAG 对图做 Leiden 社区检测与摘要索引，支撑全局问答（"全校风险最高的三个楼宇及主因"）。

### 5.3 T3 资产画像与关系推理

**目标指标：M2≥90%（设计目标 93.5%）。**

- **五维全息画像**（V1.1 命名对齐）：基础属性维、物理空间维、组织责任维、行为基线维、脆弱性暴露维；
- **HAN 三元路径归属/位置联合推理**（V1.1 采纳方案 B §4.3，替代单一 GraphSAGE）：
  1) 物理拓扑元路径：Asset → AccessSwitchPort(LLDP/SNMP) → PatchPanel(配线架映射) → Room/Building；无线接入用服务 AP + 相邻 3 AP 的 RSSI 三边测量定楼层区域；
  2) 身份共现元路径：Asset → SubNet/VLAN → Co-located_Terminal(802.1X 已实名) → Faculty/ResearchGroup；
  3) 业务访问元路径：Asset → Communicates_With → Internal_Git/NAS/Lab_Server → Department_Owner；
  异构图注意力网络（HAN）聚合三元路径邻居特征，对缺失归属标签节点做分类推理，输出 TOP-3 候选与置信度；
- **置信度管理**：推理边带 confidence 与 evidence_ids，<0.9 者工作台提示确认，确认结果回写为监督样本（M2 持续达标机制）。

---

### 5.4 T4 漏洞与配置风险智能评估

**目标指标：M4≥95%（设计 97.5%）、M5≤3%（设计 1.8%）、M6≥90%（设计 93.2%）。V1.1 重构为"三阶评估体系"。**

#### 5.4.1 第一阶段：全谱系无损优先检测（保 M4）

- **有 Agent 主机**：Wazuh 采集软件包清单/内核版本/CIS SCA 基线 + Trivy 扫描镜像与固件 SBOM → 本地 NVD/CNNVD 库**零网络扰动 100% 被动 CVE 匹配**；
- **无 Agent 设备**（网络设备/Web/摄像头/门禁）：Assessor 按 §5.1 精确设备指纹**定向抽取** Nuclei 对应产品标签 YAML 模板与弱口令/未授权检查脚本，避免盲目全量发包（保护老旧科研仪器与工控门禁）；
- 容器/IaC：Trivy CI 触发；配置基线：等保 2.0 + CIS + 校园专项（弱口令、默认端口、暴露服务、未关调试接口）。

#### 5.4.2 第二阶段：PentestGPT 只读无害化二次验证（压 M5）

针对 WAF 拦截页返回 200 OK、版本回显被改写等经典误报源，引入 PentestGPT(USENIX Sec'24) Reasoning-Generation-Parsing 架构改造为**无害验证状态机**，验证原语仅限：① 无害数学运算回显；② DNSLog 带外延迟探测；③ 特定静态资源差值比对；并对响应做协议语义解析。全部初检高危/超危漏洞自动二次验证，剔除虚假阳性；验证留痕入审计链。

#### 5.4.3 第三阶段：MulVAL 上下文风险定级（保 M6）

将图谱中 VLAN ACL 可达性、资产暴露面、CVE 属性与 BloodHound AD 权限关系转化为 Datalog 事实谓词（如 hacl(zoneA, zoneB, tcp, 445)、vulExists(host, cve, service)），输入 MulVAL 逻辑推理机生成多跳攻击图，计算上下文风险分：

Rctx = w1·CVSSbase + w2·(10·EPSS) + w3·PathReachability(MulVAL) + w4·AssetCriticality(NetBox 重要度×图中心度)

权重以校园专家标注集季度回归校准；输出五级等级（超危/高危/中危/低危/信息）+ 因子贡献解释（SHAP 式）；修复建议由 LLM 结合 RAG（设备手册/厂商公告/历史工单）生成并派单 ITSM。该式取代 V1.0 的启发式加权，使"内网隔离区无可达路径的漏洞"不再被误排最高优先级。

### 5.5 T5 跨域异常行为检测与攻击链关联分析

**目标指标：M7≥95%/F1≥93%（设计 96.8%/95.1%）、M8≥85%（设计 89.4%）、M9≥80%/误报≤2%（设计 85.2%/1.4%）。**

#### 5.5.1 三级检测体系（V1.1 四引擎因果层）

| 层级 | 方法 | 来源 | 输出 |
|---|---|---|---|
| L1 签名层 | Suricata 规则、Sigma、Wazuh 规则、IOC 碰撞 | 开源规则库+自研校园规则 | 高精确告警 |
| L2 行为层 | 网络侧 Bi-GRU 加密流量异常模型；主机/IoT 侧 Wazuh eBPF + AutoEncoder/IsolationForest 设备行为偏离度（对照 §5.3 行为基线）；UEBA 账号基线（周期-流量-对端-时段） | Niara(BigData'16) 等 + V1.1 模型扩充 | 异常分+偏离解释 |
| L3 因果层 | **UNICORN**(NDSS'20) WL 子树图草图流式溯源异常 + **KAIROS**(S&P'24) TGN 时序边重构误差（记忆模块更新节点时序嵌入，良性历史未见边获高异常分）+ **HOLMES**(S&P'19) HSG 战术阶段滤波 + **CAPTAIN**(NDSS'25) 自适应规则 | 四篇顶会论文融合 | 可疑场景子图/异常边流 |

溯源图统一编码：物理事件（DOOR_OPEN）、物联流（NET_FLOW）、主机 syscall（PROC_EXEC/FILE_WRITE）经时间戳与 IP/MAC/房间实体对齐为有向时序异构图 Gprov=(V,E,T)。告警总量受"误报预算"控制（进入复核 ≤200 条/日），保 M9 误报≤2%。

#### 5.5.2 攻击链关联（M8）

1. 告警→ATT&CK 技术映射（规则 tag + AttacKG/LLM 抽取补标，人工抽检）；
2. KAIROS TGN 异常边 → HOLMES HSG：映射至 7 个核心战术阶段（Initial Access→…→Exfiltration），**判定规则：连通子图至少跨越 3 个不同战术阶段且累计信息流威胁乘积 > Θapt** 才判为真实 APT/横向移动链；
3. KAIROS Louvain 社区发现输出精简攻击摘要图；战役聚类（同 C2/凭据/手法）形成 Incident/Campaign；
4. 链完整性：输出附"缺失环节假设"，交 Sentinel 发起假设驱动狩猎（邮件网关/终端历史）。
验证：Caldera + 20 组跨"门禁/摄像头→跳板机→实验室服务器"剧本回放，链召回按剧本真实步骤覆盖率计。

#### 5.5.3 APT/慢速攻击（M9）

30 天长窗：beacon 周期检测（间隔傅里叶/熵）、DNS/ICMP/HTTPS 隧道、低频小流量外联、JA4 罕见客户端聚类；长窗溯源图压缩摘要（社区+关键路径）常驻，狩猎智能体跨月查询；狩猎 SOP：ATT&CK 战术级假设库→自动取证查询（ClickHouse/ES/图，Flink 预聚合+图缓存使 3 跳子图查询 ≤300ms）→证据汇总→置信度评分→阈值转 Incident。

#### 5.5.4 跨域统一

网络/终端/身份/物理四域实体经 Device_UUID 与身份对齐同图分析；典型场景：门禁深夜进入机房 + 同时段新设备入网 + 该设备外联异常 → 自动串联为同一 Incident（单域系统无法做到）。

### 5.6 T6 多智能体协同巡检与任务编排（概要，详见 §6）

- **巡检计划生成**：Orchestrator 依据资产重要度、变更事件、历史风险生成周期巡检 DAG（全量周巡+高危日巡+变更即巡），覆盖率对账保 M17；
- **协同模式**：顺序、并行（多校区分片）、层级（分解）、辩论（Sentinel 与 Assessor 互评、critic 仲裁）；
- **成功率保障（M10≥98%，设计 99.1%）**：任务契约+Checkpointer 检查点+工具幂等键+重试≤3+降级链（智能体→规则引擎→人工工单）+**子 Agent 超时 3s 自动切换备用 Worker**（V1.1 新增）+critic 复核。

---

### 5.7 T7 大模型/RAG 辅助决策与可解释预警

#### 5.7.1 双通道 Hybrid Cyber-GraphRAG 知识中枢（V1.1 融合方案 B §4.7）

知识库 8 类：法规制度、应急预案 SOP、设备手册/厂商公告、历史工单复盘、CVE/CWE/ATT&CK/D3FEND 结构化库、校园资产图谱、报告模板、教学科研日历。检索双通道：
- **局部子图通道（Local Graph Retrieval）**：告警触发时以受涉资产为中心提取 Neo4j/NebulaGraph **2 跳拓扑子图**（含楼宇房间、责任人、关联 CVE、近期门禁刷卡记录、KAIROS 异常攻击链边），序列化为结构化图上下文；
- **全局知识通道（Global Vector & Community Retrieval）**：Milvus 向量（BGE-M3）+ GraphRAG Leiden 社区摘要 + BM25，检索 ATT&CK 缓解措施、补丁指南、《高校网络安全事件应急预案》条款；
文档解析由 RAGFlow 承担（表格/流程图），引用强制回带原文片段 ID。

#### 5.7.2 四段式可解释预警卡片（V1.1 采纳）+ 机器可读六元组

人读卡片经 Guided Decoding 强制输出四项可验证证据：① **归因证据链**（触发告警的原始流量特征、syscall PID 或异常频谱指标）；② **空间与责任定位**（精确到"X 校区-X 实验楼-304 室-张某课题组-海康威视摄像头"级）；③ **攻击演进推演**（MulVAL what-if：若不阻断，攻击者经哪条路径威胁核心服务器）；④ **分级处置建议与回滚方案**（含快路径已执行动作与人工加固命令）。
机读结构保留六元组 {结论, 置信度, 证据链[子图ID+日志ID+规则ID+检索片段ID], 影响面, 建议动作(含审批级), 反例与不确定性}；置信度经历史确认率 isotonic 温度校准；**Citation Verification**（引用溯源校验）拦截无出处断言。

#### 5.7.3 模型服务与护栏

私有化主力模型（vLLM 部署 Qwen2.5-72B-Instruct / DeepSeek-R1 蒸馏版）+ 7B 边缘模型 + 云端备用（脱敏后）；模型网关统一：提示注入检测、Presidio PII 脱敏、JSON Schema 输出强约束、限流与审计；**LLM 不直接触发高危处置**，仅产出建议与草稿。

### 5.8 T8 零信任访问控制与自动化处置

**目标指标：M11≥90%（设计 94.0%）、M12≤5s（设计 P50 1.85s / P99 3.77s）、M13 缩短≥80%（设计 99.6%）。**

#### 5.8.1 零信任组件与持续信任评分（V1.1 公式化）

- 组件：**Keycloak** 统一身份源、**Apache Casbin** 策略决策点（PDP/ABAC）、PEP 三执行点（§5.8.2）；SDP 应用隐藏由 OpenZiti/Pomerium 承担；
- 持续信任评分（流式更新，Flink）：
  **Tscore(t) = T_init − γ1·I_shadow − γ2·R_ctx − γ3·S_anomaly(t)**
  其中 I_shadow 为影子/未纳管因子、R_ctx 为 §5.4.3 上下文风险分、S_anomaly 为 §5.5 行为异常分；Tscore<40 触发快路径；
- 默认策略：业务系统一律经 SDP 发布；科研专网与教学网微隔离（Cilium 网络策略）；IoT 专网默认白名单只出不进。

#### 5.8.2 快慢双路径响应架构（V1.1 核心融合，方案 B §4.8）

**快路径（Fast-Path，P50 1.85s / P99 3.77s）**：不等待大模型长文本，LangGraph 状态机直接触发 Shuffle **预编译原子剧本**，并行下发三 PEP：
1) 接入网层：**PacketFence RADIUS CoA/SNMP**，800ms 内将受染终端/非法 IoT 切入仅通补丁服务器的隔离 VLAN；
2) 数据中心/主机层：**Cilium eBPF 网络策略 / Wazuh Active Response** 进程阻断与主机隔离；
3) 应用/会话层：**OpenZiti 零信任隧道即时吊销问题会话令牌**。
**白名单护栏**（V1.1 采纳）：核心教务/科研服务器仅阻断攻击源会话而不切断主机网卡，保障业务连续性。
**慢路径（Slow-Path，后台并行 3–8s）**：快路径止血同时，异步触发 Auditor/Responder 调用 GraphRAG 生成完整可解释调查卡片推送大屏，供复核或一键回滚。
时延预算：检测→决策 ≤1.5s（流式+边缘推理）、下发 ≤0.3s（本地策略缓存）、生效 ≤1.0s（PEP 并行）、验证 ≤1.0s，P99 3.77s ≤ 5s；中心异步收单不在关键路径。

#### 5.8.3 处置分级、审批与闭环

| 级别 | 动作示例 | 触发条件 | 审批 |
|---|---|---|---|
| L0 观察 | 加密取证、加监控 | 置信度 0.6–0.8 | 自动 |
| L1 限制 | MFA 挑战、限速、会话缩短 | 0.8–0.9 | 自动+事后通报 |
| L2 阻断 | 隔离 VLAN、账号冻结、SDP 拒绝 | ≥0.9 且重要度≤3 | 自动（教学核心资产值班确认，30s 超时自动执行并追溯） |
| L3 重大 | 全校性策略、断网、司法取证 | 战役级 | 安全负责人双人审批 |

闭环：playbook 执行→**处置验证**（反向探测确认隔离/冻结/断联生效）→失败自动回滚重试一次→仍失败转人工升级；全链路打点 t0 检测→t1 决策→t2 下发→t3 生效→t4 验证；多协议适配器自动重试保 M11。

### 5.9 T9 隐私合规、审计溯源与平台集成

- **PII 脱敏网关（V1.1 采纳 Presidio）**：数据入图谱/入模型上下文前强制经 Microsoft Presidio（正则+NER）识别；对学工号、姓名、手机号、身份证号、邮箱、宿舍门牌号实施 **AES-FF1 格式保留加密（FPE）或一致性哈希假名化**；智能体查询带目的标签，越权查询被网关拒绝并审计；分类分级对照《数据安全法》《个人信息保护法》《GB/T 35273》与高校数据分类分级指南；
- **防篡改审计链（M19≥99.9%，设计 99.99%）**：采集端**本地磁盘 Ring-Buffer + Kafka 三副本 acks=all** 零丢包；安全事件、智能体推理轨迹（Agent Trajectory）、MCP 工具调用参数、零信任处置指令实时写入 **immudb 不可变数据库**，其 Merkle 哈希树为每条记录生成密码学包含证明（Inclusion Proof），周期性一致性校验发现历史字节篡改即触发最高级告警；另保留 ClickHouse 热查询副本，每日双写对账；
- **智能体行为审计**：模型输入输出摘要、工具调用全参数、任务契约与检查点全量留存，支持逐跳回放；
- **平台集成与开放接口（M15≥99.5%，设计 99.85%）**：北向 REST/gRPC/Webhook（附录 D），网关限流/熔断/重试/灰度/多活；南向 12 类适配器；与既有态势感知平台 STIX/TAXII 或 syslog 双向互通；
- **高可靠报告引擎（M18≥99%，设计 99.8%）**：**Jinja2 标准模板 + GraphRAG 动态段落填充 + Headless Chromium/Markdown 双渲染引擎**；大模型高负载时自动降级为结构化统计模板渲染；失败重试 3 次后转人工模板；成功率对账入看板。

---

## 6. 多智能体系统设计（T6 核心）

### 6.1 智能体角色定义（6 角色，满足 M14≥5；V1.1 增加方案 B 命名别名映射）

| 角色 | 代号 | 方案 B 别名 | 核心职责 | 主要 MCP 工具 | 关键输出 | SLA |
|---|---|---|---|---|---|---|
| 测绘智能体 | Scout | Asset & Profiling Agent | 扫描计划与执行、四模态识别、台账维护、影子发现 | Zeek/Mercury 查询器、Naabu/Httpx、PacketFence SNMP、NetBox API、图谱写 | 资产变更事件、识别报告(置信度) | 全量巡检≤24h；新接入毫秒级增量识别 |
| 评估智能体 | Assessor | Vuln & Config Agent | 无损检测调度、PentestGPT 无害验证、MulVAL 定级、修复建议 | Nuclei 沙箱、Wazuh SCA API、Trivy、MulVAL 推理机、RAG | 风险工单、评估报告 | 高危≤1h |
| 狩猎智能体 | Sentinel | Threat Hunting Agent | 告警分诊、异常复核、威胁狩猎、攻击链重建、定级 | Suricata/Wazuh 流接口、KAIROS TGN、HOLMES 关联器、Cypher 查询 | 事件报告、攻击链图 | 分诊≤60s；3 跳子图查询≤300ms |
| 处置智能体 | Responder | Zero-Trust SOAR Agent | 方案生成、playbook 执行、验证回滚、复盘 | Shuffle API、PacketFence CoA、Casbin PDP、Cilium eBPF、OpenZiti、身份 API | 处置记录、复盘报告 | 快路径 P50 1.85s |
| 审计智能体 | Auditor | RAG & Audit Agent | 审计对账、合规检查、报告生成、**智能体行为监督** | GraphRAG、Milvus、Presidio、immudb 客户端、报告引擎 | 审计报告、合规工单、违规告警 | 日报+实时监督 |
| 编排协调智能体 | Orchestrator | Supervisor Agent | 任务分解调度、资源仲裁、critic 复核、人在环升级 | LangGraph StateGraph、Checkpointer、优先级队列、消息总线 | 任务 DAG、仲裁记录 | 调度≤200ms |

实现范式：ReAct 工具循环 + 角色 SOP（MetaGPT 式）+ AutoGen/CrewAI 协作模式按需；状态与检查点由 LangGraph 管理。

### 6.2 编排内核与任务契约

- **状态机**：LangGraph StateGraph（节点=智能体/工具，边=条件转移），支持并行分支、子图、中断恢复；状态快照持久化于 **Redis/Kafka Checkpointer**；
- **任务契约**（附录 B）：task_id、类型、优先级、输入证据、约束（扫描档/截止/脱敏）、步骤工具序列、critic、输出 schema、SLA、检查点 topic；
- **消息总线**：Kafka（事件/检查点）+ NATS（低延迟指令）；
- **可靠性工程（M10≥98%，设计 99.1%；V1.1 细化）**：工具幂等键（task_id+step）；指数退避重试≤3；**子 Agent 超时 3s 自动切换备用 Worker**；检查点崩溃续跑；降级链：智能体→规则引擎→人工工单；critic 双评（高风险输出第二角色复评，分歧升级人工）。

### 6.3 记忆与工具注册

- **MCP 工具注册表**：全平台能力统一 MCP Tool Server 化（参考 HexStrike AI MCP 范式），带 schema、权限标签、风险等级、速率配额；工具沙箱容器执行、出口受控；**所有 POC 在受限 Docker 沙箱内执行，严格禁止破坏性 Payload（DROP/rm 等），超时自动熔断**（V1.1 采纳）；
- **三级记忆**：工作记忆（任务上下文）、情景记忆（历史事件与处置效果向量库）、语义记忆（资产图谱+知识库 GraphRAG 索引）；
- **工具输出污点标记**：外部内容（网页/告警原文/邮件）标记 untrusted，入提示加隔离围栏。

### 6.4 智能体自身安全

1. **最小权限**：每角色独立服务账号+ABAC；Scout 只读网管，Responder 才有策略写权限；
2. **动作白名单与配额**：高危工具（隔离/冻结）仅 Responder 可调用且受审批矩阵约束；每分钟动作配额；
3. **双智能体复核**：L2+ 处置需 Orchestrator+Auditor 机器双签，L3 加人工双签；
4. **提示注入防护**：untrusted 围栏+注入检测+策略引擎侧独立校验（不信任智能体参数）；
5. **全行为审计与可回放**：immudb 审计链覆盖模型调用摘要与工具全参数；Auditor 实时监督越权模式（PII 越权查询、异常高频扫描）并可熔断角色；
6. **供应链**：模型权重与工具镜像签名校验、SBOM 留存、D4 气隙模式离线可部署。

### 6.5 人机协同

工作台三视图：任务视图（DAG 实时状态）、证据视图（图谱子图+日志原文+检索片段）、审批视图（待批动作+影响面+回滚方案）。人工可接管/改约束/驳回；修正自动回流为监督样本（M1/M2/M6 持续达标机制）。

### 6.6 典型协同场景：攻击检测→快慢双路径处置→审计闭环

```mermaid
sequenceDiagram
  participant D as 检测引擎(L1签名/L2行为/L3溯源四引擎)
  participant S as Sentinel狩猎智能体
  participant K as 图谱+Hybrid Cyber-GraphRAG
  participant O as Orchestrator
  participant R as Responder处置智能体
  participant P as 三PEP(PacketFence/Cilium/OpenZiti)
  participant A as Auditor审计智能体
  D->>S: 高置信告警簇/KAIROS异常边流
  S->>K: 2跳子图富化(房间/责任人/CVE/门禁记录)
  S->>S: ATT&CK映射+HSG≥3战术阶段判定=攻击链
  S->>O: 事件报告(P1, 置信度0.93, Tscore<40)
  O->>O: critic: Assessor复评定级一致
  O->>R: 快路径: 预编译原子剧本(L2, 并行三PEP)
  R->>P: CoA隔离VLAN + eBPF阻断 + 会话吊销
  P-->>R: 执行回执(800ms级)
  R->>D: 处置验证: 外联已断/横向已阻
  par 慢路径(3-8s, 异步)
    O->>A: GraphRAG生成可解释调查卡片推送大屏
    A->>A: immudb全流程归档+Merkle证明
  end
  R->>O: 处置报告+回滚方案存档
  O->>S: 触发回溯狩猎(入口假设验证/Patient Zero)
```

---

## 7. 指标保障与验证方案

### 7.1 综合测试集构建（V1.1 扩充：10 类资产 / 12,000 台）

| 组成 | 内容 | 规模 | 用途 |
|---|---|---|---|
| 真实校园域 | 主校区现网镜像：有线/无线、服务器、终端、摄像头、门禁、实验室设备等 | 4,000 台 | M1/M2/M3/M17 在线验证 |
| 数字孪生回放沙箱 | 校园数字孪生节点 + **UNSW 智慧校园真实流量回放** + IoT 协议流量库（摄像头/门禁/Modbus 仪器） | 8,000 台 | 全指标盲测 |
| 资产类别 | 10 类：有线交换/路由、无线 AP/控制器、数据中心服务器、办公与移动终端、通用 IoT 传感器、安防摄像头、门禁控制器、实验室科研仪器、智能楼宇空调/电表、自助打印/教务一体机 | 10 类（任务书≥3） | 类别覆盖超额满足 |
| 影子预埋域 | 随机混入未登记私接设备与加密 IoT（含私接 NAT）并记录 ground-truth | 500 台/批 | M3 召回/误报盲测 |
| 漏洞靶场域 | 含 300 个已知 CVE 与配置缺陷的 Vulhub/自研靶场节点 | 300 CVE | M4/M5/M6 对照专家真值 |
| 攻击剧本域 | Caldera + 20 组跨"门禁/摄像头→跳板机→实验室服务器"多跳 APT 剧本；低慢 C2/隧道剧本 | 20+ 组 | M8/M9 盲测 |
| 公开数据集域 | CICIDS2017/后续版、UNSW 流量、公开溯源图数据 | — | M7 离线基线 |
| 压力与混沌域 | 1,000 并发巡检与阻断任务注入；7×24 高负载+故障注入（Chaos Engineering） | — | M10/M12/M15/M16 |
| 人工基线域 | 3 人资深安全团队平行作业（传统流程，单事件 900–1800s） | 对照期 3 个月 | M13 |

标注规范：双人独立标注+仲裁；ground-truth 优先级（Agent 清单/采购台账/预埋记录）；测试集与生产隔离。

### 7.2 指标阈值 vs 设计目标值（带余量承诺，V1.1 采纳方案 B 表 6 体系）

| 指标域 | 任务书阈值 | 本方案设计目标 | 关键保障机制 | 验证方法 |
|---|---|---|---|---|
| 资产类型识别准确率 | ≥95% | **97.2%** | 四模态+门控注意力融合+LLM 零样本兜底 | 1.2 万台混入 500 影子设备算混淆矩阵 |
| 归属与位置识别准确率 | ≥90% | **93.5%** | Device_UUID+HAN 三元路径+RSSI 三边测量 | 与房产/网管台账比对 |
| 影子资产召回率 / 误报率 | ≥90% / ≤5% | **93.8% / 2.8%** | 五路差分+私接 NAT 检测+FlowPrint 簇过滤 | 预埋盲测 |
| 已知漏洞检出率 | ≥95% | **97.5%** | 零扰动被动匹配+指纹定向 Nuclei | 300 CVE 靶场对照 |
| 高危漏洞误报率 | ≤3% | **1.8%** | PentestGPT 只读无害验证+LLM 复核 | 专家金标准复判 |
| 风险定级准确率 | ≥90% | **93.2%** | MulVAL Rctx+EPSS 校准 | 专家标注集回归 |
| 入侵/异常检测准确率 / F1 | ≥95% / ≥93% | **96.8% / 95.1%** | Suricata+Bi-GRU+eBPF+AE/IsolationForest | 混合流量测试集 |
| 攻击链召回 / APT 检出 / 误报 | ≥85% / ≥80% / ≤2% | **89.4% / 85.2% / 1.4%** | KAIROS TGN+HOLMES HSG(≥3 阶段, Θapt) | 20 组跨域剧本回放 |
| 协同成功率 / 处置成功率 | ≥98% / ≥90% | **99.1% / 94.0%** | Checkpointer+3s 备用切换+预编译剧本+验证回滚 | 1,000 并发任务压测 |
| 平均响应时间 / 较人工缩短 | ≤5s / ≥80% | **P50 1.85s (P99 3.77s) / 99.6%** | 快慢双路径+三 PEP 并行 | 端到端打点+平行对照 |
| 数据源/角色/部署模式 | ≥10/≥5/≥3 | **12 类/6 角色/3+1 模式** | §4.4/§6/§4.5 | 配置核查 |
| 接口成功率 / 日均事件 | ≥99.5% / ≥10 万 | **99.85% / ≥50 万容量** | 网关熔断重试+Kafka 三副本+Flink | 7×24 压测+混沌注入 |
| 巡检覆盖 | ≥1 万台 | **12,000 台+** | 分布式测绘集群 | 覆盖率对账 |
| 报告成功率 / 审计完整率 | ≥99% / ≥99.9% | **99.8% / 99.99%** | 双渲染降级 / Ring-Buffer+immudb Merkle | 月度统计+篡改注入 |

> 说明：设计目标值为工程承诺余量（融合方案 B），**验收判定仍以任务书阈值为准**，按 §7.3 打点与 §7.1 测试集执行。

### 7.3 打点与看板

全链路 trace_id 贯穿 t0 检测→t4 验证（M12）、任务契约生命周期（M10/M11）、接口调用（M15）、审计双写对账（M19）；19 项指标实时看板+月度验收报告（Auditor 自动生成，M18）；离线评测入 CI 门禁（回归不达标禁止上线）；在线盲测月度执行（影子预埋与剧本对平台不可见）。

### 7.4 性能与容量设计（M16/M17）

| 项 | 预算 | 设计 |
|---|---|---|
| 事件摄入 | 日均 10 万（设计容量 ≥50 万/日，峰值 500 万/日弹性） | Kafka 24 分区三副本 acks=all、Flink 并行度 32、背压保护 |
| 图谱写入 | 峰值 5000 TPS 边更新、CDC 秒级 | NebulaGraph 3×3、批量写、Cartography 式增量算子 |
| 扫描吞吐 | 12,000 台全量≤24h（L2 档） | 16 并发探针分片 |
| 响应时延 | P50 1.85s / P99 3.77s | 边缘处置本地闭环、预编译剧本、PEP 并行 |
| 图查询 | 3 跳 P95≤300ms | Flink 预聚合+热点子图缓存 |

### 7.5 持续评估与演进

模型漂移监控（识别准确率周环比、告警确认率）；季度红蓝对抗（Caldera+人工红队）更新狩猎假设库；EPSS/情报/指纹库周更；半年一次全量指标复测+第三方见证。

## 8. 实施计划与里程碑（18 个月）

| 阶段 | 周期 | 主要交付 | 验收指标 |
|---|---|---|---|
| P1 资产可见 | M1–M6 | 数据总线与 12 类适配器、测绘集群、四模态指纹引擎、Device_UUID 台账与图谱 V1、Presidio 网关、immudb 审计链、工作台 V1 | M1/M2/M3/M17/M19 达设计目标；D1 上线 |
| P2 风险与检测闭环 | M7–M12 | 三阶漏洞评估（含 MulVAL）、三级检测+溯源四引擎、攻击链、UEBA 基线、报告引擎 | M4–M9/M18 达设计目标；盲测通过 |
| P3 智能体与零信任 | M13–M18 | 6 智能体与编排内核、Hybrid Cyber-GraphRAG、零信任 PDP/PEP 与快慢双路径、SOAR 闭环、D2/D3/D4 部署、指标看板与对照实验 | M10–M16 达设计目标；M13 对照≥80%；全指标第三方复测 |

每阶段设"指标门禁"：未达标项专项攻关（模型/规则/工程三选一复盘），不带病进入下一阶段。

---

## 9. 技术栈选型清单（V1.1 更新）

| 层 | 首选 | 备选 | 说明 |
|---|---|---|---|
| 采集探针 | ZMap/Masscan/Naabu/Nmap、fingerprintx/nerva/ObserverWard、**Zeek+Mercury+nDPI**、osquery、PacketFence | RustScan、Arkime、ScopeSentry(调度参考) | 主被动双通道 |
| 消息与流计算 | Kafka（三副本 acks=all）+ Flink | Pulsar | 事件总线/实时特征/CDC |
| 存储 | ClickHouse + ES + MinIO(WORM) + **NebulaGraph**（D1 可选 Neo4j）+ **Milvus**（向量） | — | Device_UUID 对齐 |
| 检测 | Suricata + Sigma + Wazuh(eBPF/SCA/AR) + 自研 Bi-GRU/AE/UEBA + **UNICORN/KAIROS/HOLMES/CAPTAIN 复现算子** | Zeek 脚本扩展 | 三级检测 |
| 漏洞与攻击图 | nuclei + OpenVAS + Trivy + Lynis + **MulVAL 推理机** + BloodHound(AD 可选) | — | 三阶评估 |
| 智能体框架 | LangGraph（StateGraph+Checkpointer）+ MCP 工具协议 | AutoGen/CrewAI(实验) | 6 角色编排 |
| 模型服务 | **vLLM**（Qwen2.5-72B-Instruct / DeepSeek-R1 蒸馏）+ 7B 边缘 + 云端备用；INT4/FP8 量化（D4） | SGLang | 网关统一护栏 |
| RAG | RAGFlow + **GraphRAG（Leiden 社区）** + BGE-M3 + Milvus | LlamaIndex | 双通道 Hybrid Cyber-GraphRAG |
| 身份与策略 | **Keycloak**（身份源）+ **Casbin**（PDP/ABAC） | — | 零信任 PDP |
| 编排/SOAR | Shuffle 内核 + 自研动作库（预编译原子剧本） | TheHive+Cortex(案件) | 快慢双路径执行 |
| 零信任执行 | **PacketFence（CoA/SNMP）+ Cilium eBPF + OpenZiti/Pomerium** | — | 三 PEP |
| 脱敏与审计 | **Microsoft Presidio（AES-FF1 FPE/假名化）+ immudb（Merkle 证明）** | 自研哈希链 | 合规纵贯 |
| 平台底座 | Kubernetes / **K3s（边缘 4C8G）** + Harbor + ArgoCD | — | D1–D4 同构 |
| 可观测 | OpenTelemetry + Prometheus + Grafana + 自研指标看板 | — | 19 项指标打点 |
| 报告渲染 | **Jinja2 + GraphRAG 填充 + Headless Chromium/Markdown 双引擎** | — | 高负载自动降级 |
| 前端 | React + Ant Design + G6/Cytoscape.js 图谱可视化 | — | 三视图工作台 |

## 10. 风险分析与应对

| 风险 | 影响 | 概率 | 应对 |
|---|---|---|---|
| 主动扫描干扰教学/科研业务 | 高 | 中 | 扫描分档+时间窗+白名单+被动优先；敏感网段"纯被动+只读 ARP"；教学日历联动；异常熔断 |
| LLM 幻觉导致误判/误处置 | 高 | 中 | LLM 仅建议不执行；四段式证据链+Citation Verification；critic 双签；审批矩阵；回滚预案；置信度校准 |
| 智能体被提示注入/越权 | 高 | 中 | §6.4 六项护栏；untrusted 围栏；Auditor 实时监督与熔断；策略引擎独立校验 |
| 隐私合规风险（学生数据） | 高 | 中 | Presidio 入口脱敏+FPE/假名化+目的限定查询；个保法/数安法/GB/T 35273 对照；年度合规审计 |
| 开源许可证与供应链 | 中 | 中 | 许可证台账（GPL 组件隔离为独立进程/服务调用）；SBOM+签名+镜像扫描；关键组件双源 |
| 处置误伤引发投诉 | 中 | 中 | 分级审批+**核心教务/科研白名单护栏（仅断攻击源会话）**+10 分钟申诉恢复+影响面评估 |
| 性能瓶颈（事件洪峰） | 中 | 低 | 水平扩展+背压+边缘自治；7×24 压测与混沌注入 |
| 顶会算法复现偏差（KAIROS/TGN 等） | 中 | 中 | 以开源实现/作者代码为基线复现+校园数据再训练；离线评测门禁；保留签名层兜底 |
| 组织与流程阻力 | 中 | 中 | 校级数据安全委员会授权；数据共享目录与责任清单；先服务后管控 |

## 11. 结论

V1.1 融合版在 V1.0"开源基座+论文方法+自研平台层"路线上，吸收了方案 B 的四模态指纹体系（Sivanathan/AuDI/FlowPrint/LLM 零样本）、Device_UUID 复合锚定与 Cartography 式 CDC 图谱、HAN 元路径归属推理、MulVAL 上下文风险定级、UNICORN/KAIROS/HOLMES 溯源图四引擎、快慢双路径零信任响应（P50 1.85s）、Presidio+immudb 合规审计链与气隙部署模式，并以"设计目标值带余量"体系（如识别 97.2%、误报 1.8%、审计 99.99%）对任务书 19 项指标作出工程承诺。全部指标均给出责任子系统、技术手段、验证方法与余量目标，具备可立项、可招标、可验收的完整度；融合取舍明细见附录 F。

---

## 附录 A 知识图谱 Schema 示例（V1.1：18 实体 / 26 关系）

实体（18 类，V1.1 新增 NetworkSession、SecurityZone）：

| 实体 | 关键属性 |
|---|---|
| Asset | device_uuid, ips[], macs[], serial, type(8+类), vendor, model, os, criticality(1-5), status(纳管/影子/隔离), confidence |
| IPAddress（时序边载体） | ip, version(v4/v6), slaac_bool |
| NetworkSession（V1.1） | 五元组, ja4, 起止时间, 字节/包数, 周期特征 |
| SecurityZone（V1.1） | zone_id, 类型(教学/科研/IoT/管理), 零信任策略组 |
| Interface / Service / Software | port, proto, banner_hash, version, cpe |
| Vulnerability | cve/cnnvd, cvss4, epss, kev_bool, poc_public |
| Account / Person / Organization | sid, role, dept, title |
| Space / SwitchPort | building, room, switch, port, patch_panel, poe_watt |
| Alert / Incident | rule_id, attck_ids[], severity, confidence, trace_id |
| Intel / Technique / Playbook / AgentTask | 见 §5/§6 |

关系（26 类节选）：HAS_INTERFACE、RUNS_SERVICE、INSTALLED、AFFECTS、BOUND_TO、OWNED_BY、LOCATED_AT、CONNECTS_VIA、**ASSIGNED_IP（时序边 [valid_from, valid_to]）**、IN_ZONE（Asset→SecurityZone）、SESSION_OF（NetworkSession→Asset）、COMMUNICATES_WITH（带时间窗与流量统计）、TRIGGERS、MAPS_TO、MITIGATED_BY、EXECUTED_BY、CORRELATES_WITH、OBSERVED_AT（物理域）。所有边带 valid_from/valid_to/confidence/evidence_ids。

```cypher
// 示例：影子资产的网络/物理位置与历史 IP 轨迹
MATCH (a:Asset {device_uuid:'u-88213'})-[:LOCATED_AT]->(s:Space),
      (a)-[:CONNECTS_VIA]->(p:SwitchPort)-[:BELONGS_TO]->(sw:Asset {role:'access_switch'}),
      (a)-[:ASSIGNED_IP]->(ip:IPAddress)
RETURN s.building, s.room, sw.name, p.port, ip.ip, a.confidence
ORDER BY ip.valid_from DESC
```

## 附录 B 智能体任务契约示例（YAML）

```yaml
task_id: T-20261015-0001
type: shadow_asset_handling
priority: P1
created_by: orchestrator
assignee: scout
inputs:
  evidence_ids: [ev-88213]
  asset_hint: {mac: "3C:5A:B4:11:22:33", ja4: "c0d0e1f2"}
constraints:
  scan_profile: campus_safe_L1      # <=50pps, 仅安全探针; 敏感网段切纯被动
  deadline_s: 300
  pii_mask: true                    # 经 Presidio 网关
  business_window: exclude_class_hours
steps:
  - {tool: passive_features.pull, args: {modalities: [xstat, xfreq, gcorr]}}
  - {tool: active_probe.run, args: {profile: L1}}
  - {tool: fingerprint.fuse, args: {model: gated_multimodal_v2, tau: 0.85}}
  - {tool: llm.zeroshot_classify, args: {if_below_tau: true}}
  - {tool: graph.upsert_asset, args: {anchor: device_uuid, state: candidate}}
  - {tool: risk.preflight, args: {checks: [default_cred, exposure, rogue_nat]}}
review:
  critic: assessor
  on_disagree: escalate_human
outputs: {schema: asset_record_v2, include: [confidence, evidence_chain]}
sla: {success_rate: 0.98, timeout_s: 300, retry: 3, backup_worker_switch_s: 3}
checkpoint: kafka:task-checkpoints/T-20261015-0001
```

## 附录 C 处置 Playbook 示例（快路径预编译原子剧本，YAML）

```yaml
playbook: pb_fastpath_contain_compromised_host
version: 4            # V1.1: 快慢双路径
mode: fastpath_precompiled
trigger: {tscore_below: 40, confidence: ">=0.9"}
approval:
  auto_if: {asset_criticality: "<=3", window: outside_class}
  guardrail: {core_academic_research: block_attack_source_session_only}
  else: soc_leader_on_duty
parallel_actions:
  - id: nac_isolate
    tool: packetfence.coa
    params: {action: quarantine_vlan, allow: [patch_server], budget_ms: 800}
    verify: {tool: net.check_reachability, expect: denied}
    rollback: {tool: packetfence.coa_restore}
  - id: host_block
    tool: cilium.ebpf_policy      # 或 wazuh.active_response
    params: {deny: [lateral_smb, outbound_nonwhitelist]}
    verify: {tool: edr.check_policy, expect: applied}
  - id: session_revoke
    tool: openziti.revoke_token
    params: {subject: bound_sessions(asset)}
slowpath_async:
  - {tool: graphrag.investigation_card, deadline_s: 8, push: soc_dashboard}
  - {tool: immudb.append_trajectory, args: {include: [agent_trace, mcp_params]}}
on_failure: {retry: 2, then: escalate_human}
audit: always
metrics_hook: [t_detect, t_decide, t_dispatch, t_effect, t_verify]
```

## 附录 D 北向开放接口清单（节选，M15 设计 99.85%）

| 接口 | 方法 | 说明 |
|---|---|---|
| /api/v1/assets | GET/POST | 资产查询/纳管（device_uuid 锚定） |
| /api/v1/assets/{id}/profile | GET | 五维全息画像 |
| /api/v1/graph/query | POST | openCypher 只读查询（配额控制） |
| /api/v1/risks、/risks/{id}/verify | GET/POST | 风险列表/触发 PentestGPT 复核 |
| /api/v1/incidents、/incidents/{id}/chain | GET | 事件与攻击链（HSG 摘要图） |
| /api/v1/tasks | POST | 提交智能体任务（契约 schema 校验） |
| /api/v1/playbooks/{id}/run | POST | 触发 playbook（带审批令牌） |
| /api/v1/trust-score/{subject} | GET | Tscore 持续信任评分 |
| /api/v1/reports/generate | POST | 报告生成（异步+回调，双引擎） |
| /api/v1/audit/stream | GET(SSE) | 审计流订阅（immudb 证明可选） |

## 附录 E 参考文献（V1.1 扩充）

### E.1 开源项目（GitHub，访问日期 2026-10-15）

1. zmap/zmap；2. robertdavidgraham/masscan；3. RustScan/RustScan；4. Aabyss-Team/ARL；5. hanc00l/nemo_go；6. ScopeSentry；7. praetorian-inc/fingerprintx；8. praetorian-inc/nerva；9. emo-crab/observer_ward；10. 0x727/FingerprintHub；11. EdgeSecurityTeam/EHole；12. rapid7/recog；13. FoxIO-LLC/ja4；14. **cisco/mercury**；15. **ntop/nDPI**；16. netbox-community/netbox；17. **cartography-cncf/cartography**；18. osquery/osquery；19. fleetdm/fleet；20. projectdiscovery/nuclei；21. projectdiscovery/naabu；22. projectdiscovery/httpx；23. greenbone/openvas；24. aquasecurity/trivy；25. CISOfy/lynis；26. MulVAL 逻辑推理引擎（开源实现）；27. BloodHound（SpecterOps）；28. OISF/suricata；29. zeek/zeek；30. arkime/arkime；31. cisagov/Malcolm；32. wazuh/wazuh；33. SigmaHQ/sigma；34. mitre/cti；35. OpenCTI-Platform/opencti；36. MISP/MISP；37. shuffle/shuffle；38. TheHive-Project/TheHive；39. dfir-iris/iris-web；40. **PacketFence/PacketFence**；41. langchain-ai/langgraph；42. microsoft/autogen；43. crewAIInc/crewAI；44. FoundationAgents/MetaGPT；45. infiniflow/ragflow；46. microsoft/graphrag；47. langgenius/dify；48. **keycloak/keycloak**；49. **casbin/casbin**；50. openziti/ziti；51. pomerium/pomerium；52. **cilium/cilium**；53. **microsoft/presidio**；54. **codenotary/immudb**；55. apache/caldera；56. vulhub/vulhub；57. M507/AI-SOC-Agent；58. oasm-platform/open-asm；59. HexStrike AI MCP。（加粗为 V1.1 融合新增）

### E.2 论文与文献

1. Durumeric Z. et al. ZMap. USENIX Security 2013.　2. Ten Years of ZMap. IEEE S&P 2024.
3. **Sivanathan A. et al. Classifying IoT Devices in Smart Environments Using Network Traffic Characteristics. IEEE TMC, 18(8):1745–1759, 2019.**
4. **Marchal S. et al. AuDI: Toward Autonomous IoT Device-Type Identification Using Periodic Communication. IEEE JSAC, 37(6):1402–1412, 2019.**
5. **van Ede T. et al. FlowPrint: Semi-Supervised Mobile-App Fingerprinting on Encrypted Network Traffic. NDSS 2020.**
6. Miettinen M. et al. IoT Sentinel. ICDCS 2017.　7. Mir T. et al. IoT Device Fingerprinting Review. IEEE COMST 2025.　8. Liu et al. IDENTIFY. 2025.
9. Zhao et al. KG Construction in Cybersecurity Survey. Computers & Security 2024.　10. Li et al. AttacKG. ESORICS.　11. Kaloroumakis & Robertson. D3FEND KG.
12. **Wang X. et al. Heterogeneous Graph Attention Network (HAN). WWW 2019.**
13. **Ou X. et al. MulVAL: A Logic-based Network Security Analyzer. USENIX Security 2005.**
14. Hossain M. et al. SLEUTH. USENIX Security 2017.　15. Milajerdi S. et al. HOLMES. IEEE S&P 2019.
16. **Han X. et al. UNICORN: Runtime Provenance-Based Detector for Advanced Persistent Threats. NDSS 2020.**
17. **Cheng Z. et al. KAIROS: Practical Intrusion Detection and Investigation using Whole-system Provenance. IEEE S&P 2024.**
18. PIDS Survey. ACM CSUR 2022.　19. CAPTAIN. NDSS 2025.
20. Jacobs J. et al. EPSS. arXiv:1908.04856 / FIRST.
21. Xu et al. LLMs for Cyber Security SLR. arXiv:2405.04760.　22. Habibzadeh et al. LLMs for SOC Survey. arXiv:2509.10858.　23. Srinivas et al. AI-Augmented SOC Survey. 2025.　24. CORTEX. 2025.　25. AgentSOC. 2026.　26. Reliable SOC LLM Agent. ACM 2026.
27. Deng G. et al. PentestGPT. USENIX Security 2024.　28. Xu J. et al. AutoAttacker. NDSS 2024.
29. Ismail A. et al. SOAR+LLM. 2025.　30. Elastic. Agentic AI for SOC Triage.
31. Lewis P. et al. RAG. NeurIPS 2020.　32. Edge D. et al. GraphRAG. arXiv:2404.16130.
33. NIST SP 800-207. 2020.　34. Google. BeyondCorp. 2014.
35. Niara et al. UEBA. IEEE BigData 2016.　36. A-UEBA. ACM 2026.
37. Towards Secure Systems of Interacting AI Agents. arXiv:2505.02077.　38. Seven Security Challenges in Cross-Domain Multi-Agent LLM Systems. Nature 2026.
39. Wu Q. et al. AutoGen. arXiv:2308.08155.　40. Hong S. et al. MetaGPT. ICLR 2024.　41. Yao S. et al. ReAct. ICLR 2023.
42. Black Hat 2025. AI-SOC-Agent.　43. UNSW/NIDS 智慧校园与流量数据集相关文献.

### E.3 标准与规范

《网络安全法》《数据安全法》《个人信息保护法》；GB/T 22239-2019（等保 2.0）；GB/T 35273；GB/T 28181；高校数据分类分级指南；NIST SP 800-207；CIS Controls v8；FIRST EPSS/CVSS；STIX/TAXII 2.1。

## 附录 F 方案 B 融合说明（V1.1 合并日志）

| # | 方案 B 元素 | 合并去向 | 处理方式 |
|---|---|---|---|
| 1 | 四模态指纹（xstat/xfreq/xprobe/Gcorr）+ 门控多模态注意力融合 + LLM 零样本兜底 | §5.1.1/5.1.2 | **采纳并增强**：叠加 L0 规则直判层与人在环回流 |
| 2 | Sivanathan(TMC'19)、AuDI(JSAC'19)、FlowPrint(NDSS'20) | §3.1/§5.1 | **采纳**（新增论文与模态） |
| 3 | 私接 NAT 检测（IP ID/时间戳斜率/TTL 减 1）+ FlowPrint 簇过滤访客 | §5.1.3 | **采纳**：差分路数 4→5 |
| 4 | Device_UUID 复合锚定 + 时序边 ASSIGNED_IP | §5.2.2/附录 A | **采纳** |
| 5 | CNCF Cartography CDC 图同步算子、RADIUS/DHCP/SNMP Trap 秒级更新 | §5.2.3 | **采纳算子模式**（自研图写入器对齐） |
| 6 | HAN 三元路径归属/位置推理 | §5.3 | **采纳**，替代 V1.0 单一 GraphSAGE 链接预测 |
| 7 | 三阶漏洞评估 + PentestGPT 只读无害验证原语 + MulVAL Rctx 公式 + BloodHound | §5.4 | **采纳并增强**：Rctx 中图中心度并入 AssetCriticality 因子 |
| 8 | UNICORN/KAIROS(TGN+Louvain)/HOLMES(≥3 战术阶段, Θapt) + Bi-GRU/AE | §5.5 | **采纳**，与 V1.0 CAPTAIN/Sigma/UEBA 合并为三级四引擎 |
| 9 | 6 角色命名（Supervisor 等）与容错细节（Checkpointer、3s 备用 Worker、POC Docker 沙箱禁破坏性 Payload、3 跳 300ms、Citation Verification） | §6.1/6.2/6.3 | **采纳细节**；角色命名以本方案代号为主、别名映射避免双轨 |
| 10 | 双通道 Hybrid Cyber-GraphRAG + 四段式可解释预警卡片 | §5.7 | **采纳**，与 V1.0 六元组机读结构并存（人读+机读） |
| 11 | 快慢双路径 + 三 PEP（PacketFence CoA 800ms/Cilium eBPF/OpenZiti 吊销）+ Tscore 公式 + 核心资产白名单护栏 | §5.8 | **采纳**，替换 V1.0 时延预算表述（P50 1.85s/P99 3.77s） |
| 12 | Keycloak/Casbin/PacketFence/Cilium/Presidio(AES-FF1 FPE)/immudb(Merkle)/Ring-Buffer+acks=all/Jinja2+Headless Chromium 双渲染 | §2.2/§5.9/§9 | **采纳**为组件与工程实现 |
| 13 | 气隙离线一体机部署（单向光闸、INT4/FP8、离线规则包） | §4.5 D4 | **采纳**，部署模式 3→"3+1" |
| 14 | 10 类资产/12,000 台测试集、500 影子预埋、300 CVE、20 APT 剧本、1000 并发、7×24 混沌、UNSW 回放 | §7.1 | **采纳并增强**（保留人工基线对照与标注规范） |
| 15 | 设计目标值带余量体系（97.2%/1.8%/99.99% 等） | §1.3/§7.2 | **采纳为工程承诺**；验收判定仍以任务书阈值为准 |
| 16 | 五层架构划分 | §4.2 | **不采纳原样**：并入本方案 8 层+双纵贯（粒度更细、含展示层与合规纵贯），无能力丢失 |
| 17 | Neo4j 为主图库 | §5.2.3 | **调整**：NebulaGraph 为主（亿边级/国产化），Neo4j 作 D1 备选并保留 Cartography 生态兼容 |
| 18 | 方案 B 未覆盖项（人工审批矩阵细化、教学网保护时间窗、扫描分档、指标 CI 门禁、组织流程风险） | §5.8.3/§5.2.1/§7.3/§10 | **保留 V1.0 内容为主**，方案 B 无冲突内容 |

> 融合原则：能力只增不减；命名以本方案为准并给别名映射；方案 B 的量化数字一律标注为"设计目标值"，不与实测值混同。

（全文完）
