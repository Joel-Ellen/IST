# CampusAegis 校园智盾 — 代码框架（Scaffold）

面向 AI 智能体的校园资产识别与安全防护平台。**本仓库当前为代码框架阶段**：目录结构、领域模型、注册表、配置体系、接口契约与自检测试已就位，具体算法与外部引擎对接为占位实现（`NotImplementedError` / stub），并在 docstring 中标注了对应设计方案章节。

> 设计依据：`面向AI智能体的校园资产识别与安全防护平台设计方案.md`（V1.1 融合版，2026-10-15）。
> 章节引用统一写作 `§x.y`，指标编号 `M1–M19`，技术方向 `T1–T9`。

## 1. 快速开始

```powershell
# 1) 创建虚拟环境并安装依赖（Windows PowerShell）
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
pip install -e .

# 2) 框架自检（配置 / 模块导入 / 注册表 / 指标台账）
aegis doctor                 # 或 python -m campus_aegis.cli doctor

# 3) 运行框架验证测试
pytest -q

# 或一键完成：自检 + 端到端演练 + 结构检查 + 测试（Windows）
.\scripts\doctor.ps1

# 4) 启动北向 API（附录 D 接口清单）
aegis serve --host 127.0.0.1 --port 8080

# 5) 端到端演练（无需任何外部中间件）
aegis demo

# 6) 一键启动校园模拟演示环境（隔离数据 + 演示账号 + API + 工作台前端）
.\scripts\start-demo.ps1
```

演示环境用模拟数据还原真实校园结构（楼宇/分区/VLAN/影子设备/审批/审计），
启动后浏览器打开工作台即可按角色体验完整闭环；剧本与边界说明见
[docs/demo-runbook.md](docs/demo-runbook.md)。

完整技术报告（架构、子系统实现、实测证据、验收矩阵与边界）见
[docs/technical-report.md](docs/technical-report.md)。

常用 CLI：

| 命令 | 说明 | 对应设计 |
|---|---|---|
| `aegis doctor` | 框架完整性自检 | — |
| `aegis config show` | 渲染当前生效配置 | §4.5 |
| `aegis adapters list` | 列出 12 类数据源适配器 | §4.4 |
| `aegis graph schema` | 输出 18 实体 / 26 关系 Schema | 附录 A |
| `aegis agents list` | 列出 6 类智能体角色 | §6.1 |
| `aegis tools list` | 列出 MCP 工具注册表 | §6.3 |
| `aegis task validate <yaml>` | 校验智能体任务契约 | 附录 B |
| `aegis playbook validate <yaml>` | 校验处置剧本 | 附录 C |
| `aegis metrics list` | 输出 19 项指标台账与打点状态 | §1.3 / §7.3 |
| `aegis eval synth` | 生成合成评测数据集（10 类资产 + 预埋影子；`--endtoend` 附 M4/M6/M8 夹具） | §7.1 |
| `aegis eval run --gate` | 离线评测 M1/M2/M3/M4/M6/M8 并执行 CI 门禁（`--acceptance` 拒绝合成数据） | §7.2 / §7.3 |
| `aegis eval gate <report>` | 对已有报告判定门禁（`--strict` 设计目标；`--acceptance` 验收守护） | §7.3 |
| `aegis ledger export` / `verify` | 脱敏资产台账（HMAC 假名化/逐行哈希链/清单对账/attestation） | §5.9 |
| `aegis receipts list` / `verify` / `export` | 设备侧处置回执（幂等/重试/执行模式/审计锚定） | §5.8.2 / M11 |
| `aegis approvals latency` | 人工/自动/超时审批响应耗时分组统计 | §5.8.3 / M12–M13 |
| `aegis ops reconcile` | 接口/巡检/报告/审计/回执 N 周期连续运行对账 | §7.3 / M19 |
| `aegis ops scale` | 万台巡检 / 十万事件 / 五秒响应的本机规模实验（synthetic） | M12/M16/M17 |
| `aegis serve` | 启动 FastAPI 北向接口 | 附录 D |

## 2. 分层架构与代码映射

设计方案 §4.2 的 L1–L8 分层与本仓库模块的对应关系：

| 设计层 | 职责 | 代码位置 |
|---|---|---|
| L1 感知采集层 | 主动探测、被动流量、终端 Agent、IoT/物理、身份网管、日志情报 | `src/campus_aegis/ingestion/adapters/` |
| L2 数据与治理层 | 事件总线、流计算、脱敏、ECS 标准化、质量稽核 | `src/campus_aegis/platform/bus.py`、`ingestion/pipeline.py`、`ingestion/governance/` |
| L3 资产识别与建模层（T1） | 四模态指纹、分层融合、影子资产差分、指纹库治理 | `src/campus_aegis/fingerprint/` |
| L4 知识图谱层（T2/T3） | 测绘调度、Device_UUID 锚定、时序图谱、CDC、画像与 HAN 推理 | `src/campus_aegis/mapping/`、`graph/`、`profiling/` |
| L5 风险与检测层（T4/T5） | 三阶漏洞评估、MulVAL 定级、三级检测、溯源四引擎、攻击链 | `src/campus_aegis/risk/`、`detection/` |
| L6 智能体协同层（T6/T7） | 6 角色、编排内核、任务契约、MCP 工具、记忆、GraphRAG、可解释预警 | `src/campus_aegis/agents/`、`llm/` |
| L7 处置与控制层（T8） | 快慢双路径 SOAR、零信任 PDP/PEP、信任评分、审批与验证回滚 | `src/campus_aegis/zerotrust/` |
| L8 展示与服务层（T9） | 态势大屏、工作台、报告中心、开放 API 网关 | `src/campus_aegis/api/`、`compliance/reports/`、`frontend/` |
| 纵贯：安全合规 | Presidio 脱敏、immudb 审计链、智能体护栏 | `compliance/`、`agents/guardrails.py` |
| 纵贯：运营评估 | 19 项指标打点、看板、对账 | `observability/` |

## 3. 目录结构

```text
IST/
├── config/                  # 运行期配置（settings / 4 种部署模式 / 任务契约 / 剧本 / 策略 / 指纹库 / 报告模板）
├── datasets/                # 评测数据集（manifest + samples.jsonl + ground_truth + 台账/扫描/工单）
├── deploy/                  # 容器与编排（Dockerfile、docker-compose、K8s base + 4 个 overlay）
├── docs/                    # 架构说明、模块地图、实施路线、验证记录
├── var/                     # 运行期产物（报告输出、Ring-Buffer；已 gitignore）
├── frontend/                # React + AntD + three.js 安全监测控制台
├── scripts/                 # bootstrap / doctor / scaffold_check
├── src/campus_aegis/        # 平台后端（Python 3.10+）
│   ├── core/                # 配置、常量、错误、事件、ID、日志、指标、插件注册
│   ├── models/              # Pydantic 领域模型（资产/图谱/风险/检测/任务/处置/审计/报告）
│   ├── ingestion/           # 12 类数据源适配器 + 采集管道 + 数据治理
│   ├── fingerprint/         # T1 四模态指纹与影子资产发现
│   ├── mapping/             # T2 测绘调度与探测引擎封装
│   ├── graph/               # T2 知识图谱 Schema / 存储后端 / CDC
│   ├── profiling/           # T3 五维画像与 HAN 元路径推理
│   ├── risk/                # T4 三阶漏洞评估与上下文风险定级
│   ├── detection/           # T5 三级检测、溯源四引擎、攻击链、APT 狩猎
│   ├── agents/              # T6 6 角色智能体、编排内核、MCP 工具、记忆、护栏
│   ├── llm/                 # T7 模型网关、Hybrid Cyber-GraphRAG、可解释卡片
│   ├── zerotrust/           # T8 PDP/PEP、信任评分、快慢双路径 SOAR、审批
│   ├── compliance/          # T9 PII 脱敏、审计链、平台集成、报告引擎
│   ├── api/                 # 北向 REST 接口（附录 D）
│   ├── eval/                # 离线评测：数据集契约/加载器/指标/预测器/门禁/报告（§7.1–§7.3）
│   ├── observability/       # 指标台账、链路追踪、看板数据服务
│   ├── platform/            # 运行时装配（容器、事件总线、应用引导）
│   └── cli.py               # 命令行入口
└── tests/                   # 框架验证测试（结构、契约、注册表、接口冒烟）
```

## 4. 框架阶段边界（Scope）

**已完成**：分层与模块划分、领域模型与枚举、配置与部署模式加载、注册表机制（适配器/智能体/MCP 工具/剧本/引擎）、事件总线抽象（内存实现 + Kafka 生产事件通道 + Core NATS 低延迟指令通道；真实集群验收待完成）、任务契约与剧本的 YAML 加载校验、19 项指标台账、北向 API 路由骨架、CLI、自检与单元测试。

**未实现（占位）**：真实引擎对接（ZMap/Naabu/Nuclei/Zeek/Suricata/Wazuh/PacketFence/Cilium/OpenZiti/Shuffle/immudb/NebulaGraph/Milvus/vLLM 等）、模型训练与推理（门控多模态注意力、Bi-GRU/AE、HAN、UNICORN/KAIROS/HOLMES/CAPTAIN、TGN）、LLM 与 RAG 实调用、前端页面实现、K8s 实际部署。

所有占位处均标注 `TODO(§x.y)`，便于按里程碑（§8：P1 资产可见 → P2 风险与检测闭环 → P3 智能体与零信任）逐步填充。

## 5. 框架验证结果（实测，2026-10-16）

| 验证项 | 命令 | 结果 |
|---|---|---|
| 框架自检 | `aegis doctor` | 58 项检查全部 OK（4 种部署模式配置 / 42 个模块导入 / 42 个服务装配 / 注册表数量 / Schema / 指标 / 契约一致性 / API 可构造） |
| 结构一致性 | `python scripts/scaffold_check.py` | 通过：193 个模块、60 个 MCP 工具、42 个容器服务 |
| 单元测试 | `pytest -q` | **177 passed** |
| 静态检查 | `ruff check src tests scripts` | All checks passed |
| 端到端演练 | `aegis demo` | 8 环节全部通过：采集治理 → 图谱 CDC → 四模态识别（L0 命中 0.97）→ 影子五路差分 → 溯源四引擎与攻击链（≥3 战术阶段判定成立）→ Rctx 定级 → Tscore 29.2 触发快路径（三 PEP 并行 + t0–t4 打点）→ 审计链 Merkle 证明 verified + 报告渲染 |
| 北向 API | `aegis serve` | `/health`、`/api/v1/meta/metrics`(19 项)、`/api/v1/trust-score/{subject}`、`/api/v1/playbooks`、`/api/v1/playbooks/{id}/run` 实测可用；L2 剧本无审批令牌返回 **403**，带令牌执行成功并输出 t_detect→t_verify 全链路时延 |

离线评测（`aegis eval`，详见 [docs/evaluation.md](docs/evaluation.md)）在 400 台合成数据集上的基线：

| 指标 | 预测器 | 实测 | 阈值 | 判定 |
|---|---|---|---|---|
| M1 识别准确率 | oracle / majority / **fusion** | 100% / 8.93% / **9.82%** | ≥95% | oracle 校验通过；fusion 待 L1 训练 |
| M2 归属与位置 | han_metapath | **88.39%**（位置 100% / 归属 Top-1 88.4%，v2 评分） | ≥90% | 待 HAN 模型化 |
| M3 影子发现 | five_way_diff | **召回 100% / 误报 1.32%** | ≥90% / ≤5% | ✅ 通过 |

详细记录与"设计红线"验证清单见 [docs/verification.md](docs/verification.md)。

脚手架阶段同时发现 4 处设计文档待确认项（附录 A 实体计数 18 vs 19、关系为节选、Tscore 阈值可达性、时延预算合计），已记录在 [docs/verification.md](docs/verification.md) 第 4 节，并以回归测试固化。

## 6. 约定

- 所有图谱边带 `valid_from / valid_to / confidence / evidence_ids`（附录 A）。
- 所有链路带 `trace_id`，处置打点 `t0 检测 → t1 决策 → t2 下发 → t3 生效 → t4 验证`（§7.3）。
- LLM 仅产出"带证据链与置信度的建议"，不直接触发高危处置（§5.7.3、§6.4）。
- 外部内容一律标记 `untrusted` 并加隔离围栏（§6.3）。
- 高危动作（L2/L3）需机器双签，L3 追加人工双签（§6.4）。