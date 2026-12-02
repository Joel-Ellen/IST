# 框架验证记录（Scaffold Verification）

验证环境：Windows / Python 3.11 / 项目内 `.venv`（fastapi 0.143、pydantic 2.14、typer 0.27、pytest 9.1、networkx 3.6、Jinja2 3.1）。
验证时间：2026-10-16。

一键复现（Windows）：`.\scripts\doctor.ps1`（等价于依次执行 doctor → demo → scaffold_check → pytest）。

> 注：`scripts/*.ps1` 必须以 **UTF-8 BOM** 保存，否则 Windows PowerShell 5.1 按 ANSI 读取会导致中文乱码与解析失败。

## 1. 验证命令与结果

| # | 命令 | 结果 |
|---|---|---|
| 1 | `python -m campus_aegis.cli doctor` | 58 项检查全部 OK（配置 4 模式 / 42 模块导入 / 42 服务装配 / 注册表数量 / Schema / 指标 / 契约一致性 / API 可构造） |
| 2 | `python scripts/scaffold_check.py` | 结构检查通过：193 个模块、60 个 MCP 工具、42 个容器服务 |
| 3 | `python -m pytest -q` | **177 passed**（1 个来自 starlette testclient 的弃用告警，与本框架无关） |
| 4 | `python -m ruff check src tests scripts` | All checks passed（line-length 110，规则 E/F/I/UP/B/SIM） |
| 5 | `python -m campus_aegis.cli demo` | 8 环节端到端演练通过（见下） |
| 6 | `python -m campus_aegis.cli serve` | uvicorn 启动成功，`/health`、`/api/v1/meta/*`、`/api/v1/assets`、`/api/v1/playbooks/{id}/run`、`/api/v1/audit/verify` 均按附录 D 返回 |

## 2. 端到端演练（`aegis demo`）实测结论

| 环节 | 设计依据 | 实测输出 |
|---|---|---|
| ① 采集与治理 | §4.4 / §4.2 L2 / §5.9 | 3 类适配器（镜像流量/IDS 告警/RADIUS）→ 脱敏 → ECS 标准化 → 质量稽核 → 事件总线，3 条事件全部发布 |
| ② 图谱 CDC | §5.2.2 / §5.2.3 | Device_UUID 锚定成功；BOUND_TO / ASSIGNED_IP / CONNECTS_VIA 时序边秒级写入 |
| ③ 四模态识别 | §5.1.1 / §5.1.2 | L0 规则直判命中 → `security_camera`，置信度 0.97；门控权重 xstat 0.32 / xfreq 0.26 / xprobe 0.42 / gcorr 0.00（模态缺失自适应） |
| ④ 影子资产 | §5.1.3 | 五路差分输出 3 个候选；私接 NAT 候选（3 信号命中 2）置信度 0.95，变更工单实体被正确排除，全部进入 7 天观察窗 |
| ⑤ 检测与攻击链 | §5.5.1 / §5.5.2 | 溯源图 3 事件（物理/主机/网络三域）；KAIROS 未见边 3 条；UNICORN 新颖子图 1.0；HSG 跨 3 战术阶段 → 判定为 APT 链，输出 4 条缺失环节假设 |
| ⑥ 风险评估 | §5.4.1 / §5.4.3 | 被动 CPE 匹配 1 条 CVE（零扰动）→ Rctx 五级定级 + 因子贡献；高危项自动进入无害验证状态机 |
| ⑦ 零信任处置 | §5.8.1 / §5.8.2 | Tscore = 29.2 < 40 → `fastpath_contain`；三 PEP 并行下发（L2 机器双签）→ 处置验证 → t0–t4 打点齐全，端到端 30ms（框架模拟）；慢路径异步生成四段式卡片 + immudb 轨迹归档 |
| ⑧ 审计与报告 | §5.9 / M18 / M19 | 审计链哈希链 + Merkle 包含证明 verified=true，一致性校验 consistent=true；报告引擎 Markdown 渲染成功（298ms） |

## 3. 已验证的关键约束（设计红线）

- `llm.may_trigger_high_risk_action` 为 `Literal[False]`，配置层无法开启（§5.7.3）；网关对 L2/L3 直接抛错。
- 高危 MCP 工具（隔离/冻结/吊销/取证）`allowed_roles` 仅含 responder（±auditor），其他角色调用抛 `PermissionDeniedError`（§6.4）。
- PDP 默认拒绝：未授权角色读取资产、任何角色执行 playbook（除 responder）均被拒绝；PII 资源仅 auditor 可读（§5.9 / §6.4）。
- 破坏性 Payload 在工具调用前被拦截（§6.3）；提示注入模式命中即拒绝并留审计（§6.4）。
- L2 处置需 orchestrator+auditor 机器双签，L3 追加 2 名人工签核；核心教务/科研资产触发"仅阻断攻击源会话"护栏（§5.8.3）。
- 审计链篡改检测：修改历史记录的任意字段后 `verify_integrity()` 立即返回 `consistent=false` 并定位被篡改记录（M19）。
- 本地档位（`app.runtime_profile: local`）下全部外部中间件均替换为内存/桩实现，**零外部依赖即可运行与测试**。

## 4. 离线评测体系验证（`aegis eval`，2026-10-16 补充）

| 验证项 | 结果 |
|---|---|
| harness 自身正确性 | `oracle` 预测器 M1 = **100.0%**（上界校验），`majority` = 8.93%（10 类均衡下界） |
| 合成数据集可复现 | 同 seed 生成完全一致（`test_synthetic_dataset_is_deterministic`） |
| 数据集读写往返 | `save_dataset` → `load_dataset` 后样本/影子集/台账/划分统计一致 |
| M1 评测 | fusion = 9.82%，unresolved_rate = 0.902，层级分布 L0:11 / L3:101（诚实反映指纹库仅 5 条规则） |
| M2 评测 | 主值 88.39%（v2；位置 Top-1 = 100%，归属 Top-1 = 88.39%，Top-3 = 90.18%）；`seed_graph` 不写入待预测结论边；合成路径标注 `evaluation_basis=truth_derived_synthetic_graph` |
| M3 评测 | 召回 100%（TP=20, FN=0），FPR = 1.32%（FP=5，全部为"台账缺失的已备案设备"）→ **门禁 PASS** |
| 门禁 | 默认按任务书阈值判定，`--strict` 按设计目标；双阈值指标（M3）须同时满足；不达标退出码 1 |
| 报告 | JSON + Markdown 双份落盘，含混淆矩阵、分类别 P/R/F1、漏报/误报清单，可直接用于月度验收报告（M18） |
| 测试 | `tests/test_eval.py` 24 个用例全部通过（指标手算校验、预测器、runner、门禁、真实数据加载、CLI） |

详见 [docs/evaluation.md](evaluation.md)。

## 5. 脚手架阶段发现的设计文档待确认项

| # | 事项 | 说明 | 当前处理 |
|---|---|---|---|
| 1 | 附录 A 实体计数 | 标题写"18 实体"，正文表格实际枚举 **19 类**（含 `AgentTask`） | 代码以 19 落地，`GRAPH_ENTITY_COUNT = 19` 并注明待勘误 |
| 2 | 附录 A 关系为"节选" | 正文明确列出 19 类，标题要求 26 类 | 按 §5/§6 语义补齐 7 类（MEMBER_OF / PART_OF / AUTHENTICATED_BY / ESCALATED_TO / TARGETS / REMEDIATED_BY / NEXT_STEP），并在枚举中标注区分 |
| 3 | Tscore 阈值可达性 | 若 γ2 取小值（如 0.35，R_ctx 为 0–10 分制），Tscore 下界为 41.5 > 40，**快路径永不触发** | 默认 γ2=3.5（风险因子最高贡献 35 分），并在 `tests/test_zerotrust.py::test_fastpath_threshold_reachable` 中固化为回归断言 |
| 4 | 时延预算合计 | §5.8.2 预算 1.5+0.3+1.0+1.0 = 3.8s ≤ 5s（M12），与 P99 3.77s 一致 | 已在 `tests/test_core_config.py::test_latency_budget_matches_design` 固化 |