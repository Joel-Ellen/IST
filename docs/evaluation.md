# 离线评测体系（设计方案 §7.1 测试集 / §7.2 阈值与设计目标 / §7.3 打点与 CI 门禁）

代码位置：`src/campus_aegis/eval/`；CLI：`aegis eval synth|datasets|run|gate`；数据目录：`datasets/`。

任务书要求测试集不少于 10,000 台时，使用 `python scripts/eval_large_asset_suite.py`
生成 20,000 台合成数据，其中约 55% 为隔离 test 划分，并对 M1–M3 运行完整门禁。
该结果只证明规模与算法回归，仍保持 `acceptance_eligible=false`。

## 1. 为什么先做评测

19 项指标全部需要 ground truth 才能证明达标。评测体系是"证据生产线"：
先有可复现的评测，再逐个替换子系统实现（规则库 → 传统 ML → 深度模型 → 顶会方法复现），
每次替换都能立刻知道指标是涨是跌，并按 §7.3 入 CI 门禁（回归不达标禁止上线）。

## 2. 指标口径（避免歧义，门禁按此判定）

| 指标 | 口径定义 | 主值 | 副值 | 说明 |
|---|---|---|---|---|
| **M1** 资产类型识别准确率 | 多分类**严格 Top-1** 准确率；未识别（`None` / 转人工）计为错误 | `accuracy × 100` | — | 同时报告 macro-F1、weighted-F1、`unresolved_rate`、混淆矩阵、决策层级分布（L0/L1/L2/L3 占比） |
| **M2** 归属与位置识别准确率 | `min(owner_top1_accuracy, location_top1_accuracy) × 100`（严格口径） | 主值 | `owner_top3_accuracy × 100` | 归属走身份共现 + 业务访问元路径，位置走物理拓扑元路径；§5.3 输出 TOP-3 候选故同时报告 Top-3 |
| **M3** 影子发现召回率 / 误报率 | 召回 = TP/(TP+FN)；**误报率 = FP/(FP+TN)（FPR，主口径）** | `recall × 100` | `FPR × 100` | 同时报告 FDR = FP/(FP+TP) 与漏报/误报清单；默认在**全量数据集**上评测（§7.1 影子预埋域盲测口径，台账/扫描/工单均为全网口径） |
| M7 / M9 | 二分类 accuracy / F1 / FPR（`binary_report`） | 待接入 | — | 需带标签告警数据（CICIDS/UNSW/剧本回放） |
| **M4** 已知漏洞检出率 | 资产-漏洞对集合：召回 = TP/(TP+FN)，精确率参考 | 召回 ×100 | 精确率 ×100 | 端到端经 `RiskAssessmentPipeline.stage1_detect`；需 `assets.jsonl + vulnerabilities.jsonl + vuln_truth.csv` |
| **M6** 风险等级评估准确率 | 与专家等级逐对比较：精确 = 完全一致；同时报告差一级、混淆矩阵 | 精确准确率 ×100 | 差一级准确率 ×100 | 端到端经 `RiskAssessmentPipeline.stage3_grade`；需 `assets.jsonl + vulnerabilities.jsonl + risk_truth.csv` |
| **M8** 攻击链关联召回率 | 每剧本取最佳告警集合 Jaccard ≥0.5 为命中；精确率 = 命中/预测链数 | 召回 ×100 | 精确率 ×100 | 端到端经 `AttackChainCorrelator`；需 `attack_scenarios.jsonl` |
| M5 | 待接入 | — | — | 需人工复判高危告警（M5 误报 ≤3%） |

阈值判定：`gate.parse_thresholds()` 解析 `≥95%`、`≥90% / ≤5%`（双阈值须同时满足）、`≤5s` 等形式；
默认按**任务书阈值**判定（§7.2 明确验收以任务书为准），`--strict` 时按**设计目标值**判定。

## 3. 数据集契约

见 `datasets/README.md`。要点：

- `samples.jsonl` 每行 = 一个设备的**四模态观测**（`Observation`：sessions / packets / probe_results / peer_stats / dns_queries）+ ground truth + split；
- `ground_truth.csv` 为标注台账（双人标注 + 仲裁，§7.1），**加载时优先于 samples 内嵌标签**；
- `ledger.csv` / `scan_current.csv` / `scan_previous.csv` / `change_tickets.csv` / `nat_signals.csv` 供 M3 五路差分使用；
- `split ∈ {train, dev, test, blind}`：train 训练 L1 模型、dev 调 τ 阈值、test 入 CI 回归、blind 月度盲测。

真实数据接入两条路（`eval/loaders.py`）：

1. **通用流记录**：Zeek `conn.log`、Suricata EVE flow、NetFlow/IPFIX、nDPI 的 CSV/JSONL —— 列名走 `FLOW_COLUMN_ALIASES` 自动归一化；
2. **UNSW IoT 数据集**（Sivanathan et al., IEEE TMC 2019，即模态一 xstat 38 维特征的原始出处）：`UnswIotAdapter` 按 `<root>/<device>/<capture>.CSV` 遍历。

两者都只需额外提供一份 `labels.csv`（最少 `device_uuid` + `true_type` 两列），即可 `build_dataset_from_flows()` → `save_dataset()` 生成标准数据集。

## 4. 预测器阶梯（阶梯式基线，避免过早深度模型）

| 预测器 | 作用 | 状态 |
|---|---|---|
| `oracle` | 直接返回 ground truth —— **验证 harness 自身无 bug 的上界，必须 100%** | ✅ |
| `majority` | 多数类 —— 朴素下界（10 类均衡数据约 10%） | ✅ |
| `rule` | L0 规则库直判（§5.1.2）—— 反映当前指纹库覆盖度 | ✅ |
| `fusion` | L0→L1 门控→L2 零样本→L3 人在环 完整链路 —— **平台真实口径，门禁默认以它为准** | ✅ |
| `trained` | L1 门控多模态注意力融合（1D-CNN/Transformer + GCN + Wcls） | ⛔ 占位（roadmap 1c） |

M2 的"预测器"为 `han_metapath`（§5.3 HAN 三元路径，当前为启发式打分，模型化后同名替换即可对比）。
M3 的"预测器"为 `five_way_diff`（可加 `+confirm7d` 表示启用观察窗二次确认）。

## 5. M2 评测的诚实性设计

为避免"把答案喂给推理器"，`EvaluationRunner.seed_graph()` 只播种**可观测事实**：

- 接入端口与配线架房间映射（`CONNECTS_VIA`、`SwitchPort -LOCATED_AT-> Space`、`Space -PART_OF-> Building`）；
- 802.1X 实名账号（`BOUND_TO` → `AUTHENTICATED_BY` → `MEMBER_OF`）；
- 同房间**已备案且非评测目标**的对端资产（`COMMUNICATES_WITH`）及其台账归属（`OWNED_BY`）。

**待评测设备自身的 `OWNED_BY` / `LOCATED_AT` 结论边一律不写入**，必须由 HAN 三元路径推理得出。

## 5.1 M4/M6/M8 端到端评测（2026-11-24）

新增可选数据集文件（缺失时对应指标 `not_evaluated`，不伪造 0 分）：

| 文件 | 作用 |
|---|---|
| `assets.jsonl` | `EvalAsset`：设备、类型、重要度、zone、软件清单（name/version/cpe）、服务 |
| `vulnerabilities.jsonl` | 漏洞目录（`Vulnerability`：CVE/CVSS/EPSS/KEV/受影响产品与版本区间） |
| `vuln_truth.csv` | `device_uuid,vuln_id`：资产-漏洞金标准对（M4） |
| `risk_truth.csv` | `device_uuid,vuln_id,expected_level[,expert,notes]`：专家定级（M6） |
| `attack_scenarios.jsonl` | 每行一个剧本：带战术标签的告警序列 + 金标准链（M8） |

M4 通过 `PassiveCveMatcher` 的 CPE/产品 + **版本区间**匹配（`<1.25.0`、`>=1.0,<1.25.0` 等），
已修补版本不会命中。M6 逐对调用 `stage3_grade`（MulVAL PathReachability × CVSS × EPSS × 重要度）；
`path_reachability` 现支持 `inZone` 事实（分区可达 ⇒ 主机可达）。M8 直接消费剧本标签
（`label_source=scenario`）并调用 `AttackChainCorrelator`。

**合成夹具基线（`--endtoend`，24 资产 / 4 漏洞 / 4 剧本；synthetic，不构成验收）**：

| 指标 | 实测 | 任务书阈值 | 说明 |
|---|---|---|---|
| M4 | 召回 **100%** / 精确 **100%**（24 对） | ≥95% | 夹具覆盖可检出与已修补两类，避免全正样本 |
| M6 | 精确 **25%** / 差一级 **100%**（24 对） | ≥90% | 专家表独立于 Rctx 公式，暴露“默认权重未校准”的真实差距 |
| M8 | 召回 **75%** / 精确 **50%**（4 剧本） | ≥85% | “碎片化链”剧本被如实漏关联（拆成 3 个连通分量） |

复现：

```powershell
aegis eval synth --devices 12 --out datasets/synthetic-e2e --endtoend --seed 5
aegis eval run --dataset datasets/synthetic-e2e --predictors oracle --metrics M4,M6,M8
```

**验收守护**：`aegis eval run --gate --acceptance` 或 `aegis eval gate <report> --acceptance`
会在数据集 `manifest.acceptance_eligible=false` 时拒绝通过，即使数值达标。真实校园数据
必须完成双人标注/仲裁后才可将该字段置为 true。

## 6. 当前基线（合成数据集 400 台 / 10 类 / 20 台预埋影子 / 台账 375 / 工单 16，seed=42）

数据划分：train 227 / dev 45 / test 112 / blind 16。复现：`python scripts/eval_baseline.py --regen`。

| 指标 | 预测器 | 实测 | 阈值 | 设计目标 | 判定 |
|---|---|---|---|---|---|
| M1 | oracle | **100.0%** | ≥95% | 97.2% | ✅ harness 上界校验（必须 100%） |
| M1 | majority | 8.93% | ≥95% | 97.2% | ❌ 朴素下界（10 类均衡） |
| M1 | rule | 9.82% | ≥95% | 97.2% | ❌ L0 命中仅 11/112 |
| M1 | **fusion** | **9.82%**（unresolved 90.2%，macro-F1 0.10，层级分布 L0:11 / L3:101） | ≥95% | 97.2% | ❌ 待 L1 训练 |
| M2 | han_metapath | **88.39%**（owner Top-1 88.39% / Top-3 90.18% / 位置 **100%**；身份覆盖 16.07%，身份层 100% / 仅业务层 86.17%） | ≥90% | 93.5% | ❌ 待 HAN 模型化与真实身份数据 |
| M3 | five_way_diff | **召回 100%（TP=20, FN=0）/ 误报 1.32%（FP=5, FPR=FP/(FP+TN)）** | ≥90% / ≤5% | 93.8% / 2.8% | ✅ |

M3 命中来源分布：`ledger_diff` 25、`scan_diff` 20、`rogue_nat` 7（含 5 个误报，全部来自"台账缺失的已备案设备"）。

结论与下一步（详见 `docs/roadmap.md`）：

1. **M1 是唯一的大缺口**，且缺口原因明确：指纹库仅 5 条规则 → 90.2% 样本落到 L3 人在环（`unresolved_rate=0.902`）。
   下一步做 roadmap **1c**：用 `train` split（227 台）训练 L1 分类器 —— 先 LightGBM/RF 跑 38 维 xstat + xfreq 特征基线，再考虑门控注意力；
   阶段目标：`unresolved_rate ≤ 0.2` 且 M1 ≥ 60%（合成集），随后换真实数据继续爬坡；
2. **M2 位置维度已 100%**（物理元路径可用），归属维度 88.39%（v2 评分：元路径可靠性 × 跳数 × 边置信度 + noisy-OR + margin/ambiguous；合成身份模型改为一设备一责任人后身份层 100%）。错误集中在无 802.1X 账号、仅靠同房间业务对端的设备（仅业务层 86.17%），且合成数据含 15% 跨部门归属噪声 → 真实提升需补 802.1X 覆盖与 HAN 注意力聚合；
3. **M3 已通过**，但注意误报来源全部是"台账缺失的已备案设备"（`ledger_diff`）→ 生产环境必须先解决 NetBox 台账完整性，否则误报率会被台账质量主导；
4. 合成数据仅验证链路，**不可作为验收依据**（§7.1 要求真实校园域 + 数字孪生 + 预埋盲测）。

## 7. 使用方式

```powershell
# 生成/更新合成数据集（可复现：同 seed 同结果）
aegis eval synth --devices 400 --out datasets/synthetic --seed 42

# 评测（默认 test split；--split all 为全量盲测口径）
aegis eval run --dataset datasets/synthetic --split test --predictors oracle,majority,rule,fusion --metrics M1,M2,M3

# 评测 + 门禁（CI：不达标退出码 1）
aegis eval run --dataset datasets/synthetic --gate
aegis eval gate var/eval/latest.json --predictor fusion --metrics M1,M2,M3 [--strict]

# M3 加"7 天观察窗二次确认"（§5.1.3 误报控制）
aegis eval run --dataset datasets/synthetic --metrics M3 --confirm-days 7
```

报告输出：`var/eval/<dataset>-<split>-<时间戳>-<id>.{json,md}` + `latest.{json,md}`；
Markdown 报告含指标结论表、决策层级分布、分类别 P/R/F1、漏报与误报清单，可直接贴入月度验收报告（M18）。

## M2 观测证据接入（2026-11-06）

已支持独立 attribution_evidence.json 输入、三类 CSV 导入、真值隔离和错误设备清单。参见 [M2 接入与修复记录](m2-evidence.md)。当前 600 台合成集 test M2=85.21%，整体门禁仍失败；完整最新结果以 var/eval/latest.json 为准。
