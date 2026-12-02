# L1 基线训练报告（UNSW 真实数据）

对应设计 §5.1.2（L1 门控多模态融合）与 M1（资产类型识别准确率 ≥95%）。这是首批**真实 UNSW 数据上的完整训练与正式准确率结论**——此前只有数据准备与训练入口，无准确率数字。

## 数据

`datasets/prepared/unsw2016-full-device-heldout-v1`：

- 3 类（函数映射类）：`security_camera`、`office_mobile_terminal`、`generic_iot_sensor`
- **17 个物理设备**，设备级隔离划分：train 9 / dev 3 / test 5（`physical_groups.json`，物理设备不跨 split，无泄漏）
- 14,869 个观测窗口：train 8311 / dev 3288 / test 3270
- 54 维特征（四模态 xstat/xfreq/xprobe/gcorr，全部有限值）
- **类分布极度不均衡**（test）：security_camera 3088（94.4%）、office_mobile_terminal 160（4.9%）、generic_iot_sensor 22（0.7%）

## 训练与评测命令（可复现）

```bash
# 未加权
python -m campus_aegis.cli model train \
  --dataset datasets/prepared/unsw2016-full-device-heldout-v1 \
  --out var/models/l1-baseline-unsw-20261118
# 类加权（class_weight=balanced）
python -m campus_aegis.cli model train --balanced \
  --dataset datasets/prepared/unsw2016-full-device-heldout-v1 \
  --out var/models/l1-baseline-unsw-balanced-20261118

python -m campus_aegis.cli eval run \
  --dataset datasets/prepared/unsw2016-full-device-heldout-v1 \
  --model-path var/models/l1-baseline-unsw-20261118 \
  --predictors rule,fusion,majority --metrics M1 --split test \
  --report-dir var/eval/l1-baseline --no-record
```

模型：LightGBM（n_estimators=300，lr=0.05，num_leaves=31，random_state=42），训练仅用 train split（§7.1 防泄漏）。

## 结果（M1，test split）

| 预测器 | 准确率 | macro-F1 | weighted-F1 | unresolved |
|---|---|---|---|---|
| L0 规则 | 0.0% | 0.0 | 0.0 | 100%（无可匹配指纹规则） |
| **L1 LightGBM（未加权）** | **38.5%** | **0.5267** | 0.5033 | 6.76% |
| **L1 LightGBM（balanced）** | **40.03%** | **0.526** | 0.5201 | 5.26% |
| 多数类基线 | 94.43% | 0.3238 | 0.9173 | 0%（仅预测 security_camera） |

L1 逐类（未加权）：

| 类 | precision | recall | F1 | 支持 |
|---|---|---|---|---|
| generic_iot_sensor | 0.875 | 0.955 | 0.913 | 22 |
| office_mobile_terminal | 0.080 | 0.975 | 0.148 | 160 |
| security_camera | 0.999 | 0.350 | 0.519 | 3088 |

## 结论与根因

**L1 基线 38.5%~40.03% 准确率、macro-F1 ≈0.53，远低于 M1 ≥95% 目标，正式判定不达标。** 关键观察：

1. **类混淆集中**：混淆矩阵显示 3088 个 security_camera 中 1786 个被误判为 office_mobile_terminal；同时 office_mobile_terminal 的 precision 仅 8%（模型把大量 camera 判成 mobile）。这两类在当前 54 维特征空间中重叠严重，LightGBM 无法有效区分。
2. **多数类基线的 94.4% 是假象**：test 里 security_camera 占 94.4%，只预测多数类即可拿 94.4% 原始准确率，但其 macro-F1 仅 0.32——原始准确率在此不均衡数据上是误导性指标。
3. **类加权重训效果甚微**（40.03% vs 38.5%），说明瓶颈不在类别先验，而在**特征区分度**：需要特征工程或更强模型，而非调权重。
4. **标签口径需复核**：manifest 注明「function-mapped classes」——当前标签是「功能映射类」（安全摄像头/办公移动终端/通用物联传感器），不是设备物理身份。54 维网络行为特征可能天然难以把「安全摄像头」与「办公移动终端」分开（二者流量模式可高度相似）；也可能是数据/标注口径问题。这需要与用户确认真实标注真值（校园台账及标注真值）。

## 下一步（按优先级）

1. 复核标注口径：这 3 类是否真值，还是函数代理；是否需要真实校园设备类型与物理身份。
2. 特征工程：分析 camera vs mobile-terminal 的判别特征（特征重要性/类间距离），补时序/行为特征。
3. 尝试更强的 L1 编码器（门控多模态注意力，而非 LightGBM 基线）——但先解决特征区分度，否则换模型也难达 95%。
4. 评测口径：在极度不均衡下以 macro-F1 与逐类混淆矩阵为主指标，原始准确率仅作参考。

**不伪造结论**：当前 40% 准确率就是事实，不能因多数类基线 94% 而宣称达标；M1 整体验收保持未完成。

## 判别特征分析（2026-11-18 补充）

针对 camera↔mobile 混淆做了逐特征可分性与天花板实验（脚本 `var/tmp/analysis/l1_discriminative.py`）：

| 发现 | 数值 | 含义 |
|---|---|---|
| 特征可分性 | `xstat.flow_duration_max` AUC 0.971、`up_down_byte_ratio` 0.916、15/35 特征 AUC≥0.7 | **特征有强信号，不是纯噪声** |
| 2 类天花板 | test AUC **0.959**，但默认阈值 0.5 准确率仅 0.410 | 排序极好，但**决策阈值/概率校准失配** |
| 阈值调优 | dev 最优阈值（宏F1）0.01 → test 准确率 0.616、宏F1 0.473 | 阈值能部分补救，仍远达不到 95% |
| 模态可用率 | xstat 100%、xfreq 100%、**xprobe 0%、gcorr 0%** | 所谓「54 维四模态」实际只有 xstat+xfreq 两模态 ~35 个有效特征 |
| 关键特征逐类均值 | up_down_byte_ratio camera 1.82 vs mobile 0.58；flow_duration_max 881 vs 485 | 两类在关键特征上均值差异明显 |

### 结论修正

原报告「特征区分度不足」需修正为更精确的判断：

1. **信号存在**（AUC 0.96，关键特征逐类均值显著差异），不是纯特征不可分；
2. **短板在三处叠加**：① xprobe/gcorr 两模态完全缺失（数据只有 xstat+xfreq）；② 极度类不均衡下默认决策阈值失配（阈值调优从 41%→62%）；③ 标签为「函数映射类」，可能存在标注噪声（同类设备因功能标签而混杂）。
3. 即使阈值调优，62% 准确率仍远低于 95%——**单纯调阈值救不回 M1**，需要补齐缺失模态（真实 xprobe/gcorr 采集）、修正不均衡训练策略（阈值校准 + 采样/加权）与确认真实标注口径。

**下一步建议**（需用户提供/确认）：真实标注真值（这 3 类是否真值）；真实采集能否补 xprobe（主动探测）与 gcorr（图关联）模态。在数据补齐前，M1 无法达到 ≥95% 是**数据与标签口径问题**，不是模型实现问题。

## 缺口补齐实施（2026-11-18）

- 标签口径已由本地来源核实：官方清单给出设备名/MAC，`config/training/unsw2016_labels.csv` 的校园三类是人工功能映射，不是校园资产台账真值。保留映射，不将其提升为金标准；MacBook/Iphone 等歧义名称仍需复核。
- gcorr 原先为零存在转换遗漏：原始数据有 IP.dst/IP.src 与 TIME，但 prepare 未生成 peer_stats。现使用每个保留流的对端 IP 和首次出现时间构造 peer_stats；新配置为 `config/training/unsw2016-gcorr.json`，输出为 `datasets/prepared/unsw2016-real-gcorr-v2`。这是实测元数据派生的流起始共现图，受每窗口 128 流截断影响，并非完整包级相关图或完整 FlowPrint 实现。
- xprobe：现有包元数据无响应载荷，无法还原真实主动探测。`scripts/generate_probe_scenarios.py` 生成独立 sidecar `datasets/simulated/probe-scenarios-v1`，每条带 synthetic=true，来源摘要、随机种子与限制见 manifest。设备级共享服务配置、窗口级超时和通用响应；不读取真值类别，避免把标签编码成特征。这是机制场景模拟，尚非真实响应分布拟合；禁止作为真实 M1 验收依据，未自动混入训练集。
- 已有真实来源：UNSW 2016 官方 https://iotanalytics.unsw.edu.au/iottraces.html ，20 个压缩包已在本地，摘要见 raw/download_manifest.json。UNSW-IoTraffic 的先前下载阻塞记录仍保留；本轮在线核验连接失败，未声称已下载新数据。

### 对原分析证据强度的修正

AUC 0.959 是特定二类模型的排序表现，不是模型能力天花板；均值差异未经设备级统计检验，不能直接称“显著”。当前实验只能说明所试阈值策略未达标，不能证明任何阈值均无法达标。缺失模态、标签噪声属于待消融验证的原因；没有证据排除模型实现、特征定义或分布偏移问题。此前“不是模型实现问题”“数据补齐前无法达标”的断言撤回。

新数据的准确率必须重新训练并在原设备隔离划分上评测后报告；旧 38.5%–40.03% 结果保持原版本归属。下一轮应比较真实 v1/v2、真实与模拟增强分别训练、dev 上校准、test 一次冻结评测，报告 macro-F1、逐类召回和设备级置信区间。680 passed 是此前记录，本轮仅确认数据准备相关 5 passed，不冒充全量回归。
- 公开真实流量补充：已核验 [UNSW MUDactivity](https://iotanalytics.unsw.edu.au/mudactivity.html) 发布仓库固定提交 `da76c1380db448d61b765a566d6730eaf2199983` 中的 `realAttributes`。19 份 CSV 覆盖文件名标注的 10 个设备型号，共 40,650 条流记录。逐文件行数、字段与 SHA-256 见 `var/local-lab/bootstrap/mudactivity-real-manifest.json`，原始文件在 `D:/IST-Lab/mudactivity-source/realAttributes`。字段包含包大小、包间隔、流起止时间和服务端 IP，可用于核对被动流特征与对端关联。数据为选定服务流，没有校园资产标签或主动探测响应。尚未核对与现有 UNSW 2016 数据的来源重叠，未纳入独立测试集或 M1 指标。
- 来源重叠核查：对 20 份本地 UNSW 2016 原始包归档逐包比对。MUDactivity 的 40,650 条流中，9,662 条在设备 MAC、对端 IP 和流起始秒三个字段上有候选匹配，涉及 8 个可对应型号。使用整数秒匹配，结果用于识别来源重叠风险；尚无包级精确去重，其余两个型号缺可核实的 MAC 映射。整批数据保留作被动特征核对，不纳入独立测试集。结果见 `var/local-lab/bootstrap/mudactivity-unsw2016-overlap.json`。
- 独立来源候选：[HomeMole 作者发布仓库](https://github.com/DongShuaike/iot-traffic-dataset) 下载两份 LAN WLAN 抓包。小白摄像头文件通过 PCAPNG 结构检查，共 65,609 包，按论文表 2 的 MAC 核对，小白摄像头出现于 31,281 包，Sony 手机出现于 29,652 包。设备计数允许同包重叠。360 摄像头文件发现无效块，已排除。证据 `var/local-lab/bootstrap/homemole-passive-manifest.json`。可用于摄像头及移动终端的跨来源检查，场景和设备数量不足以支持三类正式 M1 验收。
- HomeMole 360 摄像头复核：重新下载 WLAN 文件，SHA-256 与首次副本完全相同。另下载同场景的 Ethernet 文件，同样发现无效 PCAPNG 块。两份 360 文件均排除，偏移量与摘要记录在 `var/local-lab/bootstrap/homemole-passive-manifest.json`。Aalto IoT Sentinel 官方归档仍返回 HTTP 403。
- HomeMole 可用抓包已转换为项目被动包字段格式，输出 `D:/IST-Lab/homemole/xiaobai_packet_metadata.csv`。从 65,609 包提取 65,521 条 IPv4 记录，88 包为非 IPv4 或短帧。解析 PCAPNG 接口声明的纳秒时间分辨率，保留原包长、双端 MAC/IP、协议和可见端口。输出摘要与计数见 `var/local-lab/bootstrap/homemole-packet-conversion.json`。尚待按设备和时间窗口接入特征提取，当前设备数量不足以满足现有训练器每类至少三个物理组的切分要求。
