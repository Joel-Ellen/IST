# HomeMole 跨来源特征核对（Exploratory）

对象：`var/local-lab/bootstrap/homemole-window-features.json`（HomeMole 元数据经项目现有特征提取器导出）。
已训练模型：`var/models/l1-baseline-unsw-20261118`（UNSW 3 类、54 维 LightGBM）。
**本核对不构成 M1 验收**：仅 2 台物理设备、12 个窗口、无主动探测模态、无校园标注。

## 1. 特征契约

| 项 | 结果 |
|---|---|
| 模型特征数 | 54 |
| HomeMole 特征数 | **59** |
| 交集 | **54（模型全部特征均存在，无缺失）** |
| HomeMole 独有 | 5 项，全部为 `gcorr` 扩展：`node_count / edge_count / density / avg_weight / window_count` |
| 数值有效性 | 12 窗口 × 59 字段全部有限；各窗口键集合一致 |
| 窗口 | 900 秒/窗，6 窗/设备；2 台设备（`office_mobile_terminal`、`security_camera`） |
| 模态可用性 | `gcorr.available=1.0`（有）；**`xprobe.available=0.0`（主动探测缺失，全部窗口）** |

结论：**特征契约兼容（严格超集）**，但主动探测模态缺失是明确短板。

## 2. 域偏移（相对 UNSW train 分布）

按训练集均值/标准差计算每特征 |z| 的中位数与最大值：

| 特征 | 中位 \|z\| | 最大 \|z\| |
|---|---|---|
| `xstat.session_per_hour` | 3.6 | 5.3 |
| `xstat.burst_count` | 2.2 | 2.8 |
| `xstat.http_ratio` | 2.0 | 5.0 |
| `xstat.unique_dst_count` | 1.4 | 4.5 |
| `xstat.port_entropy` | 1.3 | 3.7 |

无特征中位 |z| > 5 —— **单变量层面偏移不大**，但这不能保证模型可用（见下）。

## 3. 冻结模型跨来源预测（12 窗口）

| 设备 | 真值（函数映射） | 窗口 | 正确 | 平均置信度 | 预测分布 |
|---|---|---|---|---|---|
| `28:3f:69:05:2d:b0` | office_mobile_terminal | 6 | **6/6** | 0.991 | 全部 office_mobile_terminal |
| `78:11:dc:cf:c8:f1` | security_camera | 6 | **0/6** | 0.977 | **全部 office_mobile_terminal** |

明细：`var/local-lab/bootstrap/homemole-model-predictions.json`。

**摄像头 6/6 全部误判为手机终端，且置信度高达 0.977**——比"不确定"更危险：高置信错误会直接进入自动流程。

## 4. 根因诊断（特征语义/方向不一致）

| 特征 | UNSW camera | UNSW mobile | HomeMole camera | HomeMole mobile | 判断 |
|---|---|---|---|---|---|
| `xstat.up_down_byte_ratio` | 3.65 | 0.58 | **0.45** | **1.81** | **方向反转** |
| `xstat.flow_duration_max` | 875 | 518 | 664 | 697 | 类间差异消失 |
| `xfreq.acf_peak` | 0.63 | 0.26 | 0.40 | 0.24 | 方向保留但差距缩小 |
| `xstat.protocol_ratio_tcp` | 0.45 | 0.79 | **0.02** | **0.51** | 摄像头在家用数据中几乎纯 UDP（可判别） |
| `xstat.ntp_ratio` | 0.10 | 0.004 | 0.0 | 0.0 | 家用环境无 NTP 特征 |
| `xstat.http_ratio` | 0.02 | 0.08 | 0.02 | 0.26 | 方向保留 |

关键问题：**同名特征在不同采集点语义不同**。`up_down_byte_ratio` 的"上行/下行"取决于流量采集方向与被识别设备的角色（摄像头推流时是源，NVR 拉流时摄像头是应答方）。HomeMole 摄像头比值 <1、UNSW 摄像头 >1，说明两套数据的方向归一化约定不一致。模型学到的是"摄像头↔高比值"的伪相关，跨来源即失效。


## 6. 自动化门控（已实现）

```bash
aegis model contract-check   --model var/models/l1-baseline-unsw-20261118   --target var/local-lab/bootstrap/homemole-window-features.json   --reference datasets/prepared/unsw2016-full-device-heldout-v1   --out var/local-lab/bootstrap/homemole-contract-report.json
```

实测输出（`ok=false`，退出码 1）：

| 检查 | 结果 |
|---|---|
| 契约 | 54 个模型特征全部存在；5 个 gcorr 扩展特征；无非有限值 |
| 域偏移 | 无特征中位 \|z\|>5（最大 3.06） |
| **方向一致性** | **4 个特征类间方向反转**：`xstat.flow_duration_max`、`xstat.packet_size_mean`、`xstat.up_down_byte_ratio`、`xstat.up_down_packet_ratio` |
| 结论 | `ok=false`：禁止直接推理；先统一特征方向定义或重新训练 |

检查器（`training/contract.py`，CLI `aegis model contract-check`）可用于任何新来源数据接入前的
门禁：缺失特征、非有限值、类间方向反转任一命中即拒绝直接推理。它只证明**契约/方向一致**，
不等于准确率——跨来源准确率仍需标注测试集。

## 5. 结论与后续

1. **跨来源直接推理不可用**：当前模型不能在 HomeMole 上使用；高置信错误不可接受。
2. 必须在特征契约中固定**方向归一化规范**（以资产为观察主体，区分 `bytes_from_asset` / `bytes_to_asset`，而不是 cap-point 的 orig/resp），并在提取器中统一实现与测试。
3. 需要**校园标注真值**做逐类校准/再训练；当前 2 台设备、12 窗口不足以评估（M1 要求设备级独立测试集）。
4. 主动探测模态（xprobe）为 0：缺失会削弱高判别力信号，需现场采集能力。
5. 建议在跨来源数据接入时增加**特征语义/方向自检**（用已知类别对照两组数据的类间方向是否一致），方向翻转时拒绝或降级为人工复核，而不是高置信输出。

**不得**将本核对的 6/6 正确（手机）视为模型准确率，也不得将 HomeMole 数据计入 M1 分母。
