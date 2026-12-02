# datasets/ —— 评测数据集目录（设计方案 §7.1 综合测试集）

> 数据源规划、标注规范、影子预埋规范与规模路线见 **`docs/dataset.md`**；本文件只讲目录契约与快速上手。

## 目录契约

```text
datasets/
  raw/<source-name>/       原始不可变数据（下载后不加工；契约见 datasets/raw/README.md）
  <name>/                  标准评测数据集（如下）
    manifest.yaml          元信息：名称/版本/类别数/设备数/影子预埋数/文件清单/schema 提示/划分统计
    samples.jsonl          每行一个设备：四模态观测（Observation）+ ground truth + split
    ground_truth.csv       标注台账（双人标注 + 仲裁，来源优先级见 §7.1）
    ledger.csv             已备案台账（NetBox 替身）→ M3 台账差分
    scan_current.csv       本期扫描结果
    scan_previous.csv      上期扫描结果          → M3 扫描差分
    change_tickets.csv     ITSM 变更工单覆盖实体  → M3 误报控制（计划内上线）
    nat_signals.csv        可选：私接 NAT 信号    → M3 第 3 路差分
```

## 现有数据集

| 名称 | 规模 | 用途 | 生成方式 |
|---|---|---|---|
| `synthetic` | 600 台 / 10 类 / 30 台预埋影子（含 14 台 NAT 信号）/ 36 间房 / 台账 560 / 工单 25 | 框架自检、harness 正确性验证、基线对照 | `aegis eval synth --devices 600 --out datasets/synthetic --seed 42 --shadow-ratio 0.05` |

当前划分：train 340 / dev 71 / test 169 / blind 20（seed=42 可复现）。
合成数据集**只用于验证评测链路与拿基线**，不可作为验收依据；正式验收须使用 §7.1 的综合测试集
（真实校园域 4,000 台 + 数字孪生回放 8,000 台 + 影子预埋 500 台/批 + 300 CVE 靶场 + 20 组 APT 剧本 + 公开数据集域）。

## 接入真实数据

```powershell
# 方式一：通用流记录（Zeek conn.log / Suricata EVE flow / NetFlow / nDPI，CSV 或 JSONL）
#   列名走别名表自动归一化（见 src/campus_aegis/eval/loaders.py: FLOW_COLUMN_ALIASES）
python -c "from campus_aegis.eval.loaders import build_dataset_from_flows, export_dataset; \
export_dataset(build_dataset_from_flows(flows_path='conn.jsonl', labels_path='labels.csv', name='campus-pilot'), 'datasets/campus-pilot')"

# 方式二：UNSW IoT 数据集（Sivanathan et al., IEEE TMC 2019 —— 模态一 xstat 38 维特征原始出处）
python -c "from campus_aegis.eval.loaders import UnswIotAdapter, export_dataset; \
export_dataset(UnswIotAdapter('D:/unsw-iot').to_dataset(labels_path='labels.csv', name='unsw_iot'), 'datasets/unsw_iot')"

# 评测
aegis eval run --dataset datasets/campus-pilot --split test --gate
```

标签 CSV 最少需要两列：`device_uuid`（或 `mac`/`ip`）与 `true_type`；
其余列（`owner_org_id`/`space_id`/`building`/`room`/`is_shadow`/`switch_port`/`account_8021x`/`criticality`）按可用性提供，
缺失会相应降低 M2/M3 可评测范围。列名大小写与常见别名均可识别（`LABEL_ALIASES`）。

## 划分（split）约定

| split | 用途 |
|---|---|
| `train` | L1 门控融合模型训练（§5.1.2） |
| `dev`   | 超参与阈值 τ 调优 |
| `test`  | 常规回归评测（入 CI 门禁，§7.3） |
| `blind` | 月度盲测：影子预埋与攻击剧本对平台不可见（§7.1 / §7.3） |