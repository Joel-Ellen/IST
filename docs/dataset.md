# 数据集规范：数据源规划、标注与影子预埋（设计方案 §7.1 综合测试集）

> 2026-11-17 核验更新：以下早期规划中的 UNSW 目录布局、类别覆盖和 research-only 许可说明不适用于全部官方版本；实际已下载数据、文件布局、许可核验状态及三类训练方案见 [真实数据训练准备](real-data-training-plan.md)。不得据早期规划声称十类真实数据已齐备。

本文是评测数据的**建设规范**：数据从哪来、怎么标注、影子怎么预埋、划分与规模怎么演进。
目录契约与快速上手见 `datasets/README.md`；指标口径与门禁见 `docs/evaluation.md`。
文中所有 API / CLI 均与当前代码核对过（代码位置在各节标注）。

---

## 1. 数据源规划

评测数据分三层：**主源**（真实 IoT 流量统计，锚定 M1）、**辅源**（补校园特色资产类别）、
**合成集**（链路自检与基线，不作验收依据）。原始文件一律落 `datasets/raw/`（契约见第 6 节）。

### 1.1 主源：UNSW IoT 数据集（Sivanathan et al., IEEE TMC 2019）

- **文献**：A. Sivanathan et al., "Characterization and Analysis of IoT Device Traffic,"
  *IEEE Transactions on Mobile Computing*, vol. 18, no. 4, 2019。
- **官方页**：<https://research.unsw.edu.au/projects/iot-trace-dataset>（含下载包与 `device-info` 标签表）。
- **为什么是它**：这是设计方案**模态一 xstat 38 维流统计特征的原始出处**——21 类 IoT 设备
  （摄像头、智能插座、门锁、运动传感器、打印机、音箱、空调等，UNSW 与 UQ 两批采集）的
  每设备流统计 CSV（ts/dur/proto/sport/dip/dport/spkts/dpkts/sbytes/dbytes/rate…），
  与 `fingerprint/modalities.py` 的 xstat 提取口径同源，可直接对齐特征定义。
- **许可**：科研/教学用途（research-only）；`UnswIotAdapter.to_dataset()` 产出的 manifest
  已默认写 `license: research-only`，禁止混入对外发布物。

**转换用法**（`src/campus_aegis/eval/loaders.py`，`UnswIotAdapter`）：

下载包解压后目录须为 `<root>/<device>/<capture>.CSV` 布局（适配器 `discover()` 按此遍历；
下载件的顶层目录名不一致时，重命名根目录即可，**不要改设备子目录名**——它就是与标签对齐的键）：

```python
from campus_aegis.eval.loaders import UnswIotAdapter, export_dataset

adapter = UnswIotAdapter("datasets/raw/unsw-iot")   # root 必须已存在，否则抛 ValidationError
pairs = adapter.discover()                           # [(device_name, [capture.CSV, ...]), ...]
dataset = adapter.to_dataset(
    labels_path="datasets/raw/unsw-iot/labels.csv",  # 必备：device → 标签（见 1.4）
    name="unsw_iot",
    max_captures_per_device=1,                       # 每设备取前 N 个采集批次
    max_rows_per_capture=20000,                      # 每批次行数上限（控内存）
    split="test",
)
export_dataset(dataset, "datasets/unsw_iot")         # 落盘为标准数据集目录
```

设备匹配规则：先按目录名精确匹配 `labels.csv` 的 `device_uuid`，失败时做大小写不敏感的
子串匹配（`to_dataset()` 内实现）；匹配不上的设备跳过并记 debug 日志。
官方 `device-info` 表的列（device/mac/ip/vendor/type/category/location/owner，即
`UnswIotAdapter.device_info_columns`）可映射到标签 CSV，映射方式见 1.4。

### 1.2 辅源：IoT-23 / ToN-IoT（补摄像头、门禁类样本）

- **IoT-23**（Garcia et al., 2020，CTU）：<https://www.stratosphereips.org/datasets-iot23>，
  含恶意与良性 IoT 流量（摄像头、智能音箱、路由器等），PCAP + 标注 CSV。
- **ToN_IoT**（Koroniotis et al., UNSW）：<https://research.unsw.edu.au/projects/toniot-datasets>，
  跨域遥测 + 网络流（含 telemetry/conn 日志），类别覆盖更广。
- 两源的许可证与再分发条款以各自官方页为准；`raw/` 中须登记（第 6 节）。

这两个源不提供 `<device>/<capture>.CSV` 布局，走**通用流记录通道**
（`loaders.build_dataset_from_flows`，支持 Zeek conn / Suricata EVE flow / NetFlow / nDPI 的
CSV/JSONL；列名经 `FLOW_COLUMN_ALIASES` 自动归一化，含 `id_orig_h`、`Src_IP_Address` 等别名）：

```python
from campus_aegis.eval.loaders import build_dataset_from_flows, export_dataset

dataset = build_dataset_from_flows(
    flows_path="datasets/raw/iot-23/conn.log.csv",   # 或 .jsonl（read_flows 自动嗅探）
    labels_path="datasets/raw/iot-23/labels.csv",
    name="iot-23",
    key="src_ip",                                    # 设备分组键：src_ip 或 mac
    split="test",
    ledger_path=None,                                # 有台账 CSV（单列 id）时传入
)
export_dataset(dataset, "datasets/iot-23")
```

流记录 → 四模态观测的转换链：`read_flows()` → `normalize_flow_row()` →
`group_flows_by_device(rows, key="src_ip")` → `flows_to_observation(device, flows)`
（生成 `Observation.sessions/packets/peer_stats/dns_queries`）。未标注设备会被跳过并计数。

### 1.3 明确排除：Vulhub

Vulhub（漏洞靶场环境）服务于 **M4–M6（漏洞检出/误报/风险定级，300 CVE 对照专家真值）**，
属于 P2 靶场建设，**不在本数据集范围**，不放 `datasets/`（部署与清单见 `deploy/`）。

### 1.4 标签文件（labels.csv）

所有真实源共用一份最小标签契约（`loaders.load_labels()`，列名走 `LABEL_ALIASES`，大小写/别名容错）：

- **必需**：`device_uuid`（或 `mac`/`ip` 之一）+ `true_type`；
- **可选**：`owner_org_id`、`space_id`、`building`、`room`、`is_shadow`、`switch_port`、
  `account_8021x`、`criticality`、`truth_source` —— 缺失会缩小 M2/M3 可评测范围。

UNSW `device-info` → labels.csv 建议映射：`device`→`device_uuid`、`type/category`→`true_type`
（映射到 `AssetType` 枚举，见 2.3）、`mac`/`ip`→同名列、`location`→`room`、`owner`→`owner_org_id`。

---

## 2. 标注规范（§7.1）

### 2.1 双人独立标注 + 仲裁

1. 两名标注员**独立**对同一设备给出 `true_type` 与归属/位置字段，互不可见；
2. 一致 → 直接采纳；不一致 → 第三人仲裁，仲裁结论与理由写入 `notes`；
3. 两人名字记入 `GroundTruth.annotators`（落盘 CSV 中以 `|` 分隔，如 `annotator-a|annotator-b`）；
4. 抽样复核：每批次随机抽 10% 由仲裁人复判，标注一致率 <95% 时该批次全量返工。

### 2.2 真值来源优先级（§7.1）

`GroundTruth.truth_source` 记录结论出处，可信度从高到低：

| 优先级 | truth_source | 含义 |
|---|---|---|
| 1 | `procurement_ledger` | 采购台账/资产管理系统对账确认 |
| 2 | `agent_inventory` | 智能体自动清点（测绘 + 指纹识别）推断 |
| 3 | `manual` | 人工现场核录 |
| — | `pre_planted` | 预埋影子设备（真值由构造过程保证，见第 3 节） |

冲突时按优先级取信；`agent_inventory` 与 `procurement_ledger` 冲突的设备须人工复核后
升级为 `manual` 或改回台账值。

### 2.3 标签取值：AssetType 枚举（`src/campus_aegis/models/asset.py`）

`true_type` 一律使用 `AssetType` 的枚举值（长尾设备可用 `other` + `notes` 说明）：

`wired_switch_router` / `wireless_ap_controller` / `dc_server` / `office_mobile_terminal` /
`generic_iot_sensor` / `security_camera` / `access_controller` / `lab_instrument` /
`building_hvac_meter` / `self_service_kiosk` / `other`

### 2.4 GroundTruth 字段（`src/campus_aegis/eval/dataset.py`）

| 字段 | 类型/默认 | 说明 |
|---|---|---|
| `device_uuid` | str | 设备唯一锚点（§5.2.2；合成集由 mac/账号/端口指纹生成） |
| `true_type` | str | AssetType 枚举值（2.3） |
| `owner_org_id` / `responsible_person_id` | str? | 归属组织 / 责任人（M2 真值） |
| `space_id` / `building` / `room` | str? | 位置真值（M2） |
| `is_shadow` | bool=False | 是否预埋影子（M3 真值；**检测侧不可读**，见 3.3） |
| `ledger_registered` | bool=True | 是否应在台账（故意置 False 制造 M3 误报样本） |
| `criticality` | int=3 | 资产重要度 1–5（M6/Rctx 用） |
| `mac` / `ip` / `switch_port` / `account_8021x` | str? | 可观测锚定事实（M2 图谱播种输入） |
| `truth_source` | str | 真值来源（2.2） |
| `annotators` | list[str] | 标注员（2.1） |
| `notes` | str? | 仲裁理由 / 特殊情况 |

注意：`load_dataset()` 时 `ground_truth.csv` **优先于** `samples.jsonl` 内嵌标签；
改标注只需改 CSV，无需重生成 samples。

---

## 3. 影子预埋规范（M3 盲测）

### 3.1 比例与构成

- 预埋比例 **5%**（`generate_synthetic_dataset(shadow_ratio=0.05)`；600 台 → 30 台影子）。
  正式综合测试集按 §7.1 以 **500 台/批** 滚动预埋。
- 影子中须包含**私接 NAT 样本**（合成集对约 40% 的影子随机附加 NAT 信号，当前 seed=42
  实例为 14/30）：即"小路由器私接"场景，对应 §5.1.3 第 3 路差分
  （`fingerprint/shadow.py` 的 `NatSignals`）。
- 预埋设备**不进** `ledger.csv`、**不进** `change_tickets.csv`、**不进** `scan_previous.csv`
  （模拟"上期扫描不存在的新设备"）。

### 3.2 NAT 信号（`nat_signals.csv`）

| 列 | 含义 |
|---|---|
| `device_uuid` | 设备锚点 |
| `ip_id_monotonic_violation` | IP ID 单调性违反比例（多主机共用出口的指纹） |
| `tcp_timestamp_slope_dev` | TCP 时间戳斜率偏差 |
| `ttl_hop_anomaly_decrement` | TTL 异常减 1（多跳 NAT 痕迹） |
| `distinct_ttl_values` | 同源 distinct TTL 数（>1 提示多台内网主机） |

NAT 信号是**可观测输入**（第 3 路差分的证据），可以出现在数据集中；`is_shadow` 结论标签
只能出现在 `ground_truth.csv`。

### 3.3 盲测原则

- **预埋清单对评测执行方保密**：影子名单只进 `ground_truth.csv`（`is_shadow=true`、
  `truth_source=pre_planted`），预埋方案（哪些设备、何时接入）不通知平台运维与算法团队；
- 检测侧（`FiveWayDiffEngine.detect()`）只允许消费可观测输入：`ledger` / `scan_current` /
  `scan_previous` / `change_tickets` / `nat_signals`（另有可选 `rogue` 供第 4 路 rogue 服务差分，
  评测暂未接线）；`EvaluationRunner.evaluate_m3()` 的接线即按此约束，`is_shadow` 标签绝不进入检测输入；
- `blind` split 专用于月度盲测（§7.1/§7.3）：其中影子与攻击剧本对平台不可见，
  盲测结果直接进入 M3 台账与验收报告；
- 误报控制样本要配套预埋：`ledger_coverage<1`（默认 0.97）制造"台账缺失的已备案设备"
  （M3 误报主因），5% 非影子新增设备带 `change_tickets`（验证"计划内上线"豁免，避免误报）。

---

## 4. split 约定与规模路线

### 4.1 split（`dataset.Split`：train / dev / test / blind）

| split | 合成集权重 | 用途 |
|---|---|---|
| `train` | 0.55 | L1 门控融合分类器训练（§5.1.2） |
| `dev` | 0.10 | 超参与置信阈值 τ 调优 |
| `test` | 0.30 | 常规回归评测，入 CI 门禁（§7.3） |
| `blind` | 0.05 | 月度盲测（3.3），影子/剧本对平台不可见 |

规则：同一物理设备不得跨 split 出现；`trained` 类预测器禁止在 `test`/`blind` 上训练或调参；
M3 默认在**全量**数据上评测（台账/扫描/工单本来就是全网口径，见 `docs/evaluation.md` §2）。

### 4.2 规模路线：600 台起步 → §7.1 12,000 台

| 阶段 | 数据集 | 规模 | 用途 |
|---|---|---|---|
| 现在 | `datasets/synthetic`（seed=42） | **600 台 / 10 类 / 30 影子 / 14 NAT 信号**，train 340 / dev 71 / test 169 / blind 20 | 链路自检、M1/M3 首个基线、CI 门禁演练 |
| P1 | UNSW IoT 转换集 | 21 类真实设备流统计 | M1 真实数据爬坡（xstat 同源头对） |
| P1–P2 | IoT-23 / ToN-IoT 转换集 | 摄像头/门禁等补充类 | 类别覆盖补齐 |
| P2+ | §7.1 综合测试集 | **12,000 台**：真实校园域 4,000 + 数字孪生回放 8,000 + 影子预埋 500 台/批 + 300 CVE 靶场 + 20 组 APT 剧本 + 公开数据集域 | 正式验收（M1–M9） |

合成集重建命令（可复现：同 seed 同结果）：

```bash
.venv/Scripts/python.exe -m campus_aegis.cli eval synth \
  --devices 600 --out datasets/synthetic --seed 42 --shadow-ratio 0.05
# 校验：manifest.yaml 的 device_count/asset_classes/shadow_devices/splits；
#       samples.jsonl 行数应等于 device_count
.venv/Scripts/python.exe -m campus_aegis.cli eval datasets --root datasets
```

---

## 5. 评测接线与实测值台账（§7.3）

数据集就绪后的最小闭环：

```bash
# 1) 评测 M1/M3（默认 test split；平台口径预测器为 fusion）
.venv/Scripts/python.exe -m campus_aegis.cli eval run \
  --dataset datasets/synthetic --metrics M1,M3

# 2) 实测值自动入台账并持久化（var/metrics/actuals.json，跨进程共享）
.venv/Scripts/python.exe -m campus_aegis.cli metrics --json   # M1/M3 的 actual 非 null
```

机制：`EvaluationRunner.run(record=True)`（默认）把 **M1=platform_predictor 的准确率、
M3=影子召回率** 写回 `MetricCatalog.record_actual()`；容器注册的台账带
`persist_path=<项目根>/var/metrics/actuals.json`（可用 `observability.metrics_persist_path`
配置或环境变量 `AEGIS__OBSERVABILITY__METRICS_PERSIST_PATH` 覆盖），原子写盘（tmp + `os.replace`），
损坏文件降级为空台账并告警。看板（`observability/dashboard.py`）与 `aegis metrics` 读取同一文件。

---

## 6. datasets/raw/ 目录契约

原始不可变数据落 `datasets/raw/<source-name>/`，每源必备 README（来源 URL / 文献 / 许可证 /
下载命令 / SHA-256 校验和 / 获取日期），大文件不进版本库。完整契约见
**`datasets/raw/README.md`**；标准数据集目录契约见 **`datasets/README.md`**。
