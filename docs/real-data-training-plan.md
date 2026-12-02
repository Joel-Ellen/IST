# 真实数据选型与训练准备（2026-11-17）

## 已经准备好的内容

主源使用 [UNSW 2016 Traffic Traces](https://iotanalytics.unsw.edu.au/iottraces.html) 实际可下载的 20 天包元数据，以及官方 [设备/MAC 清单](https://iotanalytics.unsw.edu.au/resources/List_Of_Devices.txt)。20 个 CSV ZIP 共 114,270,320 字节；全部下载并记录逐文件 SHA-256。没有下载超过本机空间的 PCAP 全量，也没有用虚构数据填充缺失设备。

训练目录：datasets/prepared/unsw2016-full-device-heldout-v1。

| 类别 | train 窗口 | dev 窗口 | test 窗口 |
|---|---:|---:|---:|
| security_camera | 5113 | 1401 | 3088 |
| office_mobile_terminal | 1320 | 9 | 160 |
| generic_iot_sensor | 1878 | 1878 | 22 |
| 合计 | 8311 | 3288 | 3270 |

合计 14,869 个 15 分钟窗口，来自 17 个物理设备，不是 14,869 台设备。train/dev/test 分别包含 9/3/5 个物理组，组间无交叉；Insteon 摄像头两个接口归为同一物理组。跨分区本地设备间共享的包被排除。划分以固定种子哈希排序，未通过查看测试表现选划分。

features.npz 已生成：X 为 14869×54 的有限数值矩阵，另含 y、split、sample_id、feature_names；训练特征契约只由 train 冻结，MAC/IP/设备名称与标签不作为 X 列。元数据中的设备标识用于溯源/防泄漏，原始 IP 仅在观测中保留，当前特征提取只统计行为而非直接输入标识文本。

prepared 目录包含 manifest.yaml、samples.jsonl、ground_truth.csv、preparation_report.json、physical_groups.json、features.npz、feature_report.json。原始 hash、映射 hash、窗口截断、稀疏过滤、来源包及各类别数量均可追溯。

## 可复现命令

```powershell
.\.venv\Scripts\python.exe -m campus_aegis.training.fetch --manifest datasets/raw/unsw-traces-2016/download_manifest.json --root datasets/raw/unsw-traces-2016
.\.venv\Scripts\python.exe -m campus_aegis.training.prepare --config config/training/unsw2016.json
.\.venv\Scripts\python.exe -m campus_aegis.training.features --dataset datasets/prepared/unsw2016-full-device-heldout-v1
```

当前准备产物已经存在，后两条再次执行会拒绝覆盖；重建请在配置里使用新的 output/dataset_name 版本。不是让程序每次训练自动再生成一份合成集。

训练前可单独运行离线预检（哈希、真值对齐、有限特征和物理组隔离）：

```powershell
.\.venv\Scripts\python.exe -m campus_aegis.training.validate --dataset datasets/prepared/unsw2016-full-device-heldout-v1
```

开始本地基线训练时执行：

```powershell
.\scripts\train_real_l1.ps1 -ModelOut var/models/unsw2016-real-v1
```

该脚本只在 train 拟合 LightGBM/RF，使用 balanced 类别权重（由 train 计算），保存独立模型版本，然后在 dev/test 上使用冻结模型输出 M1 报告。不会调用 LLM，不需要外部 API，不覆盖生产指标台账，不自动启用新模型。本次只准备数据与训练入口，未运行完整模型训练，也没有报告虚构准确率。

阈值初始沿用运行配置；进一步调参只能用 train/dev，test 保持最终评估用途。办公终端 dev=9，传感器 test=22，分布明显偏斜且支持较弱；不能仅用总体准确率下结论，应看 macro-F1、逐类召回、未识别率和物理设备级统计。尚未补齐独立 blind 集，不开展反复测试集选模。

## 数据源选择与后续下载

1. [UNSW-IoTraffic 2025](https://iotanalytics.unsw.edu.au/unsw-iotraffic.html)：优先后续升级源，27 设备的 packets/flows/protocols 多层数据；Dryad 元数据明确 CC0-1.0。flows.zip 约 95.5 MB，版本/文件列表/发布者 SHA-256 已保存。实际下载返回 401/403，故状态为“待获取”，不能写成已入库。现有 API 密钥与网站下载访问资格不是同一件事。
2. [CIC IoT 2022](https://www.unb.ca/cic/datasets/iotdataset-2022.html)：偏设备画像，包含 power/idle/interactions/scenarios/active 等实验，适合外部环境验证；未下载，许可具体范围仍需核验。
3. [CICIoT2023](https://www.unb.ca/cic/datasets/iotdataset-2023.html)：105 设备拓扑、33 种攻击，主要用途是 M7 攻击检测；攻击标签不能直接当作设备类别标签。未下载。
4. [IoT-23](https://www.stratosphereips.org/datasets-iot23)：用于恶意/良性流量、场景留出评估；仅流量的轻量包仍约 8.8 GB，本机 C 盘约 15 GB 空闲时不盲目整包下载。未下载；许可按实际发布版本核验。
5. [ToN-IoT](https://research.unsw.edu.au/projects/toniot-datasets)：网络/主机/遥测多源检测补充。官方明确学术使用许可，商业使用需询问作者；未下载，不与商用生产训练数据不加区分地混用。

来源和状态清单：config/training/sources.json。不要从第三方重新包装版继承未经核验的许可，也不要把官方页面软件许可无条件解释为全部数据的商用授权。

## 与原十类目标的缺口

本批仅支持三类探索性 M1。交换/路由、无线 AP、数据中心服务器、门禁、科研仪器、楼宇空调/电表、自助终端七类未覆盖；不能把家庭网关所有转发流量当路由器自身行为，也不能把打印机/智能插座/医疗家用设备强行当作校园自助终端/传感器/科研仪器。

公共数据不包含校园位置、组织责任、资产台账和工单真值，因此不支持正式 M2/M3 验收。M2 仍需实际账号/端口/组织映射；M3 仍需真实台账、扫描、变更与独立盲测。后续 API 可服务语义理解/模型网关，但不能补造这些真值。

## 特征语义边界

源数据是带秒级 TIME 的包元数据，不是原生双向 flow CSV。转换按设备方向和五元组聚合窗口内会话；bytes 为捕获包长度累计，不是假称应用 payload 字节数。每窗口最多保留 64 个真实包和 128 个 flow，保留截断计数；缺少真实 DNS 内容、探针响应、TTL、TLS 参数等，不伪造这些模态。当前 xstat 默认缺失数值补零与 unavailable 模态标志的限制已记录，后续需随 PCAP/协议层数据改进。

原 docs/dataset.md 关于旧 UNSW 的目录、类别覆盖和 research-only 许可说法不能作为本批依据；本报告与原始来源元数据优先。
