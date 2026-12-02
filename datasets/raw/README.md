# datasets/raw/ —— 原始数据目录契约（设计方案 §7.1）

本目录存放**未经加工的原始数据**（下载件、采集件、PCAP/日志导出）。原始数据是评测证据链的
源头：`datasets/<name>/` 标准数据集必须可由 `raw/` + 转换脚本（`campus_aegis.eval.loaders`）
**确定性复现**，任何人不得直接手改标准数据集后再回写 raw。

## 目录布局

```text
datasets/raw/
  <source-name>/           一个数据源一个目录（如 unsw-iot/、iot-23/、toN-iot/、sample-zeek/）
    README.md              必备：来源与许可信息（见下）
    ...                    原始文件，保持下载时的目录结构与文件名，不解包重排、不重命名
```

## 每个源目录的 README.md 必须记录

| 项 | 说明 |
|---|---|
| 来源 URL | 官方下载页/镜像地址（如 UNSW IoT：https://research.unsw.edu.au/projects/iot-trace-dataset） |
| 文献引用 | 数据集对应论文（作者、标题、会议/期刊、年份） |
| 许可证 | 许可条款与使用限制（如 research-only；禁止商用须显著标注） |
| 下载命令 | 可复现的获取方式（wget/curl/gdown/torrent 等；需要注册的写明申请流程） |
| 校验和 | 每个原始文件的 SHA-256（`sha256sum` / `certutil -hashfile <f> SHA256`） |
| 获取日期 | 下载/采集时间，用于版本追溯 |

## 版本库策略

- **大文件不进版本库**：raw 下的 PCAP/CSV 归档（经验值 >10 MB）一律不提交；需要分发时放
  对象存储/内网文件服务器，并在源 README.md 里给出获取方式与校验和。
- 进版本库的只有：各源目录的 `README.md`、小体积样例（如 `sample-zeek/`）、以及转换脚本。
- 转换产物（`datasets/<name>/` 标准数据集）体积小且可复现，可进版本库（当前 `synthetic` 即如此）。

## 现有源

| 目录 | 内容 | 状态 |
|---|---|---|
| `sample-zeek/` | 手工构造的 Zeek 样例（conn 日志片段），供 s01 镜像流量适配器（已实现 `aegis ingest file --source zeek-jsonl`）与 `loaders.read_flows` 本地联调 | 已入库，含 50 行样例；见目录 README |

规划中的源（下载与标注规范详见 `docs/dataset.md`）：`unsw-iot/`（主源，Sivanathan et al.,
IEEE TMC 2019）、`iot-23/`、`ton-iot/`（辅源，补摄像头/门禁类）。Vulhub 属 M4 漏洞靶场
范畴，**不放**在本目录。
