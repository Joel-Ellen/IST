# sample-zeek —— 手工构造的 Zeek conn.log 样例（非真实流量）

## 来源与性质

- **手工构造**：由脚本按 Zeek JSON 日志（`conn.log`，Zeek v4+ 默认 JSON 输出）字段约定逐行生成，
  **不是**真实镜像流量抓包，也不来自 UNSW IoT / IoT-23 等公开数据集。
- 用途：**P1-1c 真实接入链路验证**（设计方案 §4.4 #1 镜像流量 → `aegis ingest file` →
  采集管道 §4.2 L2 → Device_UUID 锚定与 `ASSIGNED_IP` 时序边 §5.2.2）。
- 与 `tests/fixtures/zeek/conn.log.jsonl` 为**同一副本**（tests 端到端断言两者字节一致）。

## 文件内容

`conn.log.jsonl`：50 物理行 = 48 条好行 + 2 条坏行（第 31、45 行，验证容错计数，勿修复）。

字段与真实 Zeek JSON 日志一致：

| 字段 | 说明 |
|---|---|
| `ts` | epoch 秒（基准 2026-11-05T08:00:00Z，全文件单调递增） |
| `uid` | Zeek 风格连接 UID |
| `id.orig_h` / `id.orig_p` | 源 IP / 源端口（10.x 内网段） |
| `id.resp_h` / `id.resp_p` | 目的 IP / 目的端口 |
| `proto` / `service` | tcp/udp；ssl、http、dns、ssh、rtsp、mqtt、sip、smb、ntp |
| `duration` / `orig_bytes` / `resp_bytes` / `conn_state` | 流时长、双向字节数、连接状态 |
| `device_uuid` | **仅 3 行携带**（上游富化模拟），用于验证显式锚定路径 |

设备构成（10 个内网源 IP → 9 个设备）：

- 8 台仅 IP 可见设备（摄像头风格 / 工作站 / MQTT 传感器 / 打印机 / 实验 PC / IP 话机 /
  大流量外联主机 / NAS），走 **IP 降阶锚定**；
- 1 台显式 `device_uuid`（`u-5f3ab12cd4e60789`，摄像头）：`10.20.3.11 → 10.20.3.12` IP 漂移，
  验证 `ASSIGNED_IP` 时序边**关闭旧边 + 新开边**（`valid_from/valid_to`，§5.2.2）。

预期灌入结果：`events_published=48`、`devices_anchored=9`（explicit=1 / by_ip=8）、
`assigned_ip_edges=10`、`lines_read=50`、`bad_lines=2`。

## 复现灌入

```bash
.venv/Scripts/python.exe -m campus_aegis.cli ingest file --path datasets/raw/sample-zeek/conn.log.jsonl
```

## 演进方向（§7.1）

正式评测以 UNSW IoT（Sivanathan et al., TMC'19）等公开数据集 + 真实镜像采集替换本样例；
本目录仅承担 ingest 链路（文件源 → 适配器 → 管道 → 图谱锚定）的冒烟验证。
