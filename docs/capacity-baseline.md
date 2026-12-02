# 单机容量基线（本机参考测量）

对应设计 §7.4 容量与 SLO。本文件记录 `aegis bench` 在**单台 Windows 工作站**上的真实测量结果。**它不是 §7.4 / M15–M17 验收**：没有集群、副本、TLS、真实采集流量、Flink 预聚合与缓存。

## 方法

```bash
aegis bench --out var/tmp/verify/capacity_baseline.json          # memory 图后端（local 档默认）
aegis bench --graph-backend sqlite --suite graph_write,graph_read --scale 0.25 \
            --out var/tmp/verify/capacity_sqlite.json            # SQLite 图后端对照
```

- 图写入：单线程循环 `upsert_node + upsert_edge`，统计每轮耗时与总吞吐；
- 图查询：先播种 N 节点 × 3 边，再做 2 跳 `subgraph`，统计 p50/p95/p99；
- API：**真实 uvicorn 进程内服务**（127.0.0.1 随机端口，真实 TCP/HTTP），测量 `/health`、资产列表、子图查询；
- 作业队列：独立临时 SQLite（**不触碰生产队列**），submit→claim→finish 完整往返；
- 采集管道：200 条合成 conn 记录经 脱敏 stub → ECS → 质量稽核 → 证据登记 → 总线发布。

## 实测（2026-11-18）

环境：Windows 10.0.26200，Python 3.11.0，32 逻辑 CPU，`runtime_profile=local`，`deployment_mode=d1`。

| 套件 | 规模 | 结果 |
|---|---|---|
| 图写入（memory） | 400 节点 + 400 边 | **215,755 ops/s**，单操作 p95 **0.012 ms** |
| 图查找（memory） | 300 节点 / 900 边，2 跳 × 80 次 | p50 0.028 ms / **p95 0.034 ms** / p99 0.076 ms |
| 图写入（sqlite） | 100 节点 + 100 边 | **113 ops/s**，p95 **21.7 ms** |
| 图查找（sqlite） | 75 节点 / 225 边，2 跳 × 20 次 | p50 4.6 ms / **p95 7.4 ms** |
| API `/health` | 60 次 | p50 1.85 ms / p95 2.42 ms |
| API 资产列表 | 60 次 | p50 1.96 ms / p95 2.32 ms |
| API 子图查询（2 跳，memory） | 60 次 | p50 2.25 ms / p95 **2.78 ms** |
| 作业队列（SQLite） | 150 次完整往返 | **12.8 jobs/s**，往返 p95 33.3 ms |
| 采集管道（优化前，逐事件事务） | 200 条记录 | 18.3 条/s（复测 14.8 条/s），200/200 事件发布、0 拒绝 |

## 采集管道批量优化（2026-11-18）

针对上面测出的最大缺口做了两处真实优化，**语义保持不变**：

1. `EvidenceStore.register_many()`：证据记录 + outbox 事件在**单事务原子批**中写入（逐项校验/脱敏/哈希在内存完成，落库一次 `BEGIN IMMEDIATE`）；任一项冲突整批回滚，管道随即回退逐条路径隔离坏记录。
2. `EvidenceStore.deliver_many()`：一次事务批量领租 + 批量读取证据 + 逐条发布 + 一次事务回写状态；失败者保留 pending 并按指数退避重试（与 `deliver_one` 相同语义），`raise_on_error` 时状态落盘后抛错。
3. 管道把「脱敏 → ECS → 质量稽核」提前到一次性预处理，批量与逐条路径共用，**避免回退时重复计入质量去重窗口**。

| 路径 | 200 条记录耗时 | 吞吐 |
|---|---|---|
| 逐事件事务（`ingestion.batch_evidence=false`） | 13.5 s | **14.8 条/s** |
| 批量事务（默认 `batch_evidence=true`） | 0.092 s | **2,171 条/s** |

约 **147 倍**提升（单机 SQLite）。对照 §7.4 峰值约 58 事件/s 均值，批量路径已能覆盖该量级。批量按 `ingestion.evidence_batch_size`（默认 500，上限 5000）分块提交，限制事务时长与内存峰值；但**仍未**在 PostgreSQL、真实流量、多适配器并发下验证。

回归保护：`tests/test_evidence_batch.py` 7 项（原子批、失败留 pending、逐条回退不丢事件、开关可关闭、分块上限），另有既有证据/outbox/管道测试全部通过。

## 关键发现（不是"通过"，是需要决策的事实）

1. **采集管道曾是本批最低项（18.3 条/s），已通过批量事务优化到 2,171 条/s（约 147×）**。原瓶颈为逐事件多事务（证据登记 + outbox 领租/回写）；优化后证据与 outbox 单事务批量写入。**仍待** PostgreSQL 与真实流量验证，批量大小/内存/事务时长需按生产调参。
2. **作业队列 12.8 jobs/s（往返 33ms）**：每次提交/领取/完成各开一个 SQLite 连接 + `BEGIN IMMEDIATE`。生产 PostgreSQL + 连接复用可显著改善，但未测量。
3. **SQLite 图后端 113 ops/s、查询 p95 7.4ms（仅 75 节点）**：`SqliteGraphStore` 每次操作都把整图载入内存（设计上文声明为小规模部署），随规模增长是 O(N) 退化。**生产必须用 Nebula/Neo4j**；本机无 Docker/Linux，无法测量真实图库。
4. **内存图与 API 延迟极低**（子图 p95 2.78ms，远低于 300ms 预算）——但这是内存后端 + 空载 + 本机回环，**不代表**生产三跳查询预算；§7.4 的 300ms 依赖 Flink 预聚合 + 缓存 + 真实集群。

## 尚未验证

- Kafka/NATS/Nebula/Neo4j 集群上的吞吐与时延（单机无法运行；见各组件文档的隔离联调记录）。
- 真实流量（镜像/Zeek/NetFlow 全量）下的端到端吞吐与背压。
- 并发多客户端、连接池、7×24 长稳、内存增长与 GC 行为。
- 生产 PostgreSQL 下的作业队列与证据登记吞吐（需用户提供数据库）。
- 与 3 人人工基线的 MTTD/MTTR 对比（M13）、混沌/故障注入（M15）与月度报告成功率（M18）。
