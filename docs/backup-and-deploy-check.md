# 备份恢复与部署就绪检查

对应设计 §7.5（备份演练、运维交付）与 §4.5（"3+1" 部署模式）。本批新增两个可直接用于运维的工具：`aegis backup` 与 `aegis deploy check`。

## 备份与恢复（`aegis backup`）

```bash
aegis backup create  --target /backup/aegis-20261118
aegis backup verify  --source /backup/aegis-20261118
aegis backup restore --source /backup/aegis-20261118 [--force]
```

### 备份范围

| 类别 | 内容 | 方式 |
|---|---|---|
| 数据库 | jobs / evidence / audit / identification / cursors / approvals / sessions / consumer_inbox | SQLite **在线备份 API**（一致性快照，不动 WAL） |
| 图谱 | `graph.backend=sqlite` 直接快照；nebula/neo4j 调 `graph.snapshot_tool export` | 后端相关 |
| 模型产物 | `var/models/<version>/`（manifest、pkl、特征契约） | 文件复制 |
| 配置 | `config/` 全目录（settings/部署模式/策略/报表模板/剧本/任务契约） | 文件复制 |

**不在范围（如实声明）**：PostgreSQL 业务库（用数据库原生 PITR）、Kafka/NATS/MinIO/immudb 等外部中间件数据、运行中进程状态。备份前应在维护窗口停止写入。

### 完整性

- 清单 `manifest.json`（schema `campus_aegis.backup.v1`）记录每个文件的相对路径、类型、SHA-256、字节数、来源路径，以及版本号、部署模式、时间戳与警告（例如 PostgreSQL 未覆盖、某库不存在、内存图后端无数据）。
- 备份目录**原子生成**（临时目录 → rename）；目标非空时拒绝。
- `verify` 逐条校验存在性/大小/哈希；`restore` **先全量校验再写盘**，任一条不符即中止。
- `restore` 默认拒绝覆盖已存在文件，必须 `--force`；路径映射回**当前配置**（而非清单中的绝对路径），并做目录穿越防护，避免恢复任意文件。

### 实测（2026-11-18，本机）

- 真实项目备份：34 个文件、清单校验通过（warnings 如实列出不存在的库与内存图后端）。
- 恢复：无 `--force` 时正确拒绝并列出冲突文件；`--force` 完成覆盖。
- 单元测试 6 项：创建/校验/篡改检测/冲突拒绝/强制恢复往返/非空目标拒绝。

## 部署就绪检查（`aegis deploy check`）

```bash
# 检查当前模式（local 档会明确提示覆盖行为）
aegis deploy check
# 生产配置检查 + TCP 连通性探测
AEGIS__APP__RUNTIME_PROFILE=production aegis deploy check --mode d1_center_private_cloud --probe
```

检查项与三种状态：

- `ok`：本地可验证且满足（部署文件加载、策略/模板/剧本/任务资产、存储目录可写、版本）；
- `failed`：本地即可判定的违规（production 仍用 memory 图 / memory 总线 / echo 模型 / 内存审计、认证被关闭、资产缺失）；
- `unverified`：依赖外部系统且未探测或不可达——**不代表通过**。

关键诚实约束：`local` 档会强制内存/桩覆盖部署文件中的生产后端，此时结果不代表生产配置，检查结果显式标记 `config.runtime_profile=unverified` 并提示设置 `AEGIS__APP__RUNTIME_PROFILE=production`。

### 实测

| 场景 | 结果 |
|---|---|
| local（四模式） | 12 ok / 0 failed / 1 unverified（未配置 L1 模型），四模式均可加载 |
| production D1 | 17 ok / 0 failed / **5 unverified**：L1 模型目录、Kafka、NATS、Nebula、vLLM 私有模型（未探测） |
| `--probe` 指向不可达端点 | 标记 `unverified` 并给出 unreachable 原因（TCP 连通性 ≠ 协议/认证/容量验收） |

## 尚未验证

- 生产 PostgreSQL 的备份/恢复（本工具不覆盖，需用 pgBackRest/原生 PITR 并单独演练）。
- 真实 Nebula/Neo4j 快照导出到备份目录的端到端（需真实集群）。
- 备份恢复后的完整服务回归（本次验证到数据文件与审批数据可读；未做全量业务回归）。
- 大规模数据（亿边图、百万审计记录）的备份耗时/空间/窗口评估。
- 跨机器恢复、密钥/证书轮换与备份介质加密（建议在部署 Secret 管理内处理）。
- K8s 清单的实际滚动升级/回滚演练（本机无 Docker/K8s，未执行）。
