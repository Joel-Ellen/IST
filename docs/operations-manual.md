# 运维手册（安装 / 升级 / 备份 / 排障）

对应设计 §8/§9 交付物与 §7.5 运维。适用：Linux/Windows 单机或虚拟机部署；
K8s/Docker 清单在 `deploy/`（本机无 Docker/K8s，**未实际部署验证**）。

## 1. 前置条件

- Python ≥ 3.10（验证环境 3.11）；内网需自备依赖轮子或镜像源；
- 外部中间件按部署模式准备：Kafka（事件）、NATS（指令）、Nebula/Neo4j（图谱）、
  PostgreSQL（业务库）、MinIO/immudb/ClickHouse/ES/Milvus（按需）；
- **无外部中间件也可启动**：`app.runtime_profile=local` 使用内存/桩实现（仅联调，不是生产）。

## 2. 安装

```bash
# 从发布包安装（先校验完整性）
aegis release verify --path /opt/aegis-release
python -m venv /opt/aegis/venv
/opt/aegis/venv/bin/pip install --no-index --find-links /opt/aegis-release/dist campus_aegis
# 需要 Kafka/PostgreSQL/图库/Casbin 时安装 extras（离线环境自备轮子）
/opt/aegis/venv/bin/pip install 'campus_aegis[kafka,postgres,graph,policy]'

aegis version          # 版本与 schema revision
aegis deploy check     # 配置/资产/外部依赖（unverified 不等于通过）
```

首次启动会自动创建 SQLite 表（任务/证据/审计/识别/游标/审批/会话）并执行迁移校验
（schema 校验和不符会拒绝启动）。

## 3. 配置与密钥

- 配置优先级：内置默认 < `config/settings.yaml` < `config/deployment/<mode>.yaml` <
  `AEGIS__<SECTION>__<KEY>` 环境变量（YAML 字面量）。
- **密钥一律经环境变量注入，不写入文件**：
  `AEGIS__LLM__CLOUD_API_KEY`、`AEGIS__COMPLIANCE__PSEUDONYMIZATION_KEY`、
  `AEGIS__BUS__KAFKA_PASSWORD`、`AEGIS__EVIDENCE__...` 等；`aegis config show` 自动打码。
- 生产档硬校验：API 必须 token 认证、审计不得为 memory、脱敏不得为 off、图不得为 memory、
  总线不得为 memory、模型不得为 echo；NATS 必须 TLS + 认证。

## 4. 账号与访问

```bash
# 交互式创建用户（无内置账号）
python -m campus_aegis.api.sessions create --username auditor --role auditor
python -m campus_aegis.api.sessions disable --username auditor
```

角色：`orchestrator / scout / assessor / sentinel / responder / auditor`；菜单可见性由
PDP 同一策略计算，后端始终强制（403 即无权限，不是前端 bug）。

## 5. 启动与探针

```bash
aegis serve --host 0.0.0.0 --port 8080      # 北向 API（附录 D）
aegis worker                                 # 独立 worker（识别/对账/报告任务）
```

| 探针 | 含义 |
|---|---|
| `GET /health` | 存活 + 子系统摘要（含 `started` 真实生命周期） |
| `GET /ready` | 就绪：核心服务装配 + 事件总线实时检查 + 指令总线检查；任一失败 503 |
| `GET /api/v1/audit/verify` | 审计链一致性（篡改触发最高级告警） |

## 6. 备份与恢复

```bash
aegis backup create  --target /backup/aegis-$(date +%F)
aegis backup verify  --source /backup/aegis-2026-11-19
aegis backup restore --source /backup/aegis-2026-11-19 [--force]
```

- 备份前在维护窗口停止写入；恢复默认拒绝覆盖，必须 `--force`；
- 覆盖范围：8 个 SQLite 库 + 图谱（sqlite 复制/生产后端快照导出）+ 模型 + 配置；
- **PostgreSQL 不在工具范围**：使用数据库原生 PITR；MinIO/Kafka 数据另行备份。

## 7. 升级与回滚

1. 备份（上节）并记录 `aegis version`；
2. 停止 `serve` 与 `worker`；
3. 校验新发布包 → 安装新 wheel（建议新建 venv 并切换启动脚本）；
4. 启动后检查 `/health`、`/ready`、`aegis deploy check`、关键页面；
5. 回滚：切回旧 venv/旧 wheel，恢复备份目录（schema 只向前迁移，跨大版本回滚需恢复数据库备份）。

## 8. 常见故障排除

| 现象 | 排查 |
|---|---|
| `/ready` 503，`bus_ready=false` | Kafka/NATS 不可达、主题未预创建、消费线程未运行或存在阻塞分区；查 `stats()` 与 broker 日志 |
| `/ready` 503，`command_bus_ready=false` | NATS 断连/未认证/未启 TLS；`aegis deploy check --probe`，检查 `nats_admin check` |
| 401/403 | token/会话过期、CSRF 缺失（写操作需 `x-csrf-token`）、PDP 拒绝（默认拒绝，查角色策略） |
| 证据读取 403 | 角色/用途不匹配（restricted 需 auditor + audit 用途） |
| 识别结果 `needs_human_review` | 置信度低于 τ / 引用核验失败 / 行为基线冷启动（`baseline_warmup`） |
| 报告 `degraded` | LLM 不可用或段落引用核验未通过（有意为之：无出处断言不进入报告） |
| 采集积压 | 检查 `ingest_pipeline.stats()` 的 `rejected` 与证据投递 outbox 状态；确认 `ingestion.batch_evidence=true` |
| 环形缓冲 `dropped` 增长 | 本地磁盘缓冲容量不足（`compliance.ring_buffer_max_mb`）；上游 Kafka 不可用时间过长 |
| 审计校验 `consistent=false` | **最高级告警**：停机取证，检查数据库文件与备份完整性，不要继续写入 |

## 9. 安全核查清单

- [ ] `app.runtime_profile=production` 且 `aegis deploy check` 无 `failed`
- [ ] API `auth_mode=token`、`session_cookie_secure=true`、HTTPS 终止由网关完成
- [ ] 密钥全部经 Secret/环境变量注入，仓库与发布包内无明文
- [ ] NATS/Kafka 使用 TLS（+SASL/mTLS），图库凭据非默认
- [ ] 备份目录访问受控、SHA256 清单与传输通道分离保管
- [ ] 审计链定期 `verify`，发现不一致立即告警

## 10. 尚未验证（如实声明）

- Docker/K8s 实际部署、滚动升级与滚动回滚（本机无 Docker/K8s）；
- PostgreSQL 备份/恢复演练、Kafka 三副本/TLS 集群、NATS 生产集群；
- 7×24 长稳、容量与混沌演练；真实外部系统（Suricata/Wazuh/PEP/immudb/Milvus 等）接入。
