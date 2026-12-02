# Kafka 总线与消费恢复

对应设计 §4.2 L2、§5.2.3 CDC、§5.9 持久化采集及 §7.3/7.4。此批替换 Kafka 占位驱动，串联已实现的证据 outbox 与真实 broker；NATS 低延迟指令通道已实现并完成隔离真实服务器联调，见 [NATS 指令通道](nats-command-bus.md)，其生产集群验收仍未完成。

## 实现与语义

- `platform/kafka_bus.py` 使用 confluent-kafka Producer/Consumer，按 [官方客户端契约](https://docs.confluent.io/platform/current/clients/confluent-kafka-python/html/index.html) 等待 delivery callback，并仅在 broker 确认成功后返回。`acks=all` 与幂等 producer 强制启用；大小超限、非有限 JSON、队列拥塞、超时或 broker 拒绝均不计为已发布。
- 主题必须显式预创建。启动前验证订阅主题，首次发布验证目标主题；生产配置要求 TLS，元数据检查配置的分区数与至少三副本。Topic 的 min.insync.replicas 由下述独立预检工具检查，应用启动本身不代替该检查。实际三副本故障演练仍未完成。
- 消费关闭自动提交与自动 offset 存储，使用 earliest 和 read_committed。仅在所有本进程注册处理器完成后同步提交当前消息的 offset。任何处理失败、非法信封、主题不一致或提交错误都不跳过该消息；回退到失败 offset 并重试，无法 seek 时关闭并重新加入组。
- 无法解析的消息会阻塞对应分区，保留调查机会，不会自动丢弃或伪造成功。后续需加消费隔离/死信调查工作台与告警。
- 入站事件强制 untrusted。不同主题/consumer group 是独立消费域；同一组的所有实例必须注册相同处理器集合，不能用同一 group 混合运行不同业务消费者。当前代码不自动比较跨实例处理器清单，部署需保持配置一致。
- `platform/consumer_inbox.py` 在 PostgreSQL 统一业务库或独立 SQLite 中保存成功回执与在途租约，按 group/topic/event_id/处理器稳定限定名识别。同 ID 对应不同内容会拒绝确认；相同已成功内容不重复调用处理器。
- 回调外使用短事务获取、续租和确认。回调期间不持有业务数据库写锁，允许处理器写入同一业务库；并发相同事件不同时获得处理租约。回调失败释放租约，超期可重新领取，旧令牌不能写成功回执。
- 图谱副作用与回执不是跨数据库原子事务。若图谱已写、回执未提交就崩溃，处理器仍可能重执行，因此每个处理器必须幂等。回执也不等于全平台 exactly-once。

CDC 写入异常现在向总线上抛，不再吞掉失败。带源事件 ID 的 IP 绑定使用稳定边 ID 与源事件时间，较旧 IP 分配不能回退较新绑定；网络会话节点使用完整 event_id，避免截断碰撞。这里并未完成所有画像/检测/处置处理器的幂等验收。

## 配置与启动

安装驱动：`pip install '.[kafka,postgres]'`。API/worker Dockerfile 已加入这两个 extra；当前机器无 Docker 引擎，未实际构建镜像。

| 配置 | 说明 |
|---|---|
| `bus.backend=kafka` | 实际 Kafka 驱动；本地 profile 的默认值仍是 memory，可用环境变量显式覆盖 |
| `bus.kafka_bootstrap_servers` | 受控 broker 地址列表 |
| `bus.kafka_group_id` | 同一消费业务的稳定组 ID，默认 campus-aegis-cdc |
| `bus.kafka_client_id` | 客户端标识 |
| `bus.kafka_security_protocol` | PLAINTEXT/SSL/SASL_PLAINTEXT/SASL_SSL；production 仅允许 TLS 选项 |
| `bus.kafka_sasl_mechanism` | PLAIN、SCRAM-SHA-256 或 SCRAM-SHA-512 |
| `bus.kafka_username`、`bus.kafka_password` | SASL 凭据，密码使用 SecretStr 与部署 Secret 注入 |
| `bus.kafka_ssl_ca_location` | 信任 CA |
| `bus.kafka_ssl_certificate_location`、`bus.kafka_ssl_key_location`、`bus.kafka_ssl_key_password` | 可选双向 TLS 证书与私钥配置 |
| `bus.kafka_publish_timeout_s` | 发布确认超时，默认 30 秒 |
| `bus.kafka_readiness_timeout_s` | 就绪探测超时，默认 2 秒 |
| `bus.kafka_poll_timeout_s`、`bus.kafka_consumer_retry_delay_s` | 轮询与消费失败退避，默认 0.5 / 2 秒 |
| `bus.kafka_handler_lease_s` | 消费处理租约，默认 60 秒并定期续租 |
| `bus.kafka_max_message_bytes` | 默认 1 MiB，部署时应与 broker 上限对齐 |
| `bus.kafka_max_poll_interval_ms` | 默认 300000，需覆盖合法处理时长 |
| `bus.consumer_state_path` | 未配置 PostgreSQL 时的回执库，默认 var/bus/consumer.sqlite3 |

回执 SQLite 与图谱 SQLite 必须使用不同文件，避免跨连接锁等待。生产多实例需共享业务回执库和同一持久化图数据库；不可把消费者成功回执写进持久化库、图数据却留在进程内内存。平台启动已禁止 Kafka CDC 搭配 memory 图。清空或重建图数据库时，需要设计新的消费组/回执域并重放，不能继续沿用旧成功回执。

同一 handler 的稳定标识来自 module.qualname；部署算法改版需要明确是否使用新组重建。新增处理器若需要历史回放，也要建立独立回放/消费组，不应假定旧提交位点会重读。

## 显式主题预创建和预检

使用配置好的独立运维身份执行，业务服务不在启动过程中自动创建/修改主题：

```text
python -m campus_aegis.platform.kafka_admin provision
python -m campus_aegis.platform.kafka_admin check
```

可重复提供 `--topic` 限定主题；默认选择事件枚举中的 Kafka 主题，排除 NATS 低延迟指令主题。创建使用配置的分区和副本数，设置 min.insync.replicas；已有主题不会自动扩容或降低参数。production 创建要求至少 24 分区、三副本，预检要求 min.insync.replicas≥2；工具返回实际元数据，冲突/ACL/代理错误明确失败。这个检查不构成吞吐量或跨机灾备证明。

## 运行状态

`stats()` 区分 published、成功处理器调用、重复回执、消费失败、committed 和阻塞分区。published 只代表 broker 已接收，不等于消费完成。`/ready` 现在调用实时总线检查，Kafka 未启动、broker/主题不可用、消费线程未运行或存在阻塞分区时返回 HTTP 503；`/health` 保持存活摘要。这个就绪检查仍不覆盖全部外部模型和第三方基础设施。

## 实测

- 官方 Apache Kafka 3.9.1 压缩包 122110298 字节，按 [Apache SHA-512](https://archive.apache.org/dist/kafka/3.9.1/kafka_2.13-3.9.1.tgz.sha512) 校验；用于固定版本回归，不作为最新生产版本推荐。
- Windows 本机 Java 23.0.2，独立随机目录、随机端口、仅 127.0.0.1 监听的 KRaft broker，单节点/单副本，无真实业务数据。
- 真实 Kafka 3 项通过：outbox → broker → CDC（首写失败后重试）、重复回执跳过；处理成功但 offset 未提交时重启消费者并恢复；显式主题创建及实际元数据预检。日志 `var/tmp/verify/kafka_integration.txt`。
- 隔离 PostgreSQL 13 项通过，包含回执处理器再次写同库、回执持久化与重复保护；日志 `var/tmp/verify/postgres_integration.txt`。
- 全量 Python 347 passed、15 skipped（11 PostgreSQL、3 Kafka、1 Presidio 可选集成）；一个第三方弃用警告。日志 `var/tmp/verify/kafka_pytest.txt`。相关 Ruff 检查通过。
- 测试运行辅助脚本位于 `var/tmp/verify/`，固定包不是业务依赖。Windows Oracle javapath 启动器会产生子 JVM，辅助脚本现通过 java.home/bin/java 直接启动以便完整关闭；初次留下的两个本轮测试子进程已按其精确配置路径清理。

可设置 `AEGIS_TEST_KAFKA_BOOTSTRAP` 启用独立 broker 集成测试，`AEGIS_REQUIRE_KAFKA_TESTS=1` 会在未配置时失败；必须使用明确隔离的测试 broker，测试会创建独有的一小时保留主题。未提供服务时离线套件明确跳过，不将 mock 结果当成真实集群结果。

尚未验证：三副本/TLS/SASL 集群、broker 断电与网络分区、磁盘耗尽、跨机消费接管、7×24 压力/混沌、全业务消费者、Flink、NATS 生产集群。M15/M16/M19 整体验收保持未完成。
