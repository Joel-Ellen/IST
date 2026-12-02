# Presidio 接入与持久化事件投递

对应设计 §4.2 数据治理、§5.9 隐私和采集留存，以及 §7.3 对账。此批完成实际 HTTP 客户端与原子 outbox，不等于整个生产数据总线或 PII 效果验收完成。

## 脱敏服务

`ingestion/governance/presidio.py` 调用实际 Analyzer 的 `GET /supportedentities?language=…` 和 `POST /analyze`。接口依据 [官方 OpenAPI](https://raw.githubusercontent.com/microsoft/presidio/main/docs/api-docs/api-docs.yml) 与 [Analyzer 服务实现](https://raw.githubusercontent.com/microsoft/presidio/main/presidio-analyzer/app.py) 核对。客户端不调用公开演示服务，不自动下载模型；使用操作员配置的内网服务。

Analyzer 返回实体及文本偏移，本地再处理学工号、身份证和宿舍等校园模式。合并重叠范围后，使用 HMAC-SHA-256 生成带密钥版本标识的稳定假名。采用设计允许的 `consistent_hash` 路径，不冒充 AES-FF1；配置 `ff1` 时明确拒绝。相同密钥与实体类型下可跨表关联，密钥或实体分类变化会改变假名；已保存历史不会自动重写，需要另行制定迁移计划。

结构化身份字段也处理数值型内容；嵌套对象、列表和对象键都经过脱敏，字段名冲突时拒绝处理。已生成假名再次处理保持稳定。生产环境禁止使用 `stub/off`，需要至少 32 字节的密钥；密钥必须通过部署的 Secret/KMS 注入，不放入源码、示例账号或日志。平台停机和 worker 退出会关闭已创建连接池。

配置项：

| 配置 | 用途 |
|---|---|
| `compliance.masking_backend=presidio` | 选择实际客户端 |
| `compliance.presidio_endpoint` | Analyzer 服务 base URL，可包含受控路径前缀，不允许 URL 内嵌凭据 |
| `compliance.presidio_language` | 默认 zh，服务端必须真实安装对应语言模型与识别器 |
| `compliance.presidio_api_token` | 可选服务代理 Bearer 凭据，SecretStr 脱敏输出 |
| `compliance.fpe_mode=consistent_hash` | 此批实现的带密钥假名化 |
| `compliance.pseudonymization_key` | 至少 32 UTF-8 字节的专用随机密钥 |
| `compliance.pseudonymization_key_id` | 假名版本标识，默认 v1，不保存密钥本身 |
| `compliance.presidio_score_threshold` | 默认 0.35，需要以真实标注数据校准 |
| `compliance.presidio_timeout_s` | 默认 10 秒，连接与响应超时 |
| `compliance.presidio_max_text_chars` | 单文本处理上限，默认 100000 |
| `compliance.presidio_max_response_bytes` | 流式响应上限，默认 1 MiB |

服务部署应在受控网络中使用受信 TLS/服务认证，且关闭包含原文的服务日志。本代码不会替代服务端的安全部署。客户端禁止重定向、忽略环境代理、限制响应大小；能力缺失、非 200、超时、错误 JSON、非法 Unicode 偏移／置信度／实体类型均返回 `masking_unavailable`，不把原文传给下游，也不降级至 stub。正则覆盖与 NER 都存在误报/漏报，必须现场评估。

## 原子保存与恢复

evidence 第 2 版迁移新增 `evidence_outbox`。采集事件的脱敏证据与待投递事件在同一数据库事务中提交；outbox 插入失败时证据写入一起回滚。事件信封中的 key、trace、headers 和扩展元数据也经过脱敏，强制标记 untrusted；保存事件的 payload 与证据一致，并携带证据摘要。

投递流程：

1. 原子领取 pending 项或过期租约，生成唯一令牌并增加尝试次数。
2. 校验事件摘要、证据摘要、ID、payload 和 `evidence_sha256` 的对应关系。
3. 发布到总线；成功后仅用当前租约令牌把状态改为 sent。旧 worker 不能确认已被回收的租约。
4. 故障按指数退避重试，超过尝试次数保留为 dead；摘要错误直接保留为 dead。错误台账只存错误码。
5. 已提交项不会被采集进程的内存去重状态误删或替换；返回给 CLI/下游的是保存后的脱敏信封，pending 不会被计成已发布。

配置 `evidence.delivery_lease_s` 默认 60 秒，`delivery_retry_delay_s` 默认 5 秒，`delivery_max_attempts` 默认 10 次。租约过期或“代理已接收、确认前进程退出”可能造成重复，消费者必须按 event_id 幂等。这里是至少一次投递策略，sent 仅表示 publish 已返回，不能当成所有消费者或图谱已处理成功。事件来源重新生成新 ID 的重复采集还需要后续游标／稳定源 ID 管理。

`worker.py` 每轮检查一个 outbox 项并继续业务任务；`--once` 最多处理一个就绪工作项。独立 worker 禁止向 memory 总线投递并确认，避免发布到自身内存造成假成功。后续已实现 Kafka 驱动及真实单节点恢复联调（见 [Kafka 总线](kafka-event-bus.md)），NATS 仍未实现；不可用时 outbox 保留记录，不会假装已发送。已有历史证据没有足够信封信息，不会自动补造并重新发布。

## 运维 API

只有 auditor 可用，继续执行真实认证、PDP、浏览器 CSRF 与同源检查：

- `GET /api/v1/evidence/deliveries?limit=20&offset=0`：返回状态汇总、尝试次数、下次时间和错误码，不暴露事件内容或租约令牌。
- `POST /api/v1/evidence/deliveries/{id}/retry`：仅允许 dead 项重新排队，并记录操作者审计；不删除原证据，原数据完整性问题仍需调查／恢复。

运维页面尚未接入，本批可通过 API 查询。后续需补总线驱动、投递指标与容量、死信告警、消费确认与数据双写对账。

## 验证边界

本批最终 Python 全量：335 passed、11 skipped（10 项 PostgreSQL 可选测试、1 项真实 Presidio 可选测试）、一个第三方弃用警告；隔离 PostgreSQL 实例另跑 12 passed。日志为 `var/tmp/verify/masking_outbox_pytest.txt` 和 `var/tmp/verify/postgres_integration.txt`。相关 Ruff 检查通过，本批无前端变更。HTTP 契约测试用明确标注的隔离测试 transport，验证中文偏移、实体映射、HMAC、错误响应和失败不落库；这些不能证明真实中文 NER 模型的效果。可通过 `AEGIS_TEST_PRESIDIO_ENDPOINT` 和可选 `AEGIS_TEST_PRESIDIO_LANGUAGE` 开启真实服务测试；未提供服务时明确跳过。真实服务测试目前只验证连接、能力契约与脱敏链路，不是全量 NER 精度验收。

outbox 测试覆盖同一事务回滚、并发领取、过期回收、旧令牌拒绝、跨实例恢复、死信重试、信封篡改、采集失败和审计员权限；真实 PostgreSQL 另执行并发／租约契约。未执行外部 Kafka、进程强杀混沌或容量压测，完整目标仍保持进行中。
