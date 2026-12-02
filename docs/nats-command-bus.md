# NATS 低延迟指令通道

对应设计 §4.2 L2、§6.2 消息总线、§5.8.2 快路径下发。本批把 `NatsCommandBus` 从占位替换为 **Core NATS** 生产驱动，并接入 `FastPathExecutor` 的远端 PEP 下发与回滚。事件持久化仍由 Kafka 承担；隔离真实 NATS 服务器联调（含断连/重连演练）已完成，生产集群、TLS/认证集群与容量验收尚未完成。

## 设计依据与边界

- §4.2 L2 要求事件通道与低延迟指令通道分离：Kafka 负责持久事件、消费位点与回放，NATS 只负责快路径请求/应答。
- §6.2 要求命令走 `aegis.cmd.*` 命名空间，具备发布确认、响应者 ack 与幂等键。
- §5.8.2 要求检测到处置的快路径在预算内完成下发；本地 PEP 不可达时可把命令下发到远端执行点。
- 本批只实现传输、ack 校验、生命周期与快路径接线。真实 PacketFence/Cilium/OpenZiti 系统接入、生产 NATS 集群与故障演练不在本批范围内，文档不把模拟或替身结果当成外部系统验收。

## 实现与语义

### Core NATS 而非 JetStream

- 使用 Core NATS 的 publish/subscribe 与请求/应答：`publish → flush 服务器确认`，`dispatch → reply inbox → 等待 ack`。不依赖 JetStream 的流、消费者、持久化或回放能力。
- 选择理由：低延迟快路径需要的是短超时、立即失败和明确的 ack，而不是消息堆积；NATS 掉线、超时或无响应者时，调用方应立即得到失败并进入回滚/人工升级，不能把未确认命令伪装成已执行。
- **JetStream 未实现**：没有持久流、durable consumer、重投或历史回放。命令的持久记录按设计由 Kafka 事件（`RESPONSE_DISPATCHED` / `RESPONSE_VERIFIED`）与审计链承担；NATS 总线自身不写持久存储，也不声称 exactly-once。当前批次的 NATS 传输与审计记录已接线，Kafka 双写与对账仍属后续工作。
- 命令幂等：上层契约要求指令 payload 携带稳定幂等键 `action_id`（快路径同时写入 `idempotency_key`），响应者必须按它去重。总线不解析业务 payload，也不代替业务侧实现幂等；超时后重试可能重复投递，调用方不得把“未收到 ack”当成“未执行”。
- NATS 不是通用事件后端：总线的 `publish`/`subscribe`/`dispatch` 均拒绝 `aegis.cmd` 命名空间之外的主题。生产部署应保持 `bus.backend=kafka` 与 `bus.command_backend=nats`；把全部事件后端切到 `nats` 会导致非指令主题被拒绝。

### 主题命名空间

| 规则 | 实现 |
|---|---|
| 允许范围 | 仅 `aegis.cmd` 本身及 `aegis.cmd.*` 子主题 |
| 字符集 | `[A-Za-z0-9_-]`，以 `.` 分段；不允许空段 |
| 通配符 | 禁止 `*`、`>`；主题必须是具体名称 |
| 长度 | ≤255 字符 |
| 校验位置 | `publish`、`subscribe`、`register_responder`、`dispatch` 统一校验 |
| 入站一致性 | 事件信封中的 `topic` 必须与 NATS `subject` 完全一致，否则计为失败并拒绝处理 |
| 每个主题的响应者 | 至多一个；后注册者覆盖前者，ack 的 `responder` 使用稳定限定名 |

### 发布确认（flush）

- `publish()` 先把 `Event` 序列化为紧凑 JSON（拒绝非有限值和超过 `nats_max_message_bytes` 的载荷），再交给会话层。
- 真实会话执行 `nc.publish(...)` 后调用 `nc.flush(timeout=bus.nats_publish_timeout_s)`；只有服务器确认后才返回并计入 `published`。发送或 flush 失败计入 `failed`，抛出 `EventBusError`，且**不计为已发布**。
- `publish()` 与 `dispatch()` 的 NATS headers 均携带 `event_id`、`schema_version`，有 `trace_id` 时一并携带（真实服务器联调已核对响应者侧收到）。
- **断连快速失败**：客户端未连接时 `publish`/`dispatch` 立即抛 `EventBusError`，指令不会进入 nats-py 重连缓冲——缓冲指令会在重连后被投递而 ack 无人接收（“报失败却执行”），或在重连耗尽后被静默丢弃（“报成功却丢失”）。已获服务器确认之后的断连属于网络固有不确定性，依赖指令幂等键与处置验证闭环兜底。
- 失败语义：异常消息明确为“投递状态不确定”，调用方不得据此推断命令未到达。严格确认只覆盖服务器已接收，不等于响应者已执行。

### 下发与 ack 信封

`dispatch(event, timeout_s=None)` 使用请求/应答：创建 `_INBOX.aegis.<uuid>` 回复主题，发布到 `aegis.cmd.<tool>` 并 flush，然后在 `timeout_s`（缺省 `bus.nats_request_timeout_s`）内等待 ack。

- **`timeout_s` 是端到端截止时间**：inbox 订阅、发布、flush 与 ack 等待共用同一预算（§5.8.2 下发 ≤300ms）；flush 只获得剩余预算，预算在任一环节耗尽都按传输失败处理，不允许把下发拉长到预算之外。
- **ack 优先于预算判定**：flush 越预算或失败时，若响应者 ack 已经到达（ack 经同一服务器回传，即证明送达与投递已发生），返回有效 ack 而不是误报"投递状态不确定"；仅在无 ack 时按失败分类。
- 超时无响应者抛 `CommandNoResponderError`（HTTP 503，`code=no_responders`）；flush 失败/超时、断连、预算耗尽等**传输失败抛 `EventBusError`**（两者严格区分，`nats-py` 的 flush 超时继承 `TimeoutError`，已被会话层明确归类）；ack 信封非法抛 `ValidationError`。

ack 为 JSON 对象，必须包含以下全部字段：

| 字段 | 类型 | 约束与含义 |
|---|---|---|
| `schema` | string | 固定为 `aegis.nats.ack` |
| `schema_version` | string | 固定为 `v1` |
| `event_id` | string | 必须与下发事件的 `event_id` 完全一致，防止串响应 |
| `accepted` | bool | 是否接受并执行；`true` 才可能映射为成功 |
| `responder` | string | 响应者的稳定限定名（默认 `module.qualname`），可用于审计定位 |
| `status` | string | 业务状态；缺省为 `accepted` 或 `rejected`，响应者可返回如 `applied` |
| `detail` | object | 附加结果或错误；响应者异常时至少包含 `detail.error` |

- 响应者返回 `None` 时自动生成 `accepted=true, status=accepted, detail={}` 的 ack；返回 dict 时可覆盖 `accepted`/`status`/`detail`/`responder`，类型非法会被拒绝。
- 响应者抛异常时不向调用方传播，而是转换为 `accepted=false, status=rejected, detail.error` 的 ack 并计数；ack 发送失败单独计入 `acks_failed`，不破坏消息循环。
- 缺少字段、schema/version 不符、`event_id` 不一致、字段类型错误或 ack 不是 JSON 对象，都会使本次下发失败且不计入 `dispatched`。
- ack 解析为严格 JSON：`NaN`/`Infinity` 等非有限值一律拒绝；ack 大小同样受 `nats_max_message_bytes` 约束。入站事件信封同样拒绝非有限值。

### 入站消息与 handler 预算

- 所有入站事件强制标记 `taint="untrusted"`；订阅方必须按不可信输入处理，不能直接信任来源、目标或参数。
- 单个 handler 异常被隔离并计入 `failed`，不影响同主题其他 handler、ack 回写或 NATS 连接；非法信封同样只计失败，不破坏订阅循环。
- 真实会话把入站回调放到事件循环之外的默认线程池执行，避免响应者在消息循环线程内同步等待 `publish/flush` 造成自锁。回调仍必须在下发预算内完成（§5.8.2：下发 ≤300ms、调度 ≤200ms）；图谱写入、LLM 调用、外部工单等重活必须自行卸载到独立线程/队列，禁止长时间占用回调。
- `drain()` 会等待本批消息的入站回调收尾后才返回；超过 `bus.nats_drain_timeout_s` 会明确报错，不伪装成干净关闭。

## 配置与启动

安装客户端：`pip install ".[nats]"`。`pyproject.toml` 的 `nats` extra 声明 `nats-py>=2.7,<3`；当前验证环境安装的是 2.16.0。`nats` 包按需惰性导入，构造 `NatsCommandBus` 本身不会联网，也不会导入客户端。

| 配置 | 默认值 | 说明 |
|---|---|---|
| `bus.command_backend` | `none` | `none`：指令复用 `event_bus`；`memory`：进程内联调；`nats`：独立 Core NATS 指令通道 |
| `bus.nats_servers` | `nats://localhost:4222` | 逗号分隔的服务器列表；集群/叶子节点地址在此配置 |
| `bus.nats_connection_name` | `campus-aegis` | 连接名，便于服务器侧识别 |
| `bus.nats_user` | 空 | 用户名认证；设置后必须同时设置密码 |
| `bus.nats_password` | 空 | 密码，SecretStr；由部署 Secret 注入 |
| `bus.nats_token` | 空 | Token 认证；与用户名互斥 |
| `bus.nats_creds_file` | 空 | NATS 凭据文件（JWT/creds）；与用户名/Token 互斥 |
| `bus.nats_tls_enabled` | `false` | 是否启用 TLS；production 档强制为 `true` |
| `bus.nats_ssl_ca_location` | 空 | 信任 CA 路径 |
| `bus.nats_ssl_certificate_location` | 空 | 客户端证书路径（可选双向 TLS） |
| `bus.nats_ssl_key_location` | 空 | 客户端私钥路径 |
| `bus.nats_ssl_key_password` | 空 | 私钥口令，SecretStr |
| `bus.nats_connect_timeout_s` | `5` | 建连与订阅建立超时 |
| `bus.nats_publish_timeout_s` | `2` | 发布后等待服务器 flush 确认的超时 |
| `bus.nats_request_timeout_s` | `1` | `dispatch` 等待 ack 的缺省超时；调用方可显式覆盖 |
| `bus.nats_readiness_timeout_s` | `2` | `/ready` 中 flush 探测超时 |
| `bus.nats_max_reconnect_attempts` | `60` | 最大重连次数；`0` 表示不重连 |
| `bus.nats_reconnect_delay_s` | `2` | 重连间隔 |
| `bus.nats_ping_interval_s` | `20` | 心跳间隔 |
| `bus.nats_drain_timeout_s` | `5` | 停止时 drain 与关闭的等待上限 |
| `bus.nats_max_message_bytes` | `1048576` | 单条消息上限（1 MiB）；发布/入站均校验 |
| `bus.nats_inbox_prefix` | `_INBOX.aegis` | 请求/应答的回复 inbox 前缀 |

部署模式 D1–D4 的配置均设置 `bus.command_backend: nats`，事件后端仍为 Kafka。

### 生产强制 TLS、认证与凭据组合

- `app.runtime_profile=production` 时 `bus.nats_tls_enabled` 必须为 `true`，**且必须配置认证方式**（user+password、token 或 creds 文件三者之一），否则构造总线即抛 `ConfigurationError`。指令通道不得匿名开放。
- 用户名认证必须同时提供非空密码；密码与用户名成对校验（只配置其一即拒绝启动）。
- `nats_token` 与 `nats_user` 互斥；`nats_creds_file` 与用户名/Token 互斥，且文件必须存在。凭据错误应在启动期失败，不能静默回退到匿名连接。
- **URL 内嵌凭据被拒绝**：`nats://user:pass@host` 形式的 `nats_servers` 直接抛 `ConfigurationError`，凭据必须走 `nats_user/nats_password`、`nats_token` 或 `nats_creds_file`（Secret 注入）；`aegis config show` 对 URL 内嵌凭据同样打码。
- 配置了任一 `nats_ssl_*` 参数但 `nats_tls_enabled=false` 会拒绝启动（防止运维误以为已启用 TLS）；客户端证书与私钥必须成对配置，私钥口令必须配套私钥。
- 启用 TLS 时可用 CA、客户端证书、私钥和私钥口令；当底层 `nats-py` 声明 `tls: ssl.SSLContext` 时构造等价 `SSLContext`，避免把字典误当上下文。
- `bus.nats_inbox_prefix` 必须符合主题语法且不得位于 `aegis.cmd` 指令命名空间内（防止 ack 回复主题与指令主题混淆）。
- 生产预检还要求服务器 `tls_required=true`、`auth_required=true`、版本 ≥2.2（headers 支持）、`server_info.headers` 不被显式关闭，且服务器 `max_payload` 不小于 `bus.nats_max_message_bytes`。

## 生命周期与就绪

- `start()`：幂等且全程持锁——并发 start 只会产生一个有效会话，避免旧会话与事件循环线程泄漏。启动后台线程 `aegis-nats` 及其独立 asyncio 事件循环，按配置建连；启动前注册的订阅与响应者会在启动后统一绑定。连接或任一订阅绑定失败都会**整体回滚**（关闭会话、清空状态），不留下"ready() 为 True 但部分主题永远无响应者"的半启动状态；修复后重试 start 可完整绑定。
- `stop()`：设置 stopping，先 `drain` 再 `close`，清空会话与订阅；drain/close 的超时或失败会向上抛出，不伪装成功。停止后 `publish`/`dispatch` 直接拒绝。两个特殊路径：响应者/处理器在自己的回调线程内触发 `stop()` 时跳过 drain 直接关闭（drain 等待的正是当前回调，会自锁；回调线程由会话层线程标记识别，真实服务器演练验证 0.00s 关停）；连接已因重连耗尽而 CLOSED 时同样跳过 drain，正常关停不误报失败。
- `ready()`：仅在已启动、未停止、会话状态为 `CONNECTED` 且一次 flush 在 `bus.nats_readiness_timeout_s` 内成功时返回 `true`；断连状态下 `flush` 本身会失败而不是空转成功。`/ready` 会同时检查事件总线与独立指令总线，任一未就绪返回 HTTP 503。
- 重连：客户端启用自动重连，参数为 `nats_max_reconnect_attempts`、`nats_reconnect_delay_s`、`nats_ping_interval_s`、`nats_connect_timeout_s` 与 `nats_drain_timeout_s`。断开/重连回调更新状态并累计 `disconnects`/`reconnects`；重连期间 `ready()` 为 `false`，`publish`/`dispatch` 快速失败。
- 入站回调运行在会话自有的专用线程池（`aegis-nats-cb`，不占用 nats-py 默认执行器）；事件循环收尾以 `shutdown(wait=False)` 释放线程池，超预算回调不会拖住 `aegis-nats` 线程退出（Python 3.11 默认执行器取消后仍会无超时 join，故必须使用自有执行器）。

## 快路径集成

`FastPathExecutor` 的动作执行顺序是：本地 PEP → 本地 MCP 工具 → 独立指令通道。只有本地既无对应 PEP、也无工具实现，且 `command_bus` 为 NATS 后端（`backend=="nats"`）时，才经 NATS 下发远端命令。`command_backend=none`/`memory` 时保持原来的 `skipped` 行为，不凭空成功（memory 是进程内联调后端，不具备请求/应答下发能力）。

- 下发主题为 `aegis.cmd.<tool>`，事件类型 `response_action`；payload 至少包含 `action_id`、`tool`、`target`、`params`、`budget_ms`、`record_id`、`idempotency_key`。
- 超时取动作预算（缺省 300ms）与 `bus.nats_request_timeout_s` 的较小值；到期未收到 ack 即失败，不无限等待。
- ack 翻译：`accepted=true` → 动作 `succeeded`，detail 记录 `channel=nats`、`responder` 和 ack 的 `detail`；`accepted=false` → `failed`，保留 `ack_status` 与 `detail`；无响应者 → `failed`，`reason=no_responder_within_budget_ms` 并记录 `budget_ms`；传输错误 → `failed`，`reason=transport`；ack 非法/未知通道异常 → `failed`（`reason=invalid_ack`/`unknown`）。传输失败与 ack 非法均标记 `uncertain=true`（指令可能已执行），上层不得据此重试而不经幂等键。
- 远端回滚通道的任何异常都被捕获并转为 `rollback_status=failed`，处置审计记录照常落盘，绝不从 `execute()` 逃逸。
- 验证失败且本地无可用的回滚 PEP/工具时，经 `aegis.cmd.<rollback.tool>` 下发 `response_rollback`，幂等键为 `<action_id>:rollback`。远端回滚成功才置 `rollback_status=succeeded` 与 `status=rolled_back`；失败则整体处置保持未闭环并进入人工升级，不把未确认的回滚计为成功。
- 远端 PEP 的 ack 是平台内部契约，不证明对方真实执行成功；真实 PacketFence/Cilium/OpenZiti 接入属后续批次。当前 PEP 实现默认 `stub` 模式为 `simulated`，真实模式会抛 `NotImplementedCapabilityError`，不能冒充已接入。

## 运维与预检

```text
pip install ".[nats]"
python -m campus_aegis.platform.nats_admin check
python -m campus_aegis.platform.nats_admin provision
```

- `check` 连接配置的服务器，输出稳定的 JSON：`server`、`subjects`、`checks`，必要时附 `notes`。它会校验指令主题命名空间、服务器 `max_payload` 与配置上限的关系；production 档还会校验 `tls_required`、`auth_required`、版本（≥2.2）与 headers。真实会话连接后从服务器 INFO 协议捕获能力信息（兼容 `nats-py` 2.x 的 `_server_info`）。
- `provision` 明确失败：Core NATS 使用请求/应答，不存在需要预创建的主题，工具不会假装外部系统已被修改。
- 集成测试：设置 `AEGIS_TEST_NATS_SERVER`（逗号分隔的服务器 URL）启用 `tests/test_nats_integration.py`；`AEGIS_REQUIRE_NATS_TESTS=1` 时未配置服务器会直接失败而不是跳过。测试必须使用明确隔离的 NATS 服务器，不能拿共享或生产实例做破坏性验证。
- 联调编排脚本位于 `var/tmp/verify/nats/`（`run_nats_verify.py` + `reconnect_drill.py`），覆盖集成测试、真实预检与断连/重连演练，结果落盘 `var/tmp/verify/nats_integration.txt`。

## 运行状态

`NatsCommandBus.stats()` 与 `/health` 的 `command_bus.stats` 暴露以下键：

| 键 | 含义 |
|---|---|
| `published` | 已获服务器 flush 确认的发布数；不等于消费或执行完成 |
| `delivered` | 入站订阅者成功处理次数（含响应者成功产生 ack） |
| `failed` | 发布失败、入站解析/handler 失败、响应者异常等累计失败数 |
| `dispatched` | 收到并通过校验的 ack 数 |
| `dispatches_failed` | 下发失败总数（超时、无响应者、传输失败、ack 非法） |
| `no_responders` | 超时或服务器 503 无响应者的次数 |
| `acks_sent` | 成功回写 ack 的次数 |
| `acks_failed` | ack 序列化或回写失败的次数 |
| `topics` | 已注册 handler/responder 的去重主题数 |
| `reconnects` | 底层重连回调次数 |
| `disconnects` | 底层断开回调次数 |
| `connected` | 当前会话是否 `CONNECTED`（1/0） |

`/ready` 使用实时 `ready()` 检查，不读取累计计数；累计数只用于观察与排障。

## 实测

2026-11-17，本地 Windows 验证环境：

- 客户端 `nats-py 2.16.0` 装入项目 venv；服务器为官方 `nats-server v2.11.3` Windows 二进制（压缩包 SHA-256 `553b61ad3581c28a93eb039f0167efc4470fb3ec3a5cff9570545eb5f57acf25` 与官方校验和一致），固定版本用于回归，不作为最新生产版本推荐。
- 全量 Python：**425 passed，21 skipped**（11 PostgreSQL、3 Kafka、6 NATS 真实服务器、1 Presidio 可选集成未配置而跳过），ruff 检查 0 违规。
- 隔离真实 NATS（随机端口、仅 127.0.0.1 监听、单节点、无真实业务数据）：
  - `tests/test_nats_integration.py` **6 项通过**：发布服务器确认与就绪、真实请求/应答全链路 ack、无响应者分类、headers 保留（发布与下发两条路径，响应者侧核对）、停止 drain、production TLS/认证与命名空间校验。
  - `nats_admin check` 连接真实服务器成功读取能力信息（version 2.11.3 / max_payload 1048576 / headers=true），主题清单逐项校验通过。
  - 断连/重连演练 **6 项通过**：上线发布/下发；杀服务器后 `ready()=False`、`publish`/`dispatch` 快速失败（不计 published）；同端口重启后自动重连（disconnects=1/reconnects=1）并恢复下发 ack；重连后 drain 关停；重连耗尽后 `stop()` 不误报 drain 失败；回调线程内 `stop()` 0.00s 快速关停（跳过 drain，无自锁，停止后发布被拒）。
- 上述真实服务器结果均记录于 `var/tmp/verify/nats_integration.txt`；演练辅助脚本在 `var/tmp/verify/nats/`。联调使用的是未启用 TLS/认证的单节点服务器，**不构成生产集群验收**。

## 尚未验证

- JetStream 持久化、durable consumer、历史回放与重投：明确未实现。
- 三节点 NATS 集群、叶子节点、跨机故障切换、集群内服务器重启与网络分区下的重连行为（单节点重启演练已通过）。
- 生产 TLS/mTLS 集群、真实 CA/证书轮换、认证凭据失效与 ACL 拒绝路径（生产档的 TLS+认证配置校验与预检门槛已实现并通过替身测试，未在真实 TLS 集群上运行）。
- 真实故障演练：drain 超时、broker 断电、磁盘/内存耗尽、跨机消息丢失与重复。
- §5.8.2 的 300ms 下发预算和 200ms 调度预算在真实负载、真实网络与真实远端 PEP 下的表现（端到端截止语义已实现，未经负载验证）。
- 真实 PacketFence、Cilium、OpenZiti 接入与执行确认；当前只有 stub 行为与 NATS ack 契约。
- 吞吐/容量、多实例并发、7×24 长稳与压力/混沌测试。
- NATS 命令与 Kafka 持久事件、审计链之间的双写、对账与故障补偿。
