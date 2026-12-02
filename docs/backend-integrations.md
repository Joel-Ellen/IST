# 外部系统接入批次（PEP / Wazuh / vLLM / 中文 PII 评估）

四类外部集成已有真实客户端与回环线级测试；Cilium、OpenZiti 和 Wazuh 已进一步完成部分本机真实服务验证。完整生产验收尚未完成，各项边界和最新证据见第 5 节。

## 1. 三类 PEP 真实客户端（§5.8.2）

| PEP | 真实动作 | 回滚 | 验证 |
|---|---|---|---|
| PacketFence（接入网层） | `GET /api/v1/node/{mac}` 读原 VLAN → `POST …/reassign_vlan` 切隔离 VLAN；Basic 认证 | 写回原 VLAN（进程内缓存；重启后需 `restore_vlan`） | 重读节点 VLAN 与隔离 VLAN 比对 |
| Cilium（主机层） | Kubernetes API 管理 `CiliumNetworkPolicy`：GET→PATCH（已存在）/POST（不存在）；可用 `policy_spec` 覆盖、`deny` 指定出向允许的 CIDR | 已有策略通过 JSON Patch 内容前置检查恢复原 spec；新建策略检查内容和 UID，使用 UID/resourceVersion 删除前置条件 | 单节点真实 Pod HTTP 已验证隔离及恢复；跨节点待验收 |
| OpenZiti（会话层） | 默认 zt-session 管理认证；旧式服务会话 DELETE；OIDC 显式 revocation_type/revocation_target 创建吊销记录 | **不可逆**（明确返回 `not_implemented`；重新认证仍可能成功） | 旧式控制器 404；OIDC 真 SDK 原连接延迟停止响应，重新认证成功，未达到持续隔离 |

- 配置：`zerotrust.pep.*`（端点、凭据 Secret、TLS/CA、超时）；`backend=real` 时缺配置在**构造期**抛 `ConfigurationError`。
- 失败返回 `failed` 回执（含错误与目标），不抛异常，快路径按失败进入验证/回滚。
- 测试：`tests/test_pep_clients.py` 5 项（认证头、创建/更新、幂等、验证、回滚、错误与必填配置）。
- **未验收**：真实 PacketFence；Cilium 跨节点/生产拓扑；OpenZiti 数据面终止、真实 JWT 与生产权限；三 PEP 跨机联合演练。

Cilium 真实注册路径已接审计 prepared/applied 检查点，prepared 写入失败时阻止修改。测试经真实 SQLite 重开读回 applied 动作，并用新 PEP 实例通过回环 HTTP 恢复原 spec。更新已有策略时传递读取到的 resourceVersion，供 Kubernetes 检查并发更新。当前 PEP 回归 12 passed，ruff 通过。自动发现恢复任务、仅 prepared 的不确定提交、真实 Kubernetes 并发行为仍待完成。

生产处置验证要求工具成功执行并明确返回 observed，缺工具、模拟或缺观测值均不能通过。net.check_reachability 提供显式 probe_host/probe_port 的 TCP 探测，连接成功为 reachable，明确拒绝为 unreachable，其余网络错误为 unknown。Windows 回环实测临时监听端口返回 reachable，关闭监听后的 1 秒探测返回 unknown，证据 `var/local-lab/bootstrap/tcp-reachability-smoke.json`。该结果尚不能证明策略隔离生效，现有 expect=denied 需有返回该语义的真实探测器。

Cilium 原始与下发后 spec 快照保存在动作参数，并由 SOAR 动作结果携带到后续验证/回滚入口。已通过动作 JSON 序列化后的原 spec 恢复和并发内容冲突测试。SOAR 与通用验证器根据实际回滚回执记录状态，回滚失败可保留失败证据。PEP 测试 7 项、零信任测试 14 项通过。进程重启后的动作存储恢复、真实 Kubernetes 原子前置检查和数据平面生效仍待验证。

后续修正默认 DNS 出向规则，仅允许 kube-dns 端点 TCP/UDP 53。已有策略恢复增加 UID 测试以识别同名对象替换，新建策略删除带 UID/resourceVersion 前置条件。动作结果与快照已加入结束时执行审计；本地 SQLite 关闭重开可完整读回，证据 `var/local-lab/bootstrap/cilium-audit-reopen.json`。执行中途崩溃恢复尚待实现。最新 PEP、零信任和快路径测试 34 passed，修改文件 ruff 通过。

## 2. Wazuh 真实 API（§5.4.1）

- `risk/wazuh.py`：Basic→JWT 认证（`?raw=true`）、401 自动刷新一次、代理列表、SCA 策略/检查、
  旧版 Manager 漏洞库接口、管理器日志。Manager 的漏洞接口自 4.8 起已移除，现代版本使用下述独立 Indexer 查询链路。404 提示已修正。[官方 4.8 发布说明](https://documentation.wazuh.com/current/release-notes/release-4-8-0.html)
- 风险管道：资产 `profile.wazuh_agent_id` 存在且配置了 `risk.wazuh_api_url` 时，`stage1_detect`
  合并 Wazuh 漏洞；**来源不可达只告警降级，不阻断评估**。
- SCA 失败项通过 `sca_failed_findings` 生成配置基线发现（严重度→CVSS 近似，仅用于排序）。
- 漏洞身份包含代理、CVE、软件包和版本的摘要，同一批次重复条目去重。此变更影响新生成的 Wazuh 漏洞 ID。现有风险流水线返回评估并发布事件，本轮未执行历史数据迁移；外部消费者若保存了旧 ID，需依据原始软件包信息对账。风险事件现携带 method、software/version、policy_id/check_id 和 remediation，供消费端保留来源身份与修复建议。
- SCA 策略与检查项分页已接入，检查项按 ID 排序，分页总数变化或提前空页报错。`sca_findings` 遍历策略并保留策略身份，风险评估阶段一使用 `wazuh_sca` 方法标记，CVE 为空，修复建议传递到最终评估。漏洞查询失败与 SCA 查询失败独立降级。Wazuh 与风险评估相关测试共 32 passed，修改文件 ruff 检查通过。真实集群字段、并发更新期间的完整性与重复同步仍待验收。
- 测试：`tests/test_wazuh_client.py` 4 项（含 401 刷新、404 版本提示、管道降级）。
- **未验收**：真实 Wazuh 集群字段差异、仪表盘/日志接入、SCA 全量同步与去重策略。

现代漏洞查询已增加独立 Indexer 入口。配置 `risk.wazuh_indexer_url`、`wazuh_indexer_username`、`wazuh_indexer_password` 后，漏洞查询使用 Indexer Basic 认证和 `wazuh-states-vulnerabilities-*/_search`，按 `agent.id` 过滤，转换 vulnerability/package 字段。Manager 配置继续用于代理与 SCA。单页大小为 1–10,000，滚动查询获取同一查询上下文中的全部记录，成功和失败均尝试释放上下文。超时、分片失败、非精确总数、尾页缺失均报错。回环 HTTP 测试覆盖独立认证、过滤、字段转换、滚动读取、游标更新与中途失败清理。本机 4.9.2 Indexer 的 TLS、只读权限和 1,001 条合成记录已实测；校园实际漏洞、版本矩阵和大规模同步仍待验收，结果列表当前驻留内存。

## 3. vLLM / 边缘模型真实客户端（§5.7.3）

- `llm/providers/openai_compat.py`：内网 OpenAI 兼容客户端（`/chat/completions`），
  结构化输出 `response_format=json_object` + 严格 JSON 解析（剥离代码围栏）；
  默认不信任环境代理；可选本地 API Key。
- `VllmProvider`（`llm.vllm_base_url`，Qwen2.5-72B）与 `EdgeModelProvider`（`llm.edge_base_url`，
  7B 量化，输出上限 2048）；`verify_connection` 先探测 `/models`，失败回退最小补全。
- 内网私有服务不违反 D4 气隙（不产生出域流量）；云端 MaaS 路径保持不变。
- 测试：`tests/test_local_llm_providers.py` 5 项。
- **未验收**：真实 vLLM/7B 服务的引导解码效果、并发与延迟；本机未部署 GPU 服务。

## 4. 中文 PII 精度评估（§5.9）

- 合成语料：`datasets/pii-zh/eval_zh.jsonl`（25 条：20 正样本 + 5 负样本；姓名/学号/工号/手机/
  身份证/邮箱/宿舍；`manifest.json` 标记 `synthetic: true, acceptance_eligible: false`）。
- `PresidioMaskingGateway.detect()` 与 `mask_text()` 共用同一识别逻辑（refactor，保证评估的是线上路径）；
  span 级评估：类型一致 + IoU ≥0.5，逐类型 precision/recall/F1 + micro/macro + 负样本误报。
- 命令：
  ```bash
  aegis eval pii --corpus datasets/pii-zh/eval_zh.jsonl --out var/eval/pii-zh.json
  ```
  需 `masking_backend=presidio` 与真实 Analyzer；否则明确报配置错误。门槛默认 recall/precision ≥0.8，
  仅用于联调基线，**不是验收**。
- 测试：`tests/test_pii_eval.py` 5 项（TP/FP/FN、类型必须一致、无 detect 拒绝、语料校验、detect 与 mask 一致）。

## 5. 尚未验证（整体）

2026-11-19 Kafka mTLS/ACL 补测：本机 RF3 集群六个业务/控制器端口通过证书正负验证，StandardAuthorizer 默认拒绝；受限 writer 证书用于 production 配置的项目 KafkaEventBus 发布，并由限定 reader 读回。五项越权操作返回对应 TOPIC/GROUP_AUTHORIZATION_FAILED。报告 `var/local-lab/rf3-2f06fd662e/result.json`，清理核对 `cleanup.json`；范围与复现开关见 `docs/local-bc-lab.md`。这是本机合成事件安全链路，不替代生产部署与跨机验收。

2026-11-19 Kafka RF3 控制器 TLS 补测完成：三个节点使用不同实验 CA 证书，CONTROLLER listener 为 SSL 并要求客户端证书；三个控制器各自通过受信/无证书/非受信证书三组握手验证。双节点停机后恢复 24 分区全量 ISR，300 条已确认消息读回。报告 `var/local-lab/rf3-ed4b57fd93/result.json`，边界见 `docs/local-bc-lab.md`：业务客户端尚无 SASL/ACL、非跨机故障域、不作为生产整体安全验收。临时私钥与配置内嵌私钥已清理。

2026-11-19 NetBox 删除来源同步：增加显式 `source_system=netbox_deletions` 轮询 `/api/core/object-changes/`，使用 action=delete、changed_object_type=dcim.device、time_after，独立游标系统键为 netbox_deletions。它与设备更新流分别配置和执行，不自动替换现有流或迁移游标。完整分页要求总数存在且稳定、ID 唯一、实际数量匹配；缺页、循环、重复或筛选不符时失败，不给出新游标。不从列表缺失或 404 推断删除。

真实隔离 NetBox API 删除一个合成设备后，项目读取到对应一条删除日志，保留 source_change_id；解析为 ledger_deletion，CDC 仅更新 netbox_ledger_status/netbox_ledger_updated_at/netbox_change_id，保留资产本身、观测 active 状态和已有证据。旧台账时间不能覆盖新的删除状态。另修复真实数字 NetBox ID 进入 Event.key 时的类型错误。证据 `var/local-lab/bootstrap/netbox-real-deletions.json`，复测脚本 `scripts/verify-local-netbox-deletions.py`；仍非校园数据或 NetApp 验收。

删除日志读取需要独立 ObjectChange view 权限，源端日志保留期必须覆盖停机/轮询窗口。日志已被清理时，本实现无法重建历史删除，必须另行对账；本轮没有以较少权限造成的缺失冒充删除。CDC 的时间检查尚不是跨实例事务 CAS，未验收并发消费一致性。

本批验证：真实删除日志→解析→内存 CDC 图完成；连接器/HTTP/轮询/图谱/采集相关 57 passed。最终全量 856 passed、34 skipped、0 failed、1 第三方警告，171.83 秒，日志 `var/tmp/verify/netbox-deletions-full-regression.txt`；src/tests 和新增脚本 ruff 通过。临时账号、权限和 Token 已清理，NetBox/PostgreSQL/Redis 已停止；校园数据、生产 HTTPS、持久图后端及并发消费仍不在本次真实联调范围。

2026-11-19 NetBox 4.4.6 台账增量联调：独立真实 NetBox/PostgreSQL 16/Redis 服务在 Docker network none 运行，无端口发布。NetBox ObjectPermission 仅授权 ist-synthetic- 名称前缀设备；只读 Token 分 3 页读取 3 台合成设备，写入返回 403，另一临时受限写身份更新一台设备后，增量仅返回变更项和时间边界项，未来窗口为空。证据 `var/local-lab/bootstrap/netbox-real-incremental.json`；脚本 `scripts/start-local-netbox.sh`、`scripts/seed-local-netbox.py`（Django shell）和 `scripts/verify-local-netbox.py`。本轮为隔离 HTTP、人工合成台账，不是生产 TLS、校园真值或 NetApp 集成。

真实接口修复：默认路径加尾斜杠以免 301；NetBox Token 认证替代错误的 Bearer 默认；筛选参数使用 last_updated__gte；支持同源绝对 next URL，拒绝跨源链接转发凭据。NetBox 的 fetch_batch(limit) 现将 limit 用作单页大小（最多 200），读取完整窗口后才给出时间戳游标，避免同时间戳或重叠窗口在批量截断后遗漏/饥饿。内存中窗口默认最多 100,000 条，超限报错而不推进，`max_window_records` 可配置。现有时间戳游标格式保留。该方式不提供并发修改下的快照一致性；删除日志另由 netbox_deletions 流处理，日志缺失后的全量差分仍待完成。

本批回归：连接器、HTTP 采集、轮询和采集流水线 45 passed（13.41 秒）；src/tests 和新增 Python 脚本 ruff 通过。测试账号、权限及 API Token 已删除，NetBox/PostgreSQL/Redis 已停止；三台合成设备保留在独立实验数据库供复测。本批未重跑全量回归。

2026-11-19 OpenZiti 数据面补测：真实 Controller/Router + 两个临时证书注册的 SDK 身份建立加密 HTTP echo 连接。默认 SDK 使用 OIDC，旧式 sessions 列表无对应记录，故不能以旧式会话枚举处置。已增加显式 `revocation_type=IDENTITY/API_SESSION/JTI`、`revocation_target=<ID>` 调用真实 revocations API；无参数时不自动扩大范围。SOAR 保留吊销上下文；验证吊销记录只报告 controller_revocation_record，不产生 observed=denied 的数据面结论。OIDC revocation 的管理凭据本次仍为 zt-session；三个目标类型中只有 IDENTITY 做过真实服务验证，其余为回环回归。

真实 SDK 最新实测：IDENTITY 吊销记录创建耗时 20.626 ms；原连接在 0、1.001、4.003 秒探测仍有 echo，14.005、34.005 秒探测未收到 echo（超时 2 秒）。重新认证的新进程仍成功通信。因此“创建吊销记录”不能视为即时或持续隔离，现有结果不满足即时隔离门槛，也不禁止重新认证；没有扩大为禁用身份。证据 `var/local-lab/bootstrap/openziti-real-dataplane.json`，脚本 `scripts/verify-local-openziti-dataplane.py`。临时 SDK 进程、身份、服务、策略和当前 API 会话已清理；吊销记录不可撤销，按控制器到期清理。相关回归 42 passed（10.63 秒），src/tests 和新脚本 ruff 通过；本批未重复全量回归。

接口依据：[官方会话说明](https://netfoundry.io/docs/openziti/learn/core-concepts/security/sessions/)、[2.0.8 官方 revocation CLI 源码](https://github.com/openziti/ziti/blob/v2.0.8/ziti/cmd/edge/create_revocation.go)。本机数据面结果优先于文档的一般性描述；单次结果不能推断所有版本和拓扑。

2026-11-19 OpenZiti 2.0.8 真控制器补测：官方 Linux 二进制及发布 SHA-256 核对后，在 Docker network none、无端口发布的隔离容器运行 Controller 和 Router。项目实际客户端以 CA/主机名校验的 HTTPS 吊销合成服务的真实 Dial 会话，再次 GET 返回 404；本次 enforce 18.217 ms。临时服务、策略和当前 API 会话已清理。证据 `var/local-lab/bootstrap/openziti-real-controller.json`，启动与验证脚本为 `scripts/start-local-openziti.sh` 和 `scripts/verify-local-openziti.py`。此项仅证明控制器会话删除，不证明已有数据面连接终止、禁止重新认证、生产权限或跨机时延。不可逆删除继续返回 not_implemented 回滚。

真实联调修复：opaque 登录令牌必须使用 zt-session，原 Bearer 调用返回 401；默认改为 session，可用 `zerotrust.pep.openziti_token_type=bearer` 显式选择 JWT 路径（仅回环回归，未做真实 JWT 验收）。原 sessions 的 identity.name 过滤返回 400，改为 identities name → api-sessions identity ID → sessions apiSession ID，分页读取，多个服务会话拒绝任意选取。解析的 session_id 写回动作并由快路径保留至验证阶段。PEP/零信任相关回归 39 passed，修改文件 ruff 通过。

本轮全量回归：845 passed、34 skipped、0 failed、1 第三方警告，167.50 秒；日志 `var/tmp/verify/openziti-full-regression.txt`。会话路径转义与失败回执 rollback_available=false 收尾修改后，相关 39 项再跑通过（12.56 秒），src/tests ruff 通过。临时 OpenZiti 容器已停止并移除；私有 PKI 与随机本地管理密码保存在 WSL root 私有目录，供下一次数据面演练复用，不写入仓库。

2026-11-19 当前状态更新（以下历史记录中的“WSL 保持关闭/尚待回复”已失效）：用户已授权恢复 WSL，IST-Lab 已恢复。WSL 磁盘迁至 `C:/IST-Lab/WSL`，BGE-M3 缓存迁至 `C:/IST-Lab/models/bge-m3-5617a9f`，避免 D 盘耗尽。两个 BGE-M3 验证脚本已更新默认路径，并允许环境变量 `IST_BGE_M3_MODEL` 覆盖。迁移后实际模型复测输出 1024 维，匹配相似度 0.892302、无关相似度 0.338717。

Wazuh Indexer 4.9.2 已在本机独立隔离容器完成安全插件、HTTPS CA/主机名校验与 Basic 认证实测。临时只读身份匿名请求 401、写入 403；项目 WazuhApiClient 按 agent.id 过滤并以每页 100 条滚动读取 1,001 条合成漏洞记录，集合逐项核对零缺失，另一代理为空。测试后删除测试索引、账号、角色和映射；凭据未写入报告。证据 `var/local-lab/bootstrap/wazuh-real-indexer-tls.json`，复测入口 `scripts/run-local-indexer-tls-check.sh`。临时证书有效期七天；这是真实单实例服务与合成数据联调，不是校园数据、生产证书或多节点验收。早先 security disabled 的 Indexer 结果仅保留为历史协议基线。

本批验证：Wazuh、PEP、零信任相关回归 57 passed（17.99 秒）；新增 TLS 验证脚本及两份模型脚本 ruff 通过。本批未重跑全量回归，历史全量结果不代表本批重新执行。

Wazuh Manager 4.9.2 真实实例已验证 Basic→JWT、代理列表、SCA 策略与失败项读取。使用匹配 127.0.0.1 的临时自签名证书，客户端显式信任并完成主机名校验，1 个本机代理、1 个策略、47 条失败检查。证据 `var/local-lab/bootstrap/wazuh-real-manager-tls.json`。期间修复复制 ossec.conf 导致的 root:root 属组问题，恢复 root:wazuh/0640 后正常启动。实验配置关闭漏洞情报导入，临时目录降至 4 KiB。该结果尚未覆盖校园代理或真实 Indexer，不能作为完整 Wazuh 栈验收。

独立 ist-cilium 单节点集群的 Cilium 1.17.0 已就绪。项目客户端以集群 CA 校验的 HTTPS 和命名空间级 ServiceAccount 完成真实策略下发及回滚。Pod 间 HTTP 在隔离后超时、回滚后恢复，同一令牌读取 kube-system Secrets 返回 403。证据 `var/local-lab/bootstrap/cilium-https-rbac-traffic.json`。短期令牌文件已清理。该结果覆盖单节点合成工作负载，跨节点、生产拓扑与长稳仍待验证。

磁盘调整：旧 Kafka 冷归档 rf3-db3114b7f1（4,718,704,894 字节）移至 `C:/Users/17873/Desktop/IST/var/local-lab/kafka-archive/rf3-db3114b7f1`，D 盘恢复约 5.4 GB 可用空间，数据保留。

当前有效配置检查：runtime_profile=local、pep.backend=stub；Wazuh Manager/Indexer、PacketFence、Cilium 和 OpenZiti 端点均未配置。布尔检查结果 `var/local-lab/bootstrap/external-endpoint-readiness.json`，未输出凭据。IST-Lab 按用户要求保持关闭，已询问是否恢复 Linux 联调环境，尚待回复。真实服务验收需恢复本机环境或配置实际测试端点。

本批修改后完整回归 840 passed、34 skipped、0 failed、1 第三方弃用警告，126.07 秒。日志 `var/tmp/verify/backend-integrations-final.txt`，全仓 src/tests 的 ruff 检查通过。跳过项依赖外部服务端点，本轮 WSL 保持关闭。

SCA 规模联调经回环 HTTP 复测，2 个策略各 1,201 项检查，共 6 页，失败项 1,202 条按策略和检查编号逐项对账，零缺失、零重复，耗时 0.165 秒。过程中发现并修复数字检查编号 0 被空值处理的问题，新增对应回归通过。HTTP 证据 `var/local-lab/bootstrap/wazuh-sca-pagination-http-volume.json`。所有输入为合成，真实 Wazuh 集群仍待验证。

Indexer 分页规模联调使用回环 HTTP 模拟服务，12,000 条合成漏洞，500 条/页，共 24 页。真实客户端完成获取和字段转换，逐 CVE 集合对账零缺失、ID 零重复，滚动上下文已释放，耗时 0.558 秒。证据 `var/local-lab/bootstrap/wazuh-indexer-pagination-volume.json`。该结果验证客户端分页行为，真实 Wazuh 索引查询性能与权限仍待实测。

修正后完整后端回归为 807 passed、34 skipped、0 failed、1 warning，日志 `var/tmp/verify/backend-after-pii-fix.txt`。随后启动 Windows 中文真实 Analyzer，单独配置端点补跑其中 Presidio 服务测试，1 passed，日志 `var/tmp/verify/presidio-real-service-after-fix.txt`。该测试覆盖服务能力检查和邮箱脱敏 HTTP 链路，语料精度另见下述报告。其余服务集成跳过项仍需各自环境验证。

Windows 真实 Analyzer 实测已完成。独立 D 盘环境使用 Presidio Analyzer 与 zh_core_web_sm 3.8.0，通过本机 HTTP 接口运行现有 25 条合成语料。初测 precision 0.8000、recall 0.5902。修正字母前缀工号和通用手机号与学工号冲突后，precision 1.0000、recall 0.8033、F1 0.8909，49 TP、0 FP、12 FN，负样本误报为 0。12 处剩余漏检均为姓名。报告 var/eval/pii-zh-real-analyzer-v2.json，初测保留在 pii-zh-real-analyzer.json。相关回归 22 passed、1 skipped，跳过项需单独配置集成端点。此次针对同一语料修正规则，结果用于开发联调，仍需独立语料和校园人工标注验证。临时服务已停止，WSL 保持关闭。

- 真实三 PEP 设备侧执行/回滚与生效时延；真实 Wazuh 集群；真实 vLLM/7B；真实中文 Presidio 精度
  （语料为合成，需校园真实脱敏文本与人工标注）；生产整栈与跨机验收。
