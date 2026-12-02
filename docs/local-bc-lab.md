# 本机 B/C 实验记录（2026-11-18）

用户授权先全部使用本机。本轮使用独立目录、回环监听的临时服务，结束后已停止本轮启动的进程。

| 项目 | 本轮结果 | 证据 |
|---|---|---|
| Kafka 真实协议链路 | 3 passed | var/tmp/verify/kafka_integration.txt |
| PostgreSQL | 13 passed，1 第三方弃用警告 | var/tmp/verify/postgres_integration.txt |
| NATS | 6 passed，预检和断连恢复演练通过 | var/tmp/verify/nats_integration.txt |
| Kafka RF3 | 24 分区，初始各3副本/ISR，停1 broker 后继续写入，200唯一ID全部收齐 | var/local-lab/rf3-0822503463/result.json |
| Kafka RF3 + TLS | 同上；TLS CA及IP验证成功，不信任证书的客户端拒绝连接 | var/local-lab/rf3-6d43872dea/result.json |
| 单机容量 | bench 已实测，包含真实HTTP访问；内存图库，不作生产容量结论 | var/local-lab/capacity.json |
| D1–D4 | 部署预检输出已保存，未真机启动完整依赖栈 | var/local-lab/*-check.txt |

复现脚本：scripts/local_kafka_rf3.py、scripts/local_kafka_rf3_tls.py。两者启动同机三个KRaft联合节点，配置minISR=2、acks=all、幂等生产；故障为终止一个拥有的broker进程，不是物理断电。TLS客户端连接和broker互联启用SSL，controller仍为回环明文；无mTLS/SASL身份鉴别，证书仅两天有效，私钥只用于本地实验。TLS不信任测试验证客户端拒绝服务器证书，不是服务端拒绝无授权客户端。

## 当前验收状态

2026-11-19 Kafka 业务身份/ACL 最新补测：设置 `IST_VERIFY_KAFKA_ACL=1`、`PYTHONPATH=src` 后运行 `scripts/local_kafka_rf3_tls.py`，独立同机 RF3 集群的 broker 和控制器均要求 mTLS，开启 StandardAuthorizer，`allow.everyone.if.no.acl.found=false`。三个业务端口和三个控制器端口分别通过受信证书握手、拒绝无证书、拒绝非受信证书检查。writer/reader/outsider 使用同一实验 CA 签发的三份独立客户端证书；业务身份均不是 super user，仅三个节点身份有集群管理权限。

受限 writer 仅对授权主题写入（24 分区、RF3），reader 仅对该主题和指定消费组读取。项目 KafkaEventBus 使用 production 档设置及 writer 证书成功发布合成事件，并由 reader 读回 event_id。跨主题写入、reader 写入、outsider 写入均为 TOPIC_AUTHORIZATION_FAILED；reader 越权消费组为 GROUP_AUTHORIZATION_FAILED；writer 删除主题为 TOPIC_AUTHORIZATION_FAILED。证据 `var/local-lab/rf3-2f06fd662e/result.json`，清理核对 `cleanup.json`，新增 helper `scripts/local_kafka_acl.py`。负向写入用非幂等客户端，确保不能仅凭缺少集群幂等权限而掩盖主题 ACL 配置错误；正向生产者及项目客户端使用幂等发布。

此分支验证 mTLS 身份及 ACL，不是 SASL、跨机故障、四部署模式整栈或生产 CA 生命周期验收；没有在开启 ACL 的同一轮重复故障与容量测试。上一轮控制器 TLS 故障结果单独保留。默认实验分支仍保持单向业务 TLS，使用此显式开关才能复测全 mTLS/ACL。本轮进程已退出，临时私钥及配置内嵌私钥已清理。仅修改实验脚本，真实集群验证、脚本语法和两个 helper ruff 通过，未重跑全量应用回归。

2026-11-19 Kafka 安全范围更新：最新同机 RF3 复测已将 KRaft CONTROLLER 从 PLAINTEXT 改为 SSL，三个节点分别使用实验 CA 签发的不同证书，控制器要求客户端证书。三个控制器均验证受信证书握手成功、无证书及非受信证书被拒；客户端拒绝不受信服务器 CA。24 分区恢复全量 ISR，300 条已确认消息读回完整，双节点停机期间探测写入返回超时。证据 `var/local-lab/rf3-ed4b57fd93/result.json`，脚本 `scripts/local_kafka_rf3_tls.py`、`scripts/local_kafka_pki.py`。本段取代旧记录中“controller 仍为回环明文”的当前状态描述；旧实验结果保留为历史。

控制器探针强制 TLS 1.2 以同步观测拒绝客户端证书的握手结果，不代表协商或策略仅支持该版本。业务客户端 listener 仍为单向 TLS，无 SASL/ACL，不能据此宣称生产访问授权完成。证书仅两天、单机联合 broker/controller 拓扑；尚未验证跨机分区或独立控制器故障域。进程已退出，临时私钥已删除，server.properties 内嵌私钥已脱敏。未对本批脚本变更重复全量应用回归，实际集群演练、脚本语法和 PKI helper 静态检查通过。

配置依据：[Kafka 3.9 Listener Configuration](https://kafka.apache.org/39/security/listener-configuration/)、[Kafka 3.9 Broker Configs](https://kafka.apache.org/39/configuration/broker-configs/)。

| 范围 | 已验证 | 待验收 |
|---|---|---|
| 校园台账 | 12,000 台模拟设备 | 校园真实身份、设备标签及缺失模态的实际采集 |
| 外部连接 | PostgreSQL、Suricata 离线导入、immudb、Milvus、Keycloak HTTPS 和 Windows Edge 工作台 SSO | 校园在线采集、NetApp、Wazuh、三类 PEP 设备侧执行与回滚、vLLM、生产 HTTPS 回调 |
| 部署 | D1–D4 的 API 与 Worker 在单节点 kind 启动，四种模式均完成 API Pod 恢复检查 | 四种生产拓扑及其依赖整栈启动、跨节点和跨主机恢复 |
| 容量与混沌 | 同机 Kafka TLS 三副本，两节点停机与恢复，PostgreSQL outbox 重放，6,000 条合成事件采集 136.70 条/s | 跨机故障域、网络分区、磁盘故障、生产负载及长稳 |

WSL2 发行版 IST-Lab 已安装，用户已授权恢复 WSL，Linux 联调已恢复。最新 Wazuh Manager/Indexer TLS 与 Cilium/OpenZiti 控制器结果见 [后端联调记录](backend-integrations.md)；历史实验见 [本机 Linux 联调记录](local-linux-bootstrap.md)。单机结果不能替代校园数据与跨机验收。

本记录只确认以上本机实验，B/C整体验收保持未完成。

## Kafka 双节点故障复测

在同机 RF3/TLS 实验中依次停止两个 KRaft 联合节点。停第一个节点后仍成功写入。停第二个后，探测写入的交付回调返回 _MSG_TIMED_OUT。重启两个节点，24 个分区均恢复 3 个 ISR，恢复后的 100 条与前两批 200 条消息按唯一 ID 对账全部收齐。证据位于 var/local-lab/rf3-db3114b7f1/result.json。双节点停止同时失去控制器多数，结果证明该场景未确认写入以及恢复后可继续服务。隔离验证 minISR 错误码、应用 outbox 重放和跨机容灾仍待执行。

## D1–D4 实际进程启动检查

使用 scripts/verify-local-deployment-startup.py 按四份部署配置启动独立的本机 API 进程并请求 /ready、/health。四个模式的 local 档均成功，返回的 deployment_mode 与所选配置一致。四个 production 档均退出 1。首次缺 Presidio 假名化密钥，使用进程内临时密钥复测后，四个生产档一致报告 Production Kafka requires TLS。此前的 Kafka TLS lab 使用临时端口与独立证书，尚未接入各模式生产设置。

证据位于 var/local-lab/deployment-startup/results.json，逐模式日志在同目录。此测试使用进程和本地临时证据库，尚未完成中心、边缘、混合云和气隙各自的生产拓扑启动。新增 .dockerignore 将构建上下文限制为现有 Dockerfiles 所需源码与配置。

## Kafka 生产主题接入预检

本机独立 Kafka TLS 三节点中，使用四份部署模式的 production 设置运行项目 manage_topics。D1–D4 各验证 15 个事件主题，每个 24 分区、三副本、minISR 2，排除走 NATS 的指令主题。成功证据见 var/local-lab/rf3-7e53e6a847/result.json。复现时设置 IST_VERIFY_APP_KAFKA=1 和 AEGIS__APP__RUNTIME_PROFILE=production 后运行 scripts/local_kafka_rf3_tls.py。预检模式独立执行。先前组合运行虽完成预检，随后故障写入超时，本轮不将该次组合运行算为通过。生产 API 仍缺完整依赖接线。

## immudb 证明读写与磁盘恢复

在 IST-Lab 安装 immuclient 1.9.7，使用与服务器同版本的官方客户端。safeset 和 safeget 均返回 verified:true，读回值与写入值一致，事务 ID 2。日志 D:/IST-Lab/immudb-proof-smoke.log。应用端 ImmudbAuditClient 与 AuditChain 工厂继续使用现有占位逻辑，应用审计和 ClickHouse 对账未验收。

C 盘耗尽时，将已停止的 rf3-db3114b7f1 实验三个 broker 的数据目录移到 D:/IST-Lab/kafka-archive/rf3-db3114b7f1，报告与日志仍在工作区。移动后 C 盘约 4.73 GB 可用。后续 RF3 脚本使用较小的本地 Kafka 索引预分配，未改动生产配置。

## API 镜像启动复测

通过 IST-Lab 回环代理加速 PyPI 下载后，从项目 Dockerfile 构建 ist-lab/aegis-api:local。为满足 Kubernetes 清单的 runAsNonRoot 约束，镜像以 UID/GID 10001 运行，/app/var 归该用户所有。scripts/verify-local-api-container.sh 在临时回环端口启动 D1–D4 local 档，验证 /ready、/health 和实际 deployment_mode，结束后移除测试容器。结果位于 var/local-lab/container-startup-nonroot。这里验证的是 API 镜像和本地档，生产 Kubernetes 拓扑与依赖仍需启动验证。

## 生产 NATS 指令总线接入验证

scripts/verify-local-nats-tls.py 使用本机独立的真实 NATS 服务，启用 TLS 和随机临时令牌。以 production 配置运行项目 NATS 客户端，实际验证发布确认、请求应答、无响应者处理和事件头保留，4 项通过。证据在 var/local-lab/nats-tls/result.json 和 pytest.log。运行结束停止临时进程并清理证书和令牌。测试响应由本机测试处理器返回，三类 PEP 的真实执行、回滚与部署模式整栈启动仍待验证。

## Kafka 本机容量实测

TLS 三节点、24 分区、三副本、minISR=2、acks=all，持续约 60 条/s 一分钟，随后约 300 条/s 十秒。消息体 1 KiB。6,600 条全部获得写入确认并在消费端按 ID 对账，缺失/意外/重复均为 0。全场确认延迟 p50/p95/p99 为 15/16/109 ms，包含客户端轮询间隔。证据 var/local-lab/rf3-9123f2f803/result.json。设置 IST_VERIFY_KAFKA_CAPACITY=1 运行 scripts/local_kafka_rf3_tls.py 可复测。该结果覆盖同机 Kafka 负载，不覆盖应用采集、图谱、长稳或跨机集群容量。

## 项目采集到 Kafka 的链路容量

使用真实项目采集管道、临时 SQLite 证据 outbox 和同机 Kafka TLS 三副本。每批 60 条，共 600 个合成 EVE 告警，经解析、标准化和质量稽核后发布，600 条 outbox 均为 sent。消费者按 event_id 核对 600 条，零差异、零重复。采集发布 11.141s，53.86 条/s。复测设置 PYTHONPATH=src 和 IST_VERIFY_KAFKA_INGESTION=1 后运行 scripts/local_kafka_rf3_tls.py。证据 var/local-lab/rf3-ea8b461c1e/result.json。本地档、合成输入、小批量，未覆盖生产 Presidio、PostgreSQL、图谱或长稳容量。53.86 条/s 低于 500 万条/日的 57.87 条/s 均值，仍需分析热点和复测。

## Kafka 停机后的应用 outbox 恢复

本机 TLS 三副本实验全部停止时，项目证据库先登记合成告警，实际 Kafka 投递失败后保留 pending。集群重启且 24 个分区恢复全量 ISR 后，重新创建应用服务容器并打开同一个 SQLite 证据库，重放原事件，状态变为 sent。再次调用投递不重复领取，消费者观测到同一事件 ID 恰好一次。证据 var/local-lab/rf3-3f7a866902/result.json。可设置 PYTHONPATH=src 和 IST_VERIFY_KAFKA_OUTBOX=1 复测。事件由显式重放调用触发，未覆盖 worker 自动恢复、确认丢失导致的重复、PostgreSQL 和真实生产长稳。

Worker 复测使用项目实际命令 python -m campus_aegis.worker --once 独立进程，未传事件 ID。Kafka 全停期间的 pending 记录在恢复后被 Worker 领取并标记 sent，消费端核对同一事件 ID 一次。证据 var/local-lab/rf3-4519576d0d/result.json。使用 local 档、SQLite 和单次循环，生产档及长跑轮询仍待验证。

PostgreSQL Worker 复测：独立 PostgreSQL 实例采用 SCRAM 认证，应用与 Worker 共享 PostgreSQL 证据库。Kafka 三节点停机期间记录为 pending，恢复后由独立 Worker --once 领取，变为 sent，Kafka 消费端只观测到同一事件一次。证据 var/local-lab/rf3-1c513b3302/result.json，复现脚本 scripts/verify-local-postgres-kafka-outbox.py。PostgreSQL 实例已正常停止。测试仍为同机短测。

PostgreSQL 采集容量复测：脚本 verify-local-postgres-kafka-outbox.py --ingestion 使用 PostgreSQL 证据与 outbox、真实 Kafka TLS 三副本。600 条合成告警均 sent，消费端零缺失、零重复；采集发布 12.547 秒，47.82 条/s，低于 57.87 条/s 峰值折算。启动初期遇到主题元数据传播延迟，实验脚本增加有限重试后通过。证据 var/local-lab/rf3-6236d7cb94/result.json。

容量优化：同步 Kafka 发布每条等待确认，将 producer linger.ms 设置为 0 避免额外批处理等待，保留 acks=all 和幂等配置。Kafka 单测 12 项通过。PostgreSQL 同配置 600 条复测为 120.00 条/s，6000 条为 136.70 条/s，后者耗时 43.891 秒，零缺失、零重复、零拒绝。长轮结果 var/local-lab/rf3-2152349d9e/result.json。已超过 57.87 条/s 的本机合成采集门槛，生产长稳及跨机容量仍待验证。

## 本机 Kubernetes 实际启动

kind v0.27.0 和 kubectl v1.32.2 下载并校验 SHA-256，单节点 ist-acceptance 已就绪。首轮命名空间的 restricted 策略拒绝 API/Worker Pod，修复 base seccomp 和 Worker capabilities，并将 Worker 镜像改为非 root。模式 overlay 使用 AEGIS_DEPLOYMENT_MODE，在配置读取之前选择对应 YAML。利用项目实际 API/Worker 镜像，在四个隔离命名空间分别部署，API 和 Worker rollout 成功，Service 内部 /ready、/health 返回正确模式。证据 var/local-lab/kind-startup，复现脚本 scripts/verify-local-kind-overlays.py。每模式使用一个副本、本地档和 SQLite 图，未验证生产存储、真实边缘/混合云/气隙或跨机拓扑。集群保留供后续联调。

本机 Kubernetes Pod 故障复测：四个模式各删除一个独立测试命名空间内的 API Pod。Deployment 补建不同 UID 的就绪实例，Worker 通过原 Service 再次获得正确模式的 /ready 和 /health。D1–D4 恢复观测分别为 14.031、14.375、14.016、14.250 秒。单副本每轮可见 9–11 次失败样本，证明故障期间存在中断。首次尝试因 WSL 空闲退出使节点反复重启，复测保持 WSL 会话活跃。证据 var/local-lab/kind-startup/*-pod-recovery.json。未验证节点和跨机故障。

D1 本机 3 副本复测：扩至 3 个 API Pod 后逐出其中 1 个，替代 Pod 13.922 秒内就绪，期间从 Worker 访问同一 Service 未采到失败。证据 var/local-lab/kind-startup/d1-center-pod-recovery-3-replicas.json。实验使用 pod 删除模拟单实例退出，所有副本仍同一节点，未覆盖节点或主机故障。

四种 kind 本地档已滚动更新到 presidio-fix 镜像。D1 API 3/3 就绪，其余 API 和各 Worker 1/1 就绪。每个 Worker 通过 Service 核对 API /ready、/health。证据 var/local-lab/kind-startup/image-rollout-presidio-fix.log，复现脚本 scripts/rollout-local-kind-images.sh。此连通性测验保留原本地档配置，生产档依赖接入仍待完成。

