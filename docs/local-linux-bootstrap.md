# 本机 Linux 条件补齐

硬件实测：32GB RAM，RTX4090 Laptop 16GB显存；C盘约7.9GB、D盘约30.8GB剩余。HypervisorPresent=true；宿主已在hypervisor下时CPU虚拟化字段为false不能单独证明BIOS未开启。

已创建 scripts/install-local-linux-admin.ps1：启用VirtualMachinePlatform和WSL，不自动重启；管理员安装日志落var/local-lab/bootstrap。已请求Windows UAC授权，尚需观察成功日志，不算已安装。

完成WSL运行时并按需手动重启后，先检查 `wsl --version`、`wsl --status`。用 `wsl --install -d Ubuntu-24.04 --name IST-Lab --location D:\IST-Lab\Ubuntu --no-launch` 创建独立实验发行版；若当前版本不支持参数，先查help，不修改其他发行版。首次进入完成用户创建后，在该发行版内以root运行 scripts/install-lab-docker.sh。

Docker脚本使用官方Ubuntu软件源；安装前检查冲突，不自动卸载已有组件。此脚本尚未在Linux上执行验证。Ubuntu安装和依赖镜像下载需可用网络和更多磁盘；不自动删除用户文件，不同时拉起整套依赖。分批运行数据库/身份、采集、安全执行、模型。

16GB显存不满足现有配置72B未量化模型的本地运行。应在独立实验配置中使用较小模型并记录型号和量化，不能把小模型结果当72B验收。真实校园真值、NetApp和交换机/网络控制器不能通过安装Linux补成，需用明确标注的模拟器演练，并保留未验收状态。

官方依据：https://learn.microsoft.com/en-us/windows/wsl/basic-commands ，https://docs.docker.com/engine/install/ubuntu/

## 重试安装结果（2026-11-18 21:15，Asia/Shanghai）

管理员脚本已执行完毕，VirtualMachinePlatform/WSL组件启用成功，WSL运行时3.0.5安装成功，exit_code=0。已实测wsl --version返回版本信息。Windows存在RebootPending标记，未自动重启；Ubuntu发行版和Docker尚未安装，不能据此声称容器环境已可用。完整状态见var/local-lab/bootstrap/status.json，安装日志见同目录wsl-install.log。

## 重启后验证

IST-Lab（Ubuntu 24.04，WSL 2）已安装到 D:\IST-Lab\Ubuntu。Docker 官方源连接重置后，改用 Ubuntu 签名仓库安装 Docker Engine 29.1.3 与 Compose 2.40.3。项目 Compose 配置解析通过，使用本地 BusyBox 镜像实际启动隔离容器并返回 container-ok。Docker Hub 直连被拒绝，Windows 回环代理在 WSL NAT 内不可直接使用，项目镜像和完整服务仍待拉取。Suricata 7.0.3 已安装，关闭了默认实时采集服务。自定义本地测试规则及配置检查证据在 var/local-lab/bootstrap。

## Docker Hub 下载验证

WSL 已切换为镜像网络。实际测试发现 WSL 到 Windows 的 127.0.0.1:7897 仍被拒绝，因此 IST-Lab 使用 ist-proxy.service 在 Linux 的 127.0.0.1:17897 转发，经 Windows Python 连接 Windows 的回环代理。Docker 守护进程已配置使用该服务。Windows 代理继续监听回环地址。已从 Docker Hub 拉取并运行 hello-world，输出 Hello from Docker!。此配置依赖 Windows 代理、Windows Python 以及项目 scripts 目录。

## 本机依赖启动验证

| 服务 | IST-Lab 回环端口 | 实测 |
|---|---:|---|
| Redis | 16379 | redis-cli ping 返回 PONG，容器 healthy |
| immudb 1.9.7 | 33222 | immuadmin status 查询成功，容器 healthy |
| Milvus 2.4.23 | 19530，健康检查 19091 | healthz 返回 OK，集合列表 REST API 返回 code=0 |
| Keycloak 26.8.2 | 18080 | 获取 master realm OIDC 发现文档，issuer 和 JWKS 地址有效返回 |

对应 Compose 文件为 deploy/compose/local-dependencies.yml、local-milvus.yml、local-identity.yml。数据卷留在 IST-Lab。Keycloak 使用开发模式，随机管理员密码文件只保存在 WSL 的 /root/.config/ist-lab/keycloak.env。启动 local-identity.yml 时使用 --env-file 指向该文件。

主 Compose 的 Milvus 标签不存在，上游 2.4.23 三容器方案的 MinIO 镜像拉取失败。本机使用固定 Milvus 版本、内置 etcd 和本地存储，保持单节点实验模式。原项目 Compose 未修改。各容器绑定回环地址。项目的 ImmudbAuditClient 仍是占位实现，应用侧审计写入和证明未验证。Milvus 向量写入/检索以及 Keycloak 项目 realm 和登录仍待联调。

后续复测：Milvus 临时集合写入 2 条向量，最近邻返回预期 ID，测试后清理。Keycloak JWKS 返回 2 把密钥。Suricata 读取本地合成 UDP pcap，生成真实 EVE 日志，项目 s07 适配器离线导入读到 3 行、发布 1 条告警，拒绝 0 条。证据在 var/local-lab/bootstrap/vector-oidc-smoke.json 和 suricata-ingest.json。

Keycloak 已建立独立 ist-lab realm，使用临时服务账号客户端签发令牌。内省确认有效令牌及其 issuer/client，拒绝无效令牌；临时客户端已删除。客户端 audience 映射只用于本次验证。证据位于 var/local-lab/bootstrap/keycloak-token-smoke.json。当前项目 API 未找到 OIDC/JWT 验证入口，浏览器登录和应用授权仍需接入。

Presidio 实测：镜像已拉取，真实 Analyzer 在容器内运行。Windows/WSL 回环发布端口 15002 请求超时；在共享 Analyzer 网络命名空间的 API 镜像中，通过 3000 端口用 production 网关检测合成英文邮箱，原邮箱被替换，两次假名一致。证据 var/local-lab/bootstrap/presidio-real-smoke.json。中文及跨 Pod 接入仍待验证。

Presidio 跨容器复测：将 Analyzer 接入临时 Docker 内部网络，以 analyzer DNS 别名供独立 API 测试容器访问。生产档英文邮箱检测与稳定假名化均通过，未使用宿主机 15002 或共享容器网络命名空间。测试网络已清理。证据 var/local-lab/bootstrap/presidio-bridge-smoke.json，Kubernetes Service 与中文模型仍待验证。

Presidio Kubernetes：在本机 kind 的 ist-presidio-smoke 命名空间，独立 probe Pod 通过 analyzer Service DNS 调用生产档网关。英文邮箱替换与稳定假名化通过，证据 var/local-lab/bootstrap/presidio-k8s-smoke.json。镜像按 linux/amd64 离线导入；因宿主 API 端口超时，经控制平面容器执行 kubectl。尚未接入 D1–D4 完整生产栈，中文未验证。

中文 Presidio：用固定基础镜像及 spaCy zh_core_web_sm 3.8.0 构建 ist-lab/presidio-zh:local。真实 Analyzer 返回两处 PERSON 区间，项目生产档网关移除两处合成中文姓名并保持稳定假名。证据 var/local-lab/bootstrap/presidio-zh-smoke.json。此轮通过容器内部网络验证，中文模型精度和 Kubernetes 中文部署仍未验收。

中文 Presidio Kubernetes 验证通过。将固定中文镜像导入 kind 节点，独立 API 测试 Pod 使用 analyzer-zh Service DNS 调用项目 production 脱敏网关，两处合成姓名均被替换，重复假名保持一致。证据 var/local-lab/bootstrap/presidio-zh-k8s-smoke.json。测试 Pod 已删除，Analyzer 保留在隔离实验命名空间。

中文 Presidio 采集诊断：Analyzer 不可达时，项目管道返回 MaskingError，outbox 和已发布计数均为 0。在线时发现中文模型把标准字段名 title 识别为 PERSON（0.85），网关对键脱敏后，质量门拒绝告警。中文跨 Pod 的文本脱敏成功不能证明完整采集成功。证据 var/local-lab/bootstrap/presidio-ingestion-diagnostic.log。复现脚本 scripts/verify-local-presidio-ingestion.py。

修复中文采集字段误报：仅保留少量固定结构键被单独误判为人名的情况，字段值和未知键继续脱敏；证据层二次扫描也使用同一规则。真实 Analyzer 跨 Pod 复测：在线两处姓名被替换、outbox 为 sent；不可达时 outbox/发布均为零。证据 var/local-lab/bootstrap/presidio-ingestion.json。测试 Pod 运行当前源码，生产镜像尚未重建；本轮使用本地证据库和内存总线。

已按项目 Dockerfile 重建 API f6e114a8bfcb 与 Worker 2050475972c5，标签 presidio-fix。通过 scripts/verify-local-presidio-packaged.sh 导入 API 镜像，不挂载源码，在本机 kind 验证在线中文告警脱敏后 outbox 为 sent；Analyzer 不可达时出站事件为零。证据 var/local-lab/bootstrap/presidio-ingestion-packaged.json。Worker 镜像已构建，未进行这条采集路径的运行验证。

项目 Milvus RAG 接入：GlobalVectorRetriever 按 vector.backend 选择真实 Milvus REST 搜索，index_milvus 显式 upsert 当前知识库到预建 COSINE 集合。使用本地 Milvus 2.4.23 和临时集合验证 2 条知识写入及正确最近邻，集合已清理。证据 var/local-lab/bootstrap/milvus-rag-smoke.json；本地 RAG 测试 6 项通过。此轮为特征哈希嵌入，BGE-M3、生产知识索引运维与全栈接入尚待验证。

Milvus 索引入口：配置 vector.corpus_path（预切片 JSONL，chunk_id/doc_id/text 必填）与 vector.backend=milvus，预建同维度 COSINE 集合后执行 python -m campus_aegis.cli index-knowledge。Hybrid RAG 加载同一快照。真实 Milvus 实测两次执行 upsert 均成功，查询返回正确首条，临时集合清理。证据 var/local-lab/bootstrap/milvus-corpus-smoke.json。特征哈希仍为当前嵌入。

嵌入服务配置：Milvus 模式支持 vector.embedding_endpoint（例如 http://服务:8000/v1）、embedding_model 与可选 embedding_api_key，索引和查询共用 /embeddings 接口。会校验响应条数、维度和有限数值。模型配置变更后应重建索引。契约测试使用模拟 HTTP 响应，未实跑 BGE-M3。

真实 BGE-M3：下载官方 BAAI/bge-m3 固定修订 5617a9f61b028005a4858fdac845db406aefb181 的 ONNX 文件至 D:/IST-Lab/models/bge-m3-5617a9f。通过本机 CPU ONNX Runtime 服务，项目远程嵌入客户端收到 1024 维归一化向量，相关中文文本余弦 0.892302，无关 0.338717。证据 var/local-lab/bootstrap/bge-m3-smoke.json。测试进程已停止，服务器为本机实验用，BGE-M3 加 Milvus 联合查询及 vLLM 运行尚未验证。

联合检索：Windows CPU BGE-M3 与 IST-Lab Milvus 联调通过，项目 index-knowledge 连续运行两次，查询正确返回 firewall，结果标记 BAAI/bge-m3 与 milvus。通过测试专用回环 relay 访问 Milvus，两个临时集合清理。证据 var/local-lab/bootstrap/bge-m3-milvus-smoke.json。仍待生产网络、vLLM 和真实知识库验收。

immudb 应用摘要锚定：项目 AuditChain 生成合成审计记录，仅其 SHA-256 摘要通过官方 CLI safeset/safeget 在真实 immudb 读写并校验证明，两次事务 ID 一致（3）。证据 var/local-lab/bootstrap/immudb-app-anchor.json。CLI 需要可解析的系统用户，测试在同一网络命名空间的临时 root 容器内执行，项目运行时 immudb backend 仍未启用，也未验证自动归档或对账。

应用 immudb 审计后端：DatabaseAuditChain 的记录仍入应用数据库，配置 audit_backend=immudb 时在事务提交前通过官方 CLI 锚定 SHA-256 摘要，重开应用数据库可校验同一外部锚。证据 var/local-lab/bootstrap/immudb-runtime-smoke.json。CLI 需可解析的系统 UID、显式凭据和持久 state dir；双库无原子提交，SQL 提交失败可能留下孤立锚。记录证明仍是本地 Merkle 证明加外部摘要校验，不是 immudb 证明导出。尚未验证整库截断检测、TLS、ClickHouse 对账和生产镜像。

immudb 故障验证：将临时审计实例的锚定端点切换到同容器回环未监听端口，新增操作报错且本地记录仍为原来 1 条，完整性明确返回外部锚未校验。切回真实 immudb 后可新增第 2 条并验证连续前序摘要和外部锚。证据 var/local-lab/bootstrap/immudb-runtime-outage.json；该实验模拟端点不可达，服务容器未停止。

审计镜像：API 534a171b674f 与 Worker 2120f920dcb4 按各自 Dockerfile 使用 INSTALL_IMMUCLIENT=1 构建，校验并安装固定 immuclient 1.9.7。数字 UID 10001 保持非 root 且具备具名用户，解决官方 CLI 无法解析 UID。两个镜像均未挂载项目源码或客户端，复测真实 immudb 锚定、不通时拒写以及恢复后的完整性。证据 var/local-lab/bootstrap/immudb-packaged-smoke.json 和 immudb-worker-packaged-smoke.json。测试挂载仅验证脚本且覆盖容器入口，未跑生产 Worker 业务循环。

immudb 正常 HTTP API 验证：非 root 打包 API 以正常 serve 命令启动，独立本地配置启用 immudb，提交合成未注册用户登录得到 401。GET /audit 返回一条 login 失败记录，GET /audit/verify 确认真实 immudb 摘要校验一致。临时 API 容器已清理，结果 var/local-lab/bootstrap/immudb-audit-http.json。测试使用本地身份存储，Keycloak 应用登录和生产整栈仍待联调。

ClickHouse 审计摘要副本：新增 HTTP 复制与对账客户端。实际 immudb 锚定 2 条记录，以隔离本机 ClickHouse 24.3 验证缺项检测、幂等重放和同 ID 冲突摘要检测。证据 var/local-lab/bootstrap/clickhouse-audit-smoke.json。临时 ClickHouse 容器与网络已清理。目前以联调脚本显式调用，生产自动双写及每日调度尚未接入。

审计对账命令 python -m campus_aegis.cli reconcile-audit 支持配置专用 ClickHouse HTTP 地址/凭据，读取同一已校验 immudb 摘要的本地快照，默认仅比较，--sync 显式复制后比较。差异返回退出码 1。当前最多 1000 条，超限失败。真实服务联调复测缺项、重复同步和冲突摘要，证据 var/local-lab/bootstrap/clickhouse-audit-cli.json。生产调度和持续双写待完成。

Worker 每日审计对账：启用 immudb 后端并配置 audit_clickhouse_endpoint 时，Worker 轮询按 UTC 日期提交一个持久化 audit.reconcile 作业。同日重复提交复用作业 ID，Worker 重放已验证摘要并对账，差异记录为作业失败以便重试。真实服务用正常 Worker --once 验证，同日去重及作业成功，证据 var/local-lab/bootstrap/clickhouse-audit-worker.json。仍有 1000 条快照限制，未跨日长跑或完成生产部署。

每日对账已移除 1000 条硬上限。稳定快照仍逐条验证 immudb 锚，ClickHouse 每批最多写 500 条。回归用 1001 条真实 SQLite 审计记录、模拟锚和模拟 ClickHouse 请求验证 500/500/1 批次，并确认最后一条锚冲突会阻止同步。该规模未使用真实服务压测，快照和比对结果仍驻留内存。

真实大批量对账：本机 immudb 1.9.7 与 ClickHouse 24.3，Worker --once 对 1001 条合成审计记录完成逐条外部锚核对和副本同步，两端计数相等、无差异。创建记录与执行作业合计 78.816 秒。证据 var/local-lab/bootstrap/clickhouse-audit-volume.json。临时 ClickHouse 和网络已清理；immudb 保留不可变测试摘要。生产长稳与跨机未验收。

Keycloak 应用 API 接入：token 模式可配置 oidc_issuer、oidc_client_id、oidc_client_secret 和 oidc_role_map。项目通过 Keycloak 真实内省验证发行者、受众、令牌有效期和映射角色，再应用既有 PDP。实测授权资产接口返回 200，无效令牌 401，scout 访问审计 403。临时身份已清理，证据 var/local-lab/bootstrap/keycloak-app-api.json。该轮为本机 HTTP 与机器身份，生产 HTTPS、浏览器 SSO、镜像版本仍待验证。

Keycloak HTTPS 复测：API 支持 oidc_ca_file，并在启动时校验证书文件，生产档 issuer 要求 HTTPS。使用隔离 Keycloak dev HTTPS、匹配回环 SAN 的临时证书及当前源码进行实际 TLS 内省。授权接口 200、无效令牌 401、无权接口 403。首次因挂载目录不可读取失败，修正临时证书文件权限后通过。结果 var/local-lab/bootstrap/keycloak-app-tls.json，临时容器及证书已清理。仍待浏览器 SSO、外部 CA 与生产集群部署。

Keycloak 浏览器协议链路：配置 oidc_redirect_uri 后可访问 /api/v1/auth/oidc/start。授权码使用 S256 PKCE 和临时 state cookie，回调内省并签发本地会话，会话最晚随访问令牌到期。真实隔离 HTTPS Keycloak 与 HTTP 本机应用回调实测登录表单、会话角色、授权资产请求及本地退出后 401。证据 var/local-lab/bootstrap/keycloak-browser-sso.json。测试使用 HTTP 客户端模拟浏览器，暂无工作台入口按钮，未做真实浏览器和生产 HTTPS 回调验收，退出未联动 Keycloak 全局会话。

工作台 SSO 入口已接入：登录页读取无凭据的 /api/v1/auth/oidc/status，配置回调时展示单点登录按钮，未配置时维持原密码登录页。前端生产构建通过，API 两种配置实测 303/404，浏览器会话测试 4 项通过。尚未通过实际浏览器验证新按钮到 Keycloak 的整段流程。

Windows 原生复测（WSL 保持关闭）：以 Temurin 21 启动回环 Keycloak 26.8.2，使用临时 PKCS#12 证书与内存数据库。验证脚本信任该证书，完成授权码及 S256 PKCE 登录、访问资产、本地退出及会话失效，令牌权限检查另获 200/401/403。HTTP 初测的登录请求出现 cookie_not_found，HTTPS 复测通过。证据 var/local-lab/bootstrap/keycloak-windows-https-sso.json。测试进程、身份和证书均已清理。项目回调仍为本机 HTTP，测试仍使用 urllib，真实浏览器工作台与生产 HTTPS 回调待验收。
Windows 实际浏览器联调通过。Playwright 驱动 Edge，从 Vite 工作台点击单点登录，经回环 HTTPS Keycloak 返回工作台，资产接口返回 200。通过工作台退出后，会话接口返回 401。证据 var/local-lab/bootstrap/keycloak-windows-edge-sso.json。浏览器与临时服务已关闭，临时身份和证书已清理。工作台使用回环 HTTP，浏览器在独立测试会话接受临时证书，生产 HTTPS 回调仍待验收。

登录页控制台复测：用匿名 Chromium 会话打开同一 Vite 工作台，浏览器中两条错误均来自 GET /api/v1/auth/session 的 401，Uvicorn 日志记录相同的两次 401，随后两次 GET /api/v1/auth/oidc/status 均返回 200。请求重复与 React StrictMode 开发模式重复运行挂载副作用一致。401 是匿名会话接口的预期行为。
Windows HTTPS 工作台复测通过。Edge 使用 https://localhost:18090 工作台回调与 https://127.0.0.1:18443 Keycloak，回调后会话 Cookie 具备 Secure、HttpOnly、SameSite=Strict，资产接口返回 200，退出后会话接口返回 401。首次退出返回 403，Vite 为本机 API 转发 HTTPS 协议信息后通过，后端同源检查保留。证据 var/local-lab/bootstrap/keycloak-windows-edge-https.json。测试使用临时证书与回环代理，生产域名、证书链及入口代理仍待验收。
