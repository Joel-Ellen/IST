# 后端基础闭环（2026-11-13）

## 权限执行

API 新增 api.auth_mode（token / disabled）和 api.token_principals（Bearer token 的 SHA-256 十六进制摘要 → PDP subject）。凭据由部署方提供，无内置账号、固定密钥或默认生产凭据。生产 profile 禁止 disabled 模式；local 自检 profile 保留显式无认证模式，可用环境变量覆盖启用 token 模式。/health 与 /ready 是公开探针，其余路径执行认证和 PDP 默认拒绝。

401 表示缺少/无效凭据，403 表示 PDP 拒绝。PDP 策略沿用 config/policies/casbin_policy.csv；身份来自凭据映射，不信任客户端 x-agent-role。POST graph/query 按 read 判定，执行型路径按 execute，其余非读请求按 write。已认证请求的允许/拒绝结果写入现有审计链。统一 500 不向客户端暴露内部异常文本。

这是一种可运行的服务凭据认证，并非已完成 Keycloak/OIDC。完整的用户登录、凭据生命周期及外部审计持久化仍需单独接入。

## 本地持久化图

graph.backend 支持 sqlite，graph.sqlite_path 指定文件；相对路径锚定项目根。数据来自实际节点/边写入，重启后可读取资产、关系、证据及 IP 时序历史。事务包含读-合并-写，避免不同实例写入相互覆盖。内存 backend 继续用于自检，不宣称可跨进程持久化。

SQLite 后端复用现有图语义，每次操作读取一致性视图，写操作以 BEGIN IMMEDIATE 串行化。这是小规模本地部署实现，存在全图读取/写入成本，不代替设计方案中的大规模 NebulaGraph/Neo4j，不支持 openCypher，也没有通过万台容量验收。

local profile 会覆盖部分后端配置；如需在本地启用真实 SQLite 和认证，可通过 AEGIS__GRAPH__BACKEND、AEGIS__GRAPH__SQLITE_PATH、AEGIS__API__AUTH_MODE、AEGIS__API__TOKEN_PRINCIPALS 等环境变量覆盖。生产部署须配置 production profile 和对应的全部依赖。

## 统一识别与幂等

CLI ingest 和 HTTP identify 现在共用 IdentificationService：输入校验、识别、证据保存、资产更新走同一服务。CLI 按设备关联实际事件 ID，不再把其他设备的事件作为该设备来源。

POST /api/v1/assets/{device_uuid}/identify 可携带 Idempotency-Key 请求头（1–256 字符）。同一设备和相同 key：

- 同输入返回同一决策，并发请求只保留一条记录；
- 不同输入返回 422，不复用旧结果冒充新计算；
- 不带 key 的调用每次产生新决策；
- 重放旧请求不会把较新的资产识别回滚。

决策与待同步状态在历史数据库同一事务内保存。图写入失败返回 503，原始决策仍可查询。调用方重试原 key，或通过 POST /api/v1/assets/identifications/reconcile?limit=100 补偿待同步记录。接口受资产写权限控制；返回 processed 和 pending_ids。新请求/补偿按数据库锁串行化最新投影，避免旧决策覆盖新结果。

历史与图数据库必须使用不同的 SQLite 文件，否则配置校验拒绝，避免嵌套跨连接写锁互相等待。当前采用持久化待同步记录与幂等投影实现最终一致性，不声称两个存储具备分布式事务。补偿需调用接口或重试请求，目前没有后台常驻补偿 worker。

## 验证

覆盖真实 SQLite 文件重开、并发图写入、时序边恢复、401/403/防角色伪造、已授权访问、幂等并发、图失败重试与补偿、旧请求防回滚、生产禁止关闭认证、CLI/API 共享服务，以及既有完整回归。
