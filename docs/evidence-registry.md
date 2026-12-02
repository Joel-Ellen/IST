# 证据登记与读取

对应设计 §4.2 数据治理、§5.7.2 引用溯源、§5.9 目的限定访问、§6.5 证据视图。本批实现可持久化的脱敏 JSON 证据，不把只有编号的历史引用当成已登记内容。

## 实现

- `evidence/store.py` 在 SQLite 或 `storage.business_database_url` 指定的 PostgreSQL 中创建版本化证据表。同一来源与源记录编号唯一；原样重试返回原记录，内容变化或 ID 冲突返回 409。源记录编号保存为摘要，避免直接留存其中的账号信息。
- 登记前调用 masking gateway，递归处理值及字段名；关闭脱敏时拒绝写入。仅保存处理后的 JSON，包含真实登记身份、采集时间、登记时间和不可信标记。后续批次已实现实际 Presidio Analyzer 客户端与带密钥 HMAC，本地仍默认 stub；真实 NER 服务与效果未验收，见 [脱敏与 outbox](masking-and-outbox.md)。
- SHA-256 覆盖保存记录；读取、分页与幂等重试都会重新校验，同时校验数据库索引字段与记录内容一致。摘要保存在同一数据库，不是外部 WORM，不防具备管理员权限者同时改写内容与摘要。
- 采集管道质量通过后先登记证据，再发布事件；事件 ID 可直接作为证据 ID 读取，事件 payload 与保存内容一致，并携带 `evidence_sha256`。保存／发布失败会释放本次去重键，避免后续重试被当成已成功数据。修复了低流量去重窗口过期不生效的问题。
- 后续批次已补业务库原子 outbox、租约回收、退避重试及死信保留。跨代理投递与消费对账仍需接入真实 Kafka/NATS；不能宣称端到端零丢失或 exactly-once，见 [脱敏与 outbox](masking-and-outbox.md)。
- React 证据页支持分页、用途选择、编号查询、实际 JSON 登记、详情与摘要；资产登记／识别／人工确认历史中的证据编号可跳转读取。删除未被使用的 `GraphCanvas` 占位组件，完整结构化子图可视化仍是待办。

## API 与权限

全部接口要求真实认证身份，本地关闭认证不能使用证据接口。浏览器写操作沿用会话 CSRF 和同源校验。

| 接口 | 用途 |
|---|---|
| `POST /api/v1/evidence` | 登记 source、source_record_id、带时区的 captured_at、classification 与 JSON 对象 payload |
| `GET /api/v1/evidence?purpose=…&limit=20&offset=0` | 当前权限与用途下的摘要分页；不返回 payload |
| `GET /api/v1/evidence/{id}?purpose=…` | 校验摘要、写读取审计，再返回脱敏内容 |
| `POST /api/v1/evidence/resolve` | 批量检查最多 100 个引用；不存在或无权限统一为 unavailable，存在且允许访问为 registered |

用途枚举：`asset_identification`、`incident_investigation`、`audit`。六个已定义角色可读内部证据；只有 auditor 且用途为 audit 可读受限证据。scout 和 auditor 可登记，只有 auditor 可登记受限证据；其他角色无登记权。操作者由服务器认证获得，不接受请求体或角色头伪造。登记、列表、成功读取均记录审计，API 拒绝另由统一中间件记录。

配置：`evidence.database_path` 默认 `var/evidence/evidence.sqlite3`；存在统一业务库配置时使用 PostgreSQL；`evidence.max_payload_bytes` 默认 262144。这个限制针对解析后的内容，部署时还需要反向代理的请求体限制。当前不支持二进制文件上传、PCAP 原文或任意 URL 抓取。

已登记表示平台保存了这一条内容并能检查其一致性，不代表外部系统已经认证此来源。旧识别记录中的外部引用不被自动补造。人工确认仍允许外部引用，因此其存在性尚未成为强制确认／训练门禁。

## 验证（2026-11-17）

- Python 全量：312 passed、9 skipped（普通测试未设置 PostgreSQL DSN）、一个第三方弃用警告，日志 `var/tmp/verify/evidence_pytest.txt`。
- 独立 PostgreSQL 实例：11 passed，证据测试覆盖持久化、并发幂等、访问分类、目的约束与篡改拒绝；日志 `var/tmp/verify/postgres_integration.txt`。
- 单元／API：额外覆盖嵌套脱敏、输入大小、无时区拒绝、内容冲突、客户端身份伪造、受限分类不可越权、未知引用、索引篡改、登记及发布失败后的重试。
- 前端 TypeScript / Vite 构建成功；既有公共包仍约 702 kB，有分块警告。
- Playwright 独立 QA 账号与数据库走通登记、脱敏详情与未登记编号提示，截图 `output/playwright/evidence-record.png`；测试账号已禁用，浏览器与本轮服务均已关闭。首轮 CLI 测试产物已隔离保存到 `var/tmp/verify/evidence-initial-cli-test.sqlite3`，后续 CLI 测试由 autouse fixture 自动使用临时证据库。

后续需验证真实 Presidio 部署、接入生产总线与消费对账、原始加密/WORM 留存、外部来源认证、细粒度校园/部门授权，以及引用验证与人工标注导出门禁。
