# 识别结果人工确认

资产详情页可对当前识别记录提交人工类别、核验依据和证据编号。API 为
`POST /api/v1/assets/{device_uuid}/identifications/{decision_id}/confirmation`，
必须携带 `Idempotency-Key`。请求体仅接受 `asset_type`、`reason`、`evidence_ids`；
操作者取自服务端认证身份，不接受客户端声明。沿用现有资产写权限策略，浏览器写请求受会话 CSRF 校验约束；关闭认证的本地模式不能提交确认。

首次确认写入独立的 `identification_reviews` 表，通过 identification 第 3 版增量迁移创建，历史迁移校验和保持不变。每个识别记录只允许一条首次确认；原样重复提交返回原记录，修改内容、其他首次确认或复用冲突键返回 409。尚未确认的过期识别记录返回 409。

更正、撤销和撤销后重新确认使用 `POST /api/v1/assets/{device_uuid}/identifications/{decision_id}/confirmation/revisions`，同样要求认证、资产写权限、浏览器 CSRF 与 `Idempotency-Key`。请求体为：

```json
{
  "operation": "correct",
  "expected_review_id": "当前确认或最后一条修订的实际 ID",
  "asset_type": "dc_server",
  "reason": "填写实际核验依据",
  "evidence_ids": ["填写实际证据编号"]
}
```

`correct` 必须提交类别，`revoke` 必须不提交类别或传 null。每次操作在第 4 版迁移创建的 `identification_review_events` 表追加记录，保留前驱 ID、递增版本、依据、证据、认证操作者和时间。原始确认、模型结果与已有修订均不修改或删除。这是应用层追加记录机制，不代表数据库管理员无法改写。

业务事务检查目标识别仍是当前版本、`expected_review_id` 等于当前确认头，且未重复撤销；并发修改仅一个成功，其他请求返回 409 并需要刷新。撤销后清除当前人工类别并强制回到待确认，支持基于撤销事件追加重新确认。相同幂等键原样重试返回对应历史事件，同时按当前最新状态投影，避免旧请求重新激活已撤销结论。新识别产生后不能继续修订旧识别的人工结论。

模型结果、置信度、观测和原始来源保持原样。图谱分别存储 `asset_type` 与 `confirmed_asset_type`，关联当前有效的 `human_confirmation` 和包含撤销在内的 `human_review_head`。新识别会清除当前资产上的旧确认投影，历史确认仍保留在旧记录上；重放旧请求不能覆盖新结果。识别历史返回当前有效人工结论，发生过修订时额外返回 `confirmation_history` 完整操作序列；详情页展开历史行即可查看操作、类别、时间、操作者、依据与证据编号。

首次确认与修订均先与待投影标记在同一业务数据库事务内提交，再投影到图谱。图谱不可用时接口返回 503，但记录仍可恢复：原样重试或执行现有识别 reconcile 任务。SQLite 历史迁往 PostgreSQL 时同时导入首次确认与全部修订，验证目标决策、ID 和连续前驱；冲突分支或断链会使整批导入回滚。当前类别筛选仍按模型类别／登记类别匹配；人工类别单独展示。

人工确认只产生可追溯标注，不会自动作为训练数据或评估真值。证据编号当前是外部记录引用，不代表平台已经验证外部证据真实性。页面不是生产容量或完整审批流程验收。

## 本次验证（2026-11-17）

- 全量 Python：303 passed，8 skipped（未设置 PostgreSQL DSN）；一个第三方弃用警告。日志：`var/tmp/verify/revision_pytest.txt`。
- 隔离 PostgreSQL 实例：10 passed，包含真实数据库上的完整修订周期、SQLite 导入、幂等重放、分支冲突回滚。日志：`var/tmp/verify/postgres_integration.txt`。
- 回归覆盖模型结果保留、新识别重新待确认、过期拒绝、并发仅一个成功、旧头拒绝、撤销恢复、重复撤销拒绝、认证身份、权限、CSRF、跨源拒绝及修订投影失败恢复；另覆盖第 3 版旧确认表升级。
- 前端 TypeScript / Vite 构建成功；沿用的公共包仍有约 700 kB 分块警告。
- Playwright 在独立 QA 数据库验证登录、更正、撤销、重新确认和四条历史完整展示，模型仍保持原 L3 结果；截图位于 `output/playwright/revision-lifecycle.png`。QA 数据未进入业务默认数据库；测试账号已禁用、浏览器及服务已关闭。

下一步应补齐证据登记、摘要校验与权限受控查询，再建立人工标注导出的审核门禁。现有外部编号尚未完成真实性验证，不应自动进入训练或评估。
