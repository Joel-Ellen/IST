# 审计持久化与旧路径清理

## 新增持久化审计

配置 compliance.audit_backend=database。设置 storage.business_database_url 时使用 PostgreSQL 统一业务库；未设置时使用 compliance.audit_database_path 指定的本地 SQLite 文件。相对路径锚定项目根。local profile 会设置 memory 后端，本地验证数据库审计需通过环境变量 AEGIS__COMPLIANCE__AUDIT_BACKEND=database 覆盖。

生产 API 启动时拒绝 memory 审计后端，避免把进程内记录误当作生产留存。

现有审计调用与 API 沿用同一 AuditChain 接口，无需复制业务事件。真实记录按事务分配位置、串接 prev_hash 并更新头锚；并发写入不产生分叉。重启保留记录，支持分类查询、完整性验证和 Merkle 包含证明。新增整条序列化载荷摘要，覆盖旧 canonical_payload 未纳入的 severity 等字段；完整性验证还检查位置连续性与头锚，能发现尾部记录被删、载荷损坏等情况。受损链拒绝生成“已验证”的证明，链头损坏时拒绝追加。

这不是外部不可变存储：拥有数据库最高权限的攻击者仍可能同时重写数据、摘要与锚。仍需后续接入独立 WORM/外部锚定、数据库权限隔离和离线备份。验证与证明目前需要读取链，不能宣称已通过大规模容量验收。

## 已清理旧代码

- 删除 LayeredFusion 中永远不会执行的旧占位 scores 分支；低置信预测的候选分数保留供人工复核，避免被空字典清除。
- 删除 IdentificationService 中已失去可达性的“未训练 L1”重复兜底，统一由融合引擎处理。
- 删除未被调用的 Evaluator 协议/EVALUATORS 字典，修正文档中不存在的插件注册扩展方式。
- 删除 TrainedFusionPredictor 测试中允许 NotImplementedCapabilityError 静默通过的旧豁免，改为必须训练和产出预测。
- 删除伪装成 immudb 的内存回退适配器。选择未接入的 immudb 时明确抛能力未实现错误，不再用 memory 结果标注成 immudb。
- model train 必须明确指定 --dataset，避免省略输入时自动使用合成训练数据。显式 eval synth 和测试夹具继续用于自检，不作为业务数据。

保留仍被前端/CLI/测试实际使用的 /tasks 等接口、内存测试后端、图接口及显式合成评测工具；未删除用户数据、模型或运行记录。

## 验证

SQLite 与独立临时 PostgreSQL 验证并发追加、重开、分类过滤、完整性与证明；回归覆盖 severity 篡改、截断尾部、不可解析 JSON、immudb 选项明确失败，以及低置信模型候选保留。

尚未迁入本数据库审计后端之前的内存审计记录无法在进程退出后恢复。本批不生成或伪造这部分历史。
