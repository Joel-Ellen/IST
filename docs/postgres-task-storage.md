# PostgreSQL 任务存储接入

## 本批实现

任务队列支持通过 jobs.database_url 接入真实 PostgreSQL。该配置使用 SecretStr，配置导出不返回明文凭据。未配置 URL 时保留原有 SQLite 路径；配置 PostgreSQL 后连接失败会明确报错，不静默回退本地文件。

安装可选依赖：

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[postgres]"
```

连接信息由部署方通过受保护配置或 AEGIS__JOBS__DATABASE_URL 注入；API 与 worker 使用相同数据库配置。没有内置密码，也不会在代码中填入示例连接凭据。自动迁移需要对应建表权限；部署时应先用迁移账号执行版本迁移，再按运维策略控制运行账号权限。

迁移继续使用 namespace/version/摘要校验，PostgreSQL 与 SQLite 同一任务状态契约。短迁移/状态写事务通过数据库事务 advisory lock 串行化，实际 handler 在事务外执行，因此锁不会包住模型推理。当前实现优先保证并发正确性，尚未采用 SKIP LOCKED 分片领取和连接池，不能宣称完成吞吐容量验收。

PostgreSQL 的任务时间字段使用 DOUBLE PRECISION，避免 REAL 单精度损失导致秒级租约和重试时间失真。所有业务值通过驱动参数绑定传递；兼容适配器仅处理本项目固定 SQL，不提供任意 SQL 执行接口。连接异常的公开错误不包含 DSN 和驱动原文。

## 验证

在本机新建独立临时数据目录，启动监听回环地址和随机端口的 PostgreSQL，以自动生成的临时凭据联调；原有 PostgreSQL 服务不作配置修改。验证结束停止临时实例并删除临时密码文件。实际验证服务器版本为本机已有的 PostgreSQL 12.18，此信息是测试环境记录，不是建议生产使用该版本。

真实集成测试覆盖并发相同幂等键、并发单次领取、租约过期接管、旧 token 防回写、完成结果持久化、迁移摘要与回滚、时间精度及配置工厂。数据库测试使用随机独立 schema，并在结束后清理该 schema。

在独立测试实例中配置 AEGIS_TEST_POSTGRES_DSN 后运行：

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_postgres_jobs.py -q
```

CI 必须执行数据库集成门禁时设置 AEGIS_REQUIRE_POSTGRES_TESTS=1；缺少 DSN 会直接失败。普通离线回归无 DSN 时集成项跳过，不能把跳过当作验证成功。

事务、连接生命周期和行工厂按 [Psycopg 3 官方文档](https://www.psycopg.org/psycopg3/docs/basic/transactions.html) 与 [参数绑定约定](https://www.psycopg.org/psycopg3/docs/basic/params.html) 实现。

## 剩余范围

本批仅将任务存储接入 PostgreSQL；资产图谱、识别历史、审批和审计尚未全部迁移。识别 handler 跨机器执行仍要求这些数据源也能被 worker 访问；仅把任务 URL 指向 PostgreSQL 并不能使 SQLite 资产库跨机共享。后续需继续拆分业务存储职责、生产图后端和身份会话。

前端仍沿用现有 React/Ant Design 工程，未在本批改写或发布。前端阶段按用户要求使用已安装的 Sites 插件工作流，本地构建并接真实接口，不以独立演示站替代本系统。


## 业务库扩展：识别历史与同步状态

新增 storage.business_database_url（SecretStr）。配置后，识别服务的 decisions/projections 使用该 PostgreSQL 数据库；jobs.database_url 未单独配置时，任务队列也使用该统一业务库。jobs.database_url 显式配置仍优先。连接配置出错不会回退到本地文件。相应环境变量为 AEGIS__STORAGE__BUSINESS_DATABASE_URL。

实际联调已覆盖：识别决策入 PostgreSQL → 注入图写入失败 → 同一业务库中的补偿任务由 worker 执行 → 图恢复 → 新容器查询历史 → 相同幂等键重放不增加记录。测试发现并修复了两种数据库返回行格式差异引起的补偿解析问题。

### 旧历史迁入

先通过受保护配置设置统一业务库，再运行以下工具，参数是实际旧库路径：

```powershell
.\.venv\Scripts\python.exe -m campus_aegis.platform.history_import --identification-sqlite PATH_TO_EXISTING_SQLITE
```

工具以只读快照逐条读取 SQLite，保留决策 ID、设备 ID、时间与原始证据；目标数据写入在单个事务内完成。相同内容重复导入不新增记录，ID 内容冲突则整体回滚本次数据写入。来源 ID 与 JSON 内部 ID 不一致会拒绝导入。新迁入的记录加入待同步队列，不假设旧图状态仍适用于新环境。目标资产必须已存在于配置的图后端，才能由补偿 worker 更新识别字段；本工具不凭空生成资产或迁移图节点。

该工具只迁入识别历史，不自动切换配置、不删除源数据库，也不负责跨库切换时的停写窗口。迁移期间应暂停相关写入，并在切换后核对数量和证据。审批、审计持久化和远程图后端仍在后续批次。
