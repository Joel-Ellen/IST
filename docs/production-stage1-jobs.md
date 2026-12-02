# 生产化第 1 阶段：迁移与后台任务（第一批）

## 实现

- platform/database.py：事务内前向迁移，namespace + version + SHA-256 校验记录。重复启动不重复迁移；历史迁移内容改变、数据库版本高于程序时拒绝运行；失败迁移整体回滚。
- 既有 SQLite 图及识别历史纳入迁移；旧表保留数据，旧识别记录补齐待同步状态，不删除数据。升级前应备份数据库文件，回滚发布前核验程序支持的 schema 版本。
- platform/jobs.py：任务持久化，queued/running/succeeded/failed/cancelled，来源身份、尝试次数、结果与错误码；幂等提交按认证身份隔离。
- 任务领取使用数据库事务，worker 持有独立租约 token；心跳续约、进程退出后的租约过期接管、最大重试次数、重试延迟。旧 token 不能回写新尝试的状态。
- 独立 worker 实际执行 asset.identify 和 identifications.reconcile。识别使用 job ID 作为服务幂等键，避免进程崩溃重投产生多条识别决策。未实现的任务类型不开放。
- 常驻 worker 定时提交真实待同步补偿任务；多 worker 使用时间窗幂等键合并相同调度。
- Worker Dockerfile 不再运行 doctor 后退出，改为实际 worker 进程。镜像构建与部署尚未在本机 Docker 环境验证。

## HTTP 契约

- POST /api/v1/jobs：202 返回已入队任务；kind 与 payload 使用带 discriminator 的 OpenAPI 类型契约。支持 Idempotency-Key。
- asset.identify 的 payload：device_uuid、observation、evidence_ids，沿用实际观测模型。
- identifications.reconcile 的 payload：limit（1–1000）。
- GET /api/v1/jobs?limit=100&offset=0：分页列表。
- GET /api/v1/jobs/{id}：状态、尝试次数、实际执行结果、错误码。
- POST /api/v1/jobs/{id}/cancel：只取消排队任务。运行中的外部副作用不承诺撤销。

接口使用现有认证和 PDP；当前仅为 scout 配置 jobs 读写权限。没有凭据/权限不能通过请求体指定身份来绕过策略。

## Worker 运行

API 与 worker 必须读取同一配置，指向同一组持久化文件。settings.jobs 可配置 database_path、lease_s、poll_interval_s、max_attempts、retry_delay_s、reconcile_interval_s。

独立 worker 拒绝 memory 图后端，避免 API 的内存资产在 worker 中不可见。沿用 SQLite 后端时，设置 AEGIS__GRAPH__BACKEND=sqlite，并确保 API/worker 的 AEGIS__GRAPH__SQLITE_PATH、AEGIS__FINGERPRINT__IDENTIFICATION_STORE_PATH、AEGIS__JOBS__DATABASE_PATH 指向一致的实际路径。环境变量覆盖本地 profile 的默认内存设置。不要让图与识别历史共用同一 SQLite 文件。

启动命令：

```powershell
.\.venv\Scripts\python.exe -m campus_aegis.worker
```

单步处理已有任务（不产生周期任务）：

```powershell
.\.venv\Scripts\python.exe -m campus_aegis.worker --once
```

SIGINT/SIGTERM 停止领取新任务，等待当前执行结束；异常退出后由租约过期接管。没有把任意 Python、shell、未完成的智能体任务或高风险处置开放为 worker handler。原 /tasks 智能体契约接口尚未迁移到该队列，不应将其同步结果视作已完成生产编排。

## 验证与剩余范围

验证覆盖迁移重复执行/校验/失败回滚、旧识别历史保留、并发单次领取、worker 租约接管与 fencing、有限重试、排队取消、幂等冲突，以及 HTTP 提交 → 独立进程执行 → 持久化结果与资产更新。

当前队列是同机 SQLite 实现，交付真实功能但不宣称满足多机分布式生产容量。下一批仍需完成生产数据库选型与驱动、业务表统一迁移、后台任务执行期限与监控/保留策略、OIDC 会话与用户权限、前端登录和业务页面。审批与统一审计数据的生产持久化尚未在本批完成。依赖变更、容器、备份恢复和负载需要在目标环境单独验收。

语义是至少一次交付；仅为幂等 handler 开放自动重投，不声称对外部副作用具有恰好一次执行保证。
