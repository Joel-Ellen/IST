# 浏览器登录与后台任务工作台

## 后端账号与会话

新增本地用户账号与持久化会话，优先使用 storage.business_database_url 的 PostgreSQL；未配置时使用 api.session_database_path 的 SQLite。管理员明确创建账号，不包含预置账号或默认密码：

```powershell
.\.venv\Scripts\python.exe -m campus_aegis.api.sessions create --username ACTUAL_USERNAME --role ACTUAL_POLICY_SUBJECT
```

命令隐藏输入并确认密码，不接受明文密码命令行参数。密码至少 12 字符，使用独立随机盐与 scrypt 保存。单进程并发密码校验限制为 2 个，繁忙返回 429，避免任意并发占满内存。连续 5 次失败锁定 300 秒；登录失败不区分账号不存在和密码错误。不开放匿名注册。

禁用账号并撤销其全部会话：

```powershell
.\.venv\Scripts\python.exe -m campus_aegis.api.sessions disable --username ACTUAL_USERNAME
```

角色来自管理员配置的 PDP subject，不信任浏览器自报角色。认证用户名用于审计和任务来源，角色用于权限判定；原有 Bearer 服务凭据继续可用。

POST /api/v1/auth/login 使用 username/password；GET /api/v1/auth/session 查询用户名、角色、到期时间与 CSRF 值；POST /api/v1/auth/logout 撤销服务端会话。会话原始 token 只通过 HttpOnly、SameSite=Strict Cookie 传输，数据库仅保存 token 摘要。Cookie 登录态写请求必须携带 X-CSRF-Token；前端只在内存保存 CSRF 值，不使用 localStorage 保存密码或登录 token。会话接口响应禁止缓存。

api.session_ttl_s 控制有效期，api.session_cookie_secure 默认 true，生产模式禁止关闭 Secure。本地 HTTP 联调需显式 AEGIS__API__SESSION_COOKIE_SECURE=false，且启用 AEGIS__API__AUTH_MODE=token，不能把 local profile 的无认证自检设置当作上线配置。生产由 HTTPS 同源反向代理提供页面与 API，保留 Host。跨源登录会被拒绝。

本地用户方案不等于 OIDC/Keycloak，后续仍需完善外部身份源、密码重置、管理界面、空闲会话策略与全局认证入口限流。

## 前端与插件

按用户要求实际使用已安装 Sites 插件的本地工作流及依赖安装脚本；保留现有 React/Ant Design 工程，不注册或发布独立 Site。浏览器验证使用已安装 Playwright 技能的 playwright-cli。

- 登录表单连接真实账号接口，显示错误、提交状态及会话失效处理。
- 后台任务页读取 /jobs，支持分页、轮询、结果详情、排队取消。
- 选择已有资产，提交实际 Observation JSON 与来源记录 ID；使用幂等提交键，网络失败重试保持键，输入改变后生成新请求键。
- 不向空页面填入模拟设备、任务或指标。尚未完成的旧态势/证据/审批页面不因本批接线而被视为可上线。
- 退出撤销服务端会话；刷新页面从服务端恢复身份。权限拒绝由后端执行，不依赖隐藏按钮。

依赖通过 Sites 脚本安装并修复锁文件同步问题；Vite 与 React Router 更新后 npm audit 为 0 个已知漏洞。修复旧 ImportMeta 类型声明和无效 Alert 属性。页面按路由懒加载；公共 JS 块仍约 699 KB，保留构建警告，后续需继续优化和性能测量。

## 本地运行与验证

前端：npm run build；开发预览直接使用 node node_modules/vite/bin/vite.js，避免本机 npm PowerShell 参数转发问题。默认代理 8080 后端，可通过 AEGIS_DEV_API_TARGET 指向实际 API 地址。

真实浏览器在隔离测试库中验证登录、后台任务空状态、刷新恢复会话与退出；测试账号仅属于隔离库。没有将该账号写入应用初始化代码。会话有效期、禁用撤销、CSRF、角色拒绝、跨源登录拒绝、持久化锁定有后端回归；PostgreSQL 验证账号/会话持久化及撤销。

前端截图位于 var/tmp/verify/login-browser.png 和 jobs-browser.png。尚未进行完整移动端、跨浏览器、真实校园业务验收，构建与测试通过不代表所有页面已经生产就绪。
