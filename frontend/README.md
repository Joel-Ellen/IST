# CampusAegis 校园智盾 · 安全监测控制台

React 18 + TypeScript + Vite + Ant Design 5 + three.js。工作台按“监测总览 → 资产测绘 → 安全事件 → 处置审批 → 任务与作业 → 证据库 → 审计追踪 → 验收指标”组织，所有页面只展示后端真实接口能提供的数据。

## 页面

| 路由 | 名称 | 主要数据 |
|---|---|---|
| `/dashboard` | 监测总览 | `/meta/dashboard`、`/meta/campus`、`/meta/agents`、`/meta/adapters`、`/assets`、`/tasks`、`/approvals`、`/incidents`、`/alerts`、`/jobs` |
| `/assets` | 资产测绘 | `/assets`、`/assets/{uuid}`、识别历史与人工确认 |
| `/graph` | 关联图谱 | `/graph/query` 子图查询 |
| `/risks` | 安全事件 | `/risks`、`/alerts`、`/incidents` |
| `/approvals` | 处置审批 | `/approvals`、签核 / 值班确认 |
| `/tasks` | 任务与作业 | `/tasks` 智能体运行、`/jobs` 后台作业 |
| `/evidence` | 证据库 | `/evidence`、按用途读取脱敏证据 |
| `/audit` | 审计追踪 | `/audit`、`/audit/verify`、`/audit/stream` |
| `/reports` | 验收指标 | `/meta/metrics`、报告生成 |

菜单由后端 `/auth/permissions` 的 PDP 结果裁剪；前端只做可见性控制，后端仍是强制点。

## 设计基线

- 深石墨侧栏 + 浅色内容区；面板使用 1px 边框，不使用渐变、玻璃拟态或静态阴影。
- 单一蓝色强调；正常 / 关注 / 异常 / 信息色只用于状态，不用于装饰。
- 字号五档：11px 次要信息 / 12px 正文 / 13px 强调 / 14px 面板标题 / 20px 页面标题。不再使用低于 11px 的文字；ID / IP / UUID / hash 使用等宽字体。
- 圆角三档：4px / 6px / 8px（`--radius-sm` / `--radius` / `--radius-lg`），不再散落硬编码值。
- 调色板以 `src/app.css` 的 `:root` 为唯一真相源：`src/main.tsx` 的 ConfigProvider 通过 `getComputedStyle` 读取这些变量后再交给 antd，改色只需改一处。
- 可访问性：深底次级文字、浅底元信息文字按 WCAG AA（4.5:1）取色；全局 `:focus-visible` 描边；尊重 `prefers-reduced-motion`。
- 所有列表都有明确的空态、权限态与失败态；没有数据源时不伪造心跳、趋势、覆盖率或“在线”状态。
- 截断必须显式标注：接口只返回固定窗口时，界面上同时给出「窗口条数」和「累计总量」，不把窗口值当总量。
- “全天候值守”由真实时间戳、服务健康、智能体运行记录、审批闸口、资产覆盖计数和审计链证明，不依靠动效或营销文案。
- 监测总览中的“校园资产沙盘”默认使用 three.js 三维视图：楼宇体块、分区地块、道路/绿地、标签与告警标记由真实资产楼宇/分区数据和影子/审批状态驱动；支持轨道旋转、缩放、平移、俯视与复位。场景包含屋顶轮廓、选中环、标记引线和随视角旋转的罗盘。
- 三维底图有两种来源：未配置 `VITE_CAMPUS_MODEL_URL` 时使用由资产数据生成的 **示意模型**（角标明确标注）；配置校方授权 GLB/GLTF 与楼宇锚点清单后显示 **校方底图**。接入方式见 [public/campus/README.md](public/campus/README.md) 与 [.env.example](.env.example)。
- WebGL 不可用或手动切换“平面”时，回退到 2.5D SVG 等距视图；两种视图共享覆盖条、区域清单、选中详情和“待定位”提示。
- 有资产读取权限时使用资产明细渲染，可下钻区域与影子设备；其他角色使用 `/meta/campus` 聚合视图（仅楼宇计数，不含资产名称/证据），审批请求与无位置资产进入“待定位”提示。聚合接口失败时回退为图谱实体分布。
- 楼宇示意位置不是校方真实坐标；没有采集器心跳时不推算“上报超时/未接入”。
- 已移除无后端支撑的“与智能体对话”悬浮入口和未使用的指标概览组件。

## 刷新策略

- 监测总览实时数据 15 秒；资产快照 60 秒（最多读取 20,000 台，超出时明确标注）；任务 10 秒；后台作业 5 秒；安全事件 30 秒。
- 页面隐藏时暂停轮询；失败保留最近一次成功数据并显示降级提示（**不清空列表**——对证据库这类举证页面，空列表会被误读为“没有记录”）。
- 总览的「最近刷新」只在成功时推进；存在降级时改称「最近成功刷新」并附「最近尝试」时间。
- 审计实时流通过 SSE 推送；审计表格默认隐藏控制台自身的 API 访问记录，可切换为全部类别。`/audit` 单次只取 1000 条窗口，界面上同时标出窗口与累计量。
- 后端窗口有多处不一致，前端按实际契约分别处理：`/alerts` 默认 `limit=100`（用 `stats.alerts_total` 取总量）、`/tasks` 的 `tasks` 数组只含最近 50 条（用 `count` 取总量）、`/risks` 与 `/incidents` 无截断。
- 状态放进 URL：资产测绘的 `q` / `status` / `kind` / `review` / `page` / `size`，证据库的 `id` / `purpose`。刷新、分享链接、从总览深链进入都保持一致。

## 命令

```bash
npm install
npm run dev        # Vite 开发服务器
npm run typecheck  # TypeScript 检查
npm run lint       # ESLint（只查会引发 bug 的规则，不做风格检查）
npm run build      # 生产构建（输出 dist/）
npm run preview    # 预览构建结果
```

生产构建默认**不产出 sourcemap**（完整源码映射会把接口路径与权限键名一并暴露）。排障时用 `AEGIS_BUILD_SOURCEMAP=1 npm run build` 单独构建。

刻意不配置 `manualChunks`：实测把 antd 整体合成一个 chunk 会把首屏必需体积从 756 KB 抬到 1268 KB（路由里用不到的组件也被提前加载）。Vite 默认按可达性拆分已经更优。

`npm run lint` 基线为 0 error / 4 warning，这 4 条均为刻意为之（挂载时拉会话、以及用 ref 序号作废卸载中的在途请求），保留为提示而不是加 `eslint-disable` 掩盖。

本地演示环境由仓库根目录的 `scripts/start-demo.ps1` 一键启动（API + 前端）；演示账号与数据说明见 `docs/demo-runbook.md`。
