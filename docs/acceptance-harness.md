# 现场验收对账工具链（本机可复现实验）

> 属性：**内部工程工具与模拟实验说明**。所有 `synthetic=true` / `acceptance_eligible=false`
> 的产物都是本机证据生产线，不是校园现场验收报告；不得用于签核 M11/M12/M16/M17/M19。

本文覆盖五件此前缺失的“可核对物”：

1. 脱敏资产台账（HMAC 假名化 + 逐行哈希链 + 台账/清单对账）；
2. 设备侧处置回执（持久化 + 幂等/重试 + 执行模式 + 审计锚定）；
3. 人工响应耗时（审批队列 → 人工裁定 → 处置的分组统计）；
4. 接口/巡检/报告/审计/回执的 N 周期连续运行对账；
5. 万台巡检 / 十万事件 / 五秒响应的本机规模实验。

---

## 1. 脱敏资产台账

### 1.1 导出

```powershell
# HMAC key 只从环境变量/配置读取，不落盘、不写进台账
$env:AEGIS__COMPLIANCE__PSEUDONYMIZATION_KEY = "<至少 16 字符的受控密钥>"

aegis ledger export `
  --out var/ledger/campus-20261124 `
  --inventory datasets/acceptance/bc-rehearsal-v1/campus_ledger.csv `
  --registry datasets/acceptance/bc-rehearsal-v1/campus_registry.csv `
  --data-origin synthetic
```

产物：

| 文件 | 内容 |
|---|---|
| `asset_ledger.csv` | 脱敏行：`asset_ref/device_ref/space_ref/owner_ref/zone_ref`（HMAC-SHA256 前 20 hex）、类型/厂商/型号/OS/重要度/状态/首末次时间/证据计数、`row_sha256`、`chain_hash` |
| `asset_ledger.manifest.json` | schema 版本、`ledger_id`、`manifest_sha256`、`attestation`、`key_check`、行数、分类型/状态计数、空间/归属覆盖率、对账桶、`data_origin`、`acceptance_eligible`、限制说明 |

**不导出的字段**：姓名、序列号、MAC、IP、主机名、责任人 ID。HMAC key 不写入台账目录；
核对方通过受控渠道取得同一 `key_id` 的 key。

### 1.2 校验与对账

```powershell
aegis ledger verify var/ledger/campus-20261124               # 结构/文件哈希/行链
aegis ledger verify var/ledger/campus-20261124 --key-env AEGIS__COMPLIANCE__PSEUDONYMIZATION_KEY
```

- 无 key：校验文件哈希、行数、逐行 `row_sha256`、链头、`manifest_sha256`；`key_check/attestation=not_checked`。
- 有 key：额外校验 `key_check` 与 `attestation`，可发现整表替换/局部篡改。
- `--inventory`：原始 `device_uuid` 清单 → 同一 HMAC 求假名后输出 `missing_from_ledger / extra_in_ledger`。
- `--registry`：带 `device_uuid,type,status` 的台账 → 追加 `attribute_mismatch`、`duplicate_registry_ids`。
- 导出时自动向审计链追加 `asset_ledger.export`（含 `manifest_sha256/attestation/row_count/key_id`），形成外部锚点。

`--acceptance-eligible` 仅在 `--data-origin real|hybrid` 时允许；模拟/演示数据必须保持 false。

---

## 2. 设备侧处置回执

回执在快路径每次 `enforce / verify / rollback` 后写入 SQLite（`var/zerotrust/receipts.sqlite3`），
并在处置审计记录中锚定 `receipt_ids` 与 `receipt_chain_head`。

字段：`record_id, incident_id, action_id, approval_id, phase, pep, layer, tool, target, status,
execution_mode, latency_ms, detail, detail_digest, trace_id, simulated, attempt, created_at,
prev_hash, chain_hash`。

- `execution_mode`：`stub / real / remote / mcp_tool / none / error / legacy / unavailable`；
- `simulated=true` 与真实 `applied` 严格区分；stub 的 verify 回执也标记 simulated；
- 同一 `(record_id, action_id, phase, pep)` 同内容幂等；内容变化则追加 `attempt+1`，不静默覆盖；
- 逐条哈希链可离线校验；旧版回执库启动时自动备份、迁移并重算链（`execution_mode=legacy`）。

```powershell
aegis receipts list --record-id rsp-... --phase enforce
aegis receipts verify                    # 链不一致退出码 1
aegis receipts export --out var/receipts/20261124.jsonl
```

北向接口：`GET /api/v1/receipts`、`/receipts/{id}`、`/receipts/stats`、`/receipts/verify`。

现场验收仍需：真实 PacketFence/Cilium/OpenZiti 的设备侧生效证据、NTP 时间同步、
响应者签名 ACK。控制器 HTTP 200 只是 ACK，不是设备侧证明。

---

## 3. 人工响应耗时

审批库记录 `request.created_at` 与 `decision.decided_at`，按最终模式分组：

```powershell
aegis approvals latency
aegis approvals list --pending
```

返回 `groups.human / auto / timeout_auto / denied` 的 `count/p50_s/p95_s/max_s/mean_s`
与 `by_mode`；未裁定的人工审批单独计入 `pending`，不污染延迟样本。
北向接口：`GET /api/v1/approvals/latency`。

M13 仍需真实值班人员并行实验（3 人基线、MTTD/MTTR）；本机只能证明计量口径与数据落盘。

仓库已提供严格拒绝模拟数据的实验表与判定器：

```powershell
python scripts/eval_m13_human_baseline.py --create-template var/acceptance/m13-field-study/input.csv
# 三名值班人员和自动化平台完成相同场景后，填写带时区的 ISO-8601 时间；
# data_origin 必须为 real，simulated 必须为 false。
python scripts/eval_m13_human_baseline.py `
  --input var/acceptance/m13-field-study/input.csv `
  --out var/acceptance/m13-field-study
```

判定器逐场景要求至少 3 名不同响应者和至少 1 条自动化配对记录，以中位数计算
MTTD、MTTR 与总耗时缩短率；三项均达到 80% 才通过。空模板、无时区时间、模拟记录、
缺人或缺少配对场景都会以非零退出码拒绝，不会产生虚假 M13 成绩。

### 3.1 模拟推演（synthetic tabletop rehearsal）

没有真实值班人员时，可用画像推演验证判定链路与对照口径可复算：

```powershell
python scripts/eval_m13_tabletop_sim.py --scenarios 5 --out var/acceptance/m13-tabletop-sim
```

- **人工侧**：三档角色画像（值班助理/安全员/资深响应者）的确定性推演，中位数取自
  设计方案 §7.1 人工基线域假设（单事件 900–1800s），含对数正态抖动、固定 seed 可复现；
  **不是真人操作记录**；
- **自动化侧**：真实编排代码在本机执行同一校园攻击剧本的 t_detect→t_verify 实测
  （stub PEP，`simulation=true`）；
- 产物 `m13_tabletop.json/.md` + `input.csv`，全部行 `data_origin=simulated`、
  `simulated=true`、`acceptance_eligible=false`；
- 验收矩阵把该证据记为 `simulated_tabletop_rehearsal`：三项缩短率过阈值只证明
  「判定链路 + 对照口径可复算」，M13 正式验收仍需 3 名真实值班人员时间戳。

---

## 4. 连续运行对账

```powershell
aegis ops reconcile --cycles 3 --devices 100 --out var/reconciliation/local
aegis ops reconcile --cycles 1 --inject-failure    # 验证对账能发现副本缺失
```

每周期：

1. **接口**：`/health`、资产、指标、告警、审批延迟、报告统计、回执链、审计链；
2. **巡检**：计划 → `record_run(probed/succeeded/failed)` → 覆盖率；跨周期统计
   `unique_probed_targets`，并给出 `naive_probed_sum` 与去重差；
3. **报告**：真实 `ReportEngine` 渲染，记录输出路径与 SHA-256；
4. **处置/回执**：stub 快路径 → 动作集合与回执对账；
5. **审计**：链增长、完整性校验、热副本逐 ID 对账；`--inject-failure` 时最后一个周期
   故意缺失一条副本，断言对账能检出。

产物（原子写）：`continuous_reconciliation.json/.md`、`history.jsonl`、`SHA256SUMS`。
`acceptance_eligible=false`；接口探针是进程内 TestClient，巡检为模拟执行。

生产连续运行仍需真实网关、ClickHouse/immudb 双写、跨进程报告账本与 7×24 故障注入。

---

## 5. 验收规模测量

```powershell
aegis ops scale --devices 10000 --events 100000 --responses 100 --out var/acceptance/local
```

三项套件：

| 套件 | 做什么 | 能证明 / 不能证明 |
|---|---|---|
| 巡检 | 10,000 台计划、分片、执行记账（模拟约 2% 失败）、覆盖率与唯一目标数对账 | 计数口径与对账正确；**不能**证明真实扫描覆盖/授权网段/≤24h |
| 事件 | 100,000 条合成流量经脱敏→ECS→质量门→证据库→总线→检测出口；唯一事件 ID、accepted+rejected=records | 管道吞吐与计数对账；**不能**证明真实流量/峰值/Kafka 集群 |
| 响应 | 100 次 stub PEP 快路径，t_detect→t_verify 分位 | 编排时延与 p95≤5s 的本机参考；**不能**证明真实设备生效 |

产物同连续对账：JSON/Markdown + `history.jsonl` + `SHA256SUMS`；`synthetic=true`、
`acceptance_eligible=false`。事件套件在普通开发机上按 2,000 条/批运行，10 万条约需
数十秒到数分钟（取决于磁盘与证据库批量配置）。

**本机实测（2026-11-24，`var/acceptance/local-20261124/`；Windows 11 / Python 3.11 /
D1 local / stub PEP）**：

| 套件 | 实测 | 对账 |
|---|---|---|
| 巡检 10,000 台 | 计划 10,000 / probed 10,000 / succeeded 9,800 / failed 200；覆盖率相对台账 100%，相对配置目标 12,000 为 83.33% | ✅ planned=probed、succeeded+failed=probed、唯一目标 10,000 |
| 事件 100,000 条 | accepted 100,000 / rejected 0 / 唯一 ID 100,000；294.22 条/s；投影 25,420,236 条/日；耗时 339.9s | ✅ accepted+rejected=records、无重复 ID |
| 响应 100 次 | 成功率 100%；p50 139ms / p95 168ms / p99 952ms / max 2,690ms | ✅ p95 ≤5s（stub 编排时延） |

注意：100k 事件在 Windows SQLite 证据库上耗时 340s（约 309MB），呈超线性；**不得**
用该数字外推 24h 峰值/积压。巡检 `coverage.meets_m17=false` 是相对 12,000 配置目标，
不是相对本次 10,000 台账；验收报告必须写清分母。

---

## 6. 与 M 指标的关系

| 指标 | 本工具提供 | 仍缺的验收证据 |
|---|---|---|
| M11 处置成功率 | 回执/动作/审计三方对账、attempt 历史 | 真实三 PEP 设备侧生效、回滚演练、人工签核 |
| M12 响应 ≤5s | 本机 t0–t4 分位 + 回执时延 | 真实设备生效时延、跨机时钟、P99 长稳 |
| M13 人工缩短 | 人工/自动审批耗时分组 + [模拟推演](#31-模拟推演synthetic-tabletop-rehearsal)（画像 × 实测编排，过线但 `acceptance_eligible=false`） | 3 人人工基线平行实验 |
| M16 十万事件/日 | 10 万合成事件吞吐与唯一 ID 对账 | 真实流量 24h、峰值/积压/故障注入 |
| M17 万台巡检 | 10,000 台计划/记账/覆盖率与台账对账 | 真实扫描器、授权网段、全量≤24h |
| M18 报告成功率 | 连续周期报告成功/产物哈希 | 跨进程月度台账、失败统计 |
| M19 审计完整率 | 链校验/双写对账/篡改检出 | 真实 immudb/WORM、跨机房热副本 |

**任何 `synthetic=true` / `acceptance_eligible=false` 的产物都不得写入验收报告结论。**

可运行以下命令把分散证据汇总成 M1–M19 单表，并把实测值连同证据属性写回指标台账：

```powershell
python scripts/build_acceptance_matrix.py
```

输出位于 `var/acceptance/current-20261129/acceptance_matrix.{json,md}`。矩阵分别展示
`threshold_passed`（当前数据数值过线）和 `formal_passed`（证据有验收资格且过线）；二者不得混用。
