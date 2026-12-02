# 南向真实采集连接与增量游标

对应设计 §4.4（12 类数据源）与 §4.6（适配器插件含健康检查与熔断、每类真实服务连接、增量游标、重连、限流、认证）。本批把「解析契约」之外的**连接层**落地：持久化增量游标、轮询编排、真实 HTTP 采集基类、真实 syslog 接收器，以及 #12 台账/情报源的四个真实 HTTP 连接器（NetBox / ITSM / FIRST EPSS / TAXII 2.1）。

## 设计语义

### at-least-once 与游标推进

- `CursorStore`（SQLite，`var/ingestion/cursors.sqlite3`）按 `(source, system)` 持久化游标，三种类型：
  - `timestamp`（ISO-8601 带时区）：只允许单调前进；拉取窗口带 `overlap_seconds` 重叠（默认 5s），重复记录由下游质量稽核去重；
  - `sequence`（十进制整数）：CDC 序号，只允许前进；
  - `opaque`：外部 API 的游标串（TAXII `added_after`、EPSS 日期等），内容变化即推进。
- 回退（重放）必须显式 `allow_regression=True` 或 `PollingRunner.reset_cursor()`；游标类型不一致抛 `ConflictError`。
- **推进时机**：`SourceAdapter.poll(cursor=...)` 只拉取并把建议游标暂存于 `pending_cursor()`；`PollingRunner.run_once()` 在「拉取 → 解析 → 发布」**全部成功之后**才保存游标。任一环节失败不推进，下次重拉同一窗口（at-least-once）。
- 只有 `supports_polling=True` 的适配器才走真实连接；其余适配器 `poll()` 保持抛 `NotImplementedCapabilityError`——**未接线的协议不伪造数据**。

### HTTP 采集基类（`ingestion/http_source.py`）

- 基于 `httpx` 同步客户端；**默认 `trust_env=False`**：安全平台不信任环境/系统代理（Windows 注册表系统代理会拦截内网采集端点并得到伪 502，凭据也不得经隐式代理外泄）；需要代理的部署显式配置 `proxy`。
- 重试退避：连接错误与 408/425/429/5xx 指数退避重试（`max_retries`，默认 3）；其余 4xx 不重试。限流：请求最小间隔（`min_interval_s`），超间隔立即失败不排队。
- 认证：Bearer token 或 Basic（user/password）；TLS 校验 `verify`（布尔或 `ca_cert` 路径）。
- 分页：DRF/NetBox 风格 `{results, next}` 或纯列表；**只跟随 `next` 链接**，不做 page/offset 猜测（避免服务端忽略参数导致死循环）。
- 所有失败抛 `AdapterError`（HTTP 502 语义）；配置缺失抛 `ConfigurationError`（HTTP 500 语义），不伪装成连接失败。

### syslog 接收器（`ingestion/syslog_receiver.py`）

真实 UDP/TCP socket（回环实测），RFC5424 优先、RFC3164 回退的基础解析（facility/severity/hostname/appname/message/结构化数据），解析结果与原始报文一起封装 `RawRecord` 交给适配器 `receive()`。业务语义（如 Suricata 告警字段）由对应适配器 `parse()` 完成。RFC5425（TLS syslog）、RELP 不在本批范围。

### #12 台账与情报连接器（`s12_cmdb_intel`）

`ingestion.sources.s12_cmdb_intel` 配置 `base_url` 与 `source_system` 后即可真实轮询：

| source_system | 端点形态 | 游标 |
|---|---|---|
| `netbox` | `/api/dcim/devices/?updated__gte=...`，next 分页 | `last_updated` 时间戳 |
| `itsm` | 通用 REST 变更列表（`updated_field`，可 `paged=false`） | 更新时间戳 |
| `epss` | `GET data/v1/epss?date=YYYY-MM-DD` 全量快照 | 日期（幂等，同日期不推进） |
| `taxii` | TAXII 2.1 discovery → collections → objects | STIX `modified` / `added_after` |

其余系统（OpenCTI/MISP/NVD/CNNVD）保持解析契约，未接线即明确报错。

## 配置与启动

```yaml
ingestion:
  cursor_database_path: var/ingestion/cursors.sqlite3
  poll_interval_s: 60
  http_timeout_s: 10
  http_max_retries: 3
  http_min_interval_s: 0.1
  http_verify_tls: true
  sources:
    s12_cmdb_intel:
      base_url: https://netbox.example.edu
      token: <Secret 注入 AEGIS__INGESTION__SOURCES__S12_CMDB_INTEL__TOKEN>
      source_system: netbox
```

单轮轮询：`aegis ingest poll --adapter s12_cmdb_intel --limit 1000 --once`；循环：`--loop --interval-s 60`。stdout 仅输出 JSON。

## 真实情报源验证（2026-11-18，FIRST EPSS）

- `https://api.first.org/data/v1/epss`（真实外网）拉取成功：全库 407,165 条 CVE；取 100 条真实记录解析为 100 个 `VULNERABILITY_FOUND` 事件。
- 游标：记录**实际返回的数据日期**（`2026-11-17`，opaque 类型）；同日重拉幂等（游标 `cursor_advanced=false`），换日期由配置或上游推进。
- 完整管道：50 条记录经脱敏 → ECS 标准化 → 质量稽核 → 总线发布，`rejected=0`。
- 修正：EPSS 的 `date=latest` 不是合法参数（返回空集），省略 `date` 才返回最新快照——连接器已按此实现。
- 回归门控：`AEGIS_TEST_EPSS=1` 启用 `tests/test_epss_live.py`（真实外网，约 28s），默认跳过；`AEGIS_REQUIRE_EPSS_TESTS=1` 时未启用则失败。
- **注意**：外网链路间歇可达（握手超时偶发），生产部署需配置稳定出口与重试；本地代理会干扰直连（HTTP 基类默认 `trust_env=False`）。

## 真实情报源验证（2026-11-18，NVD CVE 2.0）

- `https://services.nvd.nist.gov/rest/json/cves/2.0`（真实外网）可达：全库 427,520 条 CVE。
- 增量语义：始终发送 `[lastModStartDate, lastModEndDate=now]` 有界窗口（NVD 限制 ≤120 天，超限返回 404——已修复）；起始取游标减去重叠窗口，且不早于 now-120d。
- 实测：首轮 5 条（游标 2026-10-15），次轮 5 条（游标 2026-11-11），真实增量推进；记录含 cve/cvss/severity/published/description（真实数据，如 CVE-1999-0632 CVSS 5.3 MEDIUM）。
- 时间戳：NVD 的 `lastModified` 无时区偏移，按 UTC 解析（否则游标会偏移 8 小时）。
- 配额：无 Key 约 5 次/30s；支持配置 `api_key` + `api_key_header: apiKey`（HTTP 基类统一注入请求头）。
- 回归门控：`AEGIS_TEST_NVD=1` 启用（约 3s），默认跳过。

## 实测（2026-11-17）

- 全量 Python **670 passed，31 skipped**，ruff 0 违规（本批 +38 项：游标 8、HTTP 基类 8、syslog 5、轮询 10、连接器 7）。
- HTTP 基类与连接器测试使用**真实回环 HTTP 服务器**（threading.HTTPServer，真实 TCP）：验证了重试退避、429/5xx 重试与 4xx 不重试、限流拒绝、Bearer 头、next 分页、查询串保留（含 httpx `params={}` 丢弃 URL 查询串的真实陷阱）、TAXII discovery 链路与 `added_after`、游标推进与重叠窗口。
- syslog 接收器在真实回环 UDP/TCP socket 上实测收发与分帧。
- **真实外部系统未接入**：NetBox/ITSM/EPSS/TAXII 线级桩只模拟外部 API 形态，不冒充现场验收；真实服务由环境门控集成测试承担（未提供端点时跳过）。

## 尚未验证

- 真实 NetBox、ITSM、OpenCTI/MISP、FIRST EPSS、TAXII 服务器连接、认证与现场数据（桩测试不构成接入验收）。
- SNMP（s02/s03 交换机与 WLC）、RADIUS Accounting（s05）、DHCP lease（s04）、门禁/视频（s08/s09）、工控物联（s10）、NetFlow/sFlow 等协议的真实连接：当前仅有解析契约与文件源，未接线即抛 `NotImplementedCapabilityError`。
- 游标存储的 PostgreSQL 化（多实例共享）与跨实例游标竞争；当前 SQLite 仅适合单实例或单源部署。
- 重叠窗口去重与质量稽核在真实重复数据下的漏检/误杀率；长时轮询的 7×24 稳定性、限流与熔断参数在真实源的调优。
- TLS 客户端证书（双向认证）、代理部署、syslog TLS（RFC5425）与 RELP。
