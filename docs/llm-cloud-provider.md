# 云端模型提供方（讯飞星火 MaaS v2）

对应设计 §5.7.3（模型服务与护栏：私有 / 边缘 / 云端备用三级，云端仅 D3 混合云且出校内容先经脱敏网关）。本批把 `CloudProvider` 从占位替换为真实讯飞星火 MaaS v2 客户端，**并于 2026-11-17 用用户提供的密钥完成真实模型验收**。

## 端点与协议（按官方文档 maas.xfyun.cn「星火模型 API / Chat」实现）

- 端点：`POST https://maas-api.cn-huabei-1.xf-yun.com/v2/chat/completions`（配置 `llm.cloud_base_url`，默认值即此）。
- 鉴权：`Authorization: Bearer <APIKey>`；密钥经环境变量 `AEGIS__LLM__CLOUD_API_KEY` 注入（SecretStr，**禁止写入仓库文件**；`aegis config show` 自动打码）。
- 模型：`llm.model_cloud`（默认 `spark-x2.6-4b`；官方文档可选值含 `spark-x2.6 / spark-x2.6-4b / spark-x2.6-preview / spark-x2.5 / spark-x2.5-4b / spark-x2.5-1.7b`）。
- 请求体按 MaaS v2 契约：
  - `max_completion_tokens`（`max_tokens` 已废弃，仅兼容旧调用）；
  - **不传 `temperature`**（服务端固定值 1，官方建议不显式传入）；
  - `thinking: {type: disabled|enabled|auto}`（`llm.cloud_thinking`，默认 `disabled`——结构化轻任务不烧推理 token；`enabled` 时模型先产出 `reasoning_content` 再产出 `content`，token 预算不足时会只有推理而无最终输出，此时报错提示调大 `max_output_tokens` 或改 `disabled`）；
  - 不支持 `response_format`：结构化约束由提供方把 schema 追加进 prompt + 返回内容严格 JSON 解析双保险（§5.7.3 输出约束）。
- 错误处理：连接错误与 408/425/429/5xx 指数退避重试（`llm.cloud_max_retries`，默认 2）；其余 4xx（模型 ID 无效 10005 等）不重试并透传 API 错误消息。
- D4 气隙：`complete`/`verify_connection` 抛 `PermissionDeniedError`（§4.5 禁止任何出域调用）。
- **不信任环境/系统代理**（`trust_env=False`，与南向 HTTP 基类同一策略）：凭据不得经隐式代理外泄；需要代理的部署显式配置 `llm.cloud_proxy`。
- 出校脱敏、注入检测与围栏由网关在调用前完成（§5.9/§6.3）；本提供方不重复脱敏也不绕过。
- `health()` 是本地摘要（configured/unconfigured/verified/airgapped），不发起网络调用；真实连通性由 `verify_connection()` 显式探测（一次最小补全，约数十 token，验证鉴权+模型 ID+响应解析）。

## 实测（2026-11-17，真实模型）

| 项 | 结果 |
|---|---|
| `verify_connection()` | `{"reachable": true, "model": "spark-x2.6-4b", "latency_ms": 516}` |
| 结构化调用（schema 注入） | `请回答：1+1 等于几` → `{"answer": "2"}`（严格 JSON 解析通过） |
| 网关全链路（脱敏→注入检查→真实模型） | 含 PII 的资产复核 prompt → `{"in_ledger": false, "reason": "未提供台账数据，无法确定..."}`——JSON 结构正确、回答合理（未编造台账结论） |
| `thinking: enabled` 行为 | 默认开启时 token 全花在 `reasoning_content`、`content` 为空；`disabled` 后 44 token 即产出结构化结果 |
| 旧端点对照 | `spark-api-open.xf-yun.com/v1`（旧 OpenAI 兼容网关）对该密钥不稳定（模型 ID 全部 400、generalv3.5 一次性成功后续 11200）；**正确端点是 MaaS v2** |

真实验证记录：密钥仅经环境变量注入，未写入任何文件；测试脚本不留存于仓库（如需复现见「测试与门控」）。

## 测试与门控

- `tests/test_llm_cloud_provider.py`：10 项线级桩测试（真实 HTTP 回环）：Bearer 头、v2 请求体契约（max_completion_tokens/无 temperature/thinking）、schema 追加进 prompt、5xx 重试、4xx 不重试与 API 错误透传、reasoning-only 空内容报错、非法 JSON 拒绝、配置缺失、D4 气隙拒绝、health 无网络、thinking=auto 不传参。
- 真实服务门控：`AEGIS_TEST_LLM_API_KEY` + `AEGIS_TEST_LLM_MODEL` 启用（`AEGIS_REQUIRE_LLM_TESTS=1` 时未配置则失败），默认跳过——跳过不代表通过。

## 尚未验证

- 真实模型的 JSON Schema 严格符合率（大样本）、长文本/多轮、并发与速率限制下的稳定性。
- 云端调用与脱敏-审计的端到端压力与成本对账（Tokenplan 账单口径）。
- 降级链（智能体→规则引擎→人工工单）在真实云端故障下的行为。
- vLLM 私有模型与边缘 7B 模型服务仍为占位（`NotImplementedCapabilityError`，需要用户提供私有服务地址后接入，同样不能冒充验收）。
