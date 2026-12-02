"""配置加载与强类型配置模型（设计方案 §4.5 部署模式 / §9 技术栈）。

加载顺序（后者覆盖前者）：
    1) 内置默认值（本文件各 `*Settings` 的 default）
    2) `config/settings.yaml`
    3) `config/deployment/<deployment_mode>.yaml`
    4) 环境变量 `AEGIS__<SECTION>__<KEY>`（双下划线分隔，值为 YAML 字面量）

设计约束固化：
    - `llm.may_trigger_high_risk_action` 恒为 False（§5.7.3：LLM 不直接触发高危处置）；
    - `zerotrust.guardrail_core_academic` 默认 True（§5.8.2：核心教务/科研仅阻断攻击源会话）。
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from campus_aegis.core.constants import (
    DAILY_REVIEW_ALERT_BUDGET,
    FUSION_CONFIDENCE_TAU,
    MIN_TACTIC_PHASES_FOR_CHAIN,
    TSCORE_FASTPATH_THRESHOLD,
    DeploymentMode,
    ScanProfile,
)
from campus_aegis.core.errors import ConfigurationError

ENV_PREFIX = "AEGIS__"
REDACT_KEYS = {"password", "secret", "token", "api_key", "credential", "private_key"}


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def default_config_dir() -> Path:
    """定位仓库内 `config/` 目录（可用 AEGIS_CONFIG_DIR 覆盖）。"""

    env = os.getenv("AEGIS_CONFIG_DIR")
    if env:
        return Path(env).expanduser().resolve()
    # src/campus_aegis/core/config.py -> parents[3] == 项目根
    return Path(__file__).resolve().parents[3] / "config"


def _read_yaml(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except yaml.YAMLError as exc:
        raise ConfigurationError(f"配置文件解析失败: {path} ({exc})") from exc
    if not isinstance(data, dict):
        raise ConfigurationError(f"配置文件根节点必须是映射: {path}")
    return data


def _apply_env_overrides(data: dict[str, Any]) -> dict[str, Any]:
    for key, raw in os.environ.items():
        if not key.startswith(ENV_PREFIX):
            continue
        parts = [p.lower() for p in key[len(ENV_PREFIX) :].split("__") if p]
        if not parts:
            continue
        try:
            value: Any = yaml.safe_load(raw)
        except yaml.YAMLError:
            value = raw
        cursor = data
        for part in parts[:-1]:
            cursor = cursor.setdefault(part, {})
            if not isinstance(cursor, dict):  # pragma: no cover
                break
        if isinstance(cursor, dict):
            cursor[parts[-1]] = value
    return data


class _Base(BaseModel):
    model_config = ConfigDict(extra="ignore", validate_assignment=True)


class AppSettings(_Base):
    name: str = "CampusAegis"
    env: Literal["dev", "test", "staging", "prod"] = "dev"
    deployment_mode: DeploymentMode = DeploymentMode.D1_CENTER_PRIVATE_CLOUD
    #: local = 框架自检模式（全部内存/桩实现，无需外部中间件）；production = 按部署模式接真实组件
    runtime_profile: Literal["local", "production"] = "local"
    campus_name: str = "示例校区"
    timezone: str = "Asia/Shanghai"
    data_dir: Path = Path("var")


class BusSettings(_Base):
    """事件总线（§4.2 L2：Kafka acks=all / NATS 低延迟指令）。"""

    backend: Literal["memory", "kafka", "nats"] = "memory"
    #: 独立 NATS 低延迟指令通道；none = 指令复用 event_bus（§5.8.2 / §6.2）
    command_backend: Literal["none", "memory", "nats"] = "none"
    kafka_bootstrap_servers: str = "localhost:9092"
    kafka_group_id: str = Field(default="campus-aegis-cdc", min_length=1, max_length=128)
    kafka_client_id: str = "campus-aegis"
    kafka_security_protocol: Literal["PLAINTEXT", "SSL", "SASL_PLAINTEXT", "SASL_SSL"] = "PLAINTEXT"
    kafka_sasl_mechanism: Literal["PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-512"] = "SCRAM-SHA-512"
    kafka_username: str | None = None
    kafka_password: SecretStr | None = None
    kafka_ssl_ca_location: str | None = None
    kafka_ssl_certificate_location: str | None = None
    kafka_ssl_key_location: str | None = None
    kafka_ssl_key_password: SecretStr | None = None
    kafka_publish_timeout_s: float = Field(default=30, ge=1, le=120, allow_inf_nan=False)
    kafka_readiness_timeout_s: float = Field(default=2, gt=0, le=5, allow_inf_nan=False)
    kafka_poll_timeout_s: float = Field(default=0.5, gt=0, le=5, allow_inf_nan=False)
    kafka_consumer_retry_delay_s: float = Field(default=2, ge=0.1, le=60, allow_inf_nan=False)
    kafka_handler_lease_s: float = Field(default=60, ge=3, le=3600, allow_inf_nan=False)
    kafka_max_message_bytes: int = Field(default=1048576, ge=1024, le=10485760)
    kafka_max_poll_interval_ms: int = Field(default=300000, ge=1000)
    consumer_state_path: str = "var/bus/consumer.sqlite3"
    kafka_acks: Literal["0", "1", "all"] = "all"
    kafka_replication_factor: int = 3
    kafka_partitions: int = 24
    flink_parallelism: int = 32
    # -- NATS 低延迟指令通道（§6.2 / §5.8.2，Core NATS，非 JetStream） -----------------
    nats_servers: str = "nats://localhost:4222"  # 逗号分隔的服务器列表
    nats_connection_name: str = "campus-aegis"
    nats_user: str | None = None
    nats_password: SecretStr | None = None
    nats_token: SecretStr | None = None
    nats_creds_file: str | None = None
    nats_tls_enabled: bool = False
    nats_ssl_ca_location: str | None = None
    nats_ssl_certificate_location: str | None = None
    nats_ssl_key_location: str | None = None
    nats_ssl_key_password: SecretStr | None = None
    nats_connect_timeout_s: float = Field(default=5, ge=1, le=60, allow_inf_nan=False)
    nats_publish_timeout_s: float = Field(default=2, ge=0.1, le=120, allow_inf_nan=False)
    nats_request_timeout_s: float = Field(default=1, ge=0.05, le=30, allow_inf_nan=False)
    nats_readiness_timeout_s: float = Field(default=2, gt=0, le=5, allow_inf_nan=False)
    nats_max_reconnect_attempts: int = Field(default=60, ge=0, le=1000)
    nats_reconnect_delay_s: float = Field(default=2, ge=0.01, le=60, allow_inf_nan=False)
    nats_ping_interval_s: float = Field(default=20, ge=1, le=300, allow_inf_nan=False)
    nats_drain_timeout_s: float = Field(default=5, ge=0.5, le=60, allow_inf_nan=False)
    nats_max_message_bytes: int = Field(default=1048576, ge=1024, le=10485760)
    nats_inbox_prefix: str = Field(default="_INBOX.aegis", pattern=r"^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$")
    backpressure_enabled: bool = True

    @field_validator("nats_inbox_prefix")
    @classmethod
    def _inbox_prefix_outside_command_namespace(cls, value: str) -> str:
        """reply inbox 前缀不得落入指令命名空间（ack 回复主题会与指令主题混淆）。"""

        namespace = "aegis.cmd"
        if value == namespace or value.startswith(namespace + "."):
            raise ValueError(f"nats_inbox_prefix 不得位于指令命名空间 {namespace} 内")
        return value


class StorageSettings(_Base):
    business_database_url: SecretStr | None = None
    """数据湖：ClickHouse + ES + MinIO(WORM)（§9）。"""

    clickhouse_url: str = "clickhouse://localhost:9000/aegis"
    elasticsearch_url: str = "http://localhost:9200"
    minio_endpoint: str = "localhost:9000"
    minio_bucket_raw: str = "aegis-raw"
    minio_bucket_report: str = "aegis-report"
    minio_worm: bool = True
    redis_url: str = "redis://localhost:6379/0"


class EvidenceSettings(_Base):
    database_path: str = "var/evidence/evidence.sqlite3"
    max_payload_bytes: int = Field(default=262144, ge=1024, le=10485760)
    delivery_lease_s: float = Field(default=60, ge=3, allow_inf_nan=False)
    delivery_retry_delay_s: float = Field(default=5, ge=0, le=3600, allow_inf_nan=False)
    delivery_max_attempts: int = Field(default=10, ge=1, le=100)


class GraphSettings(_Base):
    """时序知识图谱（§5.2.3 / 附录 A）。"""

    backend: Literal["memory", "sqlite", "nebula", "neo4j"] = "memory"
    sqlite_path: str = "var/graph/graph.sqlite3"
    nebula_hosts: str = "127.0.0.1:9669"
    nebula_space: str = "campus_aegis"
    nebula_user: str = "root"
    nebula_password: str = ""
    neo4j_uri: str = "bolt://localhost:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = ""
    cdc_latency_budget_ms: int = 1000
    daily_snapshot: bool = True
    temporal_edge_default_ttl_days: int = 3650


class VectorSettings(_Base):
    """向量库（§5.7.1 全局知识通道，BGE-M3 + Milvus）。"""

    backend: Literal["memory", "milvus"] = "memory"
    milvus_uri: str = "http://localhost:19530"
    collection: str = "aegis_kb"
    corpus_path: Path | None = None
    embedding_model: str = "bge-m3"
    embedding_endpoint: str | None = None
    embedding_api_key: SecretStr | None = None
    embedding_dim: int = 1024


class LlmGuardrailSettings(_Base):
    prompt_injection_detection: bool = True
    pii_masking: bool = True
    json_schema_constraint: bool = True
    citation_verification: bool = True
    rate_limit_rpm: int = 600
    max_output_tokens: int = 4096


class LlmSettings(_Base):
    """模型服务（§5.7.3）。框架阶段默认 echo 桩，无需 GPU。"""

    provider: Literal["echo", "vllm", "edge", "cloud"] = "echo"
    vllm_base_url: str = "http://localhost:8000/v1"
    edge_base_url: str = "http://localhost:8001/v1"
    local_model_api_key: SecretStr | None = None  # 私有/边缘服务可选鉴权
    local_model_proxy: str | None = None
    model_main: str = "Qwen2.5-72B-Instruct"
    model_edge: str = "Qwen2.5-7B-Instruct"
    model_cloud: str = ""
    #: 讯飞星火 MaaS v2 端点（§5.7.3 D3 混合云备用；2026-11-17 真实模型实测通过）
    cloud_base_url: str = "https://maas-api.cn-huabei-1.xf-yun.com/v2"
    cloud_api_key: SecretStr | None = None
    cloud_proxy: str | None = None
    cloud_max_retries: int = Field(default=2, ge=0, le=5)
    #: 深度思考模式：disabled 强制关闭（结构化轻任务省 token）/ enabled / auto（模型自判）
    cloud_thinking: Literal["disabled", "enabled", "auto"] = "disabled"
    temperature: float = 0.1
    timeout_s: float = 30.0
    max_concurrency: int = 8
    quantization: Literal["none", "int4", "fp8"] = "none"  # D4 气隙使用 int4/fp8
    guardrails: LlmGuardrailSettings = Field(default_factory=LlmGuardrailSettings)
    # §5.7.3 硬约束：LLM 不直接触发高危处置，仅产出建议与草稿
    may_trigger_high_risk_action: Literal[False] = False


class RagSettings(_Base):
    """双通道 Hybrid Cyber-GraphRAG（§5.7.1）。"""

    local_hops: int = 2
    global_top_k: int = 8
    bm25_enabled: bool = True
    community_algorithm: Literal["leiden", "louvain"] = "leiden"
    document_parser: Literal["ragflow", "plain"] = "ragflow"
    knowledge_base_categories: list[str] = Field(
        default_factory=lambda: [
            "法规制度",
            "应急预案SOP",
            "设备手册与厂商公告",
            "历史工单复盘",
            "CVE/CWE/ATT&CK/D3FEND",
            "校园资产图谱",
            "报告模板",
            "教学科研日历",
        ]
    )


class AgentSettings(_Base):
    """编排内核与可靠性工程（§5.6 / §6.2）。"""

    orchestrator_backend: Literal["memory", "langgraph"] = "memory"
    checkpointer_backend: Literal["memory", "sqlite", "redis", "kafka"] = "memory"
    #: SQLite 检查点库（§6.2 崩溃续跑；生产可换 Redis/Kafka 后端）
    checkpoint_database_path: str = "var/agents/checkpoints.sqlite3"
    max_retry: int = 3
    retry_backoff_base_s: float = 0.5
    subagent_timeout_s: float = 3.0
    backup_worker_switch_s: float = 3.0
    scheduling_budget_ms: int = 200
    critic_enabled: bool = True
    #: 智能体自评可选接入 LLM（§6.1 ReAct / §5.7.3 仅产出建议；默认关闭保持确定性）
    llm_assist: bool = False
    dual_sign_min_level: str = "L2"
    human_in_loop_min_level: str = "L3"
    degradation_chain: list[str] = Field(default_factory=lambda: ["agent", "rule_engine", "human_ticket"])


class McpSettings(_Base):
    """MCP 工具注册表与沙箱（§6.3）。"""

    server_name: str = "campus-aegis-mcp"
    server_version: str = "0.1.0"
    sandbox_backend: Literal["none", "docker"] = "none"
    sandbox_image: str = "campusaegis/tool-sandbox:latest"
    tool_timeout_s: float = 30.0
    forbid_destructive_payload: bool = True
    destructive_patterns: list[str] = Field(default_factory=lambda: ["DROP ", "rm -rf", "mkfs", "shutdown", "format "])


class IngestionSettings(_Base):
    """南向采集连接（§4.4 / §4.6：真实服务连接、增量游标、重连、限流、认证）。"""

    cursor_database_path: str = "var/ingestion/cursors.sqlite3"
    poll_interval_s: float = Field(default=60, ge=1, allow_inf_nan=False)
    http_timeout_s: float = Field(default=10, ge=0.1, le=300, allow_inf_nan=False)
    http_max_retries: int = Field(default=3, ge=0, le=10)
    http_min_interval_s: float = Field(default=0.1, ge=0, le=60, allow_inf_nan=False)
    http_verify_tls: bool = True
    #: 批量证据登记/投递（§7.4 吞吐）：关闭后逐事件事务（旧行为，便于对照）
    batch_evidence: bool = True
    #: 单批上限：超出按块提交，限制事务时长与内存峰值
    evidence_batch_size: int = Field(default=500, ge=1, le=5000)
    #: 每适配器的端点/凭据配置（`ingestion.sources.<adapter_name>`，Secret 经 env 注入）
    sources: dict[str, Any] = Field(default_factory=dict)


class ScanSettings(_Base):
    """测绘调度（§5.2.1，校园友好）。"""

    default_profile: ScanProfile = ScanProfile.L2_NORMAL
    worker_concurrency: int = 16
    full_scan_cron: str = "0 2 * * 0"  # 全量周巡
    incremental_scan_cron: str = "0 3 * * *"  # 增量日巡
    exclude_class_hours: bool = True
    class_hours: list[str] = Field(default_factory=lambda: ["08:00-12:00", "14:00-18:00"])
    maintenance_window: str = "00:00-05:00"
    sensitive_segments_passive_only: list[str] = Field(default_factory=lambda: ["10.30.0.0/16"])
    credential_vault_backend: Literal["stub", "vault"] = "stub"
    total_coverage_target: int = 12000


class FingerprintSettings(_Base):
    """四模态指纹与融合（§5.1）。"""

    modalities: list[str] = Field(default_factory=lambda: ["xstat", "xfreq", "xprobe", "gcorr"])
    fusion_model: str = "gated_multimodal_v2"
    model_path: str | None = None
    identification_store_path: str | None = None
    confidence_tau: float = FUSION_CONFIDENCE_TAU
    zeroshot_enabled: bool = True
    human_review_enabled: bool = True
    library_sync_cron: str = "0 4 * * 1"  # 社区指纹库周同步
    shadow_observation_window_days: int = 7
    shadow_nat_detection: bool = True
    flowprint_cluster_filter: bool = True


class DetectionSettings(_Base):
    """三级检测（§5.5）。"""

    signature_engines: list[str] = Field(default_factory=lambda: ["suricata", "sigma", "wazuh", "ioc"])
    behavior_models: list[str] = Field(default_factory=lambda: ["bigru_traffic", "device_autoencoder", "ueba_account"])
    provenance_engines: list[str] = Field(default_factory=lambda: ["unicorn", "kairos", "holmes", "captain"])
    min_tactic_phases_for_chain: int = MIN_TACTIC_PHASES_FOR_CHAIN
    theta_apt: float = 0.75
    long_window_days: int = 30
    daily_review_alert_budget: int = DAILY_REVIEW_ALERT_BUDGET
    subgraph_query_budget_ms: int = 300


class RiskSettings(_Base):
    """三阶漏洞与配置风险评估（§5.4）。"""

    passive_sources: list[str] = Field(default_factory=lambda: ["wazuh_sca", "trivy_sbom", "nvd", "cnnvd"])
    nuclei_sandbox: bool = True
    nuclei_template_source: str = "fingerprint-directed"
    harmless_verify_enabled: bool = True
    harmless_primitives: list[str] = Field(
        default_factory=lambda: ["math_echo", "dnslog_oob", "static_resource_diff"]
    )
    mulval_enabled: bool = True
    #: Wazuh 管理器 API（§5.4.1 被动漏洞/配置基线真实来源；留空则不接入）
    wazuh_api_url: str | None = None
    wazuh_indexer_url: str | None = None
    wazuh_indexer_username: str | None = None
    wazuh_indexer_password: SecretStr | None = None
    wazuh_username: str | None = None
    wazuh_password: SecretStr | None = None
    wazuh_verify_tls: bool = True
    wazuh_ca_cert: str | None = None
    wazuh_timeout_s: float = Field(default=10.0, gt=0, le=120, allow_inf_nan=False)
    rctx_weights: dict[str, float] = Field(
        default_factory=lambda: {"cvss_base": 0.35, "epss": 0.20, "path_reachability": 0.25, "asset_criticality": 0.20}
    )
    weight_recalibration_cron: str = "0 5 1 */3 *"
    epss_feed: str = "https://api.first.org/epss"


class PepSettings(_Base):
    """三 PEP 真实客户端配置（§5.8.2；backend=real 时必填端点与凭据）。"""

    enabled: bool = True
    backend: Literal["stub", "real"] = "stub"
    timeout_s: float = Field(default=1.0, ge=0.1, le=10, allow_inf_nan=False)
    verify_tls: bool = True
    ca_cert: str | None = None
    # PacketFence（接入网层，Basic 认证）
    packetfence_base_url: str | None = None
    packetfence_username: str | None = None
    packetfence_password: SecretStr | None = None
    packetfence_quarantine_vlan: str = "isolation"
    # Cilium（数据中心/主机层，Kubernetes API + Bearer）
    cilium_api_server: str | None = None
    cilium_token: SecretStr | None = None
    cilium_namespace: str = "campus-aegis"
    # OpenZiti（Management API，默认 opaque zt-session；OIDC JWT 可选 bearer）
    openziti_api_url: str | None = None
    openziti_token: SecretStr | None = None
    openziti_token_type: Literal["session", "bearer"] = "session"


class ZeroTrustSettings(_Base):
    """零信任 PDP/PEP 与快慢双路径（§5.8）。"""

    pdp_backend: Literal["memory", "casbin"] = "memory"
    casbin_model_path: str = "config/policies/casbin_model.conf"
    casbin_policy_path: str = "config/policies/casbin_policy.csv"
    identity_provider: str = "keycloak"
    sdp_backend: str = "openziti"
    peps: list[str] = Field(default_factory=lambda: ["packetfence_coa", "cilium_ebpf", "openziti_session"])
    pep: PepSettings = Field(default_factory=PepSettings)
    soar_engine: Literal["shuffle", "internal"] = "internal"
    shuffle_url: str = "http://localhost:3001"
    # Tscore(t) = T_init - g1*I_shadow - g2*R_ctx - g3*S_anomaly  (§5.8.1)
    tscore_init: float = 100.0
    gamma_shadow: float = 25.0
    # 注：R_ctx 为 §5.4.3 的 0–10 分制，γ2 取 3.5 使风险因子最高贡献 35 分；
    #     若 γ2 过小（如 0.35），Tscore 下界为 41.5 > 40，快路径阈值将永不可达。
    gamma_risk: float = 3.5
    gamma_anomaly: float = 30.0
    fastpath_threshold: float = TSCORE_FASTPATH_THRESHOLD
    # 时延预算（§5.8.2）：检测→决策 1.5s、下发 0.3s、生效 1.0s、验证 1.0s
    latency_budget_ms: dict[str, int] = Field(
        default_factory=lambda: {"detect_decide": 1500, "dispatch": 300, "effect": 1000, "verify": 1000}
    )
    fastpath_p50_target_ms: float = 1850.0
    fastpath_p99_target_ms: float = 3770.0
    guardrail_core_academic: bool = True  # 核心教务/科研仅阻断攻击源会话
    duty_confirm_timeout_s: int = 30  # L2 教学核心资产值班确认超时自动执行
    #: 持久化审批库（§5.8.3 审批闭环，跨重启可追溯）
    approval_database_path: str = "var/zerotrust/approvals.sqlite3"
    #: 设备侧处置回执库（§5.8.2/M11：下发、生效、验证、回滚回执可查可对账）
    receipt_database_path: str = "var/zerotrust/receipts.sqlite3"


class ComplianceSettings(_Base):
    """隐私合规与审计溯源（§5.9）。"""

    masking_backend: Literal["off", "stub", "presidio"] = "stub"
    presidio_endpoint: str = "http://localhost:5001"
    presidio_language: str = Field(default="zh", pattern=r"^[a-z]{2}$")
    presidio_score_threshold: float = Field(default=0.35, ge=0, le=1, allow_inf_nan=False)
    presidio_timeout_s: float = Field(default=10, gt=0, le=120, allow_inf_nan=False)
    presidio_max_text_chars: int = Field(default=100000, ge=1, le=1000000)
    presidio_max_response_bytes: int = Field(default=1048576, ge=1024, le=10485760)
    presidio_api_token: SecretStr | None = None
    pseudonymization_key: SecretStr | None = None
    pseudonymization_key_id: str = Field(default="v1", pattern=r"^[A-Za-z0-9_-]{1,32}$")
    fpe_mode: Literal["ff1", "consistent_hash"] = "ff1"
    pii_entity_types: list[str] = Field(
        default_factory=lambda: ["student_id", "staff_id", "person_name", "phone", "id_card", "email", "dorm_room"]
    )
    purpose_bound_query: bool = True
    audit_database_path: str = "var/audit/audit.sqlite3"
    audit_backend: Literal["memory", "database", "immudb"] = "memory"
    immudb_addr: str = "127.0.0.1:33222"
    immudb_client_path: Path | None = None
    immudb_state_dir: Path | None = None
    immudb_username: str | None = None
    immudb_password: SecretStr | None = None
    immudb_database: str = "defaultdb"
    audit_clickhouse_endpoint: str | None = None
    audit_clickhouse_username: str | None = None
    audit_clickhouse_password: SecretStr | None = None
    ring_buffer_dir: Path = Path("var/ring_buffer")
    ring_buffer_max_mb: int = 2048
    merkle_verify_interval_s: int = 3600
    dual_write_reconcile_cron: str = "0 1 * * *"
    classification_standard: list[str] = Field(
        default_factory=lambda: ["数据安全法", "个人信息保护法", "GB/T 35273", "高校数据分类分级指南"]
    )


class IntegrationSettings(_Base):
    """平台集成（§4.6 / M15）。"""

    gateway_rate_limit_rps: int = 500
    circuit_breaker_enabled: bool = True
    retry_max: int = 3
    canary_enabled: bool = True
    adapters: list[str] = Field(
        default_factory=lambda: [
            "keycloak_cas",
            "netbox",
            "itsm_oa",
            "sms_gateway",
            "existing_soc_stix_taxii",
            "video_platform",
            "dcim_environment",
            "campus_billing",
        ]
    )
    api_success_rate_target: float = 0.9985


class ReportSettings(_Base):
    """报告引擎（§5.9 / M18）。"""

    template_dir: str = "config/report_templates"
    renderers: list[str] = Field(default_factory=lambda: ["markdown", "chromium"])
    degrade_to_stat_template: bool = True
    max_retry: int = 3
    fallback_to_manual: bool = True
    success_rate_target: float = 0.998


class ApiSettings(_Base):
    """北向开放接口（附录 D / M15）。"""

    host: str = "127.0.0.1"
    port: int = 8080
    prefix: str = "/api/v1"
    cors_origins: list[str] = Field(default_factory=lambda: ["*"])
    session_database_path: str = "var/auth/sessions.sqlite3"
    session_cookie_secure: bool = True
    session_ttl_s: int = Field(default=28800, ge=60, le=604800)
    auth_mode: Literal["disabled", "token"] = "token"
    token_principals: dict[str, str] = Field(default_factory=dict)
    oidc_issuer: str | None = None
    oidc_client_id: str | None = None
    oidc_client_secret: SecretStr | None = None
    oidc_ca_file: Path | None = None
    oidc_redirect_uri: str | None = None
    oidc_role_map: dict[str, str] = Field(default_factory=dict)
    rate_limit_rps: int = 200
    audit_stream_sse: bool = True
    docs_url: str = "/docs"


class ObservabilitySettings(_Base):
    """可观测（§7.3 / §7.4 / §9）。"""

    otel_endpoint: str = ""
    prometheus_enabled: bool = True
    prometheus_port: int = 9090
    dashboard_refresh_s: int = 10
    trace_sampling: float = 1.0
    capacity_events_per_day: int = 500000
    capacity_peak_events_per_day: int = 5000000
    graph_write_peak_tps: int = 5000
    #: 指标实测值持久化路径（§7.3：评测/CLI/看板跨进程共享）；
    #: 留空 = <项目根>/<app.data_dir>/metrics/actuals.json，解析见 Settings.metrics_persist_path()
    metrics_persist_path: Path | None = None


class JobSettings(_Base):
    database_url: SecretStr | None = None
    database_path: str = "var/jobs/jobs.sqlite3"
    reconcile_interval_s: float = Field(default=60, ge=1)
    poll_interval_s: float = Field(default=1.0, gt=0)
    lease_s: float = Field(default=60, ge=3)
    max_attempts: int = Field(default=3, ge=1, le=20)
    retry_delay_s: float = Field(default=5, ge=0)


class Settings(_Base):
    """平台根配置。"""

    jobs: JobSettings = Field(default_factory=JobSettings)
    app: AppSettings = Field(default_factory=AppSettings)
    bus: BusSettings = Field(default_factory=BusSettings)
    ingestion: IngestionSettings = Field(default_factory=IngestionSettings)
    storage: StorageSettings = Field(default_factory=StorageSettings)
    evidence: EvidenceSettings = Field(default_factory=EvidenceSettings)
    graph: GraphSettings = Field(default_factory=GraphSettings)
    vector: VectorSettings = Field(default_factory=VectorSettings)
    llm: LlmSettings = Field(default_factory=LlmSettings)
    rag: RagSettings = Field(default_factory=RagSettings)
    agents: AgentSettings = Field(default_factory=AgentSettings)
    mcp: McpSettings = Field(default_factory=McpSettings)
    scan: ScanSettings = Field(default_factory=ScanSettings)
    fingerprint: FingerprintSettings = Field(default_factory=FingerprintSettings)
    detection: DetectionSettings = Field(default_factory=DetectionSettings)
    risk: RiskSettings = Field(default_factory=RiskSettings)
    zerotrust: ZeroTrustSettings = Field(default_factory=ZeroTrustSettings)
    compliance: ComplianceSettings = Field(default_factory=ComplianceSettings)
    integration: IntegrationSettings = Field(default_factory=IntegrationSettings)
    reports: ReportSettings = Field(default_factory=ReportSettings)
    api: ApiSettings = Field(default_factory=ApiSettings)
    observability: ObservabilitySettings = Field(default_factory=ObservabilitySettings)

    # 部署模式专属扩展段（D2 边缘 / D3 出校管控 / D4 气隙），保持向前兼容
    edge: dict[str, Any] = Field(default_factory=dict)
    egress: dict[str, Any] = Field(default_factory=dict)
    airgap: dict[str, Any] = Field(default_factory=dict)

    config_dir: Path = Field(default_factory=default_config_dir)
    loaded_files: list[str] = Field(default_factory=list)

    @field_validator("config_dir", mode="before")
    @classmethod
    def _coerce_path(cls, value: Any) -> Any:
        return Path(value).expanduser() if isinstance(value, (str, Path)) else value

    # -- 便捷访问 -------------------------------------------------------------------
    @property
    def deployment_mode(self) -> DeploymentMode:
        return self.app.deployment_mode

    def is_airgapped(self) -> bool:
        """D4 气隙模式：禁止任何出网依赖（§4.5）。"""

        return self.app.deployment_mode == DeploymentMode.D4_AIRGAP

    def metrics_persist_path(self) -> Path:
        """指标实测值持久化路径（§7.3：评测进程 ↔ `aegis metrics` ↔ 看板跨进程共享）。

        优先级：`observability.metrics_persist_path` 显式配置 > `<项目根>/<app.data_dir>/metrics/actuals.json`。
        相对路径一律锚定到项目根（`config_dir` 的父目录，与 reports/fingerprint 的既有约定一致），
        保证解析结果不随进程工作目录漂移。
        """

        configured = self.observability.metrics_persist_path
        path = Path(configured).expanduser() if configured else Path(self.app.data_dir) / "metrics" / "actuals.json"
        return path if path.is_absolute() else self.config_dir.parent / path

    def section(self, name: str) -> _Base:
        value = getattr(self, name, None)
        if not isinstance(value, _Base):
            raise ConfigurationError(f"未知配置段: {name}")
        return value

    def to_redacted_dict(self) -> dict[str, Any]:
        """导出为可展示字典，敏感字段打码（供 `aegis config show`）。"""

        import re as _re

        data = self.model_dump(mode="json")
        data.pop("loaded_files", None)

        def _mask(node: Any, key: str = "") -> Any:
            if isinstance(node, dict):
                return {k: _mask(v, key=k) for k, v in node.items()}
            if isinstance(node, list):
                return [_mask(v) for v in node]
            if any(s in key.lower() for s in REDACT_KEYS) and node:
                return "***"
            if key == "nats_servers" and isinstance(node, str):
                # URL 内嵌凭据（nats://user:pass@host）打码，保留主机信息便于排障
                return _re.sub(r"(://)[^/@\s]+@", r"\1***@", node)
            return node

        return _mask(data)


LOCAL_PROFILE_OVERRIDES: dict[str, dict[str, Any]] = {
    "api": {"auth_mode": "disabled"},
    "bus": {"backend": "memory", "command_backend": "none"},
    "graph": {"backend": "memory"},
    "vector": {"backend": "memory"},
    "llm": {"provider": "echo"},
    "agents": {"orchestrator_backend": "memory", "checkpointer_backend": "memory"},
    "mcp": {"sandbox_backend": "none"},
    "compliance": {"masking_backend": "stub", "audit_backend": "memory"},
    "zerotrust": {"pdp_backend": "memory", "soar_engine": "internal", "pep": {"backend": "stub"}},
    "scan": {"credential_vault_backend": "stub"},
}


def load_settings(
    config_dir: str | Path | None = None,
    *,
    mode: str | DeploymentMode | None = None,
    use_env: bool = True,
) -> Settings:
    """加载配置。

    Args:
        config_dir: 配置目录，默认仓库内 `config/`（可用 AEGIS_CONFIG_DIR 覆盖）。
        mode: 强制指定部署模式（覆盖 settings.yaml / 环境变量）。
        use_env: 是否应用 `AEGIS__*` 环境变量覆盖。
    """

    cdir = Path(config_dir).expanduser().resolve() if config_dir else default_config_dir()
    loaded: list[str] = []
    data: dict[str, Any] = {}

    base_file = cdir / "settings.yaml"
    if base_file.exists():
        data = _read_yaml(base_file)
        loaded.append(str(base_file))

    resolved_mode = mode or os.getenv("AEGIS_DEPLOYMENT_MODE") or data.get("app", {}).get("deployment_mode")
    if resolved_mode:
        mode_value = resolved_mode.value if isinstance(resolved_mode, DeploymentMode) else str(resolved_mode)
        overlay = cdir / "deployment" / f"{mode_value}.yaml"
        if overlay.exists():
            data = _deep_merge(data, _read_yaml(overlay))
            loaded.append(str(overlay))
        else:
            raise ConfigurationError(f"部署模式配置文件缺失: {overlay}（§4.5 要求 3+1 模式齐备）")
        data.setdefault("app", {})["deployment_mode"] = mode_value

    # 运行时档位优先级：环境变量 > 配置文件 > 默认 local（框架自检）
    profile = str(
        os.getenv(f"{ENV_PREFIX}APP__RUNTIME_PROFILE") or data.get("app", {}).get("runtime_profile", "local")
    ).lower()
    if profile == "local":
        # 框架自检模式：强制内存/桩后端，保证无外部中间件即可运行与测试
        data = _deep_merge(data, LOCAL_PROFILE_OVERRIDES)
        data.setdefault("app", {})["runtime_profile"] = "local"

    if use_env:
        data = _apply_env_overrides(data)

    data["config_dir"] = str(cdir)
    data["loaded_files"] = loaded

    try:
        return Settings.model_validate(data)
    except Exception as exc:  # pydantic.ValidationError 等
        raise ConfigurationError(f"配置校验失败: {exc}") from exc
