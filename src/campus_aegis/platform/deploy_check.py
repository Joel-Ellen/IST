"""部署模式就绪检查（设计方案 §4.5 "3+1" 部署模式 / §7.5 运维）。

检查分三类，**如实标注状态**：
- ``ok``：本地可验证且满足（配置文件、资产、策略、存储路径可写等）；
- ``failed``：本地即可判定的缺失/违规（如 production 仍用内存图存储、模型目录缺失）；
- ``unverified``：依赖外部系统且在未显式 ``--probe`` 或其不可达时——**不代表通过**。

外部依赖探测（``--probe``）只做 TCP 连通性检查，不验证协议、认证、容量或故障恢复；
生产验收仍需真实集群联调（见 docs/kafka-event-bus.md、docs/nats-command-bus.md、
docs/graph-production.md）。
"""

from __future__ import annotations

import socket
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from campus_aegis.core.config import Settings
from campus_aegis.version import SCHEMA_REVISION, __version__


def _endpoint(kind: str, value: str) -> tuple[str, int] | None:
    """把配置里的地址解析为 (host, port)；无法解析返回 None。"""

    if not value:
        return None
    text = value.strip().split(",")[0]
    try:
        if "://" in text:
            parsed = urlsplit(text)
            host = parsed.hostname
            if not host:
                return None
            default_ports = {"nats": 4222, "kafka": 9092, "bolt": 7687, "neo4j": 7687, "http": 80, "https": 443, "redis": 6379, "clickhouse": 9000}
            port = parsed.port or default_ports.get(parsed.scheme, 0)
            return (host, port) if port else None
        host, _, port_text = text.partition(":")
        return (host, int(port_text)) if host and port_text.isdigit() else None
    except ValueError:
        return None


def _probe(endpoint: tuple[str, int], timeout_s: float = 1.5) -> str:
    try:
        with socket.create_connection(endpoint, timeout=timeout_s):
            return "reachable"
    except OSError as exc:
        return f"unreachable: {type(exc).__name__}"


def run_deploy_check(settings: Settings, *, probe: bool = False) -> dict[str, Any]:
    """执行逐模式检查并返回机器可读结果。"""

    checks: list[dict[str, Any]] = []

    def add(name: str, status: str, detail: str) -> None:
        checks.append({"check": name, "status": status, "detail": detail})

    mode = settings.app.deployment_mode.value
    profile = settings.app.runtime_profile
    add("config.deployment_mode", "ok", f"{mode}（profile={profile}）")
    if profile != "production":
        # local 档会强制内存/桩覆盖部署文件里的生产后端，此时检查结果不代表生产配置
        add("config.runtime_profile", "unverified",
            "local 档强制内存/桩覆盖，未验证生产后端；生产检查请设置 AEGIS__APP__RUNTIME_PROFILE=production")
    else:
        add("config.runtime_profile", "ok", "production")
    add("config.loaded_files", "ok" if settings.loaded_files else "failed",
        ", ".join(settings.loaded_files) or "未加载任何配置文件")
    add("version", "ok", f"{__version__} (schema {SCHEMA_REVISION})")

    config_dir = settings.config_dir
    for relative in (
        "policies/casbin_policy.csv",
        "policies/casbin_model.conf",
        "report_templates",
        "playbooks",
        "tasks",
    ):
        path = config_dir / relative
        add(f"assets.{relative}", "ok" if path.exists() else "failed", str(path))

    if profile == "production":
        guards = [
            ("graph.backend", settings.graph.backend != "memory", "生产必须使用持久化图后端（memory 不可用）"),
            ("bus.backend", settings.bus.backend != "memory", "生产事件总线必须为 kafka"),
            ("llm.provider", settings.llm.provider != "echo", "生产不得使用 echo 桩模型"),
            ("compliance.audit_backend", settings.compliance.audit_backend != "memory", "生产审计必须持久化/immudb"),
            ("compliance.masking_backend", settings.compliance.masking_backend != "off", "生产必须启用脱敏网关"),
        ]
        for name, passed, detail in guards:
            add(name, "ok" if passed else "failed", detail)
    else:
        add("production_guards", "ok", "本地/非生产档：内存与桩实现允许（不构成生产验收）")

    model_path = settings.fingerprint.model_path
    if model_path:
        path = Path(model_path)
        path = path if path.is_absolute() else settings.config_dir.parent / path
        add("fingerprint.model_path", "ok" if path.exists() else "failed", str(path))
    else:
        add("fingerprint.model_path", "unverified", "未配置 L1 模型目录（识别将走规则/零样本层）")

    external: list[tuple[str, str, str]] = []
    if settings.bus.backend == "kafka":
        external.append(("kafka", settings.bus.kafka_bootstrap_servers, "事件总线"))
    if settings.bus.command_backend == "nats":
        external.append(("nats", settings.bus.nats_servers, "低延迟指令通道"))
    if settings.graph.backend == "nebula":
        external.append(("nebula", settings.graph.nebula_hosts, "图数据库"))
    if settings.graph.backend == "neo4j":
        external.append(("neo4j", settings.graph.neo4j_uri, "图数据库"))
    if settings.llm.provider == "cloud":
        external.append(("llm-cloud", settings.llm.cloud_base_url, "云端模型"))
    if settings.llm.provider == "vllm":
        external.append(("llm-vllm", settings.llm.vllm_base_url, "私有模型服务"))
    for name, value, purpose in external:
        endpoint = _endpoint(name, value)
        if endpoint is None:
            add(f"external.{name}", "failed", f"地址无法解析: {value!r}（{purpose}）")
            continue
        if not probe:
            add(f"external.{name}", "unverified", f"{endpoint[0]}:{endpoint[1]}（{purpose}；未探测，不代表通过）")
        else:
            status = _probe(endpoint)
            add(f"external.{name}", "ok" if status == "reachable" else "unverified",
                f"{endpoint[0]}:{endpoint[1]} {status}（TCP 连通性≠协议/认证/容量验收）")

    if settings.app.runtime_profile == "production" and settings.api.auth_mode != "token":
        add("api.auth_mode", "failed", "生产必须启用 token 认证")
    else:
        add("api.auth_mode", "ok", settings.api.auth_mode)

    writable_roots = [settings.evidence.database_path, settings.compliance.audit_database_path]
    for raw in writable_roots:
        path = Path(raw)
        path = path if path.is_absolute() else settings.config_dir.parent / path
        parent = path.parent
        try:
            parent.mkdir(parents=True, exist_ok=True)
            probe_file = parent / ".aegis-write-probe"
            probe_file.write_text("ok", encoding="utf-8")
            probe_file.unlink()
            add(f"storage.writable.{path.name}", "ok", str(parent))
        except OSError as exc:
            add(f"storage.writable.{path.name}", "failed", f"{parent}: {exc}")

    failed = [c for c in checks if c["status"] == "failed"]
    unverified = [c for c in checks if c["status"] == "unverified"]
    return {
        "mode": mode,
        "runtime_profile": profile,
        "ok": not failed,
        "checks": checks,
        "summary": {"ok": sum(1 for c in checks if c["status"] == "ok"),
                    "failed": len(failed), "unverified": len(unverified)},
        "note": "unverified 不代表通过：外部系统的协议、认证、容量与故障恢复需真实联调验收（§7.4/§7.5）。",
    }
