"""CampusAegis 命令行入口（框架自检、契约校验、注册表核查、API 启动、端到端演练）。

    aegis doctor                    框架完整性自检
    aegis config show [--mode d4_airgap]
    aegis adapters list             12 类数据源适配器（§4.4 / M14）
    aegis graph schema              18/19 实体 + 26 关系（附录 A）
    aegis agents list               6 智能体角色（§6.1）
    aegis tools list                MCP 工具注册表（§6.3）
    aegis task validate|run <yaml>  任务契约校验/执行（附录 B）
    aegis playbook validate|list|run 处置剧本（附录 C）
    aegis metrics list              19 项指标台账（§1.3 / §7.2）
    aegis ingest file --path <p>    本地文件灌入采集管道（§4.4 #1 真实链路）
    aegis eval synth|run|gate       离线评测（§7.1/§7.2/§7.3：M1/M2/M3 + CI 门禁）
    aegis demo                      端到端框架演练（无需外部中间件）
    aegis serve                     启动北向 API（附录 D）
"""

from __future__ import annotations

import contextlib
import importlib
import json
import sys
from contextlib import suppress
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.table import Table

from campus_aegis.core.config import load_settings
from campus_aegis.core.constants import (
    AGENT_ROLE_COUNT,
    DATA_SOURCE_TYPE_COUNT,
    DEPLOYMENT_MODE_COUNT,
    METRIC_COUNT,
    DeploymentMode,
)
from campus_aegis.core.ids import fingerprint_text
from campus_aegis.core.logging import setup_logging
from campus_aegis.version import __version__

app = typer.Typer(add_completion=False, help="CampusAegis 校园智盾 —— 平台框架 CLI")
console = Console()

#: doctor 需要导入的模块清单（结构完整性检查）
REQUIRED_MODULES: tuple[str, ...] = (
    "campus_aegis.core.config",
    "campus_aegis.core.constants",
    "campus_aegis.core.events",
    "campus_aegis.core.ids",
    "campus_aegis.core.metrics",
    "campus_aegis.core.plugin",
    "campus_aegis.models",
    "campus_aegis.ingestion.pipeline",
    "campus_aegis.ingestion.registry",
    "campus_aegis.ingestion.governance.masking",
    "campus_aegis.fingerprint.fusion",
    "campus_aegis.fingerprint.shadow",
    "campus_aegis.mapping.scheduler",
    "campus_aegis.graph.schema",
    "campus_aegis.graph.store",
    "campus_aegis.graph.cdc",
    "campus_aegis.profiling.five_dimensions",
    "campus_aegis.profiling.han_metapaths",
    "campus_aegis.risk.pipeline",
    "campus_aegis.detection.pipeline",
    "campus_aegis.detection.l3_provenance",
    "campus_aegis.agents.base",
    "campus_aegis.agents.contract",
    "campus_aegis.agents.guardrails",
    "campus_aegis.agents.mcp.registry",
    "campus_aegis.agents.orchestration.state_machine",
    "campus_aegis.agents.roles",
    "campus_aegis.llm.gateway",
    "campus_aegis.llm.rag.hybrid",
    "campus_aegis.llm.explain.card",
    "campus_aegis.zerotrust.trust_score",
    "campus_aegis.zerotrust.pdp",
    "campus_aegis.zerotrust.soar.engine",
    "campus_aegis.zerotrust.approval",
    "campus_aegis.compliance.audit.chain",
    "campus_aegis.compliance.reports.engine",
    "campus_aegis.compliance.integration.gateway",
    "campus_aegis.observability.metrics_registry",
    "campus_aegis.observability.tracing",
    "campus_aegis.observability.dashboard",
    "campus_aegis.eval.dataset",
    "campus_aegis.eval.loaders",
    "campus_aegis.eval.metrics",
    "campus_aegis.eval.predictors",
    "campus_aegis.eval.runner",
    "campus_aegis.eval.gate",
    "campus_aegis.eval.report",
    "campus_aegis.eval.synthetic",
    "campus_aegis.api.app",
    "campus_aegis.platform.container",
)


# --- 通用工具 -------------------------------------------------------------------------
def _container(mode: str | None = None) -> Any:
    from campus_aegis.platform.container import build_container

    settings = load_settings(mode=mode) if mode else load_settings()
    return build_container(settings)


def _print_json(payload: Any) -> None:
    console.print_json(json.dumps(payload, ensure_ascii=False, default=str))


# --- doctor ---------------------------------------------------------------------------
@app.command()
def doctor(
    mode: str = typer.Option(None, "--mode", help="指定部署模式（d1_center_private_cloud / d2_center_with_edge / d3_hybrid_cloud / d4_airgap）"),
    quiet: bool = typer.Option(False, "--quiet", help="仅输出结论"),
) -> None:
    """框架完整性自检（配置 / 模块 / 注册表 / Schema / 契约 / 剧本 / 指标 / API）。"""

    setup_logging("WARNING")
    failures: list[str] = []
    checks: list[tuple[str, str, bool, str]] = []

    # 1) 配置与部署模式
    for candidate in DeploymentMode:
        try:
            settings = load_settings(mode=candidate)
            ok = settings.app.deployment_mode == candidate
            checks.append((f"config[{candidate.value}]", "settings+overlay", ok, f"bus={settings.bus.backend} graph={settings.graph.backend}"))
            if not ok:
                failures.append(f"部署模式加载异常: {candidate.value}")
        except Exception as exc:  # noqa: BLE001
            checks.append((f"config[{candidate.value}]", "settings+overlay", False, str(exc)))
            failures.append(f"部署模式加载失败 {candidate.value}: {exc}")
    if len(checks) != DEPLOYMENT_MODE_COUNT:
        failures.append(f"部署模式数量应为 {DEPLOYMENT_MODE_COUNT}，实际 {len(checks)}")

    # 2) 模块导入
    for module_name in REQUIRED_MODULES:
        try:
            importlib.import_module(module_name)
            checks.append((f"import {module_name}", "module", True, ""))
        except Exception as exc:  # noqa: BLE001
            checks.append((f"import {module_name}", "module", False, f"{type(exc).__name__}: {exc}"))
            failures.append(f"模块导入失败 {module_name}: {exc}")

    # 3) 容器装配
    try:
        container = _container(mode)
        status = container.eager_load()
        broken = {k: v for k, v in status.items() if v != "ok"}
        checks.append(("container.eager_load", f"{len(status)} services", not broken, "; ".join(f"{k}={v}" for k, v in list(broken.items())[:3])))
        if broken:
            failures.extend(f"服务装配失败 {k}: {v}" for k, v in broken.items())
    except Exception as exc:  # noqa: BLE001
        checks.append(("container.eager_load", "services", False, str(exc)))
        failures.append(f"容器装配失败: {exc}")
        container = None

    if container is not None:
        # 4) 注册表数量（M14）
        adapters = container.get("adapter_registry").count()
        checks.append(("adapters", f"{adapters}/{DATA_SOURCE_TYPE_COUNT}", adapters == DATA_SOURCE_TYPE_COUNT, "§4.4 12 类数据源"))
        if adapters != DATA_SOURCE_TYPE_COUNT:
            failures.append(f"数据源适配器数量 {adapters} != {DATA_SOURCE_TYPE_COUNT}")

        agents = container.get("agent_registry").count()
        checks.append(("agents", f"{agents}/{AGENT_ROLE_COUNT}", agents == AGENT_ROLE_COUNT, "§6.1 6 角色"))
        if agents != AGENT_ROLE_COUNT:
            failures.append(f"智能体角色数量 {agents} != {AGENT_ROLE_COUNT}")

        tools = container.get("tool_registry")
        checks.append(("mcp_tools", f"{tools.count()} ({len(tools.implemented())} impl)", tools.count() > 0, "§6.3 MCP 工具注册表"))

        playbooks = container.get("playbook_registry").count()
        checks.append(("playbooks", f"{playbooks}", playbooks > 0, "附录 C 剧本"))
        if playbooks == 0:
            failures.append("未发现任何处置剧本")

        # 5) 图谱 Schema（附录 A）
        from campus_aegis.graph.schema import GraphSchema

        counts = GraphSchema.validate_counts()
        ok = counts["entity_ok"] and counts["relation_ok"]
        checks.append(("graph_schema", f"{counts['entity_count']}/{counts['relation_count']}", ok, "附录 A 实体/关系"))
        if not ok:
            failures.append(f"图谱 Schema 数量不符: {counts}")

        # 6) 指标台账（M1–M19）
        catalog = container.get("metric_catalog")
        metric_ok = catalog.validate_counts()
        checks.append(("metrics", f"{metric_ok['defined']}/{METRIC_COUNT}", metric_ok["ok"], "§1.3 / §7.2"))
        if not metric_ok["ok"]:
            failures.append(f"指标数量不符: {metric_ok}")

        # 7) 任务契约与剧本一致性（引用的工具必须已注册）
        from campus_aegis.agents.mcp.tools.catalog import tool_names_referenced_in_configs

        config_dir = container.settings.config_dir
        referenced = tool_names_referenced_in_configs(config_dir)
        missing = sorted(name for name in referenced if not tools.has(name))
        checks.append(("config_tools", f"{len(referenced)} referenced", not missing, ", ".join(missing[:5])))
        if missing:
            failures.append(f"配置中引用了未注册工具: {missing}")

        from campus_aegis.models.task import AgentTaskContract

        task_files = sorted(Path(config_dir, "tasks").glob("*.yaml"))
        for file in task_files:
            try:
                contract = AgentTaskContract.from_yaml(file)
                checks.append((f"task {file.name}", f"{len(contract.steps)} steps", True, contract.task_id))
            except Exception as exc:  # noqa: BLE001
                checks.append((f"task {file.name}", "parse", False, str(exc)))
                failures.append(f"任务契约解析失败 {file.name}: {exc}")

        # 8) API 应用可构造
        try:
            from campus_aegis.api.app import create_app

            api = create_app(container=container)
            routes = sorted({getattr(r, "path", "") for r in api.routes})
            checks.append(("api.create_app", f"{len(routes)} routes", len(routes) > 10, ", ".join(routes[:4])))
        except Exception as exc:  # noqa: BLE001
            checks.append(("api.create_app", "fastapi", False, str(exc)))
            failures.append(f"API 应用构造失败: {exc}")

    if not quiet:
        table = Table(title=f"CampusAegis 框架自检 v{__version__}", show_lines=False)
        table.add_column("检查项", style="cyan", no_wrap=False)
        table.add_column("结果", style="magenta")
        table.add_column("状态")
        table.add_column("备注", style="dim")
        for name, detail, ok, note in checks:
            table.add_row(name, detail, "[green]OK[/green]" if ok else "[red]FAIL[/red]", note)
        console.print(table)

    if failures:
        console.print(f"[red]自检未通过：{len(failures)} 项问题[/red]")
        for item in failures[:20]:
            console.print(f"  - {item}")
        raise typer.Exit(code=1)
    console.print(f"[green]框架自检通过：{len(checks)} 项检查全部 OK（v{__version__}）[/green]")


# --- 配置 -----------------------------------------------------------------------------
@app.command("config")
def config_cmd(
    show: bool = typer.Option(True, "--show/--no-show", help="输出当前生效配置（敏感字段打码）"),
    mode: str = typer.Option(None, "--mode", help="部署模式"),
    section: str = typer.Option(None, "--section", help="仅输出指定配置段"),
) -> None:
    """查看配置（§4.5 / §9）。"""

    settings = load_settings(mode=mode) if mode else load_settings()
    data = settings.to_redacted_dict()
    if section:
        data = {section: data.get(section)}
    data["_loaded_files"] = settings.loaded_files
    _print_json(data)


# --- 注册表查看 -------------------------------------------------------------------------
@app.command("adapters")
def adapters_cmd() -> None:
    """列出 12 类数据源适配器（§4.4）。"""

    container = _container()
    registry = container.get("adapter_registry")
    table = Table(title=f"数据源适配器（{registry.count()}/{DATA_SOURCE_TYPE_COUNT}，M14 ≥10）")
    for column in ("#", "名称", "标题", "协议/组件", "核心字段", "设计"):
        table.add_column(column)
    for name, cls in registry:
        table.add_row(
            str(cls.source_index),
            name,
            cls.title,
            ", ".join(cls.protocols[:3]),
            ", ".join(cls.core_fields[:3]),
            cls.design_ref,
        )
    console.print(table)


@app.command("agents")
def agents_cmd() -> None:
    """列出 6 类智能体角色（§6.1）。"""

    registry = _container().get("agent_registry")
    table = Table(title=f"智能体角色（{registry.count()}/{AGENT_ROLE_COUNT}）")
    for column in ("代号", "方案 B 别名", "核心职责", "主要工具", "SLA", "设计"):
        table.add_column(column, overflow="fold")
    for item in registry.describe():
        table.add_row(
            item["role"],
            item["alias"],
            "\n".join(f"- {r}" for r in item["responsibilities"]),
            ", ".join(item["default_tools"][:6]) + ("…" if len(item["default_tools"]) > 6 else ""),
            json.dumps(item["sla"], ensure_ascii=False),
            item["design_ref"],
        )
    console.print(table)


@app.command("tools")
def tools_cmd(
    domain: str = typer.Option(None, "--domain", help="按领域过滤"),
    risk: str = typer.Option(None, "--risk", help="按风险等级过滤（read/write/high_risk）"),
    as_json: bool = typer.Option(False, "--json", help="输出 JSON"),
) -> None:
    """列出 MCP 工具注册表（§6.3）。"""

    registry = _container().get("tool_registry")
    items = registry.describe()
    if domain:
        items = [i for i in items if i["domain"] == domain]
    if risk:
        items = [i for i in items if i["risk_level"] == risk]
    if as_json:
        _print_json({"count": len(items), "tools": items})
        return
    table = Table(title=f"MCP 工具（{len(items)}/{registry.count()}，已实现 {len(registry.implemented())}）")
    for column in ("工具", "领域", "风险", "允许角色", "配额/min", "沙箱", "已实现", "设计"):
        table.add_column(column)
    for item in items:
        table.add_row(
            item["name"],
            item["domain"],
            item["risk_level"],
            ",".join(item["allowed_roles"]),
            str(item["quota_per_min"]),
            "Y" if item["sandbox_required"] else "-",
            "[green]Y[/green]" if item["implemented"] else "[dim]-[/dim]",
            item["design_ref"],
        )
    console.print(table)


@app.command("graph")
def graph_cmd(as_json: bool = typer.Option(False, "--json", help="输出 JSON")) -> None:
    """输出图谱 Schema（附录 A：18/19 实体、26 关系）。"""

    from campus_aegis.graph.schema import GraphSchema

    schema = GraphSchema.to_dict()
    if as_json:
        _print_json(schema)
        return
    table = Table(title=f"图谱 Schema（实体 {schema['counts']['entity_count']}，关系 {schema['counts']['relation_count']}）")
    table.add_column("实体")
    table.add_column("主键")
    table.add_column("关键属性", overflow="fold")
    for entity in schema["entities"]:
        table.add_row(entity["label"], entity["primary_key"], ", ".join(entity["key_props"][:8]))
    console.print(table)

    table2 = Table(title="关系（附录 A 26 类）")
    for column in ("关系", "源", "目标", "时序边", "必备属性"):
        table2.add_column(column, overflow="fold")
    for relation in schema["relations"]:
        table2.add_row(
            relation["rel_type"],
            ",".join(relation["src_labels"]),
            ",".join(relation["dst_labels"]),
            "Y" if relation["temporal"] else "-",
            ", ".join(relation["required_props"]) or "-",
        )
    console.print(table2)


@app.command("metrics")
def metrics_cmd(as_json: bool = typer.Option(False, "--json", help="输出 JSON")) -> None:
    """输出 19 项指标台账（§1.3 / §7.2 / §7.3）。"""

    catalog = _container().get("metric_catalog")
    report = catalog.report()
    if as_json:
        _print_json({"count": catalog.count(), "validate": catalog.validate_counts(), "metrics": report})
        return
    table = Table(title=f"指标台账（{catalog.count()}/{METRIC_COUNT}）")
    for column in ("编号", "指标", "阈值", "设计目标", "实测值", "达标", "责任子系统", "打点", "里程碑"):
        table.add_column(column, overflow="fold")
    for item in report:
        actual = item.get("actual")
        passed = item.get("passed")
        secondary = item.get("actual_secondary")
        prov = item.get("provenance") or {}
        if actual is None:
            actual_cell = "—"
        else:
            actual_cell = f"{actual}" + (f" / {secondary}" if secondary is not None else "")
            if prov.get("predictor"):
                actual_cell += f"\n[dim]({prov['predictor']}·{prov.get('dataset', '?')}·{prov.get('split', '?')})[/dim]"
        table.add_row(
            item["id"],
            item["name"],
            item["threshold"],
            item["design_target"],
            actual_cell,
            "—" if passed is None else ("[green]✓[/green]" if passed else "[red]✗[/red]"),
            ",".join(item["subsystems"]),
            ", ".join(item["instrumentation"][:2]),
            item["milestone"],
        )
    console.print(table)


# --- 南向数据灌入（§4.4 / §4.2 L2 / P1-1c 真实链路）--------------------------------------
ingest_app = typer.Typer(help="南向数据灌入：本地文件 → 采集管道 → 图谱锚定（§4.4）")
app.add_typer(ingest_app, name="ingest")

#: `ingest file` 支持的文件源类型（预留扩展：pcap / csv / syslog）
INGEST_FILE_SOURCES: dict[str, str] = {
    "zeek-jsonl": "Zeek JSON 日志（conn.log：每行一个 JSON 对象，含 id.orig_h 等点号字段）",
    "jsonl": "通用 JSONL（每行一个 JSON 对象，字段直通适配器 parse()）",
}

#: IP-only 降阶锚定置信度（§5.2.2：低于 MAC 复合锚定，待 S04 DHCP / S05 RADIUS 合流后升级）
IP_ANCHOR_CONFIDENCE = 0.4


def _ip_anchored_device_uuid(src_ip: str) -> str:
    """仅 src_ip 可见的镜像流量的 Device_UUID 降阶锚定（§4.4 #1 / §5.2.2）。

    §5.2.2 复合锚定键为 MAC / 802.1X / 交换机端口指纹 / TLS 证书；Zeek conn 日志不含这些键，
    P1 阶段以 src_ip 指纹生成稳定 UUID 作为过渡（`u-<16hex>` 格式与 `build_device_uuid` 一致），
    接入 S04 DHCP / S05 RADIUS 绑定数据后升级为复合锚定。
    """

    return f"u-{fingerprint_text(f'ip|{src_ip}', 16)}"


def _flow_moment(raw: dict[str, Any]) -> datetime | None:
    ts = raw.get("ts")
    if isinstance(ts, str):
        with suppress(ValueError):
            ts = float(ts)
    try:
        if isinstance(ts, int | float) and not isinstance(ts, bool):
            return datetime.fromtimestamp(ts, tz=timezone.utc)
        if isinstance(ts, str):
            moment = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None
    return None


@ingest_app.command("file")
def ingest_file(
    path: Path = typer.Option(..., "--path", help="本地文件或目录（目录递归匹配 *.jsonl/*.log/*.json）"),
    model_path: Path = typer.Option(None, "--model-path", help="L1 模型版本目录；启用资产识别"),
    source: str = typer.Option("zeek-jsonl", "--source", help="文件源类型：zeek-jsonl / jsonl（预留扩展）"),
    adapter: str = typer.Option("s01_mirror_traffic", "--adapter", help="适配器注册名（§4.4，默认 #1 镜像流量）"),
    limit: int = typer.Option(0, "--limit", help="最多读取记录数（0 = 不限）"),
) -> None:
    """把本地 JSONL 文件灌入采集管道并做图谱锚定（§4.2 L2 / §4.4 #1 / §5.2.2）。

    流程：适配器 poll() 拉取（坏行跳过计数）→ 脱敏 → ECS 标准化 → 质量稽核 → 总线发布
    → Device_UUID 锚定（显式 device_uuid / IP-only 降阶）→ ASSIGNED_IP 时序边（EntityAnchor）。
    输出机器可读 JSON（stdout 仅含 JSON，便于 CI 消费）。
    """

    from campus_aegis.core.errors import CampusAegisError
    from campus_aegis.graph.anchoring import EntityAnchor
    from campus_aegis.models.graph import GraphNode, NodeLabel, RelationType

    # stdout 保持纯 JSON（本命令契约）：日志一律走 stderr —— 质量稽核拒绝等 WARNING
    # 若混入 stdout，CI 下游 json.loads 会直接解析失败；坏行观测走输出载荷的计数字段。
    setup_logging("WARNING", stream=sys.stderr)
    result: dict[str, Any] = {
        "source": source,
        "path": str(path),
        "adapter": adapter,
        "files_seen": 0,
        "lines_read": 0,
        "bad_lines": 0,
        "bad_files": 0,
        "events_published": 0,
        "devices_anchored": 0,
        "anchor_breakdown": {"explicit": 0, "by_ip": 0},
        "assigned_ip_edges": 0,
        "ts_parse_failures": 0,
        "pipeline_stats": {},
        "cdc_stats": {},
        "graph": {},
        "errors": [],
    }

    if source not in INGEST_FILE_SOURCES:
        console.print(f"[red]不支持的文件源类型: {source}（可用: {', '.join(INGEST_FILE_SOURCES)}）[/red]")
        raise typer.Exit(code=2)

    container = _container()
    if model_path is not None:
        container.settings.fingerprint.model_path = str(model_path.resolve())
    registry = container.get("adapter_registry")
    if not registry.has(adapter):
        console.print(f"[red]适配器未注册: {adapter}（可用: {', '.join(registry.names())}）[/red]")
        raise typer.Exit(code=2)

    try:
        # 1) 适配器主动拉取（§4.6 poll 语义）；file_source 坏行跳过并计数
        source_adapter = registry.get(adapter)(config={"path": str(path), "source_format": source})
        source_adapter.connect()
        records = list(source_adapter.poll(limit=limit))
        file_source = getattr(source_adapter, "last_file_source", None)
        if file_source is not None:
            stats = file_source.stats()
            result.update({k: stats.get(k, 0) for k in ("files_seen", "lines_read", "bad_lines", "bad_files")})

        # 2) 采集管道：脱敏 → ECS 标准化 → 质量稽核 → 发布（§4.2 L2）
        pipeline = container.get("ingest_pipeline")
        cdc = container.get("graph_cdc")
        cdc.start()  # 订阅总线：PASSIVE_FLOW → NetworkSession 入图（§5.2.3 秒级更新）
        events = pipeline.ingest(source_adapter, records)
        result["events_published"] = len(events)
        result["pipeline_stats"] = pipeline.stats()

        # 3) Device_UUID 锚定 + ASSIGNED_IP 时序边（§5.2.2；建边复用 graph.anchoring.EntityAnchor）
        store = container.get("graph_store")
        anchor = EntityAnchor(store)
        explicit: set[str] = set()
        by_ip: set[str] = set()
        ts_parse_failures = 0
        device_flows: dict[str, list[dict[str, Any]]] = {}
        device_evidence: dict[str, list[str]] = {}
        for event in events:
            payload = event.payload if isinstance(event.payload, dict) else {}
            raw = payload.get("raw") if isinstance(payload.get("raw"), dict) else payload
            src_ip = raw.get("src_ip")
            device_uuid = raw.get("device_uuid")
            if device_uuid:
                device_uuid = str(device_uuid)
                explicit.add(device_uuid)
                confidence = 1.0
            elif src_ip:
                device_uuid = _ip_anchored_device_uuid(str(src_ip))
                by_ip.add(device_uuid)
                confidence = IP_ANCHOR_CONFIDENCE
            else:
                continue
            device_flows.setdefault(device_uuid, []).append(raw)
            device_evidence.setdefault(device_uuid, []).append(event.event_id)
            store.upsert_node(
                GraphNode(
                    node_id=device_uuid,
                    label=NodeLabel.ASSET,
                    props={
                        "device_uuid": device_uuid,
                        "status": "candidate",
                        "last_seen_src_ip": src_ip,
                        "anchor_confidence": confidence,
                    },
                    confidence=confidence,
                    evidence_ids=[event.event_id],
                    source="ingest-file",
                )
            )
            if src_ip:
                moment = _flow_moment(raw)
                if moment is None and raw.get("ts") is not None:
                    ts_parse_failures += 1  # 脏 ts 可观测：assign_ip 以 utcnow 兜底，不中断锚定
                anchor.assign_ip(
                    device_uuid,
                    str(src_ip),
                    at=moment,
                    confidence=confidence,
                    evidence_ids=[event.event_id],
                )
        if container.settings.fingerprint.model_path:
            from campus_aegis.eval.loaders import flows_to_observation, normalize_flow_row
            identifications = []
            for uuid, flows in device_flows.items():
                normalized = []
                for raw in flows:
                    flow = normalize_flow_row(raw)
                    moment = _flow_moment(raw)
                    flow["ts"] = moment.timestamp() if moment else None
                    normalized.append(flow)
                observation = flows_to_observation(uuid, normalized)
                from campus_aegis.fingerprint.identification import IdentificationService
                sources = device_evidence[uuid]
                decision = IdentificationService(container).identify(uuid, observation, sources)
                identifications.append(decision["result"])
            result["identifications"] = identifications
        result["devices_anchored"] = len(explicit | by_ip)
        result["anchor_breakdown"] = {"explicit": len(explicit), "by_ip": len(by_ip)}
        result["assigned_ip_edges"] = store.edge_count(RelationType.ASSIGNED_IP)
        result["ts_parse_failures"] = ts_parse_failures
        result["cdc_stats"] = cdc.stats()
        result["graph"] = store.snapshot()
    except CampusAegisError as exc:
        result["errors"].append(f"{type(exc).__name__}: {exc}")
        _print_json(result)
        raise typer.Exit(code=1) from exc

    _print_json(result)


@ingest_app.command("poll")
def ingest_poll(
    adapter: str = typer.Option(..., "--adapter", help="适配器注册名（需 supports_polling，如 s12_cmdb_intel）"),
    limit: int = typer.Option(1000, "--limit", help="单轮最多拉取记录数"),
    once: bool = typer.Option(True, "--once/--loop", help="单轮执行或按间隔循环"),
    interval_s: float = typer.Option(None, "--interval-s", help="循环间隔秒（默认取 ingestion.poll_interval_s）"),
) -> None:
    """增量轮询真实数据源（§4.6）：拉取 → 解析 → 发布 → 全部成功后推进持久化游标。

    端点/凭据从 ``ingestion.sources.<adapter>`` 配置注入（AEGIS__INGESTION__SOURCES__...）；
    游标存于 ``ingestion.cursor_database_path``。at-least-once：失败不推进游标，重复记录由
    质量稽核去重。stdout 仅输出 JSON（日志走 stderr）。
    """

    import time as _time

    from campus_aegis.core.errors import CampusAegisError
    from campus_aegis.ingestion.base import PollingRunner
    from campus_aegis.ingestion.cursors import CursorStore

    setup_logging("WARNING", stream=sys.stderr)
    container = _container()
    registry = container.get("adapter_registry")
    if not registry.has(adapter):
        console.print(f"[red]适配器未注册: {adapter}（可用: {', '.join(registry.names())}）[/red]")
        raise typer.Exit(code=2)
    instance = registry.get(adapter)(config=dict(container.settings.ingestion.sources.get(adapter) or {}))
    if not instance.supports_polling:
        console.print(
            f"[red]{adapter} 不具备真实采集连接（supports_polling=False）：仅有解析契约，"
            "未接线的协议不伪造数据（§4.6）[/red]"
        )
        raise typer.Exit(code=2)
    cursor_path = container.settings.ingestion.cursor_database_path
    from pathlib import Path as _Path

    cursor_file = _Path(cursor_path)
    if not cursor_file.is_absolute():
        cursor_file = container.settings.config_dir.parent / cursor_file
    store = CursorStore(cursor_file)
    pipeline = container.get("ingest_pipeline")
    runner = PollingRunner(instance, store, ingest=pipeline.ingest)
    interval = interval_s if interval_s is not None else container.settings.ingestion.poll_interval_s
    results: list[dict[str, Any]] = []
    try:
        while True:
            try:
                summary = runner.run_once(limit=limit)
                results.append(summary)
                _print_json({"adapter": adapter, "rounds": len(results), "last": summary})
            except CampusAegisError as exc:
                _print_json({"adapter": adapter, "rounds": len(results), "error": f"{type(exc).__name__}: {exc}"})
                if once:
                    raise typer.Exit(code=1) from exc
                _time.sleep(interval)
            if once:
                break
            _time.sleep(interval)
    finally:
        instance.close()
        container.close_resources()


model_app = typer.Typer(help="L1 模型训练与版本管理")
app.add_typer(model_app, name="model")


@model_app.command("contract-check")
def model_contract_check(
    model_dir: Path = typer.Option(..., "--model", help="模型版本目录（含 manifest.json）"),
    target: Path = typer.Option(..., "--target", help="目标特征：数据集目录（features.npz）或 HomeMole 窗口 JSON"),
    reference: Path = typer.Option(None, "--reference", help="参考训练集目录（默认 UNSW 准备集）"),
    out: Path = typer.Option(None, "--out", help="检查报告 JSON 输出路径"),
) -> None:
    """跨来源特征契约检查：缺特征/非有限/方向反转 → ok=false（禁止直接推理）。"""

    from campus_aegis.observability.bench import write_results
    from campus_aegis.training.contract import evaluate

    setup_logging("WARNING", stream=sys.stderr)
    reference_path = reference or (load_settings().config_dir.parent / "datasets/prepared/unsw2016-full-device-heldout-v1")
    report = evaluate(model_dir, target, reference_path)
    if out is not None:
        report["output"] = str(write_results(report, out))
    _print_json(report)
    if not report["ok"]:
        raise typer.Exit(code=1)


@model_app.command("train")
def model_train(
    balanced: bool = typer.Option(False, "--balanced", help="按训练集类别频率平衡权重"),
    dataset: Path = typer.Option(..., "--dataset", help="明确指定训练数据集目录"),
    out: Path = typer.Option(..., "--out", help="新的模型版本目录，不覆盖已有版本"),
) -> None:
    """仅用 train split 训练，保存模型、特征契约与来源摘要。"""
    import hashlib

    from campus_aegis.eval.dataset import load_dataset
    from campus_aegis.eval.predictors import TrainedFusionPredictor
    from campus_aegis.fingerprint.model_artifact import save_model
    setup_logging("WARNING", stream=sys.stderr)
    container = _container()
    data = load_dataset(dataset)
    predictor = TrainedFusionPredictor(container)
    predictor.class_weight = "balanced" if balanced else None
    predictor.warmup(data)
    train_bytes = "\n".join(s.model_dump_json() for s in data.split("train")).encode("utf-8")
    rules = [r.model_dump(mode="json") for r in container.get("fingerprint_library").rules(enabled_only=False)]
    metadata = save_model(predictor, out, dataset=data.manifest.name,
                          train_digest=hashlib.sha256(train_bytes).hexdigest(),
                          rule_digest=hashlib.sha256(json.dumps(rules, sort_keys=True, default=str).encode()).hexdigest())
    _print_json(metadata)


# --- 契约与剧本 -------------------------------------------------------------------------
task_app = typer.Typer(help="智能体任务契约（附录 B）")
app.add_typer(task_app, name="task")


@task_app.command("validate")
def task_validate(path: Path = typer.Argument(..., exists=True, readable=True)) -> None:
    """校验任务契约 YAML。"""

    from campus_aegis.agents.contract import ContractRunner
    from campus_aegis.models.task import AgentTaskContract

    contract = AgentTaskContract.from_yaml(path)
    problems = ContractRunner(_container()).validate(contract)
    _print_json(
        {
            "task_id": contract.task_id,
            "type": contract.type,
            "priority": contract.priority.value,
            "assignee": contract.assignee,
            "steps": [s.tool for s in contract.steps],
            "scan_profile": contract.constraints.resolved_scan_profile.value,
            "checkpoint": contract.checkpoint.raw if contract.checkpoint else None,
            "sla": contract.sla.to_json_dict(),
            "problems": problems,
            "valid": True,
        }
    )


@task_app.command("run")
def task_run(
    path: Path = typer.Argument(..., exists=True, readable=True),
    execute: bool = typer.Option(False, "--execute", help="真实执行（默认 dry-run 预演）"),
) -> None:
    """执行任务契约（默认 dry-run：仅校验权限/配额并模拟）。"""

    from campus_aegis.models.task import AgentTaskContract

    contract = AgentTaskContract.from_yaml(path)
    container = _container()
    result = container.get("orchestrator").submit(contract, dry_run=not execute)
    _print_json(result.to_json_dict())


playbook_app = typer.Typer(help="处置剧本（附录 C）")
app.add_typer(playbook_app, name="playbook")


@playbook_app.command("validate")
def playbook_validate(path: Path = typer.Argument(..., exists=True, readable=True)) -> None:
    """校验处置剧本 YAML。"""

    from campus_aegis.models.response import Playbook

    playbook = Playbook.from_yaml(path)
    _print_json(
        {
            "playbook": playbook.name,
            "version": playbook.version,
            "mode": playbook.mode,
            "level": playbook.approval.level.value,
            "actions": [{"id": a.id, "tool": a.tool, "budget_ms": a.budget_ms, "verify": a.verify.tool if a.verify else None} for a in playbook.parallel_actions],
            "slowpath": [s.tool for s in playbook.slowpath_async],
            "metrics_hook": playbook.metrics_hook,
            "valid": True,
        }
    )


@playbook_app.command("list")
def playbook_list() -> None:
    """列出已加载剧本。"""

    _print_json(_container().get("playbook_registry").describe())


@playbook_app.command("run")
def playbook_run(
    name: str = typer.Argument(..., help="剧本名"),
    target: str = typer.Option("u-demo-asset", "--target", help="处置目标（device_uuid/IP）"),
    tscore: float = typer.Option(35.0, "--tscore", help="信任评分"),
    confidence: float = typer.Option(0.93, "--confidence", help="检测置信度"),
) -> None:
    """执行快慢双路径处置（框架阶段 PEP 为模拟回执）。"""

    engine = _container().get("soar_engine")
    result = engine.respond(target=target, tscore=tscore, confidence=confidence, playbook_name=name, asset_ids=[target])
    job = result.get("slowpath_job")
    if job:
        result["slowpath_result"] = engine.slow_result(job, timeout=10.0)
    _print_json(result)


# --- 端到端演练 -------------------------------------------------------------------------
@app.command()
def demo() -> None:
    """端到端框架演练：采集→治理→图谱→识别→影子差分→检测→信任评分→快慢双路径→审计→报告。"""

    container = _container()
    setup_logging("WARNING")
    out: dict[str, Any] = {}

    from campus_aegis.core.constants import RiskLevel, SecurityDomain
    from campus_aegis.core.ids import anchor_entity
    from campus_aegis.core.timeutils import utcnow
    from campus_aegis.fingerprint.modalities import Observation
    from campus_aegis.fingerprint.shadow import NatSignals
    from campus_aegis.models.asset import Asset, Software
    from campus_aegis.models.detection import (
        Alert,
        DetectionLayer,
        ProvenanceEvent,
        ProvenanceEventType,
        TacticPhase,
    )
    from campus_aegis.models.graph import GraphEdge, GraphNode, NodeLabel, RelationType
    from campus_aegis.risk.passive_cve import PassiveCveMatcher

    # 0) 启动 CDC 图写入器（§5.2.3 秒级更新）
    cdc = container.get("graph_cdc")
    cdc.start()

    # 1) 采集与治理：镜像流量 + IDS 告警 + RADIUS
    pipeline = container.get("ingest_pipeline")
    flow_adapter = container.get("adapter_registry").get("s01_mirror_traffic")()
    ids_adapter = container.get("adapter_registry").get("s07_ids_alerts")()
    nac_adapter = container.get("adapter_registry").get("s05_nac_radius")()
    anchor = anchor_entity(mac="3C:5A:B4:11:22:33", account_8021x="2021001234", switch_port_fingerprint="sw-a1/Gi1/0/12")
    events = pipeline.ingest(
        flow_adapter,
        [
            flow_adapter.receive(
                {
                    "id_orig_h": "10.20.30.40",
                    "id_resp_h": "1.2.3.4",
                    "id_orig_p": 51000,
                    "id_resp_p": 443,
                    "proto": "tcp",
                    "ja4": "t13d1516h2_8daaf6152771_02713d6af862",
                    "duration": 1.2,
                    "orig_bytes": 900,
                    "resp_bytes": 1200,
                    "device_uuid": anchor.device_uuid,
                }
            )
        ],
    )
    events += pipeline.ingest(
        ids_adapter,
        [
            ids_adapter.receive(
                {
                    "alert": {"signature_id": "2024001", "signature": "ET TROJAN C2 beacon observed", "severity": 1},
                    "src_ip": "10.20.30.40",
                    "dest_ip": "1.2.3.4",
                    "proto": "TCP",
                    "device_uuid": anchor.device_uuid,
                }
            )
        ],
    )
    events += pipeline.ingest(nac_adapter, [nac_adapter.receive({"User-Name": "2021001234", "Calling-Station-Id": "3C:5A:B4:11:22:33", "NAS-Port": "sw-a1/Gi1/0/12", "Acct-Status-Type": "Start"})])
    out["1_ingest"] = {"events_published": len(events), "pipeline_stats": pipeline.stats(), "device_uuid": anchor.device_uuid}

    # 2) 图谱：CDC 已订阅事件总线，检查写入结果 + 显式补边
    store = container.get("graph_store")
    store.upsert_node(GraphNode(node_id=anchor.device_uuid, label=NodeLabel.ASSET, props={"device_uuid": anchor.device_uuid, "status": "candidate", "criticality": 3}, source="demo"))
    store.upsert_node(GraphNode(node_id="space-lab-304", label=NodeLabel.SPACE, props={"building": "实验楼", "room": "304"}, source="demo"))
    store.upsert_edge(
        GraphEdge(edge_id="e-demo-loc", rel_type=RelationType.LOCATED_AT, src_label=NodeLabel.ASSET, src_id=anchor.device_uuid, dst_label=NodeLabel.SPACE, dst_id="space-lab-304", props={"method": "demo"}, confidence=0.92, source="demo")
    )
    out["2_graph"] = {**store.snapshot(), "cdc": cdc.stats()}

    # 3) 识别：四模态融合
    fusion = container.get("fusion_engine")
    observation = Observation(
        device_uuid=anchor.device_uuid,
        sessions=[{"duration_s": 1.2, "bytes_up": 900, "bytes_down": 1200, "packets_up": 9, "packets_down": 12, "protocol": "tcp", "dst_port": 443, "dst_ip": "1.2.3.4", "src_ip": "10.20.30.40", "app": "tls"}] * 25,
        packets=[{"ts": float(i)} for i in range(60)],
        probe_results=[{"http_server_header": "Hikvision-Webs", "http_title": "Hikvision", "http_status": 200}],
    )
    fusion_result = fusion.identify(observation)
    out["3_identification"] = {"layer": fusion_result.layer.value, "asset_type": fusion_result.asset_type.value if fusion_result.asset_type else None, "confidence": fusion_result.confidence, "gate_weights": fusion_result.gate_weights}

    # 4) 影子资产五路差分
    shadow = container.get("shadow_engine")
    candidates = shadow.detect(
        observed=[anchor.device_uuid, "u-unknown-1"],
        ledger=[],
        current_scan=[anchor.device_uuid, "u-unknown-1"],
        previous_scan=[],
        change_tickets=[],
        nat_signals={"u-unknown-1": NatSignals(ip_id_monotonic_violation=0.55, tcp_timestamp_slope_dev=0.42, ttl_hop_anomaly_decrement=1, distinct_ttl_values=3)},
        rogue={"unregistered_aps": ["ap-rogue-7"]},
    )
    out["4_shadow"] = [{"id": c.candidate_id, "reasons": [r.value for r in c.reasons], "confidence": c.confidence, "status": c.status.value} for c in candidates]

    # 5) 检测：L1 告警 + L3 溯源 + 攻击链
    detection = container.get("detection_pipeline")
    now = utcnow()
    detection.ingest_provenance(
        [
            ProvenanceEvent(event_id="pe-1", event_type=ProvenanceEventType.DOOR_OPEN, ts=now, domain=SecurityDomain.PHYSICAL, subject="person-x", object="space-lab-304", room_id="space-lab-304"),
            ProvenanceEvent(event_id="pe-2", event_type=ProvenanceEventType.PROC_EXEC, ts=now, domain=SecurityDomain.HOST, subject="proc-1", object="cmd-powershell", device_uuid=anchor.device_uuid),
            ProvenanceEvent(event_id="pe-3", event_type=ProvenanceEventType.NET_CONNECT, ts=now, domain=SecurityDomain.NETWORK, subject=anchor.device_uuid, object="1.2.3.4", device_uuid=anchor.device_uuid),
        ]
    )
    alerts = [
        Alert(alert_id="al-1", rule_id="2024001", engine="suricata", layer=DetectionLayer.L1_SIGNATURE, title="C2 beacon", severity=RiskLevel.HIGH, device_uuid=anchor.device_uuid, tactic_phases=[TacticPhase.COMMAND_AND_CONTROL], confidence=0.93, evidence_ids=["ev-1"]),
        Alert(alert_id="al-2", rule_id="sigma-77", engine="sigma", layer=DetectionLayer.L1_SIGNATURE, title="lateral smb exec", severity=RiskLevel.HIGH, device_uuid=anchor.device_uuid, tactic_phases=[TacticPhase.LATERAL_MOVEMENT], confidence=0.9, evidence_ids=["ev-2"]),
        Alert(alert_id="al-3", rule_id="door-after-hours", engine="rules", layer=DetectionLayer.L1_SIGNATURE, title="深夜门禁进入机房", severity=RiskLevel.MEDIUM, device_uuid=anchor.device_uuid, domain=SecurityDomain.PHYSICAL, tactic_phases=[TacticPhase.INITIAL_ACCESS], confidence=0.88, evidence_ids=["ev-3"]),
    ]
    verdict = detection.analyze_provenance(start=now, focus_node=anchor.device_uuid)
    chains = detection.correlate_chains(alerts, verdict=verdict)
    out["5_detection"] = {
        "provenance": detection.l3.graph.stats(),
        "kairos_anomaly_edges": len(verdict.anomaly_edges),
        "unicorn_score": verdict.unicorn_score,
        "chains": [{"id": c.chain_id, "phases": [p.value for p in c.tactic_phases], "apt": c.qualifies_as_apt, "missing": c.missing_links} for c in chains],
    }

    # 6) 风险评估：被动 CVE + Rctx
    risk_pipeline = container.get("risk_pipeline")
    risk_pipeline.passive.register(PassiveCveMatcher.make_vuln("CVE-2024-0001", cvss=9.8, epss=0.6, product="Hikvision"))
    asset = Asset(asset_id="a-demo", device_uuid=anchor.device_uuid, name="demo-camera", criticality=4, software=[Software(software_id="sw-1", name="Hikvision firmware", version="V5.5", vendor="Hikvision")])
    assessments = risk_pipeline.assess([asset], zone="iot")
    out["6_risk"] = [{"risk_id": a.risk_id, "level": a.level.value, "rctx": a.rctx, "contributions": a.factors.contributions} for a in assessments]

    # 7) 信任评分 → 快慢双路径处置
    trust = container.get("trust_engine").evaluate(anchor.device_uuid, i_shadow=1.0, r_ctx=assessments[0].rctx if assessments else 0.0, s_anomaly=0.8)
    soar = container.get("soar_engine")
    response = soar.respond(target=anchor.device_uuid, tscore=trust.tscore, confidence=0.93, asset_ids=[anchor.device_uuid], asset_criticality=3, incident_id="inc-demo")
    slow = soar.slow_result(response["slowpath_job"], timeout=10.0) if response.get("slowpath_job") else None
    out["7_response"] = {"tscore": trust.tscore, "decision": trust.decision.value, "record": {"success": response["record"]["success"], "timings_ms": response["record"]["timings_ms"], "latency_ms": response["record"].get("timings_ms", {}).get("t_verify")}, "slowpath": slow, "soar_stats": soar.stats()}

    # 8) 审计链与报告
    audit = container.get("audit_chain")
    integrity = audit.verify_integrity()
    proof = audit.proof(audit.records(limit=1)[-1].record_id) if audit.records(limit=1) else None
    report = container.get("report_engine").generate_from_args({"type": "asset_ledger", "scope": {"campus": "demo"}, "context": {"stats": {"total_assets": 1, "shadow": len(candidates)}, "metrics": {"M1": fusion_result.confidence}}})
    out["8_audit_report"] = {"audit": audit.stats(), "integrity": integrity, "inclusion_proof_verified": proof.verified if proof else None, "report": report.to_json_dict()}

    _print_json(out)
    console.print("[green]端到端演练完成（8 个环节）[/green]")


# --- 离线评测（§7.1 / §7.2 / §7.3）------------------------------------------------------
eval_app = typer.Typer(help="离线评测：数据集、指标、门禁（M1/M2/M3…）")
app.add_typer(eval_app, name="eval")


@eval_app.command("synth")
def eval_synth(
    devices: int = typer.Option(200, "--devices", help="生成设备数"),
    out: Path = typer.Option(Path("datasets/synthetic"), "--out", help="输出目录"),
    shadow_ratio: float = typer.Option(0.05, "--shadow-ratio", help="预埋影子设备比例"),
    seed: int = typer.Option(42, "--seed", help="随机种子（可复现）"),
    ledger_coverage: float = typer.Option(0.97, "--ledger-coverage", help="台账覆盖率（<1 用于制造 M3 误报样本）"),
    endtoend: bool = typer.Option(False, "--endtoend", help="附加 M4/M6/M8 合成夹具（资产/漏洞目录/专家定级/攻击剧本）"),
) -> None:
    """生成合成评测数据集（10 类资产 + 预埋影子设备）。"""

    from campus_aegis.eval.dataset import save_dataset
    from campus_aegis.eval.endtoend_fixtures import attach_endtoend_fixtures
    from campus_aegis.eval.synthetic import generate_synthetic_dataset

    dataset = generate_synthetic_dataset(devices=devices, shadow_ratio=shadow_ratio, seed=seed, ledger_coverage=ledger_coverage)
    if endtoend:
        attach_endtoend_fixtures(dataset)
        dataset.manifest.notes = (dataset.manifest.notes or "") + "；含 M4/M6/M8 合成夹具（synthetic，不可作为现场验收）"
    path = save_dataset(dataset, out)
    _print_json({"path": str(path), **dataset.summary()})


@eval_app.command("datasets")
def eval_datasets(root: Path = typer.Option(Path("datasets"), "--root", help="数据集根目录")) -> None:
    """列出可用数据集。"""

    from campus_aegis.eval.dataset import load_dataset

    items = []
    if root.exists():
        for child in sorted(p for p in root.iterdir() if p.is_dir()):
            if not (child / "manifest.yaml").exists():
                continue
            try:
                dataset = load_dataset(child)
                items.append(dataset.summary())
            except Exception as exc:  # noqa: BLE001
                items.append({"name": child.name, "error": f"{type(exc).__name__}: {exc}"})
    _print_json({"root": str(root), "count": len(items), "datasets": items})


@eval_app.command("pii")
def eval_pii(
    corpus: Path = typer.Option(Path("datasets/pii-zh/eval_zh.jsonl"), "--corpus", help="中文 PII 评测语料（JSONL）"),
    out: Path = typer.Option(None, "--out", help="报告输出路径"),
    min_recall: float = typer.Option(0.8, "--min-recall", help="micro recall 门槛（合成基线，非验收）"),
    min_precision: float = typer.Option(0.8, "--min-precision", help="micro precision 门槛（合成基线，非验收）"),
) -> None:
    """中文 PII 识别精度评估（需真实 Presidio Analyzer；合成语料，不等同验收）。"""

    from campus_aegis.compliance.pii_eval import evaluate, load_corpus
    from campus_aegis.core.errors import ConfigurationError

    setup_logging("WARNING", stream=sys.stderr)
    container = _container()
    gateway = container.get("masking_gateway")
    if getattr(gateway, "backend", "") != "presidio":
        raise ConfigurationError("PII 精度评估需要 masking_backend=presidio 与真实 Analyzer 配置")
    try:
        samples = load_corpus(corpus)
        report = evaluate(gateway, samples).report()
    finally:
        close = getattr(gateway, "close", None)
        if callable(close):
            close()
    micro = report["micro"]
    report["gate"] = {
        "min_recall": min_recall, "min_precision": min_precision,
        "passed": micro["recall"] >= min_recall and micro["precision"] >= min_precision,
        "note": "合成语料门槛，仅用于联调；真实验收需校园真实脱敏文本与人工标注",
    }
    if out is not None:
        from campus_aegis.observability.bench import write_results

        report["output"] = str(write_results(report, out))
    _print_json(report)
    if not report["gate"]["passed"]:
        raise typer.Exit(code=1)


@eval_app.command("run")
def eval_run(
    model_path: Path = typer.Option(None, "--model-path", help="加载冻结 L1 模型，不重新训练"),
    dataset: Path = typer.Option(Path("datasets/synthetic"), "--dataset", help="数据集目录"),
    predictors: str = typer.Option("rule,fusion,oracle,majority", "--predictors", help="逗号分隔的预测器"),
    metrics: str = typer.Option("M1,M2,M3", "--metrics", help="逗号分隔的指标编号"),
    split: str = typer.Option("test", "--split", help="数据划分 train/dev/test/blind/all"),
    confirm_days: int = typer.Option(None, "--confirm-days", help="M3 观察窗天数（二次确认后再统计）"),
    report_dir: Path = typer.Option(Path("var/eval"), "--report-dir", help="报告输出目录"),
    gate: bool = typer.Option(False, "--gate", help="评测后执行门禁判定（不达标退出码 1）"),
    strict: bool = typer.Option(False, "--strict", help="门禁以设计目标值判定（默认为任务书阈值）"),
    acceptance: bool = typer.Option(False, "--acceptance", help="验收守护：数据集 acceptance_eligible=false 时拒绝通过"),
    platform_predictor: str = typer.Option("fusion", "--platform-predictor", help="代表平台口径的 M1 预测器（不在 --predictors 中则不登记 M1，防台账污染）"),
    record: bool = typer.Option(True, "--record/--no-record", help="是否把平台口径实测值写回指标台账（§7.3）"),
) -> None:
    """执行离线评测并产出 JSON + Markdown 报告。"""

    from campus_aegis.eval.dataset import load_dataset
    from campus_aegis.eval.gate import evaluate_gate
    from campus_aegis.eval.report import write_report
    from campus_aegis.eval.runner import EvaluationRunner

    data = load_dataset(dataset)
    container = _container()
    if model_path is not None:
        container.settings.fingerprint.model_path = str(model_path.resolve())
    runner = EvaluationRunner(container)
    report = runner.run(
        data,
        predictors=[p.strip() for p in predictors.split(",") if p.strip()],
        metrics=[m.strip().upper() for m in metrics.split(",") if m.strip()],
        split=None if split == "all" else split,  # type: ignore[arg-type]
        confirm_days=confirm_days,
        platform_predictor=platform_predictor,
        record=record,
    )
    paths = write_report(report, report_dir)
    _print_json(
        {
            "dataset": data.summary(),
            "outcomes": [o.to_json_dict() for o in report.outcomes],
            "layer_distribution": report.layer_distribution,
            "duration_ms": report.duration_ms,
            "reports": paths,
        }
    )
    if gate:
        result = evaluate_gate(report, predictor=platform_predictor, strict=strict, acceptance=acceptance)
        console.print(result.to_markdown())
        if not result.passed:
            console.print(f"[red]门禁未通过：{result.failures or result.missing}[/red]")
            raise typer.Exit(code=1)
        console.print("[green]门禁通过[/green]")


@eval_app.command("gate")
def eval_gate(
    report: Path = typer.Argument(..., exists=True, readable=True, help="评测报告 JSON"),
    predictor: str = typer.Option("fusion", "--predictor", help="以哪个预测器作为平台指标"),
    metrics: str = typer.Option(None, "--metrics", help="逗号分隔的指标编号（默认全部）"),
    strict: bool = typer.Option(False, "--strict", help="以设计目标值判定"),
    acceptance: bool = typer.Option(False, "--acceptance", help="验收守护：数据集 acceptance_eligible=false 时拒绝通过"),
) -> None:
    """对已有报告执行门禁判定（CI 用）。"""

    from campus_aegis.eval.gate import evaluate_gate
    from campus_aegis.eval.report import load_report

    result = evaluate_gate(
        load_report(report),
        predictor=predictor,
        metrics=[m.strip().upper() for m in metrics.split(",")] if metrics else None,
        strict=strict,
        acceptance=acceptance,
    )
    _print_json(result.to_json_dict())
    console.print(result.to_markdown())
    if not result.passed:
        raise typer.Exit(code=1)


# --- 发布包（§8/§9 交付物） ---------------------------------------------------------------
release_app = typer.Typer(help="发布包构建与校验（wheel/前端/配置/部署/文档 + SHA256 清单）")
app.add_typer(release_app, name="release")


@release_app.command("build")
def release_build(
    out: Path = typer.Option(..., "--out", help="输出目录（必须为空或不存在）"),
    no_wheel: bool = typer.Option(False, "--no-wheel", help="跳过 wheel 构建（仅打包现有内容）"),
    no_frontend: bool = typer.Option(False, "--no-frontend", help="跳过 frontend/dist"),
) -> None:
    """构建发布目录与 zip（含 RELEASE.json 与 SHA256SUMS）。"""

    from campus_aegis.platform.release import build_release

    setup_logging("WARNING", stream=sys.stderr)
    result = build_release(out, include_wheel=not no_wheel, include_frontend=not no_frontend)
    _print_json(result)


@release_app.command("verify")
def release_verify(
    path: Path = typer.Option(..., "--path", help="发布目录（zip 需先解压）"),
) -> None:
    """按 SHA256SUMS 校验发布包完整性（不符退出码 1）。"""

    from campus_aegis.platform.release import verify_release

    setup_logging("WARNING", stream=sys.stderr)
    result = verify_release(path)
    _print_json(result)
    if not result["ok"]:
        raise typer.Exit(code=1)


# --- 校园模拟场景（模拟数据；联调/演示用，不构成现场验收） -----------------------------------
scenario_app = typer.Typer(help="校园模拟场景：生成真实校园结构的数据集 / 端到端演练")
app.add_typer(scenario_app, name="scenario")


@scenario_app.command("generate")
def scenario_generate(
    devices: int = typer.Option(400, "--devices", help="设备数（10 类资产按校园分区部署）"),
    seed: int = typer.Option(42, "--seed", help="随机种子（可复现）"),
    out: Path = typer.Option(Path("datasets/campus-simulation"), "--out", help="输出目录"),
    shadow_ratio: float = typer.Option(0.06, "--shadow-ratio", help="私接/未知设备比例"),
) -> None:
    """生成校园模拟数据集（楼宇/房间/分区/VLAN/账号/影子设备，含物理组划分）。"""

    from campus_aegis.eval.campus_scenario import generate_campus_dataset, save_campus_dataset

    setup_logging("WARNING", stream=sys.stderr)
    scenario = generate_campus_dataset(devices=devices, seed=seed, shadow_ratio=shadow_ratio)
    path = save_campus_dataset(scenario, out)
    _print_json({"path": str(path), **scenario.summary()})


@scenario_app.command("seed")
def scenario_seed(
    devices: int = typer.Option(400, "--devices", help="灌入的设备数"),
    seed: int = typer.Option(42, "--seed", help="随机种子"),
    identify_limit: int = typer.Option(24, "--identify-limit", help="生成识别历史条数"),
) -> None:
    """把校园模拟数据灌入当前工作区存储（工作台展示用；模拟数据，非现场验收）。"""

    import logging as _logging
    import os as _os

    from campus_aegis.eval.campus_scenario import seed_campus_workspace

    setup_logging("WARNING", stream=sys.stderr)
    root = _logging.getLogger()
    previous_level, previous_env = root.level, _os.environ.get("AEGIS_LOG_LEVEL")
    _os.environ["AEGIS_LOG_LEVEL"] = "CRITICAL"
    root.setLevel(_logging.CRITICAL)
    try:
        container = _container()
        result = seed_campus_workspace(container, devices=devices, seed=seed, identify_limit=identify_limit)
    finally:
        root.setLevel(previous_level)
        if previous_env is None:
            _os.environ.pop("AEGIS_LOG_LEVEL", None)
        else:
            _os.environ["AEGIS_LOG_LEVEL"] = previous_env
    result["notice"] = "校园模拟数据已写入工作区（模拟；工作台演示用，不构成现场验收）"
    _print_json(result)


@scenario_app.command("incident")
def scenario_incident(
    devices: int = typer.Option(200, "--devices", help="校园设备规模"),
    seed: int = typer.Option(42, "--seed", help="随机种子"),
) -> None:
    """校园攻击剧本演练：告警链→事件→风险定级→审批/处置→审计/报告（模拟数据）。"""

    import logging as _logging
    import os as _os

    from campus_aegis.eval.campus_incident import run_campus_incident
    from campus_aegis.platform.container import build_container

    setup_logging("WARNING", stream=sys.stderr)
    root = _logging.getLogger()
    previous_level, previous_env = root.level, _os.environ.get("AEGIS_LOG_LEVEL")
    _os.environ["AEGIS_LOG_LEVEL"] = "CRITICAL"
    root.setLevel(_logging.CRITICAL)
    try:
        settings = load_settings()
        base = settings.config_dir.parent / "var" / "scenario" / f"incident-seed-{seed}"
        settings.evidence.database_path = str(base / "evidence.sqlite3")
        settings.compliance.audit_database_path = str(base / "audit.sqlite3")
        settings.fingerprint.identification_store_path = str(base / "identification.sqlite3")
        settings.zerotrust.approval_database_path = str(base / "approvals.sqlite3")
        settings.graph.backend = "sqlite"
        settings.graph.sqlite_path = str(base / "graph.sqlite3")
        container = build_container(settings)
        result = run_campus_incident(container, devices=devices, seed=seed)
        result["storage"] = str(base)
    finally:
        root.setLevel(previous_level)
        if previous_env is None:
            _os.environ.pop("AEGIS_LOG_LEVEL", None)
        else:
            _os.environ["AEGIS_LOG_LEVEL"] = previous_env
    result["notice"] = "校园模拟攻击剧本（模拟数据；不构成 M4–M8/M11/M12/M18 验收）"
    _print_json(result)


@scenario_app.command("campus")
def scenario_campus(
    devices: int = typer.Option(160, "--devices", help="演练设备数"),
    seed: int = typer.Option(42, "--seed", help="随机种子"),
    identify_limit: int = typer.Option(12, "--identify-limit", help="识别演练样本数"),
) -> None:
    """校园端到端演练：建图 → 识别 → 影子发现 → 信任/审批 → 快路径处置 → 审计/报告。"""

    import logging as _logging
    import os as _os

    from campus_aegis.eval.campus_scenario import run_campus_scenario
    from campus_aegis.platform.container import build_container

    setup_logging("WARNING", stream=sys.stderr)
    root = _logging.getLogger()
    previous_level, previous_env = root.level, _os.environ.get("AEGIS_LOG_LEVEL")
    _os.environ["AEGIS_LOG_LEVEL"] = "CRITICAL"
    root.setLevel(_logging.CRITICAL)
    try:
        # 演练使用独立存储目录，不污染工作区主库
        settings = load_settings()
        base = settings.config_dir.parent / "var" / "scenario" / f"seed-{seed}"
        settings.evidence.database_path = str(base / "evidence.sqlite3")
        settings.compliance.audit_database_path = str(base / "audit.sqlite3")
        settings.fingerprint.identification_store_path = str(base / "identification.sqlite3")
        settings.zerotrust.approval_database_path = str(base / "approvals.sqlite3")
        settings.jobs.database_path = str(base / "jobs.sqlite3")
        settings.ingestion.cursor_database_path = str(base / "cursors.sqlite3")
        settings.api.session_database_path = str(base / "sessions.sqlite3")
        settings.bus.consumer_state_path = str(base / "consumer.sqlite3")
        settings.graph.backend = "sqlite"
        settings.graph.sqlite_path = str(base / "graph.sqlite3")
        container = build_container(settings)
        result = run_campus_scenario(container, devices=devices, seed=seed, identify_limit=identify_limit)
        result["audit_verify_bus"] = container.get("event_bus").stats()
        result["storage"] = str(base)
    finally:
        root.setLevel(previous_level)
        if previous_env is None:
            _os.environ.pop("AEGIS_LOG_LEVEL", None)
        else:
            _os.environ["AEGIS_LOG_LEVEL"] = previous_env
    result["notice"] = "校园模拟场景（模拟数据；不构成现场验收）"
    _print_json(result)


# --- 单机容量基线（§7.4 本机参考测量，不构成集群验收） -------------------------------------
@app.command("bench")
def bench_cmd(
    suites: str = typer.Option("graph_write,graph_read,jobs,ingest,api", "--suite", help="逗号分隔：graph_write/graph_read/jobs/ingest/api"),
    scale: float = typer.Option(1.0, "--scale", help="规模系数（默认 1.0；快速验证可 0.2）"),
    out: Path = typer.Option(None, "--out", help="结果 JSON 输出路径"),
    graph_backend: str = typer.Option(None, "--graph-backend", help="覆盖图后端对照测试（memory/sqlite）"),
) -> None:
    """单机容量基线：图写入/子图查询/作业队列/采集管道/真实 HTTP API 延迟。"""

    import logging as _logging
    import os as _os

    from campus_aegis.observability.bench import run_suite, write_results

    setup_logging("WARNING", stream=sys.stderr)
    selected = [s.strip() for s in suites.split(",") if s.strip()]
    # PlatformApp.bootstrap() 每次都会 setup_logging()（默认 INFO/stdout），会污染本命令的纯 JSON
    # 输出；setup_logging 以 AEGIS_LOG_LEVEL 环境变量优先，因此执行期间临时降级。
    root = _logging.getLogger()
    previous_level = root.level
    previous_env = _os.environ.get("AEGIS_LOG_LEVEL")
    _os.environ["AEGIS_LOG_LEVEL"] = "CRITICAL"
    root.setLevel(_logging.CRITICAL)
    bench_settings = load_settings()
    if graph_backend:
        if graph_backend not in {"memory", "sqlite"}:
            console.print("[red]--graph-backend 仅支持 memory/sqlite（生产后端需真实集群）[/red]")
            raise typer.Exit(code=2)
        bench_settings.graph.backend = graph_backend
        if graph_backend == "sqlite":
            bench_settings.graph.sqlite_path = "var/bench/graph-bench.sqlite3"
            from pathlib import Path as _Path2

            _Path2("var/bench/graph-bench.sqlite3").unlink(missing_ok=True)
    try:
        result = run_suite(bench_settings, suites=selected, scale=scale)
    finally:
        root.setLevel(previous_level)
        if previous_env is None:
            _os.environ.pop("AEGIS_LOG_LEVEL", None)
        else:
            _os.environ["AEGIS_LOG_LEVEL"] = previous_env
    if out is not None:
        result["output"] = str(write_results(result, out))
    _print_json(result)


# --- 备份与恢复（§7.5 备份演练） ----------------------------------------------------------
backup_app = typer.Typer(help="平台备份与恢复：SQLite 库/图谱/模型产物/配置")
app.add_typer(backup_app, name="backup")


@backup_app.command("create")
def backup_create(
    target: Path = typer.Option(..., "--target", help="备份输出目录（必须为空或不存在）"),
) -> None:
    """创建一致性备份（清单含每个文件的 SHA-256）。服务应在维护窗口停止写入。"""

    from campus_aegis.platform.backup import BackupManager

    setup_logging("WARNING", stream=sys.stderr)
    _print_json(BackupManager(load_settings()).create(target))


@backup_app.command("verify")
def backup_verify(
    source: Path = typer.Option(..., "--source", help="备份目录"),
) -> None:
    """校验备份完整性（任一文件缺失/大小/哈希不符即退出码 1）。"""

    from campus_aegis.platform.backup import BackupManager

    setup_logging("WARNING", stream=sys.stderr)
    result = BackupManager(load_settings()).verify(source)
    _print_json(result)
    if not result["ok"]:
        raise typer.Exit(code=1)


@backup_app.command("restore")
def backup_restore(
    source: Path = typer.Option(..., "--source", help="备份目录"),
    force: bool = typer.Option(False, "--force", help="覆盖已存在的目标文件（默认拒绝）"),
) -> None:
    """恢复备份（先校验全部哈希，任一条不符则中止且不写盘）。"""

    from campus_aegis.platform.backup import BackupManager

    setup_logging("WARNING", stream=sys.stderr)
    _print_json(BackupManager(load_settings()).restore(source, force=force))


# --- 部署就绪检查（§4.5 "3+1" 部署模式） ---------------------------------------------------
deploy_app = typer.Typer(help="部署模式就绪检查（配置/资产/外部依赖，如实报告未验证项）")
app.add_typer(deploy_app, name="deploy")


@deploy_app.command("check")
def deploy_check(
    mode: str = typer.Option(None, "--mode", help="部署模式（默认取配置）"),
    probe: bool = typer.Option(False, "--probe", help="尝试 TCP 连接外部依赖（Kafka/NATS/Nebula 等）"),
) -> None:
    """逐项检查该部署模式的配置与运行前置条件；未接入的外部系统标记为 unverified。"""

    from campus_aegis.platform.deploy_check import run_deploy_check

    setup_logging("WARNING", stream=sys.stderr)
    result = run_deploy_check(load_settings(mode=mode) if mode else load_settings(), probe=probe)
    _print_json(result)
    if not result["ok"]:
        raise typer.Exit(code=1)


# --- 服务启动 ---------------------------------------------------------------------------
ops_app = typer.Typer(help="连续运行对账与验收规模测量（本机合成，不替代现场验收）")
app.add_typer(ops_app, name="ops")


@ops_app.command("reconcile")
def ops_reconcile(
    cycles: int = typer.Option(3, "--cycles", min=1, max=100),
    devices: int = typer.Option(100, "--devices", min=1, max=100_000, help="每周期巡检设备数"),
    out: Path = typer.Option(None, "--out", help="输出目录（JSON/Markdown）"),
    inject_failure: bool = typer.Option(False, "--inject-failure", help="最后一个周期注入审计副本缺失，验证对账可检出"),
    interval_s: float = typer.Option(0.0, "--interval-s", min=0.0, help="周期间隔秒数（默认 0）"),
    seed: int = typer.Option(42, "--seed"),
) -> None:
    """接口/巡检/报告/审计/回执连续运行对账。"""

    from campus_aegis.observability.continuous import run_continuous_reconciliation

    result = run_continuous_reconciliation(
        _container(), cycles=cycles, devices_per_cycle=devices,
        out_dir=out, inject_failure=inject_failure, interval_s=interval_s, seed=seed,
    )
    _print_json(result)
    if not result["summary"]["all_cycles_consistent"]:
        raise typer.Exit(code=1)


@ops_app.command("scale")
def ops_scale(
    devices: int = typer.Option(10_000, "--devices", min=1, max=1_000_000, help="巡检设备数（M17 口径 10000）"),
    events: int = typer.Option(100_000, "--events", min=1, max=10_000_000, help="事件数（M16 口径 100000）"),
    responses: int = typer.Option(100, "--responses", min=1, max=100_000, help="端到端处置次数（M12）"),
    out: Path = typer.Option(Path("var/acceptance"), "--out", help="输出目录"),
    seed: int = typer.Option(42, "--seed"),
) -> None:
    """万台巡检 / 十万事件 / 五秒响应的本机可复现实验（synthetic=true）。"""

    from campus_aegis.observability.acceptance import run_acceptance_scale

    result = run_acceptance_scale(
        _container(), devices=devices, events=events, responses=responses, seed=seed, out_dir=out,
    )
    _print_json(result)


ledger_app = typer.Typer(help="可核对的脱敏资产台账：导出与离线校验")
app.add_typer(ledger_app, name="ledger")


@ledger_app.command("export")
def ledger_export(
    out: Path = typer.Option(..., "--out", help="输出目录"),
    key_env: str = typer.Option("AEGIS__COMPLIANCE__PSEUDONYMIZATION_KEY", "--key-env",
                                help="存放 HMAC key 的环境变量名（也可用配置项）"),
    inventory: Path = typer.Option(None, "--inventory", help="对账用原始设备清单 CSV（device_uuid 列）"),
    registry: Path = typer.Option(None, "--registry", help="对账用台账清单 CSV（device_uuid,type,status）"),
    data_origin: str = typer.Option("unspecified", "--data-origin",
                                    help="synthetic / simulation / real / hybrid / unspecified"),
    acceptance_eligible: bool = typer.Option(False, "--acceptance-eligible",
                                              help="仅当来源为真实校园台账时置为 true；模拟/演示数据必须保持 false"),
) -> None:
    """从图谱资产库导出脱敏台账 + manifest（逐行哈希链，可离线复核）。"""

    import os

    from campus_aegis.compliance.ledger import (
        collect_assets_from_graph,
        export_asset_ledger,
        load_inventory_ids,
        load_registry_rows,
        resolve_ledger_key,
    )

    container = _container()
    key, key_id = resolve_ledger_key(container.settings, explicit=os.environ.get(key_env))
    assets = collect_assets_from_graph(container.get("graph_store"))
    inventory_ids = load_inventory_ids(inventory) if inventory is not None else None
    registry_rows = load_registry_rows(registry) if registry is not None else None
    manifest = export_asset_ledger(
        out, key=key, key_id=key_id, assets=assets, source="graph",
        acceptance_eligible=acceptance_eligible, data_origin=data_origin,
        inventory_ids=inventory_ids, registry_rows=registry_rows,
        audit=container.get("audit_chain"),
        metadata={
            "deployment_mode": container.settings.app.deployment_mode.value,
            "runtime_profile": container.settings.app.runtime_profile,
            "campus_name": container.settings.app.campus_name,
        },
    )
    _print_json({"path": str(Path(out).expanduser()), **manifest})


@ledger_app.command("verify")
def ledger_verify(
    directory: Path = typer.Argument(..., exists=True, readable=True, help="台账目录"),
    key_env: str = typer.Option("AEGIS__COMPLIANCE__PSEUDONYMIZATION_KEY", "--key-env",
                                help="提供 key 时校验 key_check/attestation（强烈建议）"),
) -> None:
    """离线复核台账文件哈希、行哈希链、manifest 哈希与（可选）HMAC 证明。"""

    import os

    from campus_aegis.compliance.ledger import verify_asset_ledger

    container = _container()
    explicit = os.environ.get(key_env)
    if explicit is None:
        secret = getattr(container.settings.compliance, "pseudonymization_key", None)
        if secret is not None:
            explicit = secret.get_secret_value() if hasattr(secret, "get_secret_value") else str(secret)
    key = explicit.encode() if explicit else None
    result = verify_asset_ledger(directory, key=key)
    _print_json(result)
    if not result["consistent"]:
        raise typer.Exit(code=1)


approvals_app = typer.Typer(help="审批与人工响应耗时（§5.8.3 / M12–M13）")
app.add_typer(approvals_app, name="approvals")


@approvals_app.command("latency")
def approvals_latency(limit: int = typer.Option(10000, "--limit", min=1, max=100000)) -> None:
    """人工/自动/超时自动审批的响应耗时分组统计。"""

    _print_json(_container().get("approval_matrix").latency_report(limit=limit))


@approvals_app.command("list")
def approvals_list(
    pending: bool = typer.Option(False, "--pending", help="仅待人工审批"),
    limit: int = typer.Option(100, "--limit", min=1, max=10000),
) -> None:
    matrix = _container().get("approval_matrix")
    rows = matrix.list(limit=limit)
    if pending:
        rows = [r for r in rows if r.get("decision") and not r["decision"]["approved"] and not r["decision"]["auto"]]
    _print_json({"count": len(rows), "approvals": rows, "stats": matrix.stats()})


receipts_app = typer.Typer(help="设备侧处置回执：查询、哈希链校验与导出（M11）")
app.add_typer(receipts_app, name="receipts")


@receipts_app.command("list")
def receipts_list(
    record_id: str = typer.Option(None, "--record-id", help="按处置记录 ID 过滤"),
    phase: str = typer.Option(None, "--phase", help="enforce / verify / rollback"),
    limit: int = typer.Option(100, "--limit", min=1, max=10000),
) -> None:
    store = _container().get("receipt_store")
    rows = store.list(limit=limit, record_id=record_id, phase=phase)
    _print_json({"count": len(rows), "receipts": rows, "stats": store.stats()})


@receipts_app.command("verify")
def receipts_verify() -> None:
    result = _container().get("receipt_store").verify_chain()
    _print_json(result)
    if not result.get("consistent"):
        raise typer.Exit(code=1)


@receipts_app.command("export")
def receipts_export(out: Path = typer.Option(..., "--out", help="输出 JSONL 路径")) -> None:
    path = _container().get("receipt_store").export_jsonl(out)
    _print_json({"path": str(path), "count": len(path.read_text(encoding="utf-8").splitlines())})


@app.command("reconcile-audit")
def reconcile_audit(
    sync: bool = typer.Option(False, "--sync", help="Replay verified source digests before comparison"),
) -> None:
    """Reconcile the complete audit snapshot with a dedicated ClickHouse replica."""
    from campus_aegis.compliance.audit.clickhouse import reconcile_configured_audit

    container = _container()
    try:
        result = reconcile_configured_audit(container, sync=sync)
        typer.echo(json.dumps(result))
        if not result["consistent"]:
            raise typer.Exit(1)
    finally:
        container.close_resources()


@app.command("index-knowledge")
def index_knowledge() -> None:
    """Index the configured JSONL knowledge corpus into Milvus."""
    from campus_aegis.llm.rag.hybrid import HybridCyberGraphRAG

    container = _container()
    try:
        config = container.settings.vector
        if config.corpus_path is None or config.backend != "milvus":
            typer.echo("Configure vector.corpus_path and vector.backend=milvus.", err=True)
            raise typer.Exit(code=2)
        rag = HybridCyberGraphRAG(container)
        typer.echo(json.dumps({"collection": config.collection, "indexed_chunks": rag.global_.index_milvus()}))
    finally:
        container.close_resources()


@app.command()
def serve(
    host: str = typer.Option(None, "--host", help="监听地址（默认取配置）"),
    port: int = typer.Option(None, "--port", help="监听端口（默认取配置）"),
    reload: bool = typer.Option(False, "--reload", help="开发热重载"),
) -> None:
    """启动北向 API（附录 D）。"""

    import uvicorn

    settings = load_settings()
    bind_host = host or settings.api.host
    bind_port = port or settings.api.port
    console.print(f"[cyan]启动 API：http://{bind_host}:{bind_port}{settings.api.prefix} （文档 {settings.api.docs_url}）[/cyan]")
    if reload:
        uvicorn.run("campus_aegis.api.app:create_app", factory=True, host=bind_host, port=bind_port, reload=True)
    else:
        from campus_aegis.api.app import create_app

        uvicorn.run(create_app(settings), host=bind_host, port=bind_port)


@app.command()
def version() -> None:
    """输出版本信息。"""

    from campus_aegis.version import SCHEMA_REVISION

    console.print(f"CampusAegis {__version__} (schema {SCHEMA_REVISION}, python {sys.version.split()[0]})")


def _force_utf8_stdio() -> None:
    """把标准流切到 UTF-8（Windows 控制台默认 GBK，无法编码 ✓/✗ 等符号）。

    `errors="replace"` 兜底：极端终端下最多显示占位符，不得让 CLI 以 UnicodeEncodeError 崩溃。
    """

    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:  # pragma: no cover - 被替换的流无 reconfigure
            continue
        with contextlib.suppress(OSError, ValueError):  # pragma: no cover
            reconfigure(encoding="utf-8", errors="replace")


def main() -> None:
    """入口（pyproject `[project.scripts] aegis`）。"""

    _force_utf8_stdio()
    app()


if __name__ == "__main__":
    main()
