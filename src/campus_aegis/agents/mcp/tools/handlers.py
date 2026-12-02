"""MCP 工具处理函数绑定（框架阶段：优先接通已实现能力，其余走默认占位）。

签名约定：`handler(container, args, context) -> ToolCallResult`
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict
from typing import TYPE_CHECKING, Any

from campus_aegis.agents.mcp.spec import ToolCallResult, ToolContext
from campus_aegis.core.ids import anchor_entity
from campus_aegis.core.logging import get_logger
from campus_aegis.models.graph import GraphNode, NodeLabel

if TYPE_CHECKING:  # pragma: no cover
    from campus_aegis.platform.container import ServiceContainer

logger = get_logger(__name__)

Handler = Callable[["ServiceContainer", dict[str, Any], ToolContext], ToolCallResult]


def _ok(tool: str, output: dict[str, Any], *, taint: str = "trusted") -> ToolCallResult:
    return ToolCallResult(tool=tool, status="succeeded", output=output, taint=taint)  # type: ignore[arg-type]


# --- 识别与指纹（T1）------------------------------------------------------------------
def h_passive_features_pull(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    """拉取被动多模态特征（从事件总线近期历史汇聚会话）。"""

    from campus_aegis.fingerprint.modalities import Observation

    bus = container.get("event_bus")
    history = bus.history(limit=int(args.get("limit", 200))) if hasattr(bus, "history") else []
    sessions: list[dict[str, Any]] = []
    for event in history:
        raw = event.payload.get("raw", event.payload)
        if raw.get("src_ip") or raw.get("dst_ip"):
            sessions.append(raw)
    extractors = container.get("modality_extractors")
    observation = Observation(device_uuid=args.get("device_uuid"), sessions=sessions, meta={"modality_filter": args.get("modalities")})
    features = {name: extractor.extract(observation) for name, extractor in extractors}
    return _ok(
        "passive_features.pull",
        {
            "session_count": len(sessions),
            "modalities": {k: {"available": v.available, "quality": v.quality} for k, v in features.items()},
            "window": args.get("window", "15m"),
        },
    )


def h_fingerprint_fuse(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    """四模态分层融合识别（§5.1.2）。"""

    from campus_aegis.fingerprint.modalities import Observation

    fusion = container.get("fusion_engine")
    observation = Observation.model_validate(args.get("observation", {})) if args.get("observation") else Observation()
    result = fusion.identify(observation)
    return _ok(
        "fingerprint.fuse",
        {
            "asset_type": result.asset_type.value if result.asset_type else None,
            "confidence": result.confidence,
            "layer": result.layer.value,
            "tau": result.tau,
            "passed_tau": result.passed_tau,
            "needs_human_review": result.needs_human_review,
            "gate_weights": result.gate_weights,
            "rule_hits": [h.rule_id for h in result.rule_hits],
            "model": args.get("model", "gated_multimodal_v2"),
        },
    )


def h_llm_zeroshot(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    """LLM 零样本兜底（§5.1.1 模态四）。"""

    gateway = container.get("llm_gateway")
    prompt = {
        "task": "asset_type_zero_shot_classification",
        "evidence": args.get("evidence", {}),
        "if_below_tau": args.get("if_below_tau", True),
    }
    response = gateway.complete_json(prompt, schema={"label": "string", "confidence": "number"}, purpose="fingerprint_zeroshot")
    return _ok("llm.zeroshot_classify", response)


def h_ledger_diff(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    """台账差分 → 影子候选（§5.1.3）。"""

    engine = container.get("shadow_engine")
    candidates = engine.detect(
        observed=args.get("observed", []),
        ledger=args.get("ledger", []),
        current_scan=args.get("current_scan", []),
        previous_scan=args.get("previous_scan", []),
        change_tickets=args.get("change_tickets", []),
    )
    return _ok(
        "ledger.diff",
        {"candidates": [c.model_dump(mode="json") for c in candidates], "count": len(candidates), "against": args.get("against", "netbox")},
    )


# --- 测绘（T2）-------------------------------------------------------------------------
def h_mapping_plan_shards(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    from campus_aegis.mapping.scheduler import PatrolKind

    scheduler = container.get("mapping_scheduler")
    plan = scheduler.plan(
        args.get("targets", []),
        kind=PatrolKind(args.get("kind", "full_weekly")),
        profile=args.get("profile", "L2"),
        concurrency=int(args.get("concurrency", 16)),
        task_id=ctx.task_id,
    )
    return _ok("mapping.plan_shards", {"plan_id": plan.plan_id, "shards": len(plan.shards), "profile": plan.profile.value, "reasons": plan.reasons})


def h_graph_upsert_asset(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    """资产入图（Device_UUID 锚定，§5.2.2）。"""

    store = container.get("graph_store")
    asset = args.get("asset", {})
    anchor = anchor_entity(
        mac=asset.get("mac") or args.get("mac"),
        account_8021x=asset.get("account_8021x") or args.get("account"),
        switch_port_fingerprint=asset.get("switch_port_fingerprint"),
        tls_client_cert=asset.get("tls_client_cert"),
    )
    props = {
        "device_uuid": anchor.device_uuid,
        "status": args.get("state", "candidate"),
        "type": asset.get("type"),
        "vendor": asset.get("vendor"),
        "model": asset.get("model"),
        "criticality": asset.get("criticality", 3),
        "anchor_confidence": anchor.confidence,
        "anchor_degraded": anchor.degraded,
        "anchor_keys": anchor.used_keys,
    }
    store.upsert_node(
        GraphNode(
            node_id=anchor.device_uuid,
            label=NodeLabel.ASSET,
            props={k: v for k, v in props.items() if v is not None},
            confidence=anchor.confidence,
            evidence_ids=args.get("evidence_ids", []),
            source=f"mcp:{ctx.role or 'unknown'}",
        )
    )
    return _ok("graph.upsert_asset", {"device_uuid": anchor.device_uuid, "anchor": asdict(anchor), "props": props})


def h_graph_subgraph(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    """N 跳子图富化（§5.7.1 局部子图通道）。"""

    store = container.get("graph_store")
    root = str(args.get("root") or args.get("device_uuid") or "")
    sub = store.subgraph(root, hops=int(args.get("hops", 2)))
    return _ok(
        "graph.subgraph_enrich",
        {
            "root": root,
            "nodes": len(sub.nodes),
            "edges": len(sub.edges),
            "query_ms": sub.query_ms,
            "budget_ms": container.settings.detection.subgraph_query_budget_ms,
            "context_preview": sub.to_prompt_context()[:800],
            "include": args.get("include", []),
        },
    )


# --- 风险（T4）-------------------------------------------------------------------------
def h_risk_preflight(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    """纳管前风险预检（§4.3 闭环一：默认口令/暴露面/私接 NAT）。"""

    checks = list(args.get("checks", ["default_cred", "exposure", "rogue_nat"]))
    findings: dict[str, Any] = {}
    for check in checks:
        findings[check] = {"status": "not_implemented", "design_ref": "§4.3 / §5.4"}
    return _ok("risk.preflight", {"checks": checks, "findings": findings, "blocking": False})


def h_mulval_reason(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    reasoner = container.get("risk_pipeline").mulval
    facts = reasoner.facts_for_asset(str(args.get("asset_id", "")), args.get("cves", []), zone=str(args.get("zone", "unknown")))
    reach = reasoner.path_reachability(str(args.get("source_zone", "internet")), str(args.get("asset_id", "")), facts=facts)
    return _ok("mulval.reason", {"datalog": reasoner.to_datalog(facts), "path_reachability": reach, "facts": len(facts)})


# --- 检测（T5）-------------------------------------------------------------------------
def h_detection_attack_mapping(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    pipeline = container.get("detection_pipeline")
    mapped = []
    for alert in pipeline.alerts()[-int(args.get("limit", 50)) :]:
        tactics = pipeline.correlator.tactic_mapper.map(alert)
        mapped.append({"alert_id": alert.alert_id, "tactics": [t.value for t in tactics], "attck_ids": alert.attck_ids})
    return _ok("detection.attack_mapping", {"mapped": mapped, "source": args.get("source", ["rule_tag"])}, taint="trusted")


def h_detection_hsg(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    pipeline = container.get("detection_pipeline")
    pipeline.correlator.min_phases = int(args.get("min_phases", pipeline.correlator.min_phases))
    pipeline.correlator.theta_apt = float(args.get("theta_apt", pipeline.correlator.theta_apt))
    chains = pipeline.correlate_chains()
    return _ok(
        "detection.hsg_correlate",
        {
            "chains": [
                {
                    "chain_id": c.chain_id,
                    "phases": [p.value for p in c.tactic_phases],
                    "qualifies_as_apt": c.qualifies_as_apt,
                    "threat_product": c.threat_product,
                    "missing_links": c.missing_links,
                }
                for c in chains
            ],
            "min_phases": pipeline.correlator.min_phases,
            "theta_apt": pipeline.correlator.theta_apt,
        },
    )


def h_provenance_kairos(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    pipeline = container.get("detection_pipeline")
    verdict = pipeline.analyze_provenance(
        start=_parse_dt(args.get("start")), end=_parse_dt(args.get("end")), focus_node=args.get("focus_node")
    )
    return _ok(
        "provenance.kairos_anomaly_edges",
        {"anomaly_edges": verdict.anomaly_edges[:50], "window": args.get("window", "30d"), "unicorn_score": verdict.unicorn_score},
    )


def h_provenance_unicorn(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    pipeline = container.get("detection_pipeline")
    verdict = pipeline.analyze_provenance(start=_parse_dt(args.get("start")), end=_parse_dt(args.get("end")))
    return _ok("provenance.unicorn_sketch", {"score": verdict.unicorn_score, "novel_patterns": verdict.novel_patterns})


def h_incident_report(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    pipeline = container.get("detection_pipeline")
    chains = pipeline.correlate_chains()
    incident = pipeline.correlator.open_incident(chains, title=args.get("title"))
    return _ok("incident.report", {"incident": incident.to_json_dict(), "push": args.get("push", [])})


# --- LLM / RAG（T7）--------------------------------------------------------------------
def h_graphrag_query(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    rag = container.get("rag")
    result = rag.retrieve(str(args.get("query", "")), root_id=args.get("root_id"), top_k=int(args.get("top_k", 8)))
    return _ok("graphrag.query", result, taint="untrusted" if result.get("external_content") else "trusted")


def h_graphrag_card(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    builder = container.get("explain_builder")
    card = builder.build(
        incident_id=args.get("incident_id"),
        alert_ids=args.get("alert_ids", []),
        root_id=args.get("root_id"),
        sections=int(args.get("sections", 4)),
        citation_verify=bool(args.get("citation_verify", True)),
    )
    return _ok(
        "graphrag.investigation_card",
        {"card": card.to_json_dict(), "citation_verified": card.citation_verified, "push": args.get("push", "soc_dashboard")},
    )


def h_llm_complete(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    gateway = container.get("llm_gateway")
    return _ok("llm.complete", gateway.complete(str(args.get("prompt", "")), purpose=args.get("purpose", "generic")))


# --- 零信任（T8）-----------------------------------------------------------------------
def h_casbin_decide(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    pdp = container.get("pdp")
    decision = pdp.decide(
        subject=str(args.get("subject", ctx.role or "unknown")),
        domain=str(args.get("domain", "campus")),
        object=str(args.get("object", "")),
        action=str(args.get("action", "read")),
    )
    return _ok("casbin.decide", decision.to_json_dict() if hasattr(decision, "to_json_dict") else dict(decision))


def h_trust_score(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    engine = container.get("trust_engine")
    score = engine.evaluate(
        subject=str(args.get("subject", "")),
        i_shadow=float(args.get("i_shadow", 0.0)),
        r_ctx=float(args.get("r_ctx", 0.0)),
        s_anomaly=float(args.get("s_anomaly", 0.0)),
    )
    return _ok("trust.score", score.to_json_dict())


def h_net_check_reachability(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    """处置验证：反向探测确认隔离/断联生效（§5.8.3）。框架阶段返回期望值回显。"""

    expect = args.get("expect", "denied")
    if args.get("probe_host") and args.get("probe_port"):
        import socket

        host = str(args["probe_host"])
        port = int(args["probe_port"])
        if not 1 <= port <= 65535:
            raise ValueError("Probe port must be between 1 and 65535")
        try:
            with socket.create_connection((host, port), timeout=1.0):
                observed, reason = "reachable", "tcp_connected"
        except ConnectionRefusedError:
            observed, reason = "unreachable", "tcp_refused"
        except OSError:
            observed, reason = "unknown", "tcp_probe_inconclusive"
        return ToolCallResult(tool="net.check_reachability", status="succeeded", output={
            "target": args.get("target"), "probe_host": host, "probe_port": port,
            "observed": observed, "reason": reason, "simulated": False,
        })
    return ToolCallResult(
        tool="net.check_reachability",
        status="simulated",
        simulated=True,
        output={"target": args.get("target"), "expect": expect, "observed": expect, "simulated": True, "design_ref": "§5.8.3 处置验证"},
    )


# --- 合规与报告（T9）--------------------------------------------------------------------
def h_immudb_append(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    audit = container.get("audit_chain")
    record = audit.append(
        category="agent_trajectory",
        actor=ctx.role or "unknown",
        action="append_trajectory",
        target=ctx.task_id,
        params={"include": args.get("include", []), "task_id": ctx.task_id},
        trace_id=ctx.trace_id,
    )
    return _ok("immudb.append_trajectory", {"record_id": record.record_id, "index": record.immudb_index, "hash": record.record_hash})


def h_audit_verify(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    audit = container.get("audit_chain")
    return _ok("audit.verify_chain", audit.verify_integrity())


def h_presidio_mask(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    masking = container.get("masking_gateway")
    text = str(args.get("text", ""))
    masked, hits = masking.mask_text(text)
    return _ok("presidio.mask", {"masked": masked, "hits": hits, "backend": masking.backend})


def h_report_generate(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    engine = container.get("report_engine")
    result = engine.generate_from_args(args)
    return _ok("report.generate", result.to_json_dict())


def h_notify(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    return _ok("notify.post_brief", {"channel": args.get("channel", "soc_shift"), "queued": True, "kind": args.get("kind", "brief")})


# --- 编排与记忆（T6）--------------------------------------------------------------------
def h_task_dispatch(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    orchestrator = container.get("orchestrator")
    task = orchestrator.submit(args.get("contract") or args)
    return _ok("task.dispatch", {"task_id": getattr(task, "task_id", None), "state": getattr(getattr(task, "state", None), "value", str(task))})


def h_memory_episodic(container: ServiceContainer, args: dict[str, Any], ctx: ToolContext) -> ToolCallResult:
    memory = container.get("orchestrator").memory_episodic
    hits = memory.search(str(args.get("query", "")), top_k=int(args.get("top_k", 5)))
    return _ok("memory.episodic.search", {"hits": hits})


HANDLERS: dict[str, Handler] = {
    "passive_features.pull": h_passive_features_pull,
    "fingerprint.fuse": h_fingerprint_fuse,
    "llm.zeroshot_classify": h_llm_zeroshot,
    "ledger.diff": h_ledger_diff,
    "mapping.plan_shards": h_mapping_plan_shards,
    "graph.upsert_asset": h_graph_upsert_asset,
    "graph.subgraph_enrich": h_graph_subgraph,
    "risk.preflight": h_risk_preflight,
    "mulval.reason": h_mulval_reason,
    "detection.attack_mapping": h_detection_attack_mapping,
    "detection.hsg_correlate": h_detection_hsg,
    "provenance.kairos_anomaly_edges": h_provenance_kairos,
    "provenance.unicorn_sketch": h_provenance_unicorn,
    "incident.report": h_incident_report,
    "graphrag.query": h_graphrag_query,
    "graphrag.investigation_card": h_graphrag_card,
    "llm.complete": h_llm_complete,
    "casbin.decide": h_casbin_decide,
    "trust.score": h_trust_score,
    "net.check_reachability": h_net_check_reachability,
    "immudb.append_trajectory": h_immudb_append,
    "audit.verify_chain": h_audit_verify,
    "presidio.mask": h_presidio_mask,
    "report.generate": h_report_generate,
    "notify.post_brief": h_notify,
    "task.dispatch": h_task_dispatch,
    "memory.episodic.search": h_memory_episodic,
}


def bind_handlers() -> dict[str, Handler]:
    """返回工具名 → 处理函数映射（`McpToolRegistry` 启动时绑定）。"""

    return dict(HANDLERS)


def _parse_dt(value: Any):
    from datetime import timedelta

    from campus_aegis.core.timeutils import parse_iso, utcnow

    if value is None:
        return utcnow() - timedelta(days=1)
    if isinstance(value, str) and value.endswith("d") and value[:-1].isdigit():
        return utcnow() - timedelta(days=int(value[:-1]))
    return parse_iso(value) or utcnow()
