"""图谱查询接口（附录 D：/graph/query，只读 openCypher + 配额控制）。"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from campus_aegis.api.deps import get_container
from campus_aegis.core.errors import GraphStoreError, NotImplementedCapabilityError, ValidationError
from campus_aegis.graph.store import MAX_SUBGRAPH_HOPS, is_query_syntax_error
from campus_aegis.models.graph import GraphQuery
from campus_aegis.platform.container import ServiceContainer

router = APIRouter(prefix="/graph", tags=["graph"])


class GraphQueryRequest(BaseModel):
    cypher: str | None = None
    root_id: str | None = None
    #: 子图跳数上界与存储层共用 MAX_SUBGRAPH_HOPS（3 跳 ≤300ms 预算的安全上界）。
    hops: int = Field(default=2, ge=1, le=MAX_SUBGRAPH_HOPS)
    purpose_tag: str | None = None
    caller: str = "api"
    include_graph: bool = False  # 子图模式：返回节点/边结构（图谱交互渲染，§5.2.3 / §6.5 证据视图）


@router.post("/query")
def graph_query(payload: GraphQueryRequest, container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    """只读查询：openCypher（生产）或 N 跳子图（框架）。"""

    store = container.get("graph_store")
    if payload.cypher:
        query = GraphQuery(cypher=payload.cypher, purpose_tag=payload.purpose_tag, caller=payload.caller)
        try:
            return {"mode": "cypher", "rows": store.query(query)}
        except NotImplementedCapabilityError as exc:
            return {"mode": "cypher", "status": "not_implemented", "detail": exc.to_dict(), "design_ref": "§5.2.3 / 附录 D"}
        except GraphStoreError as exc:
            # 语句语法错误属于调用方输入问题（422）；连接/超时/权限等其它后端
            # 故障保持 GraphStoreError → 503。
            if is_query_syntax_error(exc):
                raise ValidationError(f"Cypher 语法错误: {exc.message}") from exc
            raise
    if payload.root_id:
        sub = store.subgraph(payload.root_id, hops=payload.hops)
        result: dict[str, Any] = {
            "mode": "subgraph",
            "nodes": len(sub.nodes),
            "edges": len(sub.edges),
            "query_ms": sub.query_ms,
            "context": sub.to_prompt_context(),
        }
        if payload.include_graph:
            result["graph"] = {
                "nodes": [
                    {"id": n.node_id, "label": n.label.value, "props": n.props}
                    for n in sub.nodes
                ],
                "edges": [
                    {"id": e.edge_id, "source": e.src_id, "target": e.dst_id,
                     "type": e.rel_type.value, "confidence": e.confidence, "props": e.props}
                    for e in sub.edges
                ],
            }
        return result
    return {"mode": "none", "snapshot": store.snapshot()}


@router.get("/snapshot")
def graph_snapshot(container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    return container.get("graph_store").snapshot()