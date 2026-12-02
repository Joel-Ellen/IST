"""审计接口（附录 D：GET /audit/stream，SSE；immudb 证明可选）。"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncGenerator
from typing import Any

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse

from campus_aegis.api.deps import get_container
from campus_aegis.platform.container import ServiceContainer

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("")
def list_audit(container: ServiceContainer = Depends(get_container), limit: int = Query(100, ge=1, le=1000), category: str | None = None) -> dict[str, Any]:
    chain = container.get("audit_chain")
    return {"stats": chain.stats(), "records": [r.to_json_dict() for r in chain.records(limit=limit, category=category)]}


@router.get("/verify")
def verify_chain(container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    """一致性校验（发现历史字节篡改即触发最高级告警，§5.9 / M19）。"""

    return container.get("audit_chain").verify_integrity()


@router.get("/stream")
async def audit_stream(container: ServiceContainer = Depends(get_container)) -> StreamingResponse:
    """审计流订阅（SSE）。"""

    async def generator() -> AsyncGenerator[str, None]:
        chain = container.get("audit_chain")
        seen: set[str] = set()
        for _ in range(60):
            for record in chain.records(limit=50):
                if record.record_id in seen:
                    continue
                seen.add(record.record_id)
                payload: dict[str, Any] = {"record_id": record.record_id, "category": record.category.value, "actor": record.actor, "action": record.action}
                proof = chain.proof(record.record_id)
                if proof is not None:
                    payload["inclusion_proof"] = {"root": proof.root[:16], "index": proof.index, "verified": proof.verified}
                yield f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"
            await asyncio.sleep(1.0)
        yield "event: end\ndata: {}\n\n"

    return StreamingResponse(generator(), media_type="text/event-stream")