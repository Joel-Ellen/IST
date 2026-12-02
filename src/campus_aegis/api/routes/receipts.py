"""设备侧处置回执接口（附录 D / M11：回执查询与完整性校验）。"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query

from campus_aegis.api.deps import get_container
from campus_aegis.core.errors import NotFoundError
from campus_aegis.platform.container import ServiceContainer

router = APIRouter(prefix="/receipts", tags=["receipts"])


@router.get("")
def list_receipts(
    container: ServiceContainer = Depends(get_container),
    limit: int = Query(default=100, ge=1, le=1000),
    record_id: str | None = None,
    phase: str | None = None,
) -> dict[str, Any]:
    """回执列表（按写入时间倒序）。"""

    store = container.get("receipt_store")
    receipts = store.list(limit=limit, record_id=record_id, phase=phase)
    return {"count": len(receipts), "receipts": receipts, "stats": store.stats()}


@router.get("/stats")
def receipt_stats(container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    return container.get("receipt_store").stats()


@router.get("/verify")
def verify_receipts(container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    """逐条重算回执哈希链（防篡改核对）。"""

    return container.get("receipt_store").verify_chain()


@router.get("/{receipt_id}")
def get_receipt(receipt_id: str, container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    receipt = container.get("receipt_store").get(receipt_id)
    if receipt is None:
        raise NotFoundError(f"回执不存在: {receipt_id}")
    return receipt
