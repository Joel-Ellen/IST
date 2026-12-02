"""零信任评分接口（附录 D：GET /trust-score/{subject}）。"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends

from campus_aegis.api.deps import get_container
from campus_aegis.platform.container import ServiceContainer

router = APIRouter(prefix="/trust-score", tags=["zerotrust"])


@router.get("/{subject}")
def trust_score(
    subject: str,
    container: ServiceContainer = Depends(get_container),
    i_shadow: float = 0.0,
    r_ctx: float = 0.0,
    s_anomaly: float = 0.0,
) -> dict[str, Any]:
    """持续信任评分（§5.8.1 公式；Tscore<40 触发快路径）。"""

    engine = container.get("trust_engine")
    score = engine.evaluate(subject, i_shadow=i_shadow, r_ctx=r_ctx, s_anomaly=s_anomaly)
    return {**score.to_json_dict(), "triggers_fastpath": score.triggers_fastpath()}


@router.get("")
def trust_snapshot(container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    return container.get("trust_engine").snapshot()