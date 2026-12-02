"""北向接口路由（附录 D）。"""

from campus_aegis.api.routes.approvals import router as approvals_router
from campus_aegis.api.routes.assets import router as assets_router
from campus_aegis.api.routes.audit import router as audit_router
from campus_aegis.api.routes.auth import router as auth_router
from campus_aegis.api.routes.detection import router as detection_router
from campus_aegis.api.routes.evidence import router as evidence_router
from campus_aegis.api.routes.graph import router as graph_router
from campus_aegis.api.routes.health import router as health_router
from campus_aegis.api.routes.jobs import router as jobs_router
from campus_aegis.api.routes.meta import router as meta_router
from campus_aegis.api.routes.playbooks import router as playbooks_router
from campus_aegis.api.routes.receipts import router as receipts_router
from campus_aegis.api.routes.reports import router as reports_router
from campus_aegis.api.routes.risks import router as risks_router
from campus_aegis.api.routes.tasks import router as tasks_router
from campus_aegis.api.routes.trust import router as trust_router

ROUTERS = (
    auth_router,
    jobs_router,
    evidence_router,
    health_router,
    meta_router,
    approvals_router,
    assets_router,
    graph_router,
    risks_router,
    detection_router,
    tasks_router,
    playbooks_router,
    receipts_router,
    trust_router,
    reports_router,
    audit_router,
)

__all__ = ["ROUTERS"]
