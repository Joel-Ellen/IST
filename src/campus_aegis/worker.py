"""Leased background worker for idempotent identification and reconciliation jobs."""
from __future__ import annotations

import argparse
import logging
import signal
import threading
import time

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import AuditChainError, CampusAegisError, NotFoundError, ValidationError
from campus_aegis.fingerprint.identification import IdentificationService
from campus_aegis.fingerprint.modalities import Observation
from campus_aegis.platform.container import build_container
from campus_aegis.platform.jobs import JobStore

logger = logging.getLogger(__name__)


def run_once(container, store):
    settings = container.settings.jobs
    claimed = store.claim(lease_s=settings.lease_s)
    if claimed is None:
        return False
    job, token = claimed
    done = threading.Event()
    def heartbeat():
        while not done.wait(settings.lease_s / 3):
            if not store.heartbeat(job["id"], token, settings.lease_s):
                return
    thread = threading.Thread(target=heartbeat, daemon=True)
    thread.start()
    try:
        if job["kind"] == "asset.identify":
            service = IdentificationService(container)
            payload = job["payload"]
            result = service.identify(payload["device_uuid"], Observation.model_validate(payload["observation"]), payload["evidence_ids"], idempotency_key=f"job:{job['id']}")
        elif job["kind"] == "identifications.reconcile":
            service = IdentificationService(container)
            result = service.reconcile(limit=job["payload"].get("limit", 100))
            if result["pending_ids"]:
                raise RuntimeError("Reconciliation still has pending records")
        elif job["kind"] == "report.generate":
            result = _run_report_job(container, job["payload"])
        elif job["kind"] == "audit.reconcile":
            from campus_aegis.compliance.audit.clickhouse import reconcile_configured_audit

            result = reconcile_configured_audit(container, sync=True)
            if not result["consistent"]:
                logger.error("Audit replica discrepancies: %s", result)
                raise AuditChainError("ClickHouse audit replica differs after replay")
        else:
            raise ValidationError("Unsupported job type")
        store.finish(job["id"], token, result=result)
    except Exception as exc:
        logger.exception("Job execution failed: id=%s kind=%s", job["id"], job["kind"])
        store.finish(job["id"], token, error=exc.code if isinstance(exc, CampusAegisError) else "handler_failed",
                     retry_delay_s=settings.retry_delay_s, retryable=not isinstance(exc, (ValidationError, NotFoundError)))
    finally:
        done.set()
        thread.join()
    return True


def _run_report_job(container, payload: dict) -> dict:
    """执行 `report.generate` 后台作业（§5.9 报告引擎，失败转人工模板由引擎降级链承担）。"""

    from campus_aegis.compliance.reports.engine import DEFAULT_TEMPLATES
    from campus_aegis.core.ids import new_event_id
    from campus_aegis.models.report import ReportRequest, ReportType

    report_type = ReportType(payload["report_type"])
    request = ReportRequest(
        report_id=payload.get("report_id") or new_event_id("rpt"),
        report_type=report_type,
        template=payload.get("template") or DEFAULT_TEMPLATES[report_type.value],
        scope=payload.get("scope", {}),
        renderer=payload.get("renderer", "auto"),  # type: ignore[arg-type]
        callback_url=payload.get("callback_url"),
        requested_by=payload.get("requested_by", "worker"),
    )
    result = container.get("report_engine").generate(request, payload.get("context"))
    return result.to_json_dict()


def deliver_once(container):
    """Independent delivery needs a real broker, not a process-local memory bus."""
    bus = container.get("event_bus")
    if bus.backend == "memory":
        return False
    return container.get("evidence_store").deliver_one(bus)


def enqueue_daily_audit_reconciliation(settings, store, now: float) -> str | None:
    compliance = settings.compliance
    if compliance.audit_backend != "immudb" or not compliance.audit_clickhouse_endpoint:
        return None
    day = int(now // 86400)
    return store.submit("audit.reconcile", {}, actor="system", request_key=f"audit-reconcile:{day}",
                        max_attempts=settings.jobs.max_attempts)["id"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true", help="Process at most one ready job")
    args = parser.parse_args()
    container = build_container(load_settings())
    if container.settings.graph.backend == "memory":
        from campus_aegis.core.errors import ConfigurationError
        raise ConfigurationError("Independent worker requires a persistent graph backend")
    store = JobStore.from_settings(container.settings)
    stopping = threading.Event()
    for name in ("SIGINT", "SIGTERM"):
        signal.signal(getattr(signal, name), lambda *_: stopping.set())
    next_reconcile = 0.0
    bus = container.get("event_bus")
    try:
        if bus.backend != "memory":
            bus.start()
        while not stopping.is_set():
            now = time.time()
            if not args.once and now >= next_reconcile:
                interval = container.settings.jobs.reconcile_interval_s
                store.submit("identifications.reconcile", {"limit": 100}, actor="system",
                             request_key=f"reconcile:{int(now // interval)}", max_attempts=container.settings.jobs.max_attempts)
                enqueue_daily_audit_reconciliation(container.settings, store, now)
                next_reconcile = now + interval
            delivered = deliver_once(container)
            worked = run_once(container, store) if not (args.once and delivered) else False
            if args.once:
                break
            if not worked and not delivered:
                stopping.wait(container.settings.jobs.poll_interval_s)
    finally:
        if bus.backend != "memory":
            bus.stop()
        container.close_resources()


if __name__ == "__main__":
    main()
