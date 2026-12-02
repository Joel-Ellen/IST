"""Authenticated, purpose-bound registration and retrieval of masked evidence."""
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field, JsonValue, StringConstraints

from campus_aegis.api.deps import get_container
from campus_aegis.core.errors import PermissionDeniedError
from campus_aegis.platform.container import ServiceContainer

router = APIRouter(prefix="/evidence", tags=["evidence"])
Purpose = Literal["asset_identification", "incident_investigation", "audit"]


class EvidenceRegistration(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    source: str = Field(min_length=1, max_length=128)
    source_record_id: str = Field(min_length=1, max_length=512)
    captured_at: datetime
    classification: Literal["internal", "restricted"] = "internal"
    payload: dict[str, JsonValue]


def identity(request: Request) -> tuple[str, str]:
    actor, role = getattr(request.state, "principal", None), getattr(request.state, "role", None)
    if not actor or not role:
        raise PermissionDeniedError("Evidence access requires an authenticated identity")
    return actor, role


@router.post("")
def register_evidence(payload: EvidenceRegistration, request: Request,
                      container: ServiceContainer = Depends(get_container)):
    actor, role = identity(request)
    if role not in {"scout", "auditor"} or (payload.classification == "restricted" and role != "auditor"):
        raise PermissionDeniedError("Evidence registration is outside the authenticated role")
    record = container.get("evidence_store").register(**payload.model_dump(), actor=actor)
    container.get("audit_chain").append(category="config_change", actor=actor, action="evidence.register",
        target=record["id"], params={"sha256": record["sha256"], "classification": record["classification"]})
    return record


@router.get("")
def list_evidence(request: Request, purpose: Purpose, limit: int = Query(20, ge=1, le=100),
                  offset: int = Query(0, ge=0), container: ServiceContainer = Depends(get_container)):
    actor, role = identity(request)
    result = container.get("evidence_store").list(role=role, purpose=purpose, limit=limit, offset=offset)
    container.get("audit_chain").append(category="pii_query", actor=actor, action="evidence.list",
        params={"purpose": purpose, "limit": limit, "offset": offset})
    return result


class EvidenceResolution(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ids: list[Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=256)]] = Field(min_length=1, max_length=100)
    purpose: Purpose


@router.post("/resolve")
def resolve_evidence(payload: EvidenceResolution, request: Request,
                     container: ServiceContainer = Depends(get_container)):
    from campus_aegis.core.errors import NotFoundError
    actor, role = identity(request)
    store = container.get("evidence_store")
    result = []
    for evidence_id in dict.fromkeys(payload.ids):
        try:
            record = store.get(evidence_id, actor=actor, role=role, purpose=payload.purpose)
            result.append({"id": evidence_id, "status": "registered", "sha256": record["sha256"]})
        except (NotFoundError, PermissionDeniedError):
            result.append({"id": evidence_id, "status": "unavailable"})
    return {"references": result}


@router.get("/deliveries")
def list_deliveries(request: Request, limit: int = Query(20, ge=1, le=100), offset: int = Query(0, ge=0),
                    container: ServiceContainer = Depends(get_container)):
    actor, role = identity(request)
    if role != "auditor":
        raise PermissionDeniedError("Delivery operations require auditor access")
    return container.get("evidence_store").deliveries(limit=limit, offset=offset)


@router.post("/deliveries/{event_id}/retry")
def retry_delivery(event_id: str, request: Request, container: ServiceContainer = Depends(get_container)):
    actor, role = identity(request)
    if role != "auditor":
        raise PermissionDeniedError("Delivery operations require auditor access")
    container.get("evidence_store").retry_delivery(event_id)
    container.get("audit_chain").append(category="config_change", actor=actor, action="evidence.delivery.retry", target=event_id)
    return {"id": event_id, "state": "pending"}


@router.get("/{evidence_id}")
def get_evidence(evidence_id: str, request: Request, purpose: Purpose,
                 container: ServiceContainer = Depends(get_container)):
    actor, role = identity(request)
    return container.get("evidence_store").get(evidence_id, actor=actor, role=role, purpose=purpose)
