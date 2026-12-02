"""Durable background job submission and status API."""
from typing import Annotated, Literal

from fastapi import APIRouter, Body, Depends, Header, Query, Request
from pydantic import BaseModel, Field

from campus_aegis.api.deps import get_container
from campus_aegis.fingerprint.modalities import Observation
from campus_aegis.platform.jobs import JobStore

router = APIRouter(prefix="/jobs", tags=["jobs"])


class IdentifyInput(BaseModel):
    device_uuid: str = Field(min_length=1)
    observation: Observation
    evidence_ids: list[str] = Field(min_length=1)


class ReconcileInput(BaseModel):
    limit: int = Field(default=100, ge=1, le=1000)


class IdentifySubmission(BaseModel):
    kind: Literal["asset.identify"]
    payload: IdentifyInput


class ReconcileSubmission(BaseModel):
    kind: Literal["identifications.reconcile"]
    payload: ReconcileInput


@router.post("", status_code=202)
def submit_job(request: Request,
               payload: Annotated[IdentifySubmission | ReconcileSubmission, Body(discriminator="kind")],
               container=Depends(get_container),
               idempotency_key: str | None = Header(None, min_length=1, max_length=256)):
    return JobStore.from_settings(container.settings).submit(payload.kind, payload.payload.model_dump(mode="json"),
            actor=getattr(request.state, "principal", "local"), request_key=idempotency_key,
            max_attempts=container.settings.jobs.max_attempts)


@router.get("")
def list_jobs(limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0), container=Depends(get_container)):
    return JobStore.from_settings(container.settings).list(limit=limit, offset=offset)


@router.get("/{job_id}")
def get_job(job_id: str, container=Depends(get_container)):
    return JobStore.from_settings(container.settings).get(job_id)


@router.post("/{job_id}/cancel")
def cancel_job(job_id: str, container=Depends(get_container)):
    return JobStore.from_settings(container.settings).cancel(job_id)
