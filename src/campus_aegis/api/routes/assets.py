"""资产接口（附录 D：/assets、/assets/{id}/profile）。"""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, Header, Query, Request
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, model_validator

from campus_aegis.api.deps import get_container
from campus_aegis.core.errors import NotFoundError, PermissionDeniedError
from campus_aegis.fingerprint.modalities import Observation
from campus_aegis.models.asset import Asset, AssetType
from campus_aegis.models.graph import GraphNode, NodeLabel
from campus_aegis.platform.container import ServiceContainer

router = APIRouter(prefix="/assets", tags=["assets"])


class AssetCreate(BaseModel):
    """资产纳管请求（device_uuid 锚定，§5.2.2）。"""

    model_config = ConfigDict(str_strip_whitespace=True)

    mac: str | None = Field(default=None, pattern=r"^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
    account_8021x: str | None = None
    switch_port_fingerprint: str | None = None
    tls_client_cert: str | None = None
    ip: IPvAnyAddress | None = None
    name: str | None = Field(default=None, max_length=256)
    asset_type: AssetType | None = None
    criticality: int = Field(default=3, ge=1, le=5)
    evidence_ids: list[str] = []


    @model_validator(mode="after")
    def require_identity(self):
        if not any((self.mac,self.account_8021x,self.switch_port_fingerprint,self.tls_client_cert)):
            raise ValueError("At least one nonempty stable identity key is required")
        return self


@router.get("")
def list_assets(
    container: ServiceContainer = Depends(get_container),
    limit: int = Query(default=100, ge=1, le=1000),
    status: str | None = None,
    offset: int = Query(0, ge=0),
    q: str | None = Query(None, max_length=256),
    asset_type: AssetType | None = None,
    needs_review: bool | None = None,
) -> dict[str, Any]:
    """资产查询（图谱 Asset 节点）。"""

    store = container.get("graph_store")
    nodes = store.find_nodes(NodeLabel.ASSET)
    if status:
        nodes = [n for n in nodes if n.props.get("status") == status]
    if asset_type:
        nodes = [n for n in nodes if (n.props.get("asset_type") or n.props.get("type")) == asset_type.value]
    if needs_review is not None:
        nodes = [n for n in nodes if n.props.get("needs_human_review") is needs_review]
    if q and q.strip():
        search=q.casefold().strip()
        nodes=[n for n in nodes if any(search in str(value).casefold() for value in (n.node_id,n.props.get("name") or "",n.props.get("last_seen_src_ip") or ""))]
    nodes.sort(key=lambda node: node.node_id)
    return {"count": len(nodes), "limit": limit, "offset": offset, "assets": [n.to_json_dict() for n in nodes[offset:offset+limit]]}


@router.post("")
def create_asset(payload: AssetCreate, container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    """资产纳管（Device_UUID 锚定 + 时序 IP 边）。"""

    from campus_aegis.graph.anchoring import EntityAnchor

    store = container.get("graph_store")
    from dataclasses import asdict

    anchor = EntityAnchor(store)
    result = anchor.anchor(
        mac=payload.mac,
        account_8021x=payload.account_8021x,
        switch_port_fingerprint=payload.switch_port_fingerprint,
        tls_client_cert=payload.tls_client_cert,
    )
    existing=store.get_node(NodeLabel.ASSET,result.device_uuid)
    props={"device_uuid":result.device_uuid,"status":"managed","anchor_confidence":result.confidence,"anchor_keys":result.used_keys}
    if existing is None or "criticality" in payload.model_fields_set:
        props["criticality"]=payload.criticality
    for key,value in {"name":payload.name,"type":payload.asset_type.value if payload.asset_type else None,
                      "last_seen_src_ip":str(payload.ip) if payload.ip else None}.items():
        if value is not None:
            props[key]=value
    store.upsert_node(
        GraphNode(
            node_id=result.device_uuid,
            label=NodeLabel.ASSET,
            props=props,
            confidence=result.confidence,
            evidence_ids=payload.evidence_ids,
            source="api",
        )
    )
    edge = anchor.assign_ip(result.device_uuid, str(payload.ip)) if payload.ip else None
    return {"device_uuid": result.device_uuid, "anchor": asdict(result), "ip_edge": edge.to_json_dict() if edge else None}


@router.get("/{device_uuid}/profile")
def asset_profile(device_uuid: str, container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    """五维全息画像（§5.3）。"""

    store = container.get("graph_store")
    node = store.get_node(NodeLabel.ASSET, device_uuid)
    if node is None:
        raise NotFoundError(f"资产不存在: {device_uuid}")
    asset = Asset(
        asset_id=device_uuid,
        device_uuid=device_uuid,
        name=node.props.get("name"),
        criticality=int(node.props.get("criticality") or 3),
        confidence=node.confidence,
    )
    profile = container.get("asset_profiler").build(asset)
    han = container.get("han_reasoner").infer(device_uuid)
    return {"device_uuid": device_uuid, "profile": profile.to_json_dict(), "han": han.to_json_dict()}

class AssetIdentificationRequest(BaseModel):
    observation: Observation
    evidence_ids: list[str] = Field(min_length=1)


class IdentificationConfirmation(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    asset_type: AssetType
    reason: str = Field(min_length=1, max_length=4000)
    evidence_ids: list[str] = Field(min_length=1, max_length=100)


class ConfirmationRevision(IdentificationConfirmation):
    asset_type: AssetType | None = None
    operation: Literal["correct", "revoke"]
    expected_review_id: str = Field(min_length=1, max_length=256)

    @model_validator(mode="after")
    def validate_operation(self):
        if (self.operation == "correct") != (self.asset_type is not None):
            raise ValueError("Correction requires a category; revocation must not include one")
        return self


@router.post("/{device_uuid}/identifications/{decision_id}/confirmation/revisions")
def revise_identification_confirmation(device_uuid: str, decision_id: str, payload: ConfirmationRevision,
                                      request: Request, container: ServiceContainer = Depends(get_container),
                                      idempotency_key: str = Header(min_length=1, max_length=256)) -> dict[str, Any]:
    from campus_aegis.fingerprint.identification import IdentificationService
    actor = getattr(request.state, "principal", None)
    if not actor:
        raise PermissionDeniedError("Confirmation revisions require an authenticated identity")
    return IdentificationService(container).revise_confirmation(device_uuid, decision_id,
        expected_review_id=payload.expected_review_id, operation=payload.operation, asset_type=payload.asset_type,
        reason=payload.reason, evidence_ids=payload.evidence_ids, actor=actor, idempotency_key=idempotency_key)


@router.post("/{device_uuid}/identifications/{decision_id}/confirmation")
def confirm_identification(device_uuid: str, decision_id: str, payload: IdentificationConfirmation,
                           request: Request, container: ServiceContainer = Depends(get_container),
                           idempotency_key: str = Header(min_length=1, max_length=256)) -> dict[str, Any]:
    from campus_aegis.fingerprint.identification import IdentificationService
    actor = getattr(request.state, "principal", None)
    if not actor:
        raise PermissionDeniedError("Human confirmation requires an authenticated identity")
    return IdentificationService(container).confirm(device_uuid, decision_id, payload.asset_type,
        payload.reason, payload.evidence_ids, actor=actor, idempotency_key=idempotency_key)


@router.post("/{device_uuid}/identify")
def identify_asset(device_uuid: str, payload: AssetIdentificationRequest,
                   container: ServiceContainer = Depends(get_container),
                   idempotency_key: str | None = Header(None, min_length=1, max_length=256)) -> dict[str, Any]:
    """Identify caller-supplied observations; persist evidence and update the asset."""
    from campus_aegis.fingerprint.identification import IdentificationService
    return IdentificationService(container).identify(device_uuid, payload.observation, payload.evidence_ids, idempotency_key=idempotency_key)


@router.get("/{device_uuid}/identifications")
def asset_identifications(device_uuid: str, limit: int = Query(100, ge=1, le=1000),
                          offset: int = Query(0, ge=0),
                          container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    """Read persisted decisions independently of the in-memory graph lifetime."""
    from campus_aegis.fingerprint.identification import IdentificationService
    return IdentificationService(container).history(device_uuid, limit=limit, offset=offset)


@router.post("/identifications/reconcile")
def reconcile_identifications(limit: int = Query(100, ge=1, le=1000),
                              container: ServiceContainer = Depends(get_container)) -> dict[str, Any]:
    from campus_aegis.fingerprint.identification import IdentificationService
    return IdentificationService(container).reconcile(limit=limit)


@router.get("/{device_uuid}")
def get_asset(device_uuid: str,container: ServiceContainer=Depends(get_container)) -> dict[str,Any]:
    from campus_aegis.graph.anchoring import EntityAnchor
    store=container.get("graph_store")
    node=store.get_node(NodeLabel.ASSET,device_uuid)
    if node is None:
        raise NotFoundError(f"Asset not found: {device_uuid}")
    return {"asset":node.to_json_dict(),"ip_history":EntityAnchor(store).ip_history(device_uuid)}


@router.get("/identifications/export")
def export_identifications(
    request: Request,
    container: ServiceContainer = Depends(get_container),
    format: str = Query("json", pattern="^(json|csv)$"),
) -> Any:
    """导出人工标注审核记录（§7.1 双人独立标注 + 仲裁 / M1/M2 持续达标）。需认证身份。"""

    from campus_aegis.fingerprint.identification import IdentificationService

    actor = getattr(request.state, "principal", None)
    if not actor:
        raise PermissionDeniedError("标注审核导出需要认证身份")
    records = IdentificationService(container).export_confirmations()
    if format == "csv":
        import csv
        import io

        columns = ["device_uuid", "decision_id", "confirmed_asset_type", "model_asset_type",
                   "model_confidence", "model_layer", "operation", "actor", "reason",
                   "observed_at", "confirmed_at", "revision_count", "evidence_ids"]
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for record in records:
            record = {**record, "evidence_ids": "|".join(record.get("evidence_ids") or [])}
            writer.writerow(record)
        from fastapi.responses import Response

        return Response(content=buffer.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition": 'attachment; filename="identifications-export.csv"'})
    return {"records": records, "count": len(records)}
