"""Import observed M2 facts from CSV exports, independently of ground truth."""
from __future__ import annotations

import csv
from pathlib import Path

from campus_aegis.core.errors import ValidationError
from campus_aegis.eval.dataset import AttributionEvidence
from campus_aegis.models.graph import GraphEdge, GraphNode, NodeLabel, RelationType


def import_attribution_evidence(*, identity: Path | None = None, topology: Path | None = None,
                                business: Path | None = None) -> AttributionEvidence:
    nodes: dict[tuple[NodeLabel, str], GraphNode] = {}
    edges: list[GraphEdge] = []
    specs = [
        (identity, ("device_uuid", "account_id", "person_id", "org_id")),
        (topology, ("device_uuid", "port_id", "space_id")),
        (business, ("device_uuid", "peer_uuid", "peer_org_id", "window", "bytes")),
    ]
    def link(rel: RelationType, src_label: NodeLabel, src: str, dst_label: NodeLabel, dst: str, source: str, traffic: dict | None = None) -> None:
        for label, key in ((src_label, src), (dst_label, dst)):
            nodes[(label, key)] = GraphNode(node_id=key, label=label, source=source, evidence_ids=[source])
        edges.append(GraphEdge(edge_id=f"m2-{len(edges)}", rel_type=rel, src_label=src_label, src_id=src,
                               dst_label=dst_label, dst_id=dst, props={"method": "csv_observation", **(traffic or {})},
                               source=source, evidence_ids=[source]))
    for path, required in specs:
        if path is None:
            continue
        with path.open(encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if not set(required).issubset(reader.fieldnames or []):
                raise ValidationError(f"{path}: required columns: {required}")
            for number, raw in enumerate(reader, start=2):
                row = {key: (value or "").strip() for key, value in raw.items() if key is not None}
                if any(not row.get(key) for key in required):
                    raise ValidationError(f"{path}:{number}: empty required value")
                source = f"{path.name}:{number}"
                device = row["device_uuid"]
                if path == identity:
                    link(RelationType.BOUND_TO, NodeLabel.ASSET, device, NodeLabel.ACCOUNT, row["account_id"], source)
                    link(RelationType.AUTHENTICATED_BY, NodeLabel.ACCOUNT, row["account_id"], NodeLabel.PERSON, row["person_id"], source)
                    link(RelationType.MEMBER_OF, NodeLabel.PERSON, row["person_id"], NodeLabel.ORGANIZATION, row["org_id"], source)
                elif path == topology:
                    link(RelationType.CONNECTS_VIA, NodeLabel.ASSET, device, NodeLabel.SWITCH_PORT, row["port_id"], source)
                    link(RelationType.LOCATED_AT, NodeLabel.SWITCH_PORT, row["port_id"], NodeLabel.SPACE, row["space_id"], source)
                    if row.get("building_id"):
                        link(RelationType.PART_OF, NodeLabel.SPACE, row["space_id"], NodeLabel.SPACE, row["building_id"], source)
                else:
                    link(RelationType.COMMUNICATES_WITH, NodeLabel.ASSET, device, NodeLabel.ASSET, row["peer_uuid"], source, traffic={"window": row["window"], "bytes": int(row["bytes"])})
                    link(RelationType.OWNED_BY, NodeLabel.ASSET, row["peer_uuid"], NodeLabel.ORGANIZATION, row["peer_org_id"], source)
    return AttributionEvidence(nodes=list(nodes.values()), edges=edges)
