"""可核对脱敏资产台账（HMAC 假名化 + 行哈希链 + 对账）。"""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from campus_aegis.cli import app
from campus_aegis.compliance.ledger import (
    LEDGER_FILENAME,
    collect_assets_from_graph,
    export_asset_ledger,
    resolve_ledger_key,
    verify_asset_ledger,
)
from campus_aegis.core.errors import ConfigurationError
from campus_aegis.models.graph import GraphEdge, GraphNode, NodeLabel, RelationType

KEY = b"ledger-test-key-0123456789abcdef"


def _seed(store) -> None:
    store.upsert_node(GraphNode(node_id="dev-a", label=NodeLabel.ASSET, props={
        "device_uuid": "dev-a", "name": "3F 摄像头 A", "serial": "SN-SECRET-1",
        "type": "security_camera", "vendor": "Acme", "model": "CamX", "os": "linux",
        "criticality": 4, "status": "managed", "owner_org_id": "org-a", "zone_id": "zone-1",
    }, evidence_ids=["ev-1"], source="test"))
    store.upsert_node(GraphNode(node_id="dev-b", label=NodeLabel.ASSET, props={
        "device_uuid": "dev-b", "type": "dc_server", "criticality": 5, "status": "managed",
    }, source="test"))
    store.upsert_node(GraphNode(node_id="space-b", label=NodeLabel.SPACE,
                                props={"building": "dc"}, source="test"))
    store.upsert_node(GraphNode(node_id="port-b", label=NodeLabel.SWITCH_PORT, props={}, source="test"))
    store.upsert_edge(GraphEdge(edge_id="e-via", rel_type=RelationType.CONNECTS_VIA,
                                src_label=NodeLabel.ASSET, src_id="dev-b",
                                dst_label=NodeLabel.SWITCH_PORT, dst_id="port-b", confidence=0.9, source="test"))
    store.upsert_edge(GraphEdge(edge_id="e-loc", rel_type=RelationType.LOCATED_AT,
                                src_label=NodeLabel.SWITCH_PORT, src_id="port-b",
                                dst_label=NodeLabel.SPACE, dst_id="space-b", confidence=0.9, source="test"))


def test_export_is_masked_verifiable_and_reconciled(container, tmp_path: Path) -> None:
    _seed(container.get("graph_store"))
    assets = collect_assets_from_graph(container.get("graph_store"))
    out = tmp_path / "ledger"
    manifest = export_asset_ledger(
        out, key=KEY, key_id="test-key", assets=assets, source="graph",
        inventory_ids=["dev-a", "dev-b", "dev-missing"],
    )

    assert manifest["row_count"] == 2
    assert manifest["reconciliation"]["inventory_count"] == 3
    assert manifest["reconciliation"]["matched"] == 2
    assert len(manifest["reconciliation"]["missing_from_ledger"]) == 1
    assert manifest["reconciliation"]["consistent"] is False
    assert manifest["counts"]["by_type"] == {"dc_server": 1, "security_camera": 1}
    assert manifest["acceptance_eligible"] is False

    text = (out / LEDGER_FILENAME).read_text(encoding="utf-8-sig")
    assert "dev-a" not in text and "SN-SECRET-1" not in text and "3F 摄像头 A" not in text
    assert "security_camera" in text

    result = verify_asset_ledger(out)
    assert result["consistent"] is True
    assert result["checks"]["row_count"] and result["checks"]["row_chain"] and result["checks"]["chain_head"]


def test_ledger_identity_is_stable_across_exports(container, tmp_path: Path) -> None:
    _seed(container.get("graph_store"))
    assets = collect_assets_from_graph(container.get("graph_store"))
    first = export_asset_ledger(tmp_path / "a", key=KEY, key_id="test-key", assets=assets)
    second = export_asset_ledger(tmp_path / "b", key=KEY, key_id="test-key", assets=assets)
    assert first["ledger_id"] == second["ledger_id"]
    assert first["ledger_sha256"] == second["ledger_sha256"]
    assert first["row_chain_head"] == second["row_chain_head"]
    assert first["manifest_sha256"] != second["manifest_sha256"]  # 含生成时间，仅作文件完整性


def test_verify_detects_tampered_row(container, tmp_path: Path) -> None:
    _seed(container.get("graph_store"))
    out = tmp_path / "ledger"
    export_asset_ledger(out, key=KEY, key_id="test-key", assets=collect_assets_from_graph(container.get("graph_store")))
    ledger_path = out / LEDGER_FILENAME
    rows = list(csv.DictReader(ledger_path.open(encoding="utf-8-sig", newline="")))
    rows[0]["criticality"] = "1"
    with ledger_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    result = verify_asset_ledger(out)
    assert result["consistent"] is False
    assert result["checks"]["ledger_sha256"] is False or result["checks"]["row_chain"] is False


def test_manifest_attestation_and_key_verification(container, tmp_path: Path) -> None:
    _seed(container.get("graph_store"))
    out = tmp_path / "ledger"
    manifest = export_asset_ledger(
        out, key=KEY, key_id="test-key", assets=collect_assets_from_graph(container.get("graph_store")),
        data_origin="synthetic",
    )
    assert manifest["ledger_id"] and manifest["manifest_sha256"] and manifest["attestation"]
    assert manifest["key_check"]

    verified = verify_asset_ledger(out, key=KEY)
    assert verified["consistent"] is True and verified["key_verified"] is True
    assert verified["checks"]["attestation"] is True and verified["checks"]["key_check"] is True

    wrong = verify_asset_ledger(out, key=b"wrong-key-0123456789abcdef")
    assert wrong["consistent"] is False and wrong["checks"]["key_check"] is False


def test_registry_reconciliation_reports_missing_and_mismatch(container, tmp_path: Path) -> None:
    _seed(container.get("graph_store"))
    out = tmp_path / "ledger"
    manifest = export_asset_ledger(
        out, key=KEY, key_id="test-key", assets=collect_assets_from_graph(container.get("graph_store")),
        registry_rows=[
            {"device_uuid": "dev-a", "type": "security_camera", "status": "managed"},
            {"device_uuid": "dev-b", "type": "dc_server", "status": "retired"},
            {"device_uuid": "dev-c", "type": "other", "status": "managed"},
        ],
    )
    reconciliation = manifest["reconciliation"]
    assert reconciliation["registry_provided"] is True
    assert len(reconciliation["missing_from_ledger"]) == 1
    assert len(reconciliation["attribute_mismatch"]) == 1
    assert reconciliation["attribute_mismatch"][0]["status"] == {"ledger": "managed", "registry": "retired"}
    assert reconciliation["consistent"] is False


def test_acceptance_flag_requires_real_or_hybrid_origin(container, tmp_path: Path) -> None:
    from campus_aegis.core.errors import ValidationError

    _seed(container.get("graph_store"))
    with pytest.raises(ValidationError):
        export_asset_ledger(
            tmp_path / "ledger", key=KEY, key_id="test-key",
            assets=collect_assets_from_graph(container.get("graph_store")),
            data_origin="synthetic", acceptance_eligible=True,
        )


def test_key_is_required() -> None:
    with pytest.raises(ConfigurationError):
        resolve_ledger_key(None)
    with pytest.raises(ConfigurationError):
        resolve_ledger_key(None, explicit="short")


def test_ledger_verify_cli(container, tmp_path: Path) -> None:
    _seed(container.get("graph_store"))
    out = tmp_path / "ledger"
    export_asset_ledger(out, key=KEY, key_id="test-key", assets=collect_assets_from_graph(container.get("graph_store")))
    result = CliRunner().invoke(app, ["ledger", "verify", str(out)])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["consistent"] is True
