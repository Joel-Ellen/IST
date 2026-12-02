"""可核对的脱敏资产台账（现场验收输入包）。

设计要点：
- **只导出可核对字段**：设备/资产/空间/组织/区域标识一律 HMAC-SHA256 假名化，
  姓名、序列号、MAC、IP、主机名等不进入台账；台账可在不带明文标识的情况下逐行核验。
- **可验证完整性**：每行有 ``row_sha256`` 与前序链 ``chain_hash``，manifest 记录文件级
  哈希、行数、分类型/状态计数与链头；``verify_asset_ledger`` 可离线重算。
- **可对账**：可选 inventory（原始 device_uuid 列表）用同一 HMAC key 求假名后与台账
  比对，输出缺失/多余条目；对账结果本身不含明文标识。
- **诚实边界**：manifest 明确 ``source`` 与 ``acceptance_eligible``；模拟图导出的台账
  不得作为校园现场验收证据。
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import json
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from campus_aegis.core.errors import ConfigurationError, ValidationError
from campus_aegis.core.logging import get_logger
from campus_aegis.core.timeutils import utcnow
from campus_aegis.models.graph import NodeLabel

logger = get_logger(__name__)

LEDGER_SCHEMA_VERSION = "1"
LEDGER_FILENAME = "asset_ledger.csv"
MANIFEST_FILENAME = "asset_ledger.manifest.json"
PSEUDONYMIZED_FIELDS = ("asset_id", "device_uuid", "space_id", "owner_org_id", "zone_id")
EXCLUDED_FIELDS = ("name", "serial", "mac", "ip", "last_seen_src_ip", "hostname", "responsible_person_id")


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _pseudonym(key: bytes, field: str, value: str) -> str:
    return hmac.new(key, f"ledger|{field}|{value}".encode(), hashlib.sha256).hexdigest()[:20]


def resolve_ledger_key(settings: Any, *, explicit: str | None = None) -> tuple[bytes, str]:
    """解析 HMAC key：显式值 > 配置 ``compliance.pseudonymization_key``；缺失即拒绝导出。"""

    value = explicit
    if value is None and settings is not None:
        secret = getattr(settings.compliance, "pseudonymization_key", None)
        if secret is not None:
            value = secret.get_secret_value() if hasattr(secret, "get_secret_value") else str(secret)
    if not value:
        raise ConfigurationError(
            "脱敏台账导出需要 HMAC key：设置 AEGIS__COMPLIANCE__PSEUDONYMIZATION_KEY，"
            "或使用 --key-env 指向环境变量；禁止使用临时/随机 key（会导致台账无法跨次核对）"
        )
    if len(value) < 16:
        raise ConfigurationError("脱敏台账 HMAC key 过短（至少 16 字符）")
    key_id = hashlib.sha256(value.encode()).hexdigest()[:8]
    return value.encode(), key_id


def collect_assets_from_graph(store: Any) -> list[dict[str, Any]]:
    """从图存储读取资产台账字段（仅导出允许字段；定位/归属使用图谱可观测事实）。"""

    from campus_aegis.detection.context import AlertContextResolver

    resolver = AlertContextResolver(store=store)
    rows: list[dict[str, Any]] = []
    for node in store.find_nodes(NodeLabel.ASSET):
        props = node.props or {}
        device_uuid = str(props.get("device_uuid") or node.node_id)
        context = resolver.resolve(device_uuid=device_uuid, asset_id=node.node_id)
        rows.append({
            "asset_id": str(node.node_id),
            "device_uuid": device_uuid,
            "type": str(props.get("asset_type") or props.get("type") or "other"),
            "vendor": props.get("vendor"),
            "model": props.get("model"),
            "os": props.get("os"),
            "criticality": int(props.get("criticality") or 3),
            "status": str(props.get("status") or "unknown"),
            "space_id": context.space_id,
            "owner_org_id": context.owner_org_id,
            "zone_id": context.zone_id,
            "first_seen": props.get("first_seen") or props.get("managed_since"),
            "last_seen": props.get("last_seen"),
            "evidence_count": len(node.evidence_ids or []),
        })
    return rows


def export_asset_ledger(
    out_dir: str | Path,
    *,
    key: bytes,
    key_id: str,
    assets: Iterable[dict[str, Any]],
    source: str = "graph",
    acceptance_eligible: bool = False,
    data_origin: str = "unspecified",
    inventory_ids: Iterable[str] | None = None,
    registry_rows: list[dict[str, Any]] | None = None,
    metadata: dict[str, Any] | None = None,
    audit: Any | None = None,
) -> dict[str, Any]:
    """写出 CSV + manifest，返回 manifest 内容。"""

    if acceptance_eligible and data_origin not in {"real", "hybrid"}:
        raise ValidationError(
            f"data_origin={data_origin} 与 acceptance_eligible=true 矛盾："
            "只有 real/hybrid 来源可作为验收输入"
        )
    target = Path(out_dir).expanduser()
    target.mkdir(parents=True, exist_ok=True)
    raw_rows = list(assets)
    if not raw_rows:
        raise ValidationError("资产台账为空，拒绝导出（空台账不可作为验收输入）")

    rows: list[dict[str, Any]] = []
    for asset in raw_rows:
        row: dict[str, Any] = {
            "asset_ref": _pseudonym(key, "asset_id", str(asset["asset_id"])),
            "device_ref": _pseudonym(key, "device_uuid", str(asset["device_uuid"])),
            "type": asset.get("type") or "other",
            "vendor": asset.get("vendor") or "",
            "model": asset.get("model") or "",
            "os": asset.get("os") or "",
            "criticality": int(asset.get("criticality") or 3),
            "status": asset.get("status") or "unknown",
            "space_ref": _pseudonym(key, "space_id", str(asset["space_id"])) if asset.get("space_id") else "",
            "owner_ref": _pseudonym(key, "owner_org_id", str(asset["owner_org_id"])) if asset.get("owner_org_id") else "",
            "zone_ref": _pseudonym(key, "zone_id", str(asset["zone_id"])) if asset.get("zone_id") else "",
            "first_seen": asset.get("first_seen") or "",
            "last_seen": asset.get("last_seen") or "",
            "evidence_count": int(asset.get("evidence_count") or 0),
        }
        rows.append(row)

    rows.sort(key=lambda item: (item["device_ref"], item["asset_ref"]))
    prev_hash = ""
    for index, row in enumerate(rows, start=1):
        row["row_no"] = index
        material = _canonical({k: row[k] for k in _ROW_HASH_FIELDS})
        row["row_sha256"] = hashlib.sha256(material.encode()).hexdigest()
        row["chain_hash"] = hashlib.sha256((prev_hash + row["row_sha256"]).encode()).hexdigest()
        prev_hash = row["chain_hash"]

    columns = ["row_no", *_ROW_HASH_FIELDS, "row_sha256", "chain_hash"]
    ledger_path = target / LEDGER_FILENAME
    with ledger_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)
    file_digest = hashlib.sha256(ledger_path.read_bytes()).hexdigest()

    reconciliation = (_reconcile_registry(key, rows, registry_rows) if registry_rows is not None
                      else _reconcile_inventory(key, rows, inventory_ids))
    counts = {
        "by_type": dict(sorted(Counter(row["type"] for row in rows).items())),
        "by_status": dict(sorted(Counter(row["status"] for row in rows).items())),
        "by_criticality": {str(k): v for k, v in sorted(Counter(row["criticality"] for row in rows).items())},
        "space_coverage": round(sum(1 for row in rows if row["space_ref"]) / len(rows), 4),
        "owner_coverage": round(sum(1 for row in rows if row["owner_ref"]) / len(rows), 4),
    }
    manifest: dict[str, Any] = {
        "schema_version": LEDGER_SCHEMA_VERSION,
        "generated_at": utcnow().isoformat(),
        "source": source,
        "data_origin": data_origin,
        "acceptance_eligible": bool(acceptance_eligible),
        "hmac": {"algorithm": "HMAC-SHA256", "key_id": key_id, "pseudonymized_fields": list(PSEUDONYMIZED_FIELDS)},
        "key_check": hmac.new(key, f"ledger|key-check|{LEDGER_SCHEMA_VERSION}".encode(), hashlib.sha256).hexdigest(),
        "excluded_fields": list(EXCLUDED_FIELDS),
        "row_count": len(rows),
        "ledger_file": LEDGER_FILENAME,
        "ledger_sha256": file_digest,
        "row_chain_head": rows[-1]["chain_hash"] if rows else "",
        "counts": counts,
        "reconciliation": reconciliation,
        "metadata": metadata or {},
        "limitations": (
            "本台账为脱敏导出；acceptance_eligible=false 时（模拟/演示数据）不得作为校园现场验收证据。"
            "HMAC key 不写入台账目录，核对方需通过受控渠道取得同一 key_id 的 key。"
        ),
    }
    # ledger_id 只覆盖内容身份（不含生成时间/执行环境），同图同 key 的两次导出应一致
    identity_fields = {key: value for key, value in manifest.items()
                       if key not in {"generated_at", "metadata", "limitations"}}
    ledger_id = hashlib.sha256(_canonical(identity_fields).encode()).hexdigest()[:16]
    manifest["ledger_id"] = ledger_id
    manifest_sha256 = hashlib.sha256(_canonical(manifest).encode()).hexdigest()
    manifest["manifest_sha256"] = manifest_sha256
    manifest["attestation"] = hmac.new(
        key, f"ledger|manifest|{manifest_sha256}".encode(), hashlib.sha256
    ).hexdigest()
    manifest_path = target / MANIFEST_FILENAME
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=1), encoding="utf-8")
    if audit is not None:
        audit.append(
            category="pii_query", actor="ledger-export", action="asset_ledger.export",
            target=ledger_id,
            params={
                "manifest_sha256": manifest_sha256,
                "attestation": manifest["attestation"],
                "row_count": len(rows),
                "key_id": key_id,
                "data_origin": data_origin,
                "acceptance_eligible": bool(acceptance_eligible),
            },
        )
    logger.info("脱敏资产台账已导出: %s（%d 行，key_id=%s）", target, len(rows), key_id)
    return manifest


_ROW_HASH_FIELDS = [
    "asset_ref", "device_ref", "type", "vendor", "model", "os", "criticality", "status",
    "space_ref", "owner_ref", "zone_ref", "first_seen", "last_seen", "evidence_count",
]


def verify_asset_ledger(directory: str | Path, *, key: bytes | None = None) -> dict[str, Any]:
    """离线复核：文件哈希、行数、逐行 row_sha256 与链头；提供 key 时校验 key_check/attestation。"""

    target = Path(directory).expanduser()
    manifest_path = target / MANIFEST_FILENAME
    ledger_path = target / LEDGER_FILENAME
    if not manifest_path.exists() or not ledger_path.exists():
        raise ValidationError(f"台账目录缺少 {MANIFEST_FILENAME} 或 {LEDGER_FILENAME}: {target}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    checks: dict[str, Any] = {}
    checks["ledger_sha256"] = hashlib.sha256(ledger_path.read_bytes()).hexdigest() == manifest.get("ledger_sha256")
    base_manifest = {k: v for k, v in manifest.items() if k not in {"attestation", "manifest_sha256"}}
    recomputed_manifest_sha = hashlib.sha256(_canonical(base_manifest).encode()).hexdigest()
    checks["manifest_sha256"] = recomputed_manifest_sha == manifest.get("manifest_sha256")
    if key is not None:
        expected_key_check = hmac.new(
            key, f"ledger|key-check|{manifest.get('schema_version', LEDGER_SCHEMA_VERSION)}".encode(),
            hashlib.sha256,
        ).hexdigest()
        checks["key_check"] = expected_key_check == manifest.get("key_check")
        expected_attestation = hmac.new(
            key, f"ledger|manifest|{manifest.get('manifest_sha256')}".encode(), hashlib.sha256
        ).hexdigest()
        checks["attestation"] = expected_attestation == manifest.get("attestation")
    else:
        checks["key_check"] = "not_checked"
        checks["attestation"] = "not_checked"
    with ledger_path.open("r", encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    checks["row_count"] = len(rows) == int(manifest.get("row_count") or -1)
    prev_hash = ""
    chain_ok = True
    broken_at: str | None = None
    for index, row in enumerate(rows, start=1):
        material = _canonical({key: (int(row[key]) if key in {"row_no", "criticality", "evidence_count"} else row[key])
                               for key in _ROW_HASH_FIELDS})
        expected_row = hashlib.sha256(material.encode()).hexdigest()
        expected_chain = hashlib.sha256((prev_hash + expected_row).encode()).hexdigest()
        if expected_row != row.get("row_sha256") or expected_chain != row.get("chain_hash"):
            chain_ok = False
            broken_at = row.get("device_ref") or f"row-{index}"
            break
        prev_hash = expected_chain
    checks["row_chain"] = chain_ok
    checks["chain_head"] = prev_hash == manifest.get("row_chain_head")
    checks["broken_at"] = broken_at
    consistent = all(value is True for field, value in checks.items()
                     if field != "broken_at" and value != "not_checked")
    return {
        "consistent": consistent,
        "checks": checks,
        "row_count": len(rows),
        "ledger_id": manifest.get("ledger_id"),
        "key_id": (manifest.get("hmac") or {}).get("key_id"),
        "data_origin": manifest.get("data_origin", "unspecified"),
        "acceptance_eligible": bool(manifest.get("acceptance_eligible")),
        "key_verified": key is not None,
    }


def load_inventory_ids(path: str | Path) -> list[str]:
    """读取对账用原始设备清单（CSV：优先 ``device_uuid`` 列，否则首列）。"""

    source = Path(path).expanduser()
    if not source.exists():
        raise ValidationError(f"对账清单不存在: {source}")
    with source.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            return []
        column = "device_uuid" if "device_uuid" in reader.fieldnames else reader.fieldnames[0]
        return [str(row.get(column) or "").strip() for row in reader if str(row.get(column) or "").strip()]


def load_registry_rows(path: str | Path) -> list[dict[str, Any]]:
    """读取带属性的资产台账清单（device_uuid/type/status；用于字段级对账）。"""

    source = Path(path).expanduser()
    if not source.exists():
        raise ValidationError(f"对账台账不存在: {source}")
    with source.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None or "device_uuid" not in reader.fieldnames:
            raise ValidationError(f"{source.name}: 需要 device_uuid 列")
        rows: list[dict[str, Any]] = []
        for row in reader:
            device = str(row.get("device_uuid") or "").strip()
            if not device:
                continue
            rows.append({
                "device_uuid": device,
                "type": str(row.get("type") or row.get("asset_type") or "").strip() or None,
                "status": str(row.get("status") or "").strip() or None,
            })
        return rows


def _reconcile_registry(key: bytes, rows: list[dict[str, Any]], registry_rows: list[dict[str, Any]]) -> dict[str, Any]:
    """设备引用 + type/status 字段级对账（不含任何明文标识）。"""

    ledger = {row["device_ref"]: row for row in rows}
    registry: dict[str, dict[str, Any]] = {}
    duplicates: set[str] = set()
    for item in registry_rows:
        ref = _pseudonym(key, "device_uuid", str(item["device_uuid"]))
        if ref in registry:
            duplicates.add(ref)
            continue
        registry[ref] = item
    missing = [ref for ref in registry if ref not in ledger]
    extra = [ref for ref in ledger if ref not in registry]
    mismatches: list[dict[str, Any]] = []
    for ref, expected in registry.items():
        actual = ledger.get(ref)
        if actual is None:
            continue
        fields: dict[str, dict[str, Any]] = {}
        if expected.get("type") and actual.get("type") != expected["type"]:
            fields["type"] = {"ledger": actual.get("type"), "registry": expected["type"]}
        if expected.get("status") and actual.get("status") != expected["status"]:
            fields["status"] = {"ledger": actual.get("status"), "registry": expected["status"]}
        if fields:
            mismatches.append({"device_ref": ref, **fields})
    return {
        "registry_provided": True,
        "registry_count": len(registry_rows),
        "ledger_count": len(ledger),
        "matched": len(set(registry) & set(ledger)) - len(mismatches),
        "missing_from_ledger": missing[:100],
        "extra_in_ledger": extra[:100],
        "attribute_mismatch": mismatches[:100],
        "duplicate_registry_ids": sorted(duplicates)[:100],
        "consistent": not missing and not extra and not mismatches and not duplicates,
    }


def _reconcile_inventory(key: bytes, rows: list[dict[str, Any]], inventory_ids: Iterable[str] | None) -> dict[str, Any]:
    if inventory_ids is None:
        return {"inventory_provided": False}
    expected = sorted({_pseudonym(key, "device_uuid", str(item)) for item in inventory_ids if str(item).strip()})
    seen = {row["device_ref"] for row in rows}
    missing = [ref for ref in expected if ref not in seen]
    extra = [ref for ref in sorted(seen) if ref not in set(expected)]
    return {
        "inventory_provided": True,
        "inventory_count": len(expected),
        "ledger_count": len(seen),
        "matched": len(set(expected) & seen),
        "missing_from_ledger": missing[:100],
        "extra_in_ledger": extra[:100],
        "consistent": not missing and not extra,
    }
