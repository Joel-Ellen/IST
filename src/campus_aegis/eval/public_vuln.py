"""Hybrid M4 benchmark: real CISA KEV catalog records against synthetic SBOM assets.

This closes the 300-distinct-CVE harness scale without pretending that public metadata is a
Vulhub exploit ground truth. The CVE IDs, vendor/product names, CWE values and references come
verbatim from the pinned CISA KEV snapshot; only the asset/SBOM rows are generated.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
from collections import defaultdict
from pathlib import Path

from campus_aegis.eval.dataset import Dataset, DatasetManifest, EvalAsset
from campus_aegis.models.asset import Software
from campus_aegis.models.risk import Vulnerability, VulnSource

_URL_RE = re.compile(r"https?://[^\s;,]+")


def _sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _product_key(vendor: str, product: str) -> str:
    """Stable exact product key; delimiter prevents substring collisions in the local matcher."""

    return f"{vendor.strip()}::{product.strip()}"


def build_cisa_kev_hybrid_dataset(csv_path: Path, manifest_path: Path, *, limit: int = 300) -> Dataset:
    """Build a deterministic 300-CVE M4 dataset and verify the pinned source digest first."""

    csv_path, manifest_path = Path(csv_path), Path(manifest_path)
    if limit < 300:
        raise ValueError("设计验证口径要求至少 300 个不同 CVE")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    expected_sha = str(manifest.get("sha256") or "")
    actual_sha = _sha256(csv_path)
    if not expected_sha or actual_sha != expected_sha:
        raise ValueError(f"CISA KEV SHA-256 不匹配: expected={expected_sha} actual={actual_sha}")

    with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
        rows = [
            row
            for row in csv.DictReader(handle)
            if row.get("cveID", "").startswith("CVE-") and row.get("vendorProject") and row.get("product")
        ]
    unique = {row["cveID"]: row for row in rows}
    selected = [unique[cve] for cve in sorted(unique)[:limit]]
    if len(selected) < limit:
        raise ValueError(f"CISA KEV 可用唯一 CVE 不足 {limit}: {len(selected)}")

    vulnerabilities: list[Vulnerability] = []
    product_cves: dict[str, list[str]] = defaultdict(list)
    product_meta: dict[str, tuple[str, str]] = {}
    for row in selected:
        cve = row["cveID"].strip()
        vendor, product = row["vendorProject"].strip(), row["product"].strip()
        key = _product_key(vendor, product)
        cwes = [item.strip() for item in (row.get("cwes") or "").split(",") if item.strip()]
        references = _URL_RE.findall(row.get("notes") or "")[:20]
        vulnerabilities.append(
            Vulnerability(
                vuln_id=cve,
                cve=cve,
                cwe=cwes,
                title=(row.get("vulnerabilityName") or cve).strip(),
                cvss_base=0.0,  # KEV 不发布 CVSS；不得凭空填值，M4 只检验已知漏洞匹配召回。
                kev_bool=True,
                affected_product=key,
                affected_version_range=None,
                source=VulnSource.VENDOR_ADVISORY,
                patch_available=True,
                reference_urls=references,
            )
        )
        product_cves[key].append(cve)
        product_meta[key] = (vendor, product)

    assets: list[EvalAsset] = []
    vuln_truth: dict[str, list[str]] = {}
    for index, key in enumerate(sorted(product_cves), start=1):
        vendor, product = product_meta[key]
        device_uuid = f"cisa-kev-product-{index:04d}"
        assets.append(
            EvalAsset(
                device_uuid=device_uuid,
                type="dc_server",
                vendor=vendor,
                model=product,
                criticality=3,
                software=[
                    Software(
                        software_id=f"sbom-{index:04d}",
                        name=key,
                        version=None,
                        vendor=vendor,
                        sbom_source="synthetic-from-cisa-kev-product",
                    )
                ],
            )
        )
        vuln_truth[device_uuid] = sorted(product_cves[key])

    return Dataset(
        manifest=DatasetManifest(
            name="cisa-kev-300-hybrid-v1",
            version=1,
            description="300 个真实 CISA KEV 目录项 + 按产品生成的合成 SBOM 资产（M4 规模/匹配回归）",
            license="CISA KEV public data",
            schema_hint="campus_aegis.v1",
            acceptance_eligible=False,
            notes=(
                f"source_sha256={actual_sha}; real catalog metadata, synthetic assets/SBOM; "
                "not Vulhub execution and not campus acceptance"
            ),
        ),
        assets=assets,
        vulnerabilities=vulnerabilities,
        vuln_truth=vuln_truth,
    )
