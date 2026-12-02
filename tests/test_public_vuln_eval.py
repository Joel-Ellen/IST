from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path

from campus_aegis.eval.public_vuln import build_cisa_kev_hybrid_dataset
from campus_aegis.eval.runner import EvaluationRunner


def _source(tmp_path: Path, count: int = 300) -> tuple[Path, Path]:
    csv_path = tmp_path / "kev.csv"
    fields = [
        "cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "shortDescription",
        "requiredAction", "dueDate", "knownRansomwareCampaignUse", "forensicTriage", "notes", "cwes",
    ]
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for index in range(count):
            writer.writerow(
                {
                    "cveID": f"CVE-2025-{10000 + index}",
                    "vendorProject": f"Vendor {index % 30}",
                    "product": f"Product {index % 80}",
                    "vulnerabilityName": f"Public vulnerability {index}",
                    "notes": f"https://example.test/CVE-2025-{10000 + index}",
                    "cwes": "CWE-79, CWE-89",
                }
            )
    digest = hashlib.sha256(csv_path.read_bytes()).hexdigest()
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps({"sha256": digest}), encoding="utf-8")
    return csv_path, manifest_path


def test_cisa_hybrid_uses_300_distinct_public_cves_and_passes_m4(container, tmp_path: Path) -> None:
    csv_path, manifest_path = _source(tmp_path)
    dataset = build_cisa_kev_hybrid_dataset(csv_path, manifest_path)
    assert len(dataset.vulnerabilities) == 300
    assert len({item.cve for item in dataset.vulnerabilities}) == 300
    assert sum(len(items) for items in dataset.vuln_truth.values()) == 300
    assert dataset.manifest.acceptance_eligible is False
    assert all(item.cvss_base == 0.0 for item in dataset.vulnerabilities)
    outcome = EvaluationRunner(container).evaluate_m4(dataset)
    assert outcome.samples == 300
    assert outcome.primary_value == 100.0
    assert outcome.detail["catalog_size"] == 300


def test_cisa_hybrid_rejects_digest_mismatch(tmp_path: Path) -> None:
    csv_path, manifest_path = _source(tmp_path)
    manifest_path.write_text(json.dumps({"sha256": "0" * 64}), encoding="utf-8")
    try:
        build_cisa_kev_hybrid_dataset(csv_path, manifest_path)
    except ValueError as exc:
        assert "SHA-256" in str(exc)
    else:
        raise AssertionError("digest mismatch must be rejected")
