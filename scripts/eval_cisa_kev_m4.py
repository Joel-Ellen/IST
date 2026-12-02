"""Evaluate M4 on 300 real CISA KEV records with explicitly synthetic SBOM assets."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def main() -> int:
    from campus_aegis.core.config import load_settings
    from campus_aegis.eval.dataset import save_dataset
    from campus_aegis.eval.gate import evaluate_gate
    from campus_aegis.eval.public_vuln import build_cisa_kev_hybrid_dataset
    from campus_aegis.eval.report import write_report
    from campus_aegis.eval.runner import EvaluationRunner
    from campus_aegis.platform.container import build_container

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--csv",
        type=Path,
        default=ROOT / "datasets/raw/public-reference/known_exploited_vulnerabilities.csv",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=ROOT / "datasets/raw/public-reference/known_exploited_vulnerabilities.csv.manifest.json",
    )
    parser.add_argument("--limit", type=int, default=300)
    parser.add_argument("--dataset", type=Path, default=ROOT / "datasets/prepared/cisa-kev-300-hybrid-v1")
    parser.add_argument("--out", type=Path, default=ROOT / "var/eval/cisa-kev-300-m4")
    args = parser.parse_args()

    dataset = build_cisa_kev_hybrid_dataset(args.csv, args.manifest, limit=args.limit)
    save_dataset(dataset, args.dataset)
    report = EvaluationRunner(build_container(load_settings())).run(
        dataset,
        predictors=("rule",),
        metrics=("M4",),
        split="test",
        record=False,
    )
    report.notes.extend(
        [
            "漏洞目录来自校验过 SHA-256 的 CISA KEV 公共快照。",
            "资产/SBOM 为按 vendor+product 生成的合成行；只证明 300 CVE 匹配规模，不是 Vulhub 利用验证。",
        ]
    )
    paths = write_report(report, args.out)
    gate = evaluate_gate(report, metrics=("M4",))
    outcome = report.outcome("M4")
    result = {
        "catalog_size": len(dataset.vulnerabilities),
        "assets": len(dataset.assets),
        "truth_pairs": sum(len(items) for items in dataset.vuln_truth.values()),
        "recall_pct": outcome.primary_value if outcome else None,
        "gate_passed": gate.passed,
        "synthetic_assets": True,
        "acceptance_eligible": False,
        "reports": paths,
    }
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if gate.passed and len(dataset.vulnerabilities) >= 300 else 1


if __name__ == "__main__":
    raise SystemExit(main())
