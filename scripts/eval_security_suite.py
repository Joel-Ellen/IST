"""Regenerate the reproducible M4/M5/M6/M8 synthetic end-to-end suite."""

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
    from campus_aegis.eval.endtoend_fixtures import attach_endtoend_fixtures
    from campus_aegis.eval.gate import evaluate_gate
    from campus_aegis.eval.report import write_report
    from campus_aegis.eval.runner import EvaluationRunner
    from campus_aegis.eval.synthetic import generate_synthetic_dataset
    from campus_aegis.platform.container import build_container

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assets", type=int, default=240)
    parser.add_argument("--dataset", type=Path, default=ROOT / "datasets/simulated/security-e2e-240-v3")
    parser.add_argument("--out", type=Path, default=ROOT / "var/acceptance/security-20261129-v3")
    args = parser.parse_args()

    dataset = generate_synthetic_dataset(devices=20, seed=20261129, name="security-e2e-240-v3")
    attach_endtoend_fixtures(dataset, assets=args.assets)
    dataset.manifest.notes = (dataset.manifest.notes or "") + "; 20 attack scenarios; synthetic, not acceptance"
    save_dataset(dataset, args.dataset)
    report = EvaluationRunner(build_container(load_settings())).run(
        dataset,
        predictors=("rule",),
        metrics=("M4", "M5", "M6", "M8"),
        split="test",
        record=False,
    )
    paths = write_report(report, args.out)
    gate = evaluate_gate(report, metrics=("M4", "M5", "M6", "M8"))
    print(
        json.dumps(
            {
                "gate_passed": gate.passed,
                "assets": len(dataset.assets),
                "attack_scenarios": len(dataset.attack_scenarios),
                "reports": paths,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0 if gate.passed and len(dataset.attack_scenarios) >= 20 else 1


if __name__ == "__main__":
    raise SystemExit(main())
