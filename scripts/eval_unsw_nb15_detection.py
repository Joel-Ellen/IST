"""Run the reproducible UNSW-NB15 M7/M9 benchmark."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def main() -> int:
    from campus_aegis.eval.unsw_nb15 import evaluate_unsw_nb15

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--train",
        type=Path,
        default=ROOT / "datasets/raw/unsw-nb15/UNSW_NB15_training-set.csv",
    )
    parser.add_argument(
        "--test",
        type=Path,
        default=ROOT / "datasets/raw/unsw-nb15/UNSW_NB15_official-testing-set.csv",
    )
    parser.add_argument("--out", type=Path, default=ROOT / "var/eval/unsw-nb15-m7-m9")
    args = parser.parse_args()
    result = evaluate_unsw_nb15(args.train, args.test, output_dir=args.out)
    print(json.dumps({"M7": result["M7"], "M9": result["M9"]}, ensure_ascii=False, indent=2))
    return 0 if result["M7"]["passed"] and result["M9"]["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

