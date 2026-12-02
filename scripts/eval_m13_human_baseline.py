"""Create or evaluate the M13 three-responder real-duty comparison worksheet."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def main() -> int:
    from campus_aegis.eval.human_baseline import (
        HumanBaselineError,
        evaluate_human_baseline,
        write_human_baseline_report,
        write_human_baseline_template,
    )

    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--create-template", type=Path, metavar="CSV")
    mode.add_argument("--input", type=Path, metavar="CSV")
    parser.add_argument("--scenarios", type=int, default=10)
    parser.add_argument("--responders", type=int, default=3)
    parser.add_argument("--minimum-reduction", type=float, default=80.0)
    parser.add_argument("--out", type=Path, default=ROOT / "var/acceptance/m13-field-study")
    args = parser.parse_args()

    try:
        if args.create_template:
            path = write_human_baseline_template(
                args.create_template,
                scenarios=args.scenarios,
                responders=args.responders,
            )
            print(json.dumps({"template": str(path), "contains_results": False}, ensure_ascii=False, indent=2))
            return 0
        result = evaluate_human_baseline(
            args.input,
            minimum_responders=args.responders,
            minimum_reduction_pct=args.minimum_reduction,
        )
        json_path, markdown_path = write_human_baseline_report(result, args.out)
        print(
            json.dumps(
                {"passed": result["passed"], "json": str(json_path), "markdown": str(markdown_path)},
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0 if result["passed"] else 1
    except HumanBaselineError as exc:
        print(json.dumps({"passed": False, "error": str(exc)}, ensure_ascii=False, indent=2), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
