"""Convert campus identity/topology/business CSV exports into M2 evidence."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


def main() -> int:
    from campus_aegis.eval.attribution_import import import_attribution_evidence
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--identity", type=Path)
    parser.add_argument("--topology", type=Path)
    parser.add_argument("--business", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if not any((args.identity, args.topology, args.business)):
        parser.error("provide at least one input CSV")
    evidence = import_attribution_evidence(identity=args.identity, topology=args.topology, business=args.business)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(evidence.model_dump_json(indent=2), encoding="utf-8")
    print(f"nodes={len(evidence.nodes)} edges={len(evidence.edges)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
