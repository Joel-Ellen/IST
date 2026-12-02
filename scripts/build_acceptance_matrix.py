"""Consolidate current M1-M19 evidence and update the provenance-aware metric ledger."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def main() -> int:
    from campus_aegis.core.config import DeploymentMode, load_settings
    from campus_aegis.observability.acceptance_matrix import (
        build_current_acceptance_matrix,
        record_matrix_actuals,
        write_acceptance_matrix,
    )
    from campus_aegis.platform.container import build_container

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "var/acceptance/current-20261129")
    parser.add_argument("--ledger", type=Path, default=ROOT / "var/metrics/actuals.json")
    args = parser.parse_args()

    container = build_container(load_settings())
    matrix = build_current_acceptance_matrix(
        ROOT,
        data_sources=container.get("adapter_registry").count(),
        agent_roles=container.get("agent_registry").count(),
        deployment_modes=len(DeploymentMode),
    )
    json_path, markdown_path = write_acceptance_matrix(matrix, args.out)
    record_matrix_actuals(matrix, args.ledger)
    print(
        json.dumps(
            {
                "summary": matrix["summary"],
                "json": str(json_path),
                "markdown": str(markdown_path),
                "ledger": str(args.ledger),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0 if matrix["summary"]["threshold_failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
