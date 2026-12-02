"""Create the fixed local demo identities for the workbench demo (idempotent).

Demo-only helper: reads ``IST_DEMO_PASSWORD`` from the environment; the password is
never hardcoded. Accounts map to the existing PDP roles so each login sees a
different menu set (assets vs approvals vs audit).
"""

from __future__ import annotations

import json
import os
import sys

from campus_aegis.api.sessions import SessionStore
from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import ValidationError

ACCOUNTS: tuple[tuple[str, str], ...] = (
    ("demo-scout", "scout"),
    ("demo-responder", "responder"),
    ("demo-auditor", "auditor"),
    ("demo-orchestrator", "orchestrator"),
)


def main() -> int:
    password = os.environ.get("IST_DEMO_PASSWORD", "")
    if len(password) < 12:
        print(json.dumps({"error": "IST_DEMO_PASSWORD must be at least 12 characters"}))
        return 2
    store = SessionStore(load_settings())
    created: list[str] = []
    existing: list[str] = []
    for username, role in ACCOUNTS:
        try:
            store.create_user(username, password, role)
            created.append(username)
        except ValidationError as exc:
            if "already exists" not in str(exc):
                raise
            existing.append(username)
    print(json.dumps({"created": created, "existing": existing, "count": len(ACCOUNTS)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
