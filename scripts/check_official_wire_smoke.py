#!/usr/bin/env python3
"""Require non-vacuous official scenario reports for the two-revision smoke."""

import json
import sys
from pathlib import Path


REVISIONS = ("2025-11-25", "2026-07-28")
MANDATORY = {
    "tools-list": {"tools-list", "wire-schema-valid"},
    "tools-call-simple-text": {"tools-call-simple-text", "wire-schema-valid"},
    "tools-call-error": {"tools-call-error", "wire-schema-valid"},
    "dns-rebinding-protection": {
        "localhost-host-rebinding-rejected",
        "localhost-host-valid-accepted",
    },
}


def validate(root: Path) -> None:
    for revision in REVISIONS:
        for scenario, required in MANDATORY.items():
            paths = list((root / revision).glob(f"server-{scenario}-*/checks.json"))
            if len(paths) != 1:
                raise ValueError(
                    f"{revision}/{scenario}: expected one report, got {len(paths)}"
                )
            checks = json.loads(paths[0].read_text(encoding="utf-8"))
            if not isinstance(checks, list) or not checks:
                raise ValueError(f"{revision}/{scenario}: no checks")
            success = {check["id"] for check in checks if check["status"] == "SUCCESS"}
            rejected = [
                check["id"]
                for check in checks
                if check["status"] == "FAILURE"
                or (check["id"] in required and check["status"] != "SUCCESS")
            ]
            missing = required - success
            if missing or rejected:
                raise ValueError(
                    f"{revision}/{scenario}: missing={sorted(missing)}, "
                    f"failed-or-skipped-required={rejected}"
                )
            print(f"{revision}/{scenario}: required checks present and successful")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: check_official_wire_smoke.py RESULT_ROOT")
    validate(Path(sys.argv[1]))
