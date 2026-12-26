#!/usr/bin/env python3
"""Require non-vacuous official scenario reports for the two-revision smoke."""

from pathlib import Path

from official_conformance_paths import index_reports, parse_checks, read_checked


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
        index, unexpected = index_reports(root / revision, set(MANDATORY), server=True)
        if unexpected:
            raise ValueError(f"{revision}: unexpected report entries")
        for scenario, required in MANDATORY.items():
            paths = index[scenario]
            if len(paths) != 1:
                raise ValueError(
                    f"{revision}/{scenario}: expected one report, got {len(paths)}"
                )
            checks = parse_checks(read_checked(paths[0]))
            if not checks or any(c["status"] not in {"SUCCESS", "FAILURE", "WARNING", "SKIPPED", "INFO"} for c in checks):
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
    # Trusted disposable result root is the workflow working directory.
    validate(Path.cwd())
