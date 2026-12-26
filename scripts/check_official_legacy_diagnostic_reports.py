#!/usr/bin/env python3
"""Summarize the pinned legacy referee reports; require non-vacuous scored scenarios."""

import hashlib
import json
import sys
from pathlib import Path

import yaml


REVISION = "2025-11-25"
REQUIREMENTS_BLOB = "cc29607b78868a33563900f3fafd24af6c301a7a"


def load_requirements(path: Path) -> tuple[list[str], dict[str, str]]:
    content = path.read_bytes()
    # Git's content identity is SHA-1; this is not a security primitive.
    blob = hashlib.sha1(
        f"blob {len(content)}\0".encode("ascii") + content, usedforsecurity=False
    ).hexdigest()
    if blob != REQUIREMENTS_BLOB:
        raise ValueError("Unexpected official requirements blob")
    data = yaml.safe_load(content)
    scored = data["server"]
    unscored = {
        item["scenario"]: item["reason"]
        for item in data["not_scored"]
        if item["leg"] == "server"
    }
    if len(scored) != 30 or len(unscored) != 3 or set(scored) & unscored.keys():
        raise ValueError("Unexpected pinned scenario matrix")
    return scored, unscored


def summarize(requirements: Path, reports: Path) -> bool:
    scored, unscored = load_requirements(requirements)
    rows = []
    valid = True
    for scenario in scored + list(unscored):
        kind = "required" if scenario in scored else unscored[scenario]
        paths = list(reports.glob(f"server-{scenario}-*/checks.json"))
        if len(paths) != 1:
            rows.append({"scenario": scenario, "kind": kind, "reports": len(paths)})
            valid = False
            continue
        checks = json.loads(paths[0].read_text(encoding="utf-8"))
        counts = {
            status: sum(c["status"] == status for c in checks)
            for status in ("SUCCESS", "FAILURE", "WARNING", "SKIPPED", "INFO")
        }
        scenario_exercised = any(
            c["status"] == "SUCCESS" and not c["id"].startswith("wire-schema-")
            for c in checks
        )
        rows.append(
            {
                "scenario": scenario,
                "kind": kind,
                "counts": counts,
                "scenario_exercised": scenario_exercised,
            }
        )
        # The referee excludes unscored extensions/pending from the score.
        # They must still appear, but their failures never become conformance
        # failures or successes. Required cases must actually exercise a check.
        if not checks or (kind == "required" and (counts["FAILURE"] or not scenario_exercised)):
            valid = False
    print(json.dumps({"revision": REVISION, "scenarios": rows, "required_ok": valid}, indent=2))
    return valid


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("Usage: check_official_legacy_diagnostic_reports.py REQUIREMENTS REPORT_DIR")
    raise SystemExit(0 if summarize(Path(sys.argv[1]), Path(sys.argv[2])) else 1)
