#!/usr/bin/env python3
"""Summarize pinned referee reports; require non-vacuous scored scenarios."""

import hashlib
import json
from pathlib import Path

import yaml

from official_conformance_paths import (
    index_reports,
    parse_checks,
    pinned_sha256,
    read_checked,
)

REVISION = "2026-07-28"
STATUSES = ("SUCCESS", "FAILURE", "WARNING", "SKIPPED", "INFO")


def load_requirements(path: Path) -> tuple[list[str], dict[str, str]]:
    content = read_checked(path)
    if hashlib.sha256(content).hexdigest() != pinned_sha256(f"requirements-{REVISION}.yaml"):
        raise ValueError("Unexpected official requirements SHA256")
    data = yaml.safe_load(content)
    scored = data["server"]
    unscored = {
        item["scenario"]: item["reason"]
        for item in data["not_scored"]
        if item["leg"] == "server"
    }
    if len(scored) != 37 or len(set(scored)) != 37 or len(unscored) != 13 or set(scored) & unscored.keys():
        raise ValueError("Unexpected pinned scenario matrix")
    return scored, unscored


def summarize(requirements: Path, reports: Path) -> bool:
    scored, unscored = load_requirements(requirements)
    rows = []
    index, unexpected = index_reports(reports, set(scored) | unscored.keys(), server=True)
    valid = not unexpected
    for scenario in scored + list(unscored):
        kind = "required" if scenario in scored else unscored[scenario]
        paths = index[scenario]
        if len(paths) != 1:
            rows.append({"scenario": scenario, "kind": kind, "reports": len(paths)})
            valid = False
            continue
        checks = parse_checks(read_checked(paths[0]))
        counts = {
            status: sum(c["status"] == status for c in checks)
            for status in STATUSES
        }
        unknown_status = sum(c["status"] not in counts for c in checks)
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
                "unknown_status_count": unknown_status,
            }
        )
        # The referee excludes unscored extensions/pending from the score.
        # Required reports must contain a real non-schema successful check.
        if unknown_status or not checks or (kind == "required" and (counts["FAILURE"] or not scenario_exercised)):
            valid = False
    print(json.dumps({
        "revision": REVISION, "scenarios": rows,
        "unexpected_reports": unexpected, "required_ok": valid
    }, indent=2))
    return valid


if __name__ == "__main__":
    # The workflow sets the trusted, disposable result directory as cwd.
    raise SystemExit(0 if summarize(Path("requirements.yaml"), Path("reports")) else 1)
