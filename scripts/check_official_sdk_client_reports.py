#!/usr/bin/env python3
"""Summarize pinned referee reports; require non-vacuous scored scenarios."""

import hashlib
import json
from pathlib import Path

import yaml

from official_conformance_paths import (
    index_reports as index_fixture_reports,
    ensure_directory,
    retain_checked,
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
    scored = data["client"]
    unscored = {
        item["scenario"]: item["reason"]
        for item in data["not_scored"]
        if item["leg"] == "client"
    }
    if len(scored) != 32 or len(set(scored)) != 32 or len(unscored) != 7 or set(scored) & unscored.keys():
        raise ValueError("Unexpected pinned scenario matrix")
    return scored, unscored


def index_reports(reports: Path, expected: set[str]):
    # Keep the existing test entrypoint; no arbitrary scenario glob.
    return index_fixture_reports(reports, expected, server=False)


def summarize(
    requirements: Path, reports: Path, retain: Path | None = None
) -> bool:
    scored, unscored = load_requirements(requirements)
    rows = []
    index, unexpected = index_reports(reports, set(scored) | unscored.keys())
    if retain is not None:
        ensure_directory(retain, exclusive=True)
    valid = not unexpected
    for scenario in scored + list(unscored):
        kind = "required" if scenario in scored else unscored[scenario]
        paths = index[scenario]
        if len(paths) != 1:
            rows.append({"scenario": scenario, "kind": kind, "reports": len(paths)})
            valid = False
            continue
        raw = read_checked(paths[0])
        if retain is not None:
            retain_checked(paths[0], reports, retain, raw)
        checks = parse_checks(raw)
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
    # Raw reports stay outside the uploaded result directory. Only validated
    # checks.json bytes are copied, never client stdout/stderr.
    root = Path.cwd()
    raise SystemExit(0 if summarize(
        root / "requirements.yaml",
        root.parent / "sdk-client-raw-reports",
        root / "reports",
    ) else 1)
