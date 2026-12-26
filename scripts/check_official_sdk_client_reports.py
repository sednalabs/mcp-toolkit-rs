#!/usr/bin/env python3
"""Summarize the pinned modern client referee reports; require non-vacuous scored scenarios."""

import hashlib
import json
import re
import sys
from pathlib import Path

import yaml


REVISION = "2026-07-28"
REQUIREMENTS_BLOB = "b0c4f8560429e8f4b6c89833cc0b35405bc004ff"
TIMESTAMP_SUFFIX = re.compile(r"-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z$")


def load_requirements(path: Path) -> tuple[list[str], dict[str, str]]:
    content = path.read_bytes()
    # Git's content identity is SHA-1; this is not a security primitive.
    blob = hashlib.sha1(
        f"blob {len(content)}\0".encode("ascii") + content, usedforsecurity=False
    ).hexdigest()
    if blob != REQUIREMENTS_BLOB:
        raise ValueError("Unexpected official requirements blob")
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


def index_reports(
    reports: Path, expected: set[str]
) -> tuple[dict[str, list[Path]], list[str]]:
    """Strip exactly the pinned referee's generated ISO timestamp suffix.

    A prefix glob for auth/iss-supported also matches
    auth/iss-supported-missing, and auth/dpop also matches auth/dpop-nonce.
    Parse complete directory names first, then match the scenario key.
    """
    index: dict[str, list[Path]] = {name: [] for name in expected}
    unexpected = []
    for path in sorted(reports.rglob("checks.json")):
        directory = path.parent.relative_to(reports).as_posix()
        match = TIMESTAMP_SUFFIX.search(directory)
        name = directory[: match.start()] if match else None
        if name not in index:
            unexpected.append(path.relative_to(reports).as_posix())
        else:
            index[name].append(path)
    return index, unexpected


def summarize(requirements: Path, reports: Path) -> bool:
    scored, unscored = load_requirements(requirements)
    rows = []
    expected = set(scored) | unscored.keys()
    index, unexpected = index_reports(reports, expected)
    valid = not unexpected
    for scenario in scored + list(unscored):
        kind = "required" if scenario in scored else unscored[scenario]
        paths = index[scenario]
        if len(paths) != 1:
            rows.append({"scenario": scenario, "kind": kind, "reports": len(paths)})
            valid = False
            continue
        checks = json.loads(paths[0].read_text(encoding="utf-8"))
        counts = {
            status: sum(c["status"] == status for c in checks)
            for status in ("SUCCESS", "FAILURE", "WARNING", "SKIPPED", "INFO")
        }
        unknown_status = [c["status"] for c in checks if c["status"] not in counts]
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
                "unknown_status": unknown_status,
            }
        )
        # The referee excludes unscored extensions/pending from the score.
        # They must still appear, but their failures never become conformance
        # failures or successes. Required cases must actually exercise a check.
        if unknown_status or not checks or (kind == "required" and (counts["FAILURE"] or not scenario_exercised)):
            valid = False
    print(
        json.dumps(
            {
                "revision": REVISION,
                "scenarios": rows,
                "unexpected_reports": unexpected,
                "required_ok": valid,
            },
            indent=2,
        )
    )
    return valid


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("Usage: check_official_sdk_client_reports.py REQUIREMENTS REPORT_DIR")
    raise SystemExit(0 if summarize(Path(sys.argv[1]), Path(sys.argv[2])) else 1)
