#!/usr/bin/env python3
"""Bound repository-specific maintenance exceptions without changing audit policy.

Every ignored advisory must have an owned, version-specific record that expires
within 30 days. The recorded advisory classification and rationale still require
review against the primary source; this script cannot approve an exception.
"""

from __future__ import annotations

from datetime import date, datetime, timezone
from pathlib import Path
import re
import sys
import tomllib


ROOT = Path(__file__).resolve().parents[1]


def read_toml(path: Path, *, optional: bool = False) -> dict:
    if optional and not path.exists():
        return {}
    with path.open("rb") as handle:
        return tomllib.load(handle)


def validate(root: Path, today: date | None = None) -> list[str]:
    """Return policy errors; production callers always use the current UTC date."""
    today = today or datetime.now(timezone.utc).date()
    errors: list[str] = []
    try:
        records = read_toml(root / ".cargo/advisory-exceptions.toml", optional=True).get(
            "exception", []
        )
        deny = read_toml(root / "deny.toml").get("advisories", {}).get("ignore", [])
        audit = read_toml(root / ".cargo/audit.toml", optional=True).get(
            "advisories", {}
        ).get("ignore", [])
        osv = read_toml(root / "osv-scanner.toml", optional=True)
        packages = read_toml(root / "Cargo.lock").get("package", [])
    except (OSError, ValueError, AttributeError) as error:
        return [f"cannot read advisory exception inputs: {error}"]

    if not isinstance(records, list) or not all(isinstance(record, dict) for record in records):
        return ["advisory exceptions must be an array of tables"]

    approved: dict[str, dict] = {}
    for record in records:
        advisory = record.get("advisory")
        if not isinstance(advisory, str) or not re.fullmatch(r"RUSTSEC-\d{4}-\d{4}", advisory):
            errors.append("exception has an invalid advisory ID")
            continue
        if advisory in approved:
            errors.append(f"{advisory}: duplicate exception")
        approved[advisory] = record

        if record.get("kind") != "unmaintained":
            errors.append(f"{advisory}: only reviewed informational maintenance exceptions are supported")
        for field in ("package", "owner", "work_item", "rationale"):
            if not isinstance(record.get(field), str) or not record[field].strip():
                errors.append(f"{advisory}: {field} is required")
        if record.get("source") != f"https://rustsec.org/advisories/{advisory}.html":
            errors.append(f"{advisory}: primary RustSec source is required")

        approved_on, expires = record.get("approved_on"), record.get("expires")
        if type(approved_on) is not date or type(expires) is not date:
            errors.append(f"{advisory}: approved_on and expires must be TOML dates")
        else:
            if not 0 < (expires - approved_on).days <= 30:
                errors.append(f"{advisory}: exception must expire within 30 days")
            if approved_on > today:
                errors.append(f"{advisory}: approval date is in the future")
            if today >= expires:
                errors.append(f"{advisory}: exception expired at {expires} 00:00 UTC")

        versions = record.get("versions")
        if not isinstance(versions, list) or not versions or not all(
            isinstance(version, str) and version for version in versions
        ):
            errors.append(f"{advisory}: explicit locked versions are required")
        else:
            locked = {
                package.get("version") for package in packages
                if isinstance(package, dict) and package.get("name") == record.get("package")
            }
            if locked != set(versions):
                errors.append(f"{advisory}: locked package versions differ; reassess or remove the exception")

    ignored_sets = [("deny.toml", deny), (".cargo/audit.toml", audit)]
    if (root / "osv-scanner.toml").exists():
        # Repository-specific OSV configuration supports exact advisory ignores
        # only. Package-wide suppression would hide future unrelated advisories.
        if set(osv) - {"IgnoredVulns"}:
            errors.append("osv-scanner.toml: only exact advisory exceptions are supported")
        osv_entries = osv.get("IgnoredVulns", [])
        if not isinstance(osv_entries, list) or not all(
            isinstance(entry, dict) for entry in osv_entries
        ):
            errors.append("osv-scanner.toml: IgnoredVulns must be an array of tables")
        else:
            ignored_sets.append(("osv-scanner.toml", [entry.get("id") for entry in osv_entries]))
            for entry in osv_entries:
                advisory = entry.get("id")
                if set(entry) != {"id", "reason", "ignoreUntil"}:
                    errors.append("osv-scanner.toml: each exception needs only ID, reason and expiry")
                record = approved.get(advisory) if isinstance(advisory, str) else None
                if record is None or entry.get("ignoreUntil") != record.get("expires"):
                    errors.append("osv-scanner.toml: expiry must match the reviewed exception record")
                if not isinstance(entry.get("reason"), str) or not entry["reason"].strip():
                    errors.append("osv-scanner.toml: an exception reason is required")

    for label, ignored in ignored_sets:
        if not isinstance(ignored, list) or not all(isinstance(item, str) for item in ignored):
            errors.append(f"{label}: ignored advisories must be explicit advisory IDs")
        elif len(ignored) != len(set(ignored)) or set(ignored) != set(approved):
            errors.append(f"{label}: ignored advisories must exactly match the reviewed exception records")
    errors.extend(validate_source_custody(root, today, packages))
    return errors



def validate_source_custody(root: Path, today: date, packages: list) -> list[str]:
    """Limit an expressly authorized temporary source to its exact package and commit."""
    errors: list[str] = []
    source_url = "https://github.com/sednalabs/mcp-toolkit-rs"
    try:
        records = read_toml(root / ".cargo/source-custody.toml", optional=True)
        allowed = read_toml(root / "deny.toml").get("sources", {}).get("allow-git", [])
        local = [
            p for p in packages if isinstance(p, dict)
            and str(p.get("source", "")).startswith("git+" + source_url)
        ]
        dpop = [p for p in packages if isinstance(p, dict) and p.get("name") == "dpop-verifier"]
        if set(records) - {"oauth2", "dpop"}:
            errors.append("source custody contains unknown records")
        for name in ("oauth2", "dpop"):
            record = records.get(name)
            needed = (source_url in allowed or bool(local)) if name == "oauth2" else bool(dpop)
            if not needed and record is None:
                continue
            if not isinstance(record, dict):
                errors.append(f"{name}: bounded source custody record required")
                continue
            for field in ("owner", "work_item", "approval_ref"):
                if not isinstance(record.get(field), str) or not record[field].strip():
                    errors.append(f"{name}: missing custody {field}")
            approved, expires = record.get("approved_on"), record.get("expires")
            if type(approved) is not date or type(expires) is not date or not (
                0 < (expires - approved).days <= 30 and approved <= today < expires
            ):
                errors.append(f"{name}: source custody outside its authorized UTC interval")
            if name == "oauth2":
                rev = record.get("rev")
                version = record.get("version")
                if record.get("url") != source_url or version != "5.0.0" or not isinstance(rev, str) or not re.fullmatch(r"[0-9a-f]{40}", rev):
                    errors.append("oauth2: invalid exact source custody identity")
                    continue
                expected_source = f"git+{source_url}?rev={rev}#{rev}"
                if source_url not in allowed or len(local) != 1 or any(
                    p.get("name") != "oauth2" or p.get("version") != version
                    or p.get("source") != expected_source for p in local
                ):
                    errors.append("oauth2: added Git source must resolve only the admitted exact package")
                manifest = read_toml(root / "Cargo.toml")
                patch = manifest.get("patch", {}).get("crates-io", {}).get("oauth2")
                if patch != {"git": source_url, "rev": rev}:
                    errors.append("oauth2: manifest patch must match admitted revision")
                if len([p for p in packages if p.get("name") == "oauth2"]) != 1:
                    errors.append("oauth2: duplicate or missing locked package")
            else:
                if record.get("version") != "4.4.1" or len(dpop) != 1 or any(
                    p.get("version") != record.get("version") or "source" in p for p in dpop
                ):
                    errors.append("dpop: only the exact local compatibility package is admitted")
                manifest = read_toml(root / "vendor/dpop-verifier/Cargo.toml").get("package", {})
                if manifest.get("name") != "dpop-verifier" or manifest.get("version") != record.get("version") or manifest.get("publish") is not False:
                    errors.append("dpop: vendor package identity/publication guard failed")
    except (OSError, ValueError, AttributeError, TypeError) as error:
        errors.append(f"cannot read source custody inputs: {error}")
    return errors


def main() -> int:
    errors = validate(ROOT)
    if errors:
        print("advisory exception check failed:", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1
    print("advisory exception scope and UTC expiry check passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
