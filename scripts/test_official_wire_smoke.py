"""Test the non-vacuous report gate without running the external referee."""

import json
import tempfile
import unittest
from pathlib import Path

from check_official_wire_smoke import MANDATORY, REVISIONS, validate


class OfficialWireSmokeGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for revision in REVISIONS:
            for scenario, ids in MANDATORY.items():
                path = self.root / revision / f"server-{scenario}-2026-12-26T04-46-48-123Z" / "checks.json"
                path.parent.mkdir(parents=True)
                path.write_text(
                    json.dumps([{"id": name, "status": "SUCCESS"} for name in ids]),
                    encoding="utf-8",
                )

    def report(self):
        return self.root / REVISIONS[0] / "server-tools-list-2026-12-26T04-46-48-123Z" / "checks.json"

    def test_complete_reports(self):
        validate(self.root)

    def test_missing_report(self):
        self.report().unlink()
        with self.assertRaises(ValueError):
            validate(self.root)

    def test_skipped_required_check(self):
        path = self.report()
        checks = json.loads(path.read_text(encoding="utf-8"))
        checks[0]["status"] = "SKIPPED"
        path.write_text(json.dumps(checks), encoding="utf-8")
        with self.assertRaises(ValueError):
            validate(self.root)

    def test_additional_harness_failure(self):
        path = self.report()
        checks = json.loads(path.read_text(encoding="utf-8"))
        checks.append({"id": "wire-schema-harness-error", "status": "FAILURE"})
        path.write_text(json.dumps(checks), encoding="utf-8")
        with self.assertRaises(ValueError):
            validate(self.root)

    def test_warning_is_not_masked_as_required_success(self):
        path = self.report()
        checks = json.loads(path.read_text(encoding="utf-8"))
        checks[0]["status"] = "WARNING"
        path.write_text(json.dumps(checks), encoding="utf-8")
        with self.assertRaises(ValueError):
            validate(self.root)


if __name__ == "__main__":
    unittest.main()
