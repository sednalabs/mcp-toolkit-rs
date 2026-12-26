"""Regression tests for exact scenario report selection."""

import tempfile
import unittest
from pathlib import Path

from check_official_sdk_client_reports import index_reports


class ClientReportSelectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.expected = {
            "auth/iss-supported",
            "auth/iss-supported-missing",
            "auth/dpop",
            "auth/dpop-nonce",
        }

    def report(self, scenario, suffix="2026-12-26T04-46-48-123Z"):
        path = self.root / f"{scenario}-{suffix}" / "checks.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("[]", encoding="utf-8")
        return path

    def test_prefix_collisions(self):
        paths = {name: self.report(name) for name in self.expected}
        index, unexpected = index_reports(self.root, self.expected)
        self.assertEqual(unexpected, [])
        self.assertEqual(index, {name: [path] for name, path in paths.items()})

    def test_missing_report_stays_missing(self):
        self.report("auth/iss-supported-missing")
        index, unexpected = index_reports(self.root, self.expected)
        self.assertEqual(unexpected, [])
        self.assertEqual(index["auth/iss-supported"], [])

    def test_duplicate_report_stays_duplicate(self):
        first = self.report("auth/dpop")
        second = self.report("auth/dpop", "2026-12-26T04-46-49-123Z")
        index, unexpected = index_reports(self.root, self.expected)
        self.assertEqual(unexpected, [])
        self.assertEqual(index["auth/dpop"], [first, second])

    def test_unknown_and_invalid_suffix_do_not_match(self):
        self.report("auth/iss-supported-unexpected")
        self.report("auth/dpop", "not-a-timestamp")
        index, unexpected = index_reports(self.root, self.expected)
        self.assertEqual(len(unexpected), 2)
        self.assertEqual(index["auth/iss-supported"], [])
        self.assertEqual(index["auth/dpop"], [])


if __name__ == "__main__":
    unittest.main()
