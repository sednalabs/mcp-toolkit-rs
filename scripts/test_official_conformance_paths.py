"""Negative controls for descriptor-relative official referee file access."""

import tempfile
import unittest
from pathlib import Path

from official_conformance_paths import (
    index_reports,
    read_checked,
    retain_checked,
    ensure_directory,
)

STAMP = "2026-12-26T04-46-48-123Z"


class ContainedRefereeReportsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.reports = self.root / "reports"
        self.reports.mkdir()
        self.external = self.root / "external"
        self.external.mkdir()
        self.outside = self.external / "checks.json"
        self.outside.write_text("outside content", encoding="utf-8")

    def report_dir(self, name="tools-list", stamp=STAMP):
        result = self.reports / f"server-{name}-{stamp}"
        result.mkdir()
        return result

    def test_symlink_directory_not_followed(self):
        path = self.reports / f"server-tools-list-{STAMP}"
        path.symlink_to(self.external, target_is_directory=True)
        index, unexpected = index_reports(self.reports, {"tools-list"}, server=True)
        self.assertEqual(index["tools-list"], [])
        self.assertTrue(unexpected)

    def test_symlink_checks_not_followed(self):
        checks = self.report_dir() / "checks.json"
        checks.symlink_to(self.outside)
        index, unexpected = index_reports(self.reports, {"tools-list"}, server=True)
        self.assertEqual(index["tools-list"], [])
        self.assertTrue(unexpected)
        with self.assertRaises(OSError):
            read_checked(checks)

    def test_hardlink_checks_rejected(self):
        checks = self.report_dir() / "checks.json"
        checks.hardlink_to(self.outside)
        index, unexpected = index_reports(self.reports, {"tools-list"}, server=True)
        self.assertEqual(index["tools-list"], [])
        self.assertTrue(unexpected)
        with self.assertRaises(ValueError):
            read_checked(checks)

    def test_symlink_root_and_ancestor_not_followed(self):
        linked = self.root / "linked"
        linked.symlink_to(self.reports, target_is_directory=True)
        with self.assertRaises(OSError):
            index_reports(linked, {"tools-list"}, server=True)
        nested = self.report_dir() / "checks.json"
        nested.write_text("[]", encoding="utf-8")
        with self.assertRaises(OSError):
            read_checked(linked / nested.parent.name / nested.name)

    def test_traversal_not_followed(self):
        with self.assertRaises(ValueError):
            read_checked(self.reports / ".." / "external" / "checks.json")

    def test_exact_server_timestamp_and_unknown_name(self):
        good = self.report_dir() / "checks.json"
        good.write_text("[]", encoding="utf-8")
        invalid = self.report_dir(name="tools-list-extra") / "checks.json"
        invalid.write_text("[]", encoding="utf-8")
        suffix = self.report_dir(name="tools-list", stamp="invalid") / "checks.json"
        suffix.write_text("[]", encoding="utf-8")
        index, unexpected = index_reports(self.reports, {"tools-list"}, server=True)
        self.assertEqual(index["tools-list"], [good])
        self.assertEqual(len(unexpected), 2)

    def test_retained_bytes_exclusive(self):
        good = self.report_dir() / "checks.json"
        good.write_text("[]", encoding="utf-8")
        target = self.root / "retained"
        ensure_directory(target, exclusive=True)
        retain_checked(good, self.reports, target, read_checked(good))
        actual = target / good.relative_to(self.reports)
        self.assertEqual(actual.read_bytes(), b"[]")
        with self.assertRaises(FileExistsError):
            retain_checked(good, self.reports, target, read_checked(good))


if __name__ == "__main__":
    unittest.main()
