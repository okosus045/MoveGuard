import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from moveguard.core import scan, shortcut_candidates, LNK_CLSID


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.target = self.root / "library with spaces"
        self.target.mkdir()
        (self.target / "file.dat").write_text("do not modify", encoding="utf-8")
        self.project = self.root / "project"
        self.project.mkdir()

    def tearDown(self):
        self.temp.cleanup()

    def test_absolute_relative_json(self):
        (self.project / "config.json").write_text(json.dumps({"a": str(self.target / "file.dat"), "b": "../library with spaces"}), encoding="utf-8")
        report = scan(self.target, [self.project])
        self.assertEqual(len(report.findings), 2)
        self.assertEqual({Path(f.target).name for f in report.findings}, {"file.dat", "library with spaces"})

    def test_boundary_and_self_exclusion(self):
        fake = self.root / "library with spaces2"
        fake.mkdir()
        (self.project / "other.json").write_text(json.dumps({"path": str(fake)}))
        (self.target / "inside.txt").write_text(str(self.target))
        report = scan(self.target, [self.root])
        self.assertEqual(report.findings, [])
        self.assertEqual((self.target / "file.dat").read_text(), "do not modify")

    def test_utf16(self):
        (self.project / "settings.ini").write_text("path=" + str(self.target), encoding="utf-16")
        self.assertEqual(len(scan(self.target, [self.project]).findings), 1)

    def test_symlink_no_traversal(self):
        try:
            (self.project / "link").symlink_to(self.target, target_is_directory=True)
        except OSError as error:
            self.skipTest(str(error))
        report = scan(self.target, [self.project])
        self.assertEqual([f.kind for f in report.findings], ["symlink/reparse"])
        self.assertEqual(report.examined, 0)

    def test_shortcut_relative_unicode(self):
        header = bytearray(76)
        struct.pack_into("<I", header, 0, 76)
        header[4:20] = LNK_CLSID
        struct.pack_into("<I", header, 20, (1 << 3) | (1 << 7))
        value = "../library with spaces"
        data = bytes(header) + struct.pack("<H", len(value)) + value.encode("utf-16le")
        (self.project / "folder.lnk").write_bytes(data)
        self.assertEqual(shortcut_candidates(data), [("shortcut-relative", value)])
        report = scan(self.target, [self.project])
        self.assertEqual([f.kind for f in report.findings], ["shortcut-relative"])

    def test_invalid_shortcut(self):
        for size in range(80):
            self.assertEqual(shortcut_candidates(b"X" * size), [])

    def test_scan_bounds(self):
        (self.project / "oversized.txt").write_text("a" * 100)
        report = scan(self.target, [self.project], max_file_bytes=3)
        self.assertEqual(report.skipped_large, 1)
        (self.project / "next.txt").write_text("b")
        self.assertTrue(scan(self.target, [self.project], max_files=1).truncated)

    def test_secrets_and_overlap(self):
        (self.project / "secrets.json").write_text(json.dumps({"private": str(self.target)}))
        (self.project / "config.json").write_text(json.dumps({"path": str(self.target)}))
        report = scan(self.target, [self.root, self.project])
        self.assertEqual(len(report.findings), 1)
        self.assertEqual(report.examined, 1)

    def test_cancellation(self):
        (self.project / "config.json").write_text(json.dumps({"path": str(self.target)}))
        report = scan(self.target, [self.project], cancelled=lambda: True)
        self.assertTrue(report.cancelled)
        self.assertEqual(report.examined, 0)
        self.assertEqual(report.findings, [])

    def test_progress(self):
        for i in range(120):
            (self.project / f"item{i}.txt").write_text("no reference")
        updates = []
        report = scan(self.target, [self.project], progress=updates.append)
        self.assertEqual(updates, [100])
        self.assertEqual(report.examined, 120)

    def test_scope_inside_target_rejected(self):
        with self.assertRaises(ValueError):
            scan(self.target, [self.target])

    def test_cli_json(self):
        (self.project / "settings.ini").write_text("path=" + str(self.target))
        result = subprocess.run([sys.executable, "-m", "moveguard", str(self.target), "--scope", str(self.project), "--json"], capture_output=True, text=True, check=True)
        self.assertEqual(len(json.loads(result.stdout)["findings"]), 1)


if __name__ == "__main__":
    unittest.main()
