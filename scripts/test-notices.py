# SPDX-License-Identifier: GPL-3.0-only

"""Exercise the release dependency graphs and reject incomplete archives."""

import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

import notices


def external_packages(target):
    """Check cargo-about coverage independently against Cargo's release graph."""
    workspace = json.loads(subprocess.check_output([
        "cargo", "metadata", "--frozen", "--no-deps", "--format-version=1",
    ]))
    local = {notices.package_name(pkg) for pkg in workspace["packages"]}
    tree = subprocess.check_output([
        "cargo", "tree", "--frozen", "--color", "never", "--target", target, "--package", "dhcp4",
        "--edges", "normal,build", "--prefix", "none", "--format", "{p}",
    ], text=True)
    # Cargo prints name, vVERSION, then optional paths and deduplication markers.
    return {f"{name}-{version.removeprefix('v')}"
            for name, version, *_ in map(str.split, tree.splitlines())} - local


class NoticeTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "THIRD_PARTY_NOTICES"

    def test_release_targets(self):
        musl = Path(os.environ.get("MUSL_COPYRIGHT", "/usr/share/doc/musl/copyright"))
        for arch in ("x86_64", "aarch64"):
            with self.subTest(arch=arch):
                target = f"{arch}-unknown-linux-musl"
                files = notices.collect(target, musl)
                self.assertEqual(files["musl/COPYRIGHT"], musl.read_bytes())
                self.assertIn(b"Rust Standard Library", files["rust/COPYRIGHT-library.html"])
                self.assertIn(b"SQLite ", files["index.txt"])
                covered = {
                    path.split("/")[1] for path in files
                    if path.startswith("crates/") and path.endswith(("/MIT.txt", "/GPL-3.0-only.txt"))
                }
                self.assertEqual(covered, external_packages(target))
                flowlimit = [
                    data for name, data in files.items()
                    if name.startswith("crates/flowlimit-") and name.endswith("/GPL-3.0-only.txt")
                ]
                self.assertEqual(flowlimit, [files["LICENSE"]])
                self.assertTrue(any(name.endswith("/Unicode-3.0.txt") for name in files
                                    if name.startswith("crates/unicode-ident-")))
                notices.write_bundle(self.path / arch, files)
                notices.verify_bundle(self.path / arch, files)

    def test_missing_or_altered_notice(self):
        expected = {"index.txt": b"index", "musl/COPYRIGHT": b"original"}
        notices.write_bundle(self.path, {"index.txt": b"index"})
        with self.assertRaisesRegex(ValueError, "missing notices"):
            notices.verify_bundle(self.path, expected)
        notices.write_bundle(self.path, {**expected, "musl/COPYRIGHT": b"altered"})
        with self.assertRaisesRegex(ValueError, "incorrect notice"):
            notices.verify_bundle(self.path, expected)

    def test_extra_files(self):
        notices.write_bundle(self.path, {"index.txt": b"index", "extra": b"old file"})
        with self.assertRaisesRegex(ValueError, "unexpected"):
            notices.verify_bundle(self.path, {"index.txt": b"index"})

    def test_incomplete_report(self):
        package = {"name": "example", "version": "1.0.0"}
        report = {"crates": [{"package": package}], "licenses": []}
        with self.assertRaisesRegex(ValueError, "incomplete license report"):
            notices.crate_notices(report)
        report["licenses"].append({"source_path": None, "text": "fallback", "id": "MIT"})
        with self.assertRaisesRegex(ValueError, "missing upstream license"):
            notices.crate_notices(report)


if __name__ == "__main__":
    unittest.main()
