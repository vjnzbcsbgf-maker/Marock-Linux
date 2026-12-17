#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Self-tests for marock_test.py. Run: python3 -m unittest -v test_harness
(from this directory). QEMU tests use a dummy non-bootable ISO: OVMF must
still start, show its no-boot-device screen and keep running — that proves
the harness plumbing, NOT that any real Marock ISO boots.
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import marock_test as mt  # noqa: E402

HARNESS = Path(__file__).resolve().parent / "marock_test.py"


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


class ShellcheckTests(unittest.TestCase):
    def test_clean_and_dirty_scripts(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(repo / "good.sh",
                  "#!/bin/bash\nset -euo pipefail\necho ok\n")
            write(repo / "sub" / "bad.sh",
                  "#!/bin/bash\nset -euo pipefail\ncd /tmp\necho done\n")
            write(repo / "noext",
                  "#!/bin/sh\nset -eu\necho hi\n")
            r = mt.run_shellcheck(repo)
            self.assertEqual(r["status"], "fail")
            self.assertEqual(len(r["scripts"]), 3)
            self.assertTrue(any(f["file"] == "sub/bad.sh"
                                for f in r["findings"]))

    def test_empty_repo_skips(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(mt.run_shellcheck(Path(tmp))["status"], "skip")


class DryRunTests(unittest.TestCase):
    def test_only_declared_scripts_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(repo / "ok.sh",
                  "#!/bin/bash\nset -euo pipefail\n"
                  'if [[ "${1:-}" == "--dry-run" ]]; then echo dry; '
                  "exit 0; fi\nexit 99\n")
            write(repo / "broken.sh",
                  "#!/bin/bash\n# supports --dry-run\nexit 3\n")
            write(repo / "never.sh",
                  "#!/bin/bash\ntouch SHOULD_NOT_EXIST\nexit 0\n")
            r = mt.run_dry_runs(repo, timeout=10)
            self.assertEqual(r["status"], "fail")  # broken.sh exits 3
            by_script = {run["script"]: run["status"] for run in r["runs"]}
            self.assertEqual(by_script, {"ok.sh": "pass",
                                         "broken.sh": "fail"})
            self.assertEqual([s["script"] for s in r["skipped"]],
                             ["never.sh"])
            self.assertFalse((repo / "SHOULD_NOT_EXIST").exists())

    def test_manifest_argv_and_skip(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(repo / "needs-args.sh",
                  "#!/bin/bash\nset -euo pipefail\n"
                  '[[ "${1:-}" == "--dry-run" && -n "${2:-}" ]] '
                  "|| exit 2\necho \"dry $2\"\n")
            write(repo / "guest-only.sh",
                  "#!/bin/bash\n# --dry-run\nexit 1\n")
            write(repo / "tests" / "harness" / "dry-run-manifest.json",
                  json.dumps({"scripts": {
                      "needs-args.sh": {"argv": ["--dry-run", "{tmp}/out"]},
                      "guest-only.sh": {"skip": "runs inside guest only"},
                  }}))
            r = mt.run_dry_runs(repo, timeout=10)
            self.assertEqual(r["status"], "pass", r)
            self.assertEqual(r["runs"][0]["script"], "needs-args.sh")
            self.assertEqual(r["skipped"][0]["reason"],
                             "runs inside guest only")


class QemuBootTests(unittest.TestCase):
    def make_dummy_iso(self, tmp: str) -> Path:
        iso = Path(tmp) / "dummy.iso"
        iso.write_bytes(b"\x00" * (1024 * 1024))
        return iso

    def test_missing_iso_is_error(self):
        r = mt.run_qemu_boot(Path("/nonexistent/marock.iso"), timeout=5)
        self.assertEqual(r["status"], "error")

    def test_dummy_iso_boots_to_firmware_screen(self):
        with tempfile.TemporaryDirectory() as tmp:
            iso = self.make_dummy_iso(tmp)
            artifacts = Path(tmp) / "artifacts"
            r = mt.run_qemu_boot(iso, timeout=20, memory_mb=1024,
                                 keep_artifacts=artifacts)
            self.assertEqual(r["status"], "pass", r["detail"])
            self.assertIsNone(r["early_exit_code"])
            self.assertIn(r["accel"], ("tcg", "kvm"))
            self.assertTrue((artifacts / "serial.log").exists())
            # OVMF's no-boot screen is text on a background: non-blank.
            self.assertIsNotNone(r["screenshot"], r["screenshot_error"])
            self.assertGreater(
                r["screenshot"]["nonblack_fraction_sampled"], 0.001)

    def test_expect_regex_failure_is_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            iso = self.make_dummy_iso(tmp)
            r = mt.run_qemu_boot(iso, timeout=12, memory_mb=1024,
                                 expect="MAROCK_BOOT_OK_NEVER_PRINTED")
            self.assertEqual(r["status"], "fail")
            self.assertIn("NOT found", r["detail"])


class CliTests(unittest.TestCase):
    def test_all_on_empty_repo_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            proc = subprocess.run(
                [sys.executable, str(HARNESS), "--repo", tmp,
                 "--json", str(report), "all"],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            data = json.loads(report.read_text())
            self.assertEqual([r["status"] for r in data["results"]],
                             ["skip", "skip"])
            # --strict turns those skips into a failure exit code.
            proc = subprocess.run(
                [sys.executable, str(HARNESS), "--repo", tmp,
                 "--strict", "all"],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 1)


if __name__ == "__main__":
    unittest.main()
