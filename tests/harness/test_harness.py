#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Self-tests for marock_test.py. Run: python3 -m unittest -v test_harness
(from this directory). QEMU tests use a dummy non-bootable ISO: OVMF must
still start, show its no-boot-device screen and keep running — that proves
the harness plumbing, NOT that any real Marock ISO boots.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import marock_test as mt  # noqa: E402

HARNESS = Path(__file__).resolve().parent / "marock_test.py"
REPO = Path(__file__).resolve().parents[2]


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


class HardeningTests(unittest.TestCase):
    """Regression tests for fail-open paths found in audit 300 slice."""

    def test_malformed_manifest_runs_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(repo / "x.sh", "#!/bin/bash\n# --dry-run\nexit 0\n")
            write(repo / "tests" / "harness" / "dry-run-manifest.json",
                  "{broken json")
            r = mt.run_dry_runs(repo, timeout=10)
            self.assertEqual(r["status"], "error")
            self.assertEqual(r["runs"], [])

    def test_manifest_bad_argv_type_runs_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(repo / "x.sh", "#!/bin/bash\n# --dry-run\nexit 0\n")
            write(repo / "tests" / "harness" / "dry-run-manifest.json",
                  json.dumps({"scripts": {"x.sh": {"argv": "--dry-run"}}}))
            self.assertEqual(mt.run_dry_runs(repo)["status"], "error")

    def test_cache_and_fixtures_never_executed(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(repo / ".cache" / "gen.sh",
                  "#!/bin/bash\n# --dry-run\nexit 3\n")
            write(repo / "fixtures" / "evil.sh",
                  "#!/bin/bash\n# --dry-run\nexit 3\n")
            write(repo / "ok.sh", "#!/bin/bash\n# --dry-run\nexit 0\n")
            found = [str(p.relative_to(repo))
                     for p in mt.discover_shell_scripts(repo)]
            self.assertNotIn(".cache/gen.sh", found)
            r = mt.run_dry_runs(repo, timeout=10)
            self.assertEqual(r["status"], "pass", r)
            self.assertEqual([run["script"] for run in r["runs"]],
                             ["ok.sh"])

    def test_ppm_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.ppm"
            bad.write_bytes(b"P6\n1 1\n65535\n" + b"\x00" * 6)
            with self.assertRaises(ValueError):
                mt.analyse_ppm(bad)
            trunc = Path(tmp) / "trunc.ppm"
            trunc.write_bytes(b"P6\n4 4\n255\n" + b"\xff" * 3)
            with self.assertRaises(ValueError):
                mt.analyse_ppm(trunc)
            good = Path(tmp) / "good.ppm"
            good.write_bytes(b"P6\n1 1\n255\n\xff\x00\x00")
            self.assertEqual(mt.analyse_ppm(good)["nonblack_fraction_sampled"],
                             1.0)

    def _make_release(self, tmp, out_name="rel", extra=(), env=None):
        iso = Path(tmp) / "marock-linux-0.3.0-tails7.19.1-x86_64.iso"
        iso.write_bytes(b"fake iso" * 16)
        argv = [str(REPO / "scripts/release/make-release.sh"),
                "--iso", str(iso), "--version", "0.3.0",
                "--upstream", "7.19.1", "--channel", "experimental",
                "--out", str(Path(tmp) / out_name), *extra]
        return iso, subprocess.run(argv, capture_output=True, text=True,
                                   env={**os.environ, **(env or {})})

    def test_make_release_refuses_signed_dir_and_bad_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "rel"
            out.mkdir()
            (out / "SHA256SUMS.sig").write_bytes(b"x" * 64)
            _, r = self._make_release(tmp)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("signed release dir", r.stderr)
            self.assertFalse((out / "SHA256SUMS").exists())
        with tempfile.TemporaryDirectory() as tmp:
            _, r = self._make_release(
                tmp, extra=["--source-commit", "not a commit!!"])
            self.assertNotEqual(r.returncode, 0)
            _, r = self._make_release(
                tmp, env={"SOURCE_DATE_EPOCH": "abc"})
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("SOURCE_DATE_EPOCH", r.stderr)

    def test_sign_refuses_key_via_symlinked_dir_into_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            iso, r = self._make_release(tmp)
            self.assertEqual(r.returncode, 0, r.stderr)
            link = Path(tmp) / "link"
            os.symlink(REPO, link)
            r = subprocess.run(
                [str(REPO / "scripts/release/sign-release.sh"),
                 "--dir", str(Path(tmp) / "rel"),
                 "--key", str(link / "README.md"),
                 "--key-id", "marock-release-2026", "--dry-run"],
                capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("INSIDE the repo", r.stderr)

    def test_verify_pubkey_without_pin_never_claims_pinned(self):
        with tempfile.TemporaryDirectory() as tmp:
            iso, r = self._make_release(tmp)
            self.assertEqual(r.returncode, 0, r.stderr)
            priv, pub = Path(tmp) / "k.pem", Path(tmp) / "k.pub"
            subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519",
                            "-out", str(priv)], check=True,
                           capture_output=True)
            os.chmod(priv, 0o600)
            subprocess.run(["openssl", "pkey", "-in", str(priv),
                            "-pubout", "-out", str(pub)], check=True,
                           capture_output=True)
            rel = str(Path(tmp) / "rel")
            r = subprocess.run(
                [str(REPO / "scripts/release/sign-release.sh"),
                 "--dir", rel, "--key", str(priv),
                 "--key-id", "marock-release-2026"],
                capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            # Signed dir + --allow-unsigned + unpinned pubkey must fail,
            # not print "fingerprint pinned".
            r = subprocess.run(
                [str(REPO / "scripts/release/verify-release.sh"),
                 "--iso", str(iso), "--dir", rel,
                 "--allow-unsigned", "--pubkey", str(pub)],
                capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertNotIn("fingerprint pinned", r.stdout)

    def test_manifest_empty_argv_and_typos_run_nothing(self):
        # Empty argv used to execute the script bare; a typo'd key
        # silently degraded to guessed argv. Both must fail closed.
        for entry in ({"argv": []}, {"arg": ["--dry-run"]},
                      {"argv": ["--dry-run"], "skip": "x"},
                      {"skip": ""}):
            with tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                write(repo / "x.sh",
                      "#!/bin/bash\n# --dry-run\ntouch RAN\nexit 0\n")
                write(repo / "tests" / "harness" / "dry-run-manifest.json",
                      json.dumps({"scripts": {"x.sh": entry}}))
                r = mt.run_dry_runs(repo, timeout=10)
                self.assertEqual(r["status"], "error", entry)
                self.assertEqual(r["runs"], [])
        self.assertEqual(mt.run_dry_runs(Path("/tmp"), timeout=0)["status"],
                         "error")

    def test_qemu_nonpositive_timeout_never_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            iso = Path(tmp) / "d.iso"; iso.write_bytes(b"\x00" * 1024)
            for kw in ({"timeout": 0}, {"timeout": -5},
                       {"timeout": 5, "memory_mb": 0},
                       {"timeout": 5, "expect": "([bad"}):
                self.assertEqual(mt.run_qemu_boot(iso, **kw)["status"],
                                 "error", kw)

    def test_make_release_empty_iso_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            iso = Path(tmp) / "marock-linux-0.3.0-tails7.19.1-x86_64.iso"
            iso.write_bytes(b"")
            r = subprocess.run(
                [str(REPO / "scripts/release/make-release.sh"),
                 "--iso", str(iso), "--version", "0.3.0",
                 "--upstream", "7.19.1", "--channel", "experimental",
                 "--out", str(Path(tmp) / "rel")],
                capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("empty", r.stderr)
            self.assertFalse((Path(tmp) / "rel").exists())

    def test_verify_present_but_bad_optional_files_fail(self):
        # Dangling symlink / directory at .sig or manifest path used
        # to be treated as "absent" and pass as plain unsigned.
        with tempfile.TemporaryDirectory() as tmp:
            iso, r = self._make_release(tmp)
            self.assertEqual(r.returncode, 0, r.stderr)
            rel = Path(tmp) / "rel"
            verify = [str(REPO / "scripts/release/verify-release.sh"),
                      "--iso", str(iso), "--dir", str(rel),
                      "--allow-unsigned"]
            self.assertEqual(subprocess.run(
                verify, capture_output=True, text=True).returncode, 0)
            os.symlink("/nonexistent-xyz", rel / "update-manifest.json")
            self.assertNotEqual(subprocess.run(
                verify, capture_output=True, text=True).returncode, 0)
            (rel / "update-manifest.json").unlink()
            (rel / "SHA256SUMS.sig").mkdir()
            self.assertNotEqual(subprocess.run(
                verify, capture_output=True, text=True).returncode, 0)
            # Pin without pubkey must not be silently ignored.
            r = subprocess.run(verify + ["--fingerprint", "0" * 64],
                               capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)

    def test_verify_signed_must_be_boolean(self):
        with tempfile.TemporaryDirectory() as tmp:
            iso, r = self._make_release(tmp)
            self.assertEqual(r.returncode, 0, r.stderr)
            meta_p = Path(tmp) / "rel" / "release-metadata.json"
            meta = json.loads(meta_p.read_text()); meta["signed"] = "true"
            meta_p.write_text(json.dumps(meta))
            r = subprocess.run(
                [str(REPO / "scripts/release/verify-release.sh"),
                 "--iso", str(iso), "--dir", str(Path(tmp) / "rel"),
                 "--allow-unsigned"], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("not a boolean", r.stderr)

    def test_sign_refuses_noncanonical_relabel_and_dangling_sig(self):
        with tempfile.TemporaryDirectory() as tmp:
            iso = Path(tmp) / "whatever.iso"; iso.write_bytes(b"x" * 64)
            rel = Path(tmp) / "rel"
            r = subprocess.run(
                [str(REPO / "scripts/release/make-release.sh"),
                 "--iso", str(iso), "--version", "9.9.9",
                 "--upstream", "7.19.1", "--channel", "stable",
                 "--out", str(rel)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            priv = Path(tmp) / "k.pem"
            subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519",
                            "-out", str(priv)], check=True,
                           capture_output=True)
            os.chmod(priv, 0o600)
            sign = [str(REPO / "scripts/release/sign-release.sh"),
                    "--dir", str(rel), "--key", str(priv),
                    "--key-id", "marock-release-2026", "--dry-run"]
            r = subprocess.run(sign, capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("not canonical", r.stderr)
            self.assertFalse((rel / "SHA256SUMS.sig").exists())

    def test_spdx_bom_xml_and_unreadable_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "logo.svg").write_bytes(
                b"\xef\xbb\xbf<?xml version=\"1.0\"?>\n<svg/>\n")
            r = subprocess.run(
                ["python3", str(REPO / "scripts/add-spdx-headers.py"),
                 "--root", tmp], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            lines = (root / "logo.svg").read_text(
                encoding="utf-8-sig").splitlines()
            self.assertTrue(lines[0].startswith("<?xml"), lines)
            self.assertIn("SPDX-License-Identifier", lines[1])

    def test_spdx_missing_root_fails(self):
        r = subprocess.run(
            ["python3", str(REPO / "scripts/add-spdx-headers.py"),
             "--root", "/nonexistent-marock-xyz", "--check"],
            capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
