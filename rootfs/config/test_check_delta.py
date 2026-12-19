#!/usr/bin/env python3
"""Regression tests for check_delta.py policy bypasses."""
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
GOOD = (HERE / "packages.delta.yaml").read_text(encoding="utf-8")
FS = HERE / "filesystem.yaml"


def run(text):
    with tempfile.TemporaryDirectory() as d:
        delta = pathlib.Path(d, "packages.delta.yaml")
        delta.write_text(text, encoding="utf-8")
        return subprocess.run(
            [sys.executable, str(HERE / "check_delta.py"),
             str(delta), str(FS)], capture_output=True, text=True)


class T(unittest.TestCase):
    def test_current_file_passes(self):
        r = subprocess.run([sys.executable, str(HERE / "check_delta.py")],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_duplicate_remove_key_rejected(self):
        # YAML last-wins: a second remove: would smuggle removals past a
        # checker that only looked for the empty first one.
        r = run(GOOD + '\nremove: ["tor"]\n')
        self.assertNotEqual(r.returncode, 0, r.stdout)

    def test_unquoted_forbidden_package_rejected(self):
        bad = GOOD.replace('package: "nftables"', "package: openssh-server")
        r = run(bad)
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertIn("forbidden", r.stdout)

    def test_field_must_be_in_own_block(self):
        # Dropping verify: from one block must fail even though the other
        # block (and the word elsewhere) still contains "verify:".
        bad = GOOD.replace(
            "    verify: \"dpkg-query -W -f='${Package} ${Version} "
            "${Architecture}\\\\n' nftables\"\n", "")
        self.assertNotEqual(bad, GOOD)
        r = run(bad)
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertIn("nftables lacks", r.stdout)

    def test_noncanonical_top_key_spellings_rejected(self):
        # YAML accepts quoted keys / "key :" and duplicate keys are
        # last-wins: both spellings smuggled a removal list past the
        # exact-match checks.
        for bad in (GOOD + '\n"remove": ["tor"]\n',
                    GOOD + "\nremove : [\"tor\"]\n",
                    GOOD.replace("add:\n",
                                 "add: [{package: openssh-server}]\n")):
            r = run(bad)
            self.assertNotEqual(r.returncode, 0, r.stdout)

    def test_version_pin_in_comment_does_not_count(self):
        bad = GOOD.replace('version: "7.19.1"', 'version: "9.9.9"')
        bad += '\n# version: "7.19.1"\n'
        self.assertNotEqual(run(bad).returncode, 0)

    def test_empty_quoted_field_rejected(self):
        bad = GOOD.replace('verify: "dpkg-query',
                           'verify: "" # dpkg-query', 1)
        self.assertNotEqual(bad, GOOD)
        self.assertNotEqual(run(bad).returncode, 0)

    def test_package_outside_add_rejected(self):
        bad = GOOD + '\n  - package: "htop"\n'
        r = run(bad)
        self.assertNotEqual(r.returncode, 0, r.stdout)


if __name__ == "__main__":
    unittest.main()
