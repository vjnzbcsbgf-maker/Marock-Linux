#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Every Marock source file carries an SPDX GPL-3.0-or-later header.

Gate for scripts/add-spdx-headers.py --check: a new source file without
a header (or with a different license id) fails here until the script
is re-run. Scope/exclusions live in the script's docstring.
"""
import os
import subprocess
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SCRIPT = os.path.join(ROOT, "scripts", "add-spdx-headers.py")


class TestSpdxHeaders(unittest.TestCase):
    def test_all_sources_have_spdx_header(self):
        proc = subprocess.run(
            [sys.executable, SCRIPT, "--root", ROOT, "--check"],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0,
                         proc.stdout + proc.stderr)

    def test_script_is_idempotent_on_itself(self):
        with open(SCRIPT, encoding="utf-8") as fh:
            head = fh.read(512)
        self.assertIn("SPDX-License-Identifier: GPL-3.0-or-later", head)


if __name__ == "__main__":
    unittest.main()
