# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Run the tests/apps suite from CI's existing unit-test step.

The GitHub workflow (which only Mario can edit) runs
`python3 -m unittest discover -s tests/installer` but does not know
about tests/apps yet. This wrapper discovers and runs that suite so
the Marock GUI/daemon/module tests gate every CI build without a
workflow change. Stdlib only; no Gtk, display, network or root needed
(the apps tests mock runners and sockets).
"""
import os
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))
APPS_TESTS = os.path.join(REPO_ROOT, "tests", "apps")


def load_tests(loader, standard_tests, pattern):
    suite = unittest.TestSuite()
    suite.addTests(standard_tests)
    if os.path.isdir(APPS_TESTS):
        # Fresh loader: the outer loader's top_level_dir is
        # tests/installer, which rejects paths outside it.
        apps_loader = unittest.TestLoader()
        suite.addTests(apps_loader.discover(
            APPS_TESTS, pattern="test_*.py", top_level_dir=APPS_TESTS))
    return suite


class TestAppsSuitePresent(unittest.TestCase):
    def test_apps_tests_exist(self):
        self.assertTrue(os.path.isdir(APPS_TESTS),
                        "tests/apps missing; apps suite not gated")
        names = [n for n in os.listdir(APPS_TESTS)
                 if n.startswith("test_") and n.endswith(".py")]
        self.assertGreaterEqual(len(names), 5)


if __name__ == "__main__":
    unittest.main()
