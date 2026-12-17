#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Secret scan gate: no credentials may ever land in the Marock repo.

Marock is a privacy product whose release/update signing keys are, by
design, generated offline by the maintainer and never committed
(docs/product/updates.md).  This test is the tripwire that keeps that
true: it scans every text file in the tree (build artifacts and caches
excluded) for private-key blocks, well-known token formats, credentials
embedded in URLs, literal Authorization headers, and hardcoded
password/passphrase/secret assignments.

Run:  python3 tests/test_no_secrets.py
      python3 -m unittest tests.test_no_secrets   (from repo root)

Findings are reported as path:line + rule name only -- the matched value
is never printed, so a failure log cannot itself leak the secret.

Allowlist policy: an entry is (relative path, sha256 of the exact
value).  If the value changes, the test fails again and a human must
re-review.  Never allowlist a real credential: rotate it, purge it from
history, and only then discuss the test.
"""
import hashlib
import os
import re
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SELF = os.path.abspath(__file__)

SKIP_DIRS = {".git", ".cache", "__pycache__", "node_modules"}
SKIP_PATHS = {os.path.join("build", "out"),
              os.path.join("releases", "artifacts")}
BINARY_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".iso", ".img",
               ".ppm", ".pyc", ".so", ".o", ".a", ".zip", ".gz", ".xz",
               ".bz2", ".zst", ".pdf", ".woff", ".woff2", ".ttf", ".otf"}
MAX_BYTES = 2 * 1024 * 1024

# Files that must never be committed, whatever their content.
FORBIDDEN_NAME = re.compile(
    r"(^id_(rsa|ed25519|ecdsa|dsa)(\..*)?$)"
    r"|(\.(key|pem|p12|pfx|kdbx|keystore|jks|agekey)$)"
    r"|(^\.env($|\.(?!example$|sample$|template$)))"
    r"|(passphrase)",
    re.IGNORECASE)

TOKEN_RULES = [
    ("private-key-block",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?"
                r"PRIVATE KEY(?: BLOCK)?-----")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token",
     re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{36,}"
                r"|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("gitlab-token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("stripe-live-key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{16,}\b")),
    ("openai-style-key",
     re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_\-]{32,}\b")),
    ("npm-token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("age-secret-key", re.compile(r"\bAGE-SECRET-KEY-1[0-9A-Z]{58}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"
                       r"\.[A-Za-z0-9_\-]{10,}\b")),
    ("url-credentials",
     re.compile(r"://(?P<user>[^/\s:@'\"]+):(?P<pw>[^/\s:@'\"]+)@")),
    ("authorization-header",
     re.compile(r"Authorization:\s*(?:Bearer|Basic)\s+"
                r"(?P<val>[A-Za-z0-9._~+/=\-]{12,})")),
]

ASSIGN_RULE = re.compile(
    r"""(?ix)
    \b(?:password|passwd|passphrase|secret|token|api[_-]?key
        |access[_-]?key|private[_-]?key|client[_-]?secret)
    \b["']?\s*[:=]\s*["'](?P<val>[^"'\n]{8,})["']
    """)

# Values that are obviously not real credentials.
DUMMY_MARKERS = (
    "example", "dummy", "fake", "fixture", "placeholder", "changeme",
    "sample", "whatever", "hunter2", "passphrase", "password", "secret",
    "your-", "your_", "<", "${", "{{", "xxxx", "todo", "redacted",
    "not-a-real", "test-", "-test", "demo",
)

# Exact reviewed fixtures: (relative path, sha256(value)).
ALLOWLIST = {
    # Killswitch encrypted-log test fixture passphrase (invented for the
    # test, protects nothing).
    (os.path.join("tests", "apps", "test_killswitch.py"),
     "dba205a2b36ad38ca742b04cb49a41cc7ec1286aa9175a91b1f5a3ab6093422e"),
    # Backup wrong-passphrase fixture (invented, must fail verification).
    (os.path.join("tests", "apps", "test_backup.py"),
     "59ee6fb5047c8a549296ee980104ae2708654b3bfe00fd58a1ec597432e7e09c"),
    # Daemon-security validation fixtures (invented passphrases sent to
    # mocked modules, protect nothing).
    (os.path.join("tests", "apps", "test_daemon_security.py"),
     "ba2484f516d24caffddfaf90a5169409f2d14e8e8f4c343031384006f72daa43"),
    (os.path.join("tests", "apps", "test_daemon_security.py"),
     "476319a0e07d251e40c13b0d1154ce3c834e8da2710737ccfd086e5de2862e38"),
    (os.path.join("tests", "apps", "test_daemon_security.py"),
     "d83cf5591594809797432ce7f25d8053129250c2dd160d379e1b14f0c9a9ed6e"),
}


def _is_dummy(value):
    low = value.lower()
    return any(marker in low for marker in DUMMY_MARKERS)


def scan_text(relpath, text):
    """Return [(relpath, lineno, rule)] -- never the matched value."""
    findings = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for rule, pattern in TOKEN_RULES:
            m = pattern.search(line)
            if not m:
                continue
            if rule == "url-credentials" and (
                    _is_dummy(m.group("pw"))
                    or m.group("user") in ("user", "username")):
                continue
            if rule == "authorization-header" and _is_dummy(m.group("val")):
                continue
            findings.append((relpath, lineno, rule))
        m = ASSIGN_RULE.search(line)
        if m:
            value = m.group("val")
            digest = hashlib.sha256(value.encode()).hexdigest()
            if not _is_dummy(value) and (relpath, digest) not in ALLOWLIST:
                findings.append((relpath, lineno, "hardcoded-secret"))
    return findings


def iter_repo_files(root=ROOT):
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root)
        dirnames[:] = [d for d in dirnames
                       if d not in SKIP_DIRS
                       and os.path.join(rel_dir, d) not in SKIP_PATHS]
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            if os.path.abspath(path) == SELF:
                continue
            yield os.path.relpath(path, root), path


def scan_repo(root=ROOT):
    findings = []
    scanned = 0
    for relpath, path in iter_repo_files(root):
        if FORBIDDEN_NAME.search(os.path.basename(relpath)):
            findings.append((relpath, 0, "forbidden-filename"))
            continue
        if os.path.splitext(relpath)[1].lower() in BINARY_EXTS:
            continue
        try:
            if os.path.getsize(path) > MAX_BYTES:
                continue
            with open(path, "rb") as fh:
                raw = fh.read()
        except OSError:
            continue
        if b"\x00" in raw:
            continue
        scanned += 1
        findings.extend(scan_text(relpath, raw.decode("utf-8", "replace")))
    return findings, scanned


class TestNoSecretsInRepo(unittest.TestCase):
    def test_repo_has_no_secrets(self):
        findings, scanned = scan_repo()
        self.assertGreater(scanned, 100, "scan covered suspiciously "
                                         "few files; walk is broken")
        self.assertEqual(
            findings, [],
            "possible secrets committed (path:line rule): "
            + ", ".join(f"{p}:{n} {r}" for p, n, r in findings)
            + " -- rotate the credential first, then purge it; "
              "never just allowlist it")

    def test_gitignore_covers_key_material(self):
        with open(os.path.join(ROOT, ".gitignore")) as fh:
            ignored = fh.read()
        for needle in ("*.key", "*.pem", ".env"):
            self.assertIn(needle, ignored,
                          f".gitignore must cover {needle}")


class TestScannerItself(unittest.TestCase):
    """Synthetic secrets are built by concatenation so this file never
    contains a literal credential for other scanners to flag."""

    def test_detects_token_formats(self):
        samples = [
            "-----BEGIN " + "PRIVATE KEY-----",
            "AKIA" + "A" * 16,
            "ghp_" + "a" * 36,
            "github_pat_" + "b" * 50,
            "xoxb-" + "1" * 12,
            "sk_live_" + "c" * 24,
            "https://admin:" + "Tr0ub4dorReal9" + "@example.org/",
            "Authorization: Bearer " + "d" * 24,
            'password = "' + "correct-horse-9" + '"',
        ]
        for sample in samples:
            self.assertTrue(scan_text("x.py", sample),
                            f"scanner missed: {sample[:24]}...")

    def test_ignores_placeholders_and_fixtures(self):
        samples = [
            'passphrase = "a-long-enough-passphrase"',
            'secret = "super-secret-passphrase-123"',
            "https://user:password@example.org/",
            "Authorization: Bearer ${TOKEN}",
            'token = os.environ["TOKEN"]',
            "passphrase = getpass.getpass()",
        ]
        for sample in samples:
            self.assertEqual(scan_text("x.py", sample), [],
                             f"false positive: {sample[:32]}")

    def test_forbidden_filenames(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("release.key", "id_ed25519", ".env"):
                with open(os.path.join(tmp, name), "w") as fh:
                    fh.write("x\n")
            findings, _ = scan_repo(tmp)
            rules = {rule for _, _, rule in findings}
            self.assertIn("forbidden-filename", rules)
            self.assertEqual(len(findings), 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
