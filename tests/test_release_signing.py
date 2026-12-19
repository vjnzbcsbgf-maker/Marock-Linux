#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Release signing tooling: fail-closed sign/verify + updates pin.

Uses a THROWAWAY Ed25519 key generated in a temp dir. It is not, and
must never become, a Marock release key: the real key only exists after
Mario's offline ceremony (docs/product/release-signing-ceremony.md).
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SIGN = os.path.join(ROOT, "scripts", "release", "sign-release.sh")
VERIFY = os.path.join(ROOT, "scripts", "release", "verify-release.sh")
MAKE = os.path.join(ROOT, "scripts", "release", "make-release.sh")
KEY_ID = "marock-release-2026"
ISO_NAME = "marock-linux-0.3.0-tails7.19.1-x86_64.iso"

sys.path.insert(0, os.path.join(
    ROOT, "apps", "rootfs", "usr", "local", "lib"))
from marock import updates  # noqa: E402


def run(argv, **kw):
    return subprocess.run(argv, capture_output=True, text=True, **kw)


class ReleaseFixture(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        d = self.td.name
        self.priv = os.path.join(d, "throwaway-key.pem")
        self.pub = os.path.join(d, "throwaway-key.pub")
        run(["openssl", "genpkey", "-algorithm", "ed25519",
             "-out", self.priv], check=True)
        os.chmod(self.priv, 0o600)
        run(["openssl", "pkey", "-in", self.priv, "-pubout",
             "-out", self.pub], check=True)
        der = subprocess.run(
            ["openssl", "pkey", "-pubin", "-in", self.pub,
             "-outform", "DER"], capture_output=True, check=True).stdout
        self.fingerprint = hashlib.sha256(der).hexdigest()
        self.key_id_file = os.path.join(d, "release-key.id")
        with open(self.key_id_file, "w", encoding="utf-8") as fh:
            fh.write(KEY_ID + "\n")
        self.iso = os.path.join(d, ISO_NAME)
        with open(self.iso, "wb") as fh:
            fh.write(b"fake marock iso bytes" * 64)
        self.rel = os.path.join(d, "v0.3.0")
        r = run([MAKE, "--iso", self.iso, "--version", "0.3.0",
                 "--upstream", "7.19.1", "--channel", "experimental",
                 "--out", self.rel])
        self.assertEqual(r.returncode, 0, r.stderr)

    def sign(self, *extra, key=None, key_id=KEY_ID):
        return run([SIGN, "--dir", self.rel, "--key", key or self.priv,
                    "--key-id", key_id, *extra])

    def verify(self, *extra):
        return run([VERIFY, "--iso", self.iso, "--dir", self.rel, *extra])

    def verify_signed(self, **kw):
        return self.verify("--pubkey", kw.get("pub", self.pub),
                           "--fingerprint",
                           kw.get("fp", self.fingerprint),
                           "--key-id", kw.get("key_id", KEY_ID))

    def manifest(self, **over):
        with open(self.iso, "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        m = {
            "schema_version": 1, "product": "marock-linux",
            "channel": "experimental", "version": "0.3.0-experimental",
            "security_version": 3, "tails_base": "7.19.1",
            "released_utc": "2026-12-17T00:00:00Z",
            "expires_utc": "2027-06-17T00:00:00Z",
            "key_id": KEY_ID,
            "artifacts": [{"name": ISO_NAME, "kind": "iso",
                           "url": "https://example.invalid/" + ISO_NAME,
                           "sha256": digest,
                           "size": os.path.getsize(self.iso)}],
        }
        m.update(over)
        return m


class TestSignVerifyRoundtrip(ReleaseFixture):
    def test_happy_path(self):
        r = self.sign("--pubkey", self.pub)
        self.assertEqual(r.returncode, 0, r.stderr)
        for name in ("SHA256SUMS.sig", "release-metadata.json.sig"):
            self.assertEqual(
                os.path.getsize(os.path.join(self.rel, name)), 64)
        with open(os.path.join(self.rel, "release-metadata.json")) as fh:
            meta = json.load(fh)
        self.assertTrue(meta["signed"])
        self.assertEqual(meta["signing_key_id"], KEY_ID)
        self.assertEqual(meta["signing_key_fingerprint_sha256"],
                         self.fingerprint)
        r = self.verify_signed()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("signed release, fingerprint pinned", r.stdout)

    def test_fingerprint_grouped_uppercase_accepted(self):
        self.assertEqual(self.sign().returncode, 0)
        grouped = ":".join(
            self.fingerprint.upper()[i:i + 4]
            for i in range(0, 64, 4))
        r = self.verify("--pubkey", self.pub, "--fingerprint", grouped)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_update_manifest_envelope_roundtrip(self):
        mpath = os.path.join(self.td.name, "manifest.json")
        with open(mpath, "w", encoding="utf-8") as fh:
            json.dump(self.manifest(), fh)
        r = self.sign("--update-manifest", mpath)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.verify_signed()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("update-manifest.json signature valid", r.stdout)
        # And the in-image checker accepts the same envelope.
        with open(os.path.join(self.rel, "update-manifest.json"),
                  "rb") as fh:
            envelope = fh.read()
        with tempfile.TemporaryDirectory() as sd:
            r2 = updates.check(
                fetch=lambda url: envelope, pubkey_path=self.pub,
                key_id_path=self.key_id_file, state_dir=sd,
                persistence_dir=os.path.join(sd, "nope"),
                now=datetime(2026, 12, 18, tzinfo=timezone.utc))
        self.assertTrue(r2["ok"], r2)
        self.assertTrue(r2["signature_verified"])


class TestVerifyFailClosed(ReleaseFixture):
    def test_unsigned_refused_by_default(self):
        r = self.verify_signed()
        self.assertNotEqual(r.returncode, 0)
        r = self.verify()  # no pubkey/fingerprint at all
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Refusing to guess", r.stderr)

    def test_allow_unsigned_is_labeled_unsigned(self):
        r = self.verify("--allow-unsigned")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("UNSIGNED, not authenticated", r.stdout)
        self.assertNotIn("signed release", r.stdout)

    def test_signed_claim_without_sigs_fails_even_allow_unsigned(self):
        self.assertEqual(self.sign().returncode, 0)
        os.unlink(os.path.join(self.rel, "SHA256SUMS.sig"))
        r = self.verify("--allow-unsigned")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("treating", r.stderr)

    def test_tampered_sums_metadata_and_iso_fail(self):
        self.assertEqual(self.sign().returncode, 0)
        sums = os.path.join(self.rel, "SHA256SUMS")
        with open(sums) as fh:
            original = fh.read()
        with open(sums, "w") as fh:
            fh.write("0" * 64 + original[64:])
        self.assertNotEqual(self.verify_signed().returncode, 0)
        with open(sums, "w") as fh:
            fh.write(original)
        with open(self.iso, "ab") as fh:
            fh.write(b"tamper")
        self.assertNotEqual(self.verify_signed().returncode, 0)

    def test_wrong_key_and_wrong_fingerprint_fail(self):
        self.assertEqual(self.sign().returncode, 0)
        other_priv = os.path.join(self.td.name, "other.pem")
        other_pub = os.path.join(self.td.name, "other.pub")
        run(["openssl", "genpkey", "-algorithm", "ed25519",
             "-out", other_priv], check=True)
        run(["openssl", "pkey", "-in", other_priv, "-pubout",
             "-out", other_pub], check=True)
        # Attacker's key + attacker's fingerprint: sigs don't verify.
        der = subprocess.run(
            ["openssl", "pkey", "-pubin", "-in", other_pub,
             "-outform", "DER"], capture_output=True, check=True).stdout
        r = self.verify_signed(pub=other_pub,
                               fp=hashlib.sha256(der).hexdigest())
        self.assertNotEqual(r.returncode, 0)
        # Real key but fingerprint the user did not confirm: pin fails.
        r = self.verify_signed(fp="0" * 64)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("fingerprint mismatch", r.stderr)
        # Wrong expected key_id.
        r = self.verify_signed(key_id="marock-release-2099")
        self.assertNotEqual(r.returncode, 0)

    def test_malformed_sums_fail(self):
        with open(os.path.join(self.rel, "SHA256SUMS"), "a") as fh:
            fh.write("not-a-checksum-line\n")
        self.assertNotEqual(
            self.verify("--allow-unsigned").returncode, 0)


class TestSignRefusals(ReleaseFixture):
    def assert_unsigned_and_clean(self):
        with open(os.path.join(self.rel, "release-metadata.json")) as fh:
            meta = json.load(fh)
        self.assertFalse(meta["signed"])
        for name in os.listdir(self.rel):
            self.assertFalse(name.endswith(".sig"), name)
            self.assertFalse(name.startswith(".sign-stage"), name)

    def test_refuses_missing_key_and_bad_key_id(self):
        r = self.sign(key=os.path.join(self.td.name, "nope.pem"))
        self.assertNotEqual(r.returncode, 0)
        r = self.sign(key_id="whatever")
        self.assertNotEqual(r.returncode, 0)
        self.assert_unsigned_and_clean()

    def test_refuses_key_inside_repo(self):
        r = self.sign(key=os.path.join(ROOT, "releases", "README.md"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("INSIDE the repo", r.stderr)
        self.assert_unsigned_and_clean()

    def test_refuses_open_permissions_and_symlink(self):
        os.chmod(self.priv, 0o644)
        self.assertNotEqual(self.sign().returncode, 0)
        os.chmod(self.priv, 0o600)
        link = os.path.join(self.td.name, "link.pem")
        os.symlink(self.priv, link)
        self.assertNotEqual(self.sign(key=link).returncode, 0)
        self.assert_unsigned_and_clean()

    def test_refuses_non_ed25519_and_pubkey_mismatch(self):
        ec = os.path.join(self.td.name, "ec.pem")
        run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
             "ec_paramgen_curve:P-256", "-out", ec], check=True)
        os.chmod(ec, 0o600)
        r = self.sign(key=ec)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not Ed25519", r.stderr)
        other_pub = os.path.join(self.td.name, "other.pub")
        shutil.copy(self.pub, other_pub)
        with open(other_pub, "a") as fh:
            fh.write("\n")  # same key, still fine; now make a real mismatch
        r = self.sign("--pubkey", os.path.join(ROOT, "README.md"))
        self.assertNotEqual(r.returncode, 0)
        self.assert_unsigned_and_clean()

    def test_refuses_resign_and_overwrite(self):
        self.assertEqual(self.sign().returncode, 0)
        r = self.sign()
        self.assertNotEqual(r.returncode, 0)

    def test_refuses_bad_update_manifest(self):
        mpath = os.path.join(self.td.name, "manifest.json")
        with open(mpath, "w", encoding="utf-8") as fh:
            json.dump(self.manifest(key_id="marock-release-2099"), fh)
        r = self.sign("--update-manifest", mpath)
        self.assertNotEqual(r.returncode, 0)
        self.assert_unsigned_and_clean()
        self.assertFalse(os.path.exists(
            os.path.join(self.rel, "update-manifest.json")))

    def test_dry_run_writes_nothing(self):
        r = run([SIGN, "--dir", self.rel, "--key",
                 os.path.join(self.td.name, "absent.pem"),
                 "--key-id", KEY_ID, "--dry-run"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("nothing written", r.stdout)
        self.assert_unsigned_and_clean()


class TestUpdatesPinFailClosed(ReleaseFixture):
    def envelope(self, manifest):
        mpath = os.path.join(self.td.name, "manifest.json")
        with open(mpath, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh)
        r = self.sign("--update-manifest", mpath)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(self.rel, "update-manifest.json"),
                  "rb") as fh:
            return fh.read()

    def test_no_pin_fails_before_fetch(self):
        def fetch(url):
            raise AssertionError("fetch must not happen without a pin")
        with tempfile.TemporaryDirectory() as sd:
            r = updates.check(
                fetch=fetch, pubkey_path=self.pub,
                key_id_path=os.path.join(sd, "absent.id"),
                state_dir=sd, persistence_dir=os.path.join(sd, "nope"))
        self.assertFalse(r["ok"])
        self.assertIn("no release key pinned", r["error"])

    def test_manifest_key_id_must_match_pin(self):
        # Signed by the pinned key but claiming another key_id: the
        # signature is valid, the pin still refuses it.
        env = self.envelope(self.manifest())
        # Re-sign a manifest whose key_id differs is refused by
        # sign-release.sh, so forge the claim post-signing instead:
        data = json.loads(env)
        data["manifest"]["key_id"] = "marock-release-2099"
        with tempfile.TemporaryDirectory() as sd:
            r = updates.check(
                fetch=lambda url: json.dumps(data).encode(),
                pubkey_path=self.pub, key_id_path=self.key_id_file,
                state_dir=sd, persistence_dir=os.path.join(sd, "nope"),
                now=datetime(2026, 12, 18, tzinfo=timezone.utc))
        self.assertFalse(r["ok"])
        self.assertIn("key_id", r["error"])

    def test_validate_hardening(self):
        base = self.manifest()
        bad = [
            dict(base, schema_version=True),
            dict(base, notes_url="http://example.invalid/notes"),
            dict(base, tails_base="not-a-version"),
            dict(base, expires_utc=base["released_utc"]),
            dict(base, artifacts=[dict(base["artifacts"][0], size=True)]),
            dict(base, artifacts=[dict(base["artifacts"][0], name="..")]),
            dict(base, artifacts=base["artifacts"] * 2),
        ]
        for m in bad:
            with self.assertRaises(ValueError, msg=str(m)):
                updates.validate_manifest(m, "experimental")
        stable = dict(base, channel="stable")
        with self.assertRaises(ValueError):
            updates.validate_manifest(stable, "stable")

    def test_verify_artifact_size(self):
        with open(self.iso, "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        size = os.path.getsize(self.iso)
        self.assertTrue(
            updates.verify_artifact(self.iso, digest, size)["ok"])
        self.assertFalse(
            updates.verify_artifact(self.iso, digest, size + 1)["ok"])


if __name__ == "__main__":
    unittest.main()
