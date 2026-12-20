#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""sign-release.sh / verify-release.sh: tamper + anti-rollback focus.

Complements tests/test_release_signing.py (happy path, key placement,
pin basics) and tests/apps/test_updates.py (manifest schema) with the
adversarial cases those do not cover:

  * tampering with every signed byte-string after signing (sums,
    metadata fields, both detached signatures, the update envelope,
    the ISO at equal size) must fail verification;
  * tampering BEFORE signing (relabeled version/channel, sums/metadata
    disagreement, pre-claimed signing fields, symlinks, inconsistent
    update manifest) must make sign-release.sh refuse, atomically:
    the release directory stays byte-identical, no partial .sig;
  * replay: a genuinely signed OLD release still passes
    verify-release.sh (cryptography alone has no memory), so the
    anti-rollback floor in marock.updates.check() is what must reject
    it once a newer security_version has been seen -- and failed,
    expired, cross-channel or forged manifests must never raise
    (poison) that floor.

Uses THROWAWAY Ed25519 keys generated in a temp dir. They are not, and
must never become, Marock release keys: the real key only exists after
Mario's offline ceremony (docs/product/release-signing-ceremony.md).
"""
import base64
import hashlib
import itertools
import json
import os
import shutil
import stat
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
NOW = datetime(2026, 12, 18, tzinfo=timezone.utc)

sys.path.insert(0, os.path.join(
    ROOT, "apps", "rootfs", "usr", "local", "lib"))
from marock import updates  # noqa: E402


def run(argv):
    # stdin closed + timeout: a regression that makes OpenSSL prompt
    # for a passphrase must fail the test, never hang CI.
    return subprocess.run(argv, capture_output=True, text=True,
                          stdin=subprocess.DEVNULL, timeout=60)


def fingerprint_of(pub):
    der = subprocess.run(
        ["openssl", "pkey", "-pubin", "-in", pub, "-outform", "DER"],
        capture_output=True, check=True).stdout
    return hashlib.sha256(der).hexdigest()


def gen_ed25519(directory, name):
    priv = os.path.join(directory, name + ".pem")
    pub = os.path.join(directory, name + ".pub")
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519",
                    "-out", priv], check=True, capture_output=True)
    os.chmod(priv, 0o600)
    subprocess.run(["openssl", "pkey", "-in", priv, "-pubout",
                    "-out", pub], check=True, capture_output=True)
    return priv, pub


class SignReleaseFixture(unittest.TestCase):
    """One throwaway keypair per class; a fresh release dir per test."""

    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._td.cleanup)
        d = cls._td.name
        cls.priv, cls.pub = gen_ed25519(d, "throwaway")
        cls.fingerprint = fingerprint_of(cls.pub)
        cls.other_priv, cls.other_pub = gen_ed25519(d, "other")
        cls.other_fingerprint = fingerprint_of(cls.other_pub)
        cls.key_id_file = os.path.join(d, "release-key.id")
        with open(cls.key_id_file, "w", encoding="utf-8") as fh:
            fh.write(KEY_ID + "\n")
        cls._envelope_cache = {}

    def setUp(self):
        self.work = tempfile.mkdtemp(dir=self._td.name)
        self._counter = itertools.count()

    # --- release construction -------------------------------------
    def make_release(self, version="0.3.0", channel="experimental",
                     upstream="7.19.1", iso_bytes=None):
        n = next(self._counter)
        base = os.path.join(self.work, "rel%d" % n)
        os.makedirs(base)
        iso_name = ("marock-linux-%s-tails%s-x86_64.iso"
                    % (version, upstream))
        iso = os.path.join(base, iso_name)
        with open(iso, "wb") as fh:
            fh.write(iso_bytes if iso_bytes is not None
                     else (b"fake marock %s " % version.encode()) * 64)
        rel = os.path.join(base, "release")
        r = run([MAKE, "--iso", iso, "--version", version,
                 "--upstream", upstream, "--channel", channel,
                 "--out", rel])
        self.assertEqual(r.returncode, 0, r.stderr)
        return iso, rel

    def manifest(self, iso, version="0.3.0-experimental",
                 security_version=3, channel="experimental", **over):
        with open(iso, "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        m = {
            "schema_version": 1, "product": "marock-linux",
            "channel": channel, "version": version,
            "security_version": security_version,
            "tails_base": "7.19.1",
            "released_utc": "2026-12-17T00:00:00Z",
            "expires_utc": "2027-06-17T00:00:00Z",
            "key_id": KEY_ID,
            "artifacts": [{"name": os.path.basename(iso), "kind": "iso",
                           "url": "https://example.invalid/"
                                  + os.path.basename(iso),
                           "sha256": digest,
                           "size": os.path.getsize(iso)}],
        }
        m.update(over)
        return m

    def sign(self, rel, manifest=None, key=None, key_id=KEY_ID,
             extra=()):
        argv = [SIGN, "--dir", rel, "--key", key or self.priv,
                "--key-id", key_id, *extra]
        if manifest is not None:
            mpath = os.path.join(
                self.work, "manifest%d.json" % next(self._counter))
            with open(mpath, "w", encoding="utf-8") as fh:
                json.dump(manifest, fh)
            argv += ["--update-manifest", mpath]
        return run(argv)

    def sign_ok(self, rel, manifest=None, **kw):
        r = self.sign(rel, manifest, **kw)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r

    def verify(self, iso, rel, *extra):
        return run([VERIFY, "--iso", iso, "--dir", rel, *extra])

    def verify_signed(self, iso, rel, pub=None, fp=None, key_id=KEY_ID):
        return self.verify(iso, rel, "--pubkey", pub or self.pub,
                           "--fingerprint", fp or self.fingerprint,
                           "--key-id", key_id)

    def assert_verify_fails(self, iso, rel, **kw):
        r = self.verify_signed(iso, rel, **kw)
        self.assertNotEqual(r.returncode, 0,
                            "tampered release verified!\n" + r.stdout)
        self.assertNotIn("verification passed", r.stdout)
        return r

    @staticmethod
    def snapshot(rel):
        snap = {}
        for name in sorted(os.listdir(rel)):
            path = os.path.join(rel, name)
            if os.path.islink(path):
                snap[name] = ("symlink", os.readlink(path))
            elif os.path.isfile(path):
                with open(path, "rb") as fh:
                    snap[name] = fh.read()
            else:
                snap[name] = ("other", None)
        return snap

    def restore(self, rel, snap):
        for name in os.listdir(rel):
            path = os.path.join(rel, name)
            if name not in snap:
                os.unlink(path)
        for name, data in snap.items():
            path = os.path.join(rel, name)
            if isinstance(data, tuple):
                if os.path.lexists(path):
                    os.unlink(path)
                if data[0] == "symlink":
                    os.symlink(data[1], path)
            else:
                if os.path.islink(path):
                    os.unlink(path)
                with open(path, "wb") as fh:
                    fh.write(data)

    @staticmethod
    def edit_json(path, mutate):
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        mutate(data)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
        return data

    # --- signed envelopes via sign-release.sh (anti-rollback) -----
    def signed_envelope(self, version="0.3.0", security_version=3,
                        channel="experimental", manifest_version=None,
                        **manifest_over):
        """Envelope bytes produced by the real sign-release.sh.

        Cached per parameter set: Ed25519 is deterministic and the
        bytes are only ever copied/tampered, never mutated in place.
        """
        key = (version, security_version, channel, manifest_version,
               json.dumps(manifest_over, sort_keys=True))
        if key not in self._envelope_cache:
            iso, rel = self.make_release(version=version,
                                         channel=channel)
            m = self.manifest(
                iso,
                version=manifest_version
                        or (version if channel == "stable"
                            else version + "-experimental"),
                security_version=security_version, channel=channel,
                **manifest_over)
            self.sign_ok(rel, m)
            with open(os.path.join(rel, "update-manifest.json"),
                      "rb") as fh:
                self._envelope_cache[key] = fh.read()
        return self._envelope_cache[key]

    def check_envelope(self, envelope, state_dir, persistence_dir=None,
                       version_file=None, channel="experimental"):
        return updates.check(
            channel=channel, fetch=lambda url: envelope,
            pubkey_path=self.pub, key_id_path=self.key_id_file,
            state_dir=state_dir,
            persistence_dir=persistence_dir
                            or os.path.join(state_dir, "nope"),
            version_file=version_file or os.path.join(
                state_dir, "no-version.json"),
            now=NOW)

    def fresh_state(self):
        return tempfile.mkdtemp(dir=self.work)

    @staticmethod
    def floor(state_dir, persistence_dir=None):
        return updates.load_state(
            state_dir,
            persistence_dir or os.path.join(state_dir, "nope")
        )["highest_security_version"]


class TestSignRefusesTamperedInputs(SignReleaseFixture):
    """Pre-signing tamper: refuse, and leave the dir byte-identical."""

    def assert_sign_refused_atomically(self, rel, manifest=None, **kw):
        before = self.snapshot(rel)
        r = self.sign(rel, manifest, **kw)
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.snapshot(rel), before,
                         "failed signing mutated the release dir")
        return r

    def test_metadata_relabeled_before_signing(self):
        variants = {
            "version relabeled": lambda m: m.update(version="9.9.9"),
            "upstream relabeled":
                lambda m: m.update(upstream_tails="9.9"),
            "0.x claims stable": lambda m: m.update(channel="stable"),
            "bogus channel": lambda m: m.update(channel="nightly"),
            "wrong project": lambda m: m.update(project="evil-linux"),
            "wrong arch": lambda m: m.update(architecture="aarch64"),
            "artifact sha forged":
                lambda m: m["artifact"].update(sha256="0" * 64),
            "artifact size zero":
                lambda m: m["artifact"].update(size_bytes=0),
            "artifact size bool":
                lambda m: m["artifact"].update(size_bytes=True),
            "artifact renamed":
                lambda m: m["artifact"].update(filename="evil.iso"),
            "already claims signed": lambda m: m.update(signed=True),
            "signed is string": lambda m: m.update(signed="false"),
            "pre-claimed key id":
                lambda m: m.update(signing_key_id=KEY_ID),
            "pre-claimed fingerprint": lambda m: m.update(
                signing_key_fingerprint_sha256="0" * 64),
            "pre-claimed scheme":
                lambda m: m.update(signature_scheme="ed25519-openssl-raw"),
        }
        for label, mutate in variants.items():
            with self.subTest(label):
                iso, rel = self.make_release()
                self.edit_json(
                    os.path.join(rel, "release-metadata.json"), mutate)
                self.assert_sign_refused_atomically(rel)

    def test_sums_tampered_before_signing(self):
        iso, rel = self.make_release()
        sums = os.path.join(rel, "SHA256SUMS")
        with open(sums, encoding="utf-8") as fh:
            good = fh.read()
        variants = {
            "hash zeroed": "0" * 64 + good[64:],
            "duplicate entry": good + good,
            "extra entry": good + "a" * 64 + "  other.iso\n",
            "path traversal": good[:66] + "../" + good[66:],
            "absolute path": good[:66] + "/" + good[66:],
            "uppercase hash": good[:64].upper() + good[64:],
            "single space": good.replace("  ", " ", 1),
            "empty": "",
            "garbage": "not a checksum line\n",
        }
        # "extra entry" is well-formed sums, but the metadata artifact
        # still matches; signing extra entries is only refused when
        # they break format/duplicates. Drop it from refusals and
        # cover it as a verify-side tamper instead.
        del variants["extra entry"]
        for label, text in variants.items():
            with self.subTest(label):
                with open(sums, "w", encoding="utf-8") as fh:
                    fh.write(text)
                self.assert_sign_refused_atomically(rel)
                with open(sums, "w", encoding="utf-8") as fh:
                    fh.write(good)

    def test_malformed_metadata_json_refused(self):
        iso, rel = self.make_release()
        with open(os.path.join(rel, "release-metadata.json"), "w") as fh:
            fh.write("{not json")
        self.assert_sign_refused_atomically(rel)

    def test_symlinked_inputs_refused(self):
        for name in ("SHA256SUMS", "release-metadata.json"):
            with self.subTest(name):
                iso, rel = self.make_release()
                target = os.path.join(self.work, "target-" + name)
                shutil.move(os.path.join(rel, name), target)
                os.symlink(target, os.path.join(rel, name))
                before = self.snapshot(rel)
                r = self.sign(rel)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(self.snapshot(rel), before)

    def test_preexisting_outputs_refused(self):
        # A planted .sig / envelope (e.g. symlink to somewhere else)
        # must never be overwritten or followed by the publish step.
        for name in ("SHA256SUMS.sig", "release-metadata.json.sig",
                     "update-manifest.json"):
            with self.subTest(name):
                iso, rel = self.make_release()
                victim = os.path.join(self.work, "victim-" + name)
                with open(victim, "wb") as fh:
                    fh.write(b"do not touch")
                os.symlink(victim, os.path.join(rel, name))
                manifest = (self.manifest(iso)
                            if name == "update-manifest.json" else None)
                self.assert_sign_refused_atomically(rel, manifest)
                with open(victim, "rb") as fh:
                    self.assertEqual(fh.read(), b"do not touch")

    def test_inconsistent_update_manifest_refused(self):
        iso, rel = self.make_release()
        variants = {
            "channel mismatch": self.manifest(
                iso, version="0.3.0", channel="stable"),
            "version mismatch": self.manifest(
                iso, version="0.3.1-experimental"),
            "security_version bool":
                self.manifest(iso, security_version=True),
            "security_version zero":
                self.manifest(iso, security_version=0),
            "security_version string":
                self.manifest(iso, security_version="99"),
            "expired before released": self.manifest(
                iso, expires_utc="2026-12-16T00:00:00Z"),
            "http artifact url": self.manifest(iso, artifacts=[{
                "name": os.path.basename(iso), "kind": "iso",
                "url": "http://example.invalid/x.iso",
                "sha256": "a" * 64, "size": 1}]),
        }
        for label, manifest in variants.items():
            with self.subTest(label):
                self.assert_sign_refused_atomically(rel, manifest)

    def test_wrong_or_garbage_key_refused_atomically(self):
        iso, rel = self.make_release()
        # Valid Ed25519 key, but not the one --pubkey pins.
        r = self.assert_sign_refused_atomically(
            rel, extra=("--pubkey", self.other_pub))
        self.assertIn("Wrong key", r.stderr)
        # Garbage key file with strict permissions.
        garbage = os.path.join(self.work, "garbage.pem")
        with open(garbage, "w") as fh:
            fh.write("-----BEGIN PRIVATE KEY-----\nAAAA\n"
                     "-----END PRIVATE KEY-----\n")
        os.chmod(garbage, 0o600)
        self.assert_sign_refused_atomically(rel, key=garbage)
        # RSA key: real key, wrong algorithm.
        rsa = os.path.join(self.work, "rsa.pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA",
                        "-pkeyopt", "rsa_keygen_bits:2048",
                        "-out", rsa], check=True, capture_output=True)
        os.chmod(rsa, 0o600)
        r = self.assert_sign_refused_atomically(rel, key=rsa)
        self.assertIn("not Ed25519", r.stderr)

    def test_dry_run_validates_and_writes_nothing(self):
        iso, rel = self.make_release()
        before = self.snapshot(rel)
        r = self.sign(rel, self.manifest(iso), extra=("--dry-run",))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("update-manifest.json", r.stdout)
        self.assertIn("nothing written", r.stdout)
        self.assertEqual(self.snapshot(rel), before)
        # Dry-run is not a rubber stamp: tampered inputs still fail.
        self.edit_json(os.path.join(rel, "release-metadata.json"),
                       lambda m: m.update(version="9.9.9"))
        r = self.sign(rel, extra=("--dry-run",))
        self.assertNotEqual(r.returncode, 0)

    def test_published_files_shape(self):
        iso, rel = self.make_release()
        self.sign_ok(rel, self.manifest(iso))
        for name in ("SHA256SUMS.sig", "release-metadata.json.sig",
                     "release-metadata.json", "update-manifest.json"):
            mode = stat.S_IMODE(os.stat(os.path.join(rel, name)).st_mode)
            # Published 0644 modulo the caller's umask: owner-readable,
            # never group/other-writable, never executable.
            self.assertTrue(mode & 0o400, (name, oct(mode)))
            self.assertEqual(mode & 0o133, 0, (name, oct(mode)))
        self.assertEqual(sorted(os.listdir(rel)), [
            "SHA256SUMS", "SHA256SUMS.sig", "release-metadata.json",
            "release-metadata.json.sig", "update-manifest.json"])

    def test_manifest_canonicalisation(self):
        # Key order / whitespace in the input manifest must not matter:
        # the signature covers canonical JSON, and Ed25519 is
        # deterministic, so two signings yield identical envelopes.
        iso, rel = self.make_release()
        manifest = self.manifest(iso)
        shuffled = dict(reversed(list(manifest.items())))
        mpath = os.path.join(self.work, "shuffled.json")
        with open(mpath, "w", encoding="utf-8") as fh:
            json.dump(shuffled, fh, indent=4)
        r = run([SIGN, "--dir", rel, "--key", self.priv,
                 "--key-id", KEY_ID, "--update-manifest", mpath])
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(rel, "update-manifest.json"), "rb") as fh:
            envelope = json.load(fh)
        self.assertEqual(envelope["manifest"], manifest)
        self.assertTrue(updates.verify_signature(
            envelope["manifest"], envelope["signature_b64"], self.pub))
        self.assertEqual(
            envelope["signature_b64"],
            json.loads(self.signed_envelope())["signature_b64"])


class TestVerifyRejectsTamper(SignReleaseFixture):
    """Post-signing tamper: every signed artifact, every field."""

    def signed_release(self, with_manifest=True):
        iso, rel = self.make_release()
        self.sign_ok(rel, self.manifest(iso) if with_manifest else None)
        r = self.verify_signed(iso, rel)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return iso, rel

    def test_signature_files_tampered(self):
        iso, rel = self.signed_release(with_manifest=False)
        snap = self.snapshot(rel)

        def flip(name):
            path = os.path.join(rel, name)
            with open(path, "rb") as fh:
                data = bytearray(fh.read())
            data[0] ^= 0x01
            with open(path, "wb") as fh:
                fh.write(bytes(data))

        def truncate(name):
            with open(os.path.join(rel, name), "r+b") as fh:
                fh.truncate(63)

        def extend(name):
            with open(os.path.join(rel, name), "ab") as fh:
                fh.write(b"\x00")

        def zero(name):
            with open(os.path.join(rel, name), "wb") as fh:
                fh.write(b"\x00" * 64)

        def delete(name):
            os.unlink(os.path.join(rel, name))

        def swap():
            a = os.path.join(rel, "SHA256SUMS.sig")
            b = os.path.join(rel, "release-metadata.json.sig")
            with open(a, "rb") as fh:
                data_a = fh.read()
            with open(b, "rb") as fh:
                data_b = fh.read()
            with open(a, "wb") as fh:
                fh.write(data_b)
            with open(b, "wb") as fh:
                fh.write(data_a)

        variants = {}
        for name in ("SHA256SUMS.sig", "release-metadata.json.sig"):
            variants["flip " + name] = lambda n=name: flip(n)
            variants["truncate " + name] = lambda n=name: truncate(n)
            variants["extend " + name] = lambda n=name: extend(n)
            variants["zero " + name] = lambda n=name: zero(n)
            variants["delete " + name] = lambda n=name: delete(n)
        variants["swap sigs"] = swap
        for label, mutate in variants.items():
            with self.subTest(label):
                mutate()
                self.assert_verify_fails(iso, rel)
                # A signed claim with broken sigs must not degrade
                # into an "unsigned" pass either.
                r = self.verify(iso, rel, "--allow-unsigned")
                self.assertNotEqual(r.returncode, 0, label)
                self.restore(rel, snap)

    def test_metadata_fields_tampered(self):
        iso, rel = self.signed_release(with_manifest=False)
        snap = self.snapshot(rel)
        meta_path = os.path.join(rel, "release-metadata.json")
        variants = {
            "version": lambda m: m.update(version="9.9.9"),
            "channel": lambda m: m.update(channel="beta"),
            "channel stable": lambda m: m.update(channel="stable"),
            "upstream": lambda m: m.update(upstream_tails="9.9"),
            "signed false": lambda m: m.update(signed=False),
            "signed string": lambda m: m.update(signed="true"),
            "signed int": lambda m: m.update(signed=1),
            "key id swapped":
                lambda m: m.update(signing_key_id="marock-release-2099"),
            "fingerprint zeroed": lambda m: m.update(
                signing_key_fingerprint_sha256="0" * 64),
            "fingerprint of other key": lambda m: m.update(
                signing_key_fingerprint_sha256=self.other_fingerprint),
            "scheme swapped":
                lambda m: m.update(signature_scheme="rsa-pss"),
            "artifact sha": lambda m: m["artifact"].update(
                sha256="0" * 64),
            "artifact size": lambda m: m["artifact"].update(
                size_bytes=m["artifact"]["size_bytes"] + 1),
            "artifact name": lambda m: m["artifact"].update(
                filename="evil.iso"),
            "extra claim": lambda m: m.update(backdoor=True),
        }
        for label, mutate in variants.items():
            with self.subTest(label):
                self.edit_json(meta_path, mutate)
                self.assert_verify_fails(iso, rel)
                self.restore(rel, snap)

    def test_sums_and_iso_tampered(self):
        iso, rel = self.signed_release(with_manifest=False)
        snap = self.snapshot(rel)
        with open(iso, "rb") as fh:
            iso_bytes = fh.read()
        sums = os.path.join(rel, "SHA256SUMS")
        with open(sums, encoding="utf-8") as fh:
            good_sums = fh.read()

        sums_variants = {
            "extra entry": good_sums + "a" * 64 + "  other.iso\n",
            "duplicate entry": good_sums + good_sums,
            "renamed artifact": good_sums.replace(
                os.path.basename(iso), "evil.iso"),
            "hash of other iso": hashlib.sha256(b"evil").hexdigest()
                                 + good_sums[64:],
            "crlf": good_sums.replace("\n", "\r\n"),
        }
        for label, text in sums_variants.items():
            with self.subTest("sums: " + label):
                with open(sums, "w", encoding="utf-8", newline="") as fh:
                    fh.write(text)
                self.assert_verify_fails(iso, rel)
                self.restore(rel, snap)

        def flip_iso_same_size():
            data = bytearray(iso_bytes)
            data[len(data) // 2] ^= 0x01
            with open(iso, "wb") as fh:
                fh.write(bytes(data))

        def write_iso(data, mode="wb"):
            with open(iso, mode) as fh:
                fh.write(data)

        iso_variants = {
            "byte flipped, same size": flip_iso_same_size,
            "truncated": lambda: write_iso(iso_bytes[:-1]),
            "extended": lambda: write_iso(b"x", "ab"),
            "emptied": lambda: write_iso(b""),
            "replaced with zeros":
                lambda: write_iso(b"\x00" * len(iso_bytes)),
        }
        for label, mutate in iso_variants.items():
            with self.subTest("iso: " + label):
                mutate()
                self.assert_verify_fails(iso, rel)
                with open(iso, "wb") as fh:
                    fh.write(iso_bytes)

    def test_envelope_tampered(self):
        iso, rel = self.signed_release(with_manifest=True)
        snap = self.snapshot(rel)
        env_path = os.path.join(rel, "update-manifest.json")

        def raise_security_version(env):
            env["manifest"]["security_version"] = 99

        def swap_artifact_hash(env):
            env["manifest"]["artifacts"][0]["sha256"] = "0" * 64

        def swap_artifact_url(env):
            env["manifest"]["artifacts"][0]["url"] = \
                "https://evil.invalid/x.iso"

        def extend_expiry(env):
            env["manifest"]["expires_utc"] = "2099-01-01T00:00:00Z"

        def flip_signature(env):
            sig = bytearray(base64.b64decode(env["signature_b64"]))
            sig[0] ^= 0x01
            env["signature_b64"] = base64.b64encode(bytes(sig)).decode()

        def truncate_signature(env):
            sig = base64.b64decode(env["signature_b64"])[:32]
            env["signature_b64"] = base64.b64encode(sig).decode()

        variants = {
            "security_version raised": raise_security_version,
            "artifact hash swapped": swap_artifact_hash,
            "artifact url swapped": swap_artifact_url,
            "expiry extended": extend_expiry,
            "signature flipped": flip_signature,
            "signature truncated": truncate_signature,
            "signature garbage":
                lambda env: env.update(signature_b64="!!!not-b64!!!"),
            "signature removed": lambda env: env.pop("signature_b64"),
            "manifest removed": lambda env: env.pop("manifest"),
            "key id swapped": lambda env: env["manifest"].update(
                key_id="marock-release-2099"),
        }
        for label, mutate in variants.items():
            with self.subTest(label):
                self.edit_json(env_path, mutate)
                self.assert_verify_fails(iso, rel)
                self.restore(rel, snap)
        # Envelope deleted outright: the release dir alone still
        # verifies (envelope is optional there); updates.check is
        # the layer that requires it. Pin that boundary explicitly.
        os.unlink(env_path)
        self.assertEqual(self.verify_signed(iso, rel).returncode, 0)

    def test_cross_release_replay(self):
        # Sums+metadata+sigs transplanted from another genuinely
        # signed release (same version/name, different ISO bytes)
        # must not authenticate this ISO.
        iso_a, rel_a = self.make_release(iso_bytes=b"A" * 4096)
        iso_b, rel_b = self.make_release(iso_bytes=b"B" * 4096)
        self.sign_ok(rel_a)
        self.sign_ok(rel_b)
        self.assertEqual(self.verify_signed(iso_a, rel_a).returncode, 0)
        self.assert_verify_fails(iso_a, rel_b)
        self.assert_verify_fails(iso_b, rel_a)
        # Re-signed-by-attacker: attacker key over tampered sums,
        # presented with the attacker's own fingerprint pin.
        iso_c, rel_c = self.make_release(iso_bytes=b"C" * 4096)
        self.sign_ok(rel_c, key=self.other_priv)
        r = self.verify_signed(iso_c, rel_c, pub=self.other_pub,
                               fp=self.other_fingerprint)
        # Cryptographically consistent under the attacker's pin --
        # which is exactly why the pin must come out-of-band. Under
        # the real pin it must fail.
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assert_verify_fails(iso_c, rel_c)

    def test_pin_argument_discipline(self):
        iso, rel = self.signed_release(with_manifest=False)
        bad_argv = {
            "pubkey without fingerprint":
                ("--pubkey", self.pub),
            "fingerprint without pubkey":
                ("--fingerprint", self.fingerprint),
            "key-id without pubkey": ("--key-id", KEY_ID),
            "allow-unsigned with unpinned pubkey":
                ("--allow-unsigned", "--pubkey", self.pub),
            "short fingerprint":
                ("--pubkey", self.pub, "--fingerprint", "abcd"),
            "non-hex fingerprint":
                ("--pubkey", self.pub, "--fingerprint", "z" * 64),
            "fingerprint of other key":
                ("--pubkey", self.pub,
                 "--fingerprint", self.other_fingerprint),
            "missing pubkey file":
                ("--pubkey", os.path.join(self.work, "nope.pub"),
                 "--fingerprint", self.fingerprint),
        }
        for label, extra in bad_argv.items():
            with self.subTest(label):
                r = self.verify(iso, rel, *extra)
                self.assertNotEqual(r.returncode, 0, r.stdout)
        # Symlinked pubkey and non-Ed25519 pubkey are refused even
        # with a matching fingerprint.
        link = os.path.join(self.work, "link.pub")
        os.symlink(self.pub, link)
        r = self.verify(iso, rel, "--pubkey", link,
                        "--fingerprint", self.fingerprint)
        self.assertNotEqual(r.returncode, 0)
        ec_priv = os.path.join(self.work, "ec.pem")
        ec_pub = os.path.join(self.work, "ec.pub")
        subprocess.run(["openssl", "genpkey", "-algorithm", "EC",
                        "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-out", ec_priv], check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", ec_priv, "-pubout",
                        "-out", ec_pub], check=True, capture_output=True)
        r = self.verify(iso, rel, "--pubkey", ec_pub,
                        "--fingerprint", fingerprint_of(ec_pub))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not a valid Ed25519", r.stderr)

    def test_unsigned_inconsistencies_fail(self):
        # Unsigned metadata + stray signature files: inconsistent dir,
        # not an honest unsigned build.
        iso, rel = self.make_release()
        with open(os.path.join(rel, "SHA256SUMS.sig"), "wb") as fh:
            fh.write(b"\x00" * 64)
        r = self.verify(iso, rel, "--allow-unsigned")
        self.assertNotEqual(r.returncode, 0)
        os.unlink(os.path.join(rel, "SHA256SUMS.sig"))
        # Unsigned dir carrying a signed envelope must not have the
        # envelope silently ignored.
        with open(os.path.join(rel, "update-manifest.json"), "wb") as fh:
            fh.write(self.signed_envelope())
        r = self.verify(iso, rel, "--allow-unsigned")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("update-manifest", r.stderr)

    def test_cli_discipline(self):
        iso, rel = self.make_release()
        self.assertEqual(run([SIGN, "--help"]).returncode, 0)
        self.assertEqual(run([VERIFY, "--help"]).returncode, 0)
        self.assertEqual(run([SIGN, "--bogus"]).returncode, 2)
        self.assertEqual(run([VERIFY, "--bogus"]).returncode, 2)
        self.assertEqual(run([SIGN, "--dir", rel]).returncode, 2)
        self.assertEqual(run([VERIFY, "--iso", iso]).returncode, 2)
        r = self.verify(os.path.join(self.work, "nope.iso"), rel,
                        "--allow-unsigned")
        self.assertNotEqual(r.returncode, 0)
        r = self.verify(iso, os.path.join(self.work, "nope-dir"),
                        "--allow-unsigned")
        self.assertNotEqual(r.returncode, 0)
        # Renamed ISO: sums/metadata name no longer matches.
        renamed = os.path.join(os.path.dirname(iso), "renamed.iso")
        shutil.copy(iso, renamed)
        r = self.verify(renamed, rel, "--allow-unsigned")
        self.assertNotEqual(r.returncode, 0)


class TestAntiRollback(SignReleaseFixture):
    """Old-but-genuinely-signed must lose to the security_version floor."""

    def env_old(self):
        return self.signed_envelope(version="0.3.0", security_version=3)

    def env_new(self):
        return self.signed_envelope(version="0.3.1", security_version=4)

    def test_old_signed_release_passes_crypto_but_not_rollback(self):
        # Boundary pin: verify-release.sh has no memory and accepts
        # the old signed release; updates.check() is the layer that
        # must refuse it after a newer security_version was seen.
        iso, rel = self.make_release(version="0.3.0")
        self.sign_ok(rel, self.manifest(iso, security_version=3))
        self.assertEqual(self.verify_signed(iso, rel).returncode, 0)
        state = self.fresh_state()
        self.assertTrue(
            self.check_envelope(self.env_new(), state)["ok"])
        r = self.check_envelope(self.env_old(), state)
        self.assertFalse(r["ok"], r)
        self.assertIn("ANTI-ROLLBACK", r["error"])
        self.assertEqual(self.floor(state), 4)

    def test_sequence_rise_then_replay_rejected_equal_accepted(self):
        state = self.fresh_state()
        r = self.check_envelope(self.env_old(), state)
        self.assertTrue(r["ok"], r)
        self.assertFalse(r["update_available"])  # == installed 0.3.0/3
        r = self.check_envelope(self.env_new(), state)
        self.assertTrue(r["ok"], r)
        self.assertTrue(r["update_available"])
        self.assertEqual(self.floor(state), 4)
        # Replay of the old envelope, repeatedly: always refused,
        # floor and last-seen version never move backwards.
        for _ in range(2):
            r = self.check_envelope(self.env_old(), state)
            self.assertFalse(r["ok"])
            self.assertIn("ANTI-ROLLBACK", r["error"])
        state_data = updates.load_state(
            state, os.path.join(state, "nope"))
        self.assertEqual(state_data["highest_security_version"], 4)
        self.assertEqual(state_data["last_seen_version"],
                         "0.3.1-experimental")
        # Equal to the floor is not a rollback (idempotent re-check).
        r = self.check_envelope(self.env_new(), state)
        self.assertTrue(r["ok"], r)

    def test_installed_system_floor_without_any_state(self):
        # Fresh state, but the installed system is already at
        # security_version 5: sv4 is a downgrade even if never seen.
        state = self.fresh_state()
        version_file = os.path.join(state, "version.json")
        with open(version_file, "w", encoding="utf-8") as fh:
            json.dump({"version": "0.4.0-experimental",
                       "security_version": 5,
                       "channel": "experimental"}, fh)
        r = self.check_envelope(self.env_new(), state,
                                version_file=version_file)
        self.assertFalse(r["ok"], r)
        self.assertIn("ANTI-ROLLBACK", r["error"])
        self.assertIn("floor 5", r["error"])
        env5 = self.signed_envelope(version="0.4.0", security_version=5)
        r = self.check_envelope(env5, state, version_file=version_file)
        self.assertTrue(r["ok"], r)
        self.assertFalse(r["update_available"])

    def test_persistence_mirror_holds_the_floor(self):
        state = self.fresh_state()
        persistence = self.fresh_state()
        r = self.check_envelope(self.env_new(), state,
                                persistence_dir=persistence)
        self.assertTrue(r["ok"], r)
        # Floor mirrored to both stores...
        for directory in (state, persistence):
            with open(os.path.join(directory, updates.STATE_FILE),
                      encoding="utf-8") as fh:
                self.assertEqual(
                    json.load(fh)["highest_security_version"], 4)
        # ...so wiping/lowering only the session copy (amnesic boot)
        # does not reopen the downgrade.
        with open(os.path.join(state, updates.STATE_FILE), "w") as fh:
            json.dump({"highest_security_version": 0}, fh)
        r = self.check_envelope(self.env_old(), state,
                                persistence_dir=persistence)
        self.assertFalse(r["ok"], r)
        self.assertIn("ANTI-ROLLBACK", r["error"])
        # A persistence floor alone, with no session state at all,
        # also binds.
        fresh = self.fresh_state()
        r = self.check_envelope(self.env_old(), fresh,
                                persistence_dir=persistence)
        self.assertFalse(r["ok"], r)

    def test_corrupt_state_never_lowers_floor_below_installed(self):
        # Garbage / wrong-typed state values are ignored, falling back
        # to the installed system's floor -- never to "accept all".
        for label, content in {
                "garbage": "{not json",
                "bool floor": json.dumps(
                    {"highest_security_version": True}),
                "string floor": json.dumps(
                    {"highest_security_version": "99"}),
                "negative floor": json.dumps(
                    {"highest_security_version": -5}),
                "list": json.dumps([99]),
        }.items():
            with self.subTest(label):
                state = self.fresh_state()
                with open(os.path.join(state, updates.STATE_FILE),
                          "w") as fh:
                    fh.write(content)
                # sv2 is below the installed floor (3) regardless.
                env2 = self.signed_envelope(version="0.2.0",
                                            security_version=2)
                r = self.check_envelope(env2, state)
                self.assertFalse(r["ok"], r)
                self.assertIn("ANTI-ROLLBACK", r["error"])

    def test_failed_manifests_never_poison_the_floor(self):
        # A rejected manifest claiming a huge security_version must
        # not raise the floor: otherwise one forged/expired response
        # would permanently block every legitimate update.
        legit99 = self.signed_envelope(version="0.9.9",
                                       security_version=99)
        expired99 = self.signed_envelope(
            version="0.9.8", security_version=99,
            released_utc="2026-01-01T00:00:00Z",
            expires_utc="2026-06-01T00:00:00Z")
        cross_channel99 = self.signed_envelope(
            version="1.0.0", security_version=99, channel="stable")

        def tampered_sv():
            env = json.loads(self.env_new())
            env["manifest"]["security_version"] = 99
            return json.dumps(env).encode()

        def forged_key_id():
            env = json.loads(legit99)
            env["manifest"]["key_id"] = "marock-release-2099"
            return json.dumps(env).encode()

        poisons = {
            "tampered sv (bad signature)": tampered_sv(),
            "expired": expired99,
            "cross-channel replay": cross_channel99,
            "forged key_id": forged_key_id(),
        }
        for label, poison in poisons.items():
            with self.subTest(label):
                state = self.fresh_state()
                self.assertTrue(
                    self.check_envelope(self.env_new(), state)["ok"])
                r = self.check_envelope(poison, state)
                self.assertFalse(r["ok"], r)
                self.assertEqual(self.floor(state), 4,
                                 "rejected manifest raised the floor")
                # Legitimate next update still accepted afterwards.
                env5 = self.signed_envelope(version="0.3.2",
                                            security_version=5)
                r = self.check_envelope(env5, state)
                self.assertTrue(r["ok"], r)
                self.assertEqual(self.floor(state), 5)

    def test_rollback_via_version_relabel_rejected(self):
        # Higher marketing version, lower security_version: the floor
        # keys on security_version, not on the version string.
        state = self.fresh_state()
        self.assertTrue(self.check_envelope(self.env_new(), state)["ok"])
        relabeled = self.signed_envelope(version="9.9.9",
                                         security_version=3)
        r = self.check_envelope(relabeled, state)
        self.assertFalse(r["ok"], r)
        self.assertIn("ANTI-ROLLBACK", r["error"])


if __name__ == "__main__":
    unittest.main()
