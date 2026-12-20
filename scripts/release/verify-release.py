#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""verify-release.py — public verification of a downloaded Marock release.

Standalone counterpart of verify-release.sh for people who downloaded a
release (ISO/.img + SHA256SUMS + release-metadata.json + signatures) and
want to check it before booting or flashing. It needs only Python 3
(stdlib) and the OpenSSL CLI for Ed25519; it imports nothing from this
repo, touches no network, writes nothing except a private temp dir for
OpenSSL, and NEVER needs or accepts a private key: if the file passed
as --pubkey contains private-key material it is refused outright. The
release private key is offline-only (docs/product/
release-signing-ceremony.md) and, as of this writing, does not exist
yet — no release is signed, so the signed path below is exercised in
tests with throwaway keys only.

Fail-closed rules (exit 0 only if every required check passes):
  * Signatures are REQUIRED by default, and the public key must match
    the fingerprint the user confirmed out-of-band (--fingerprint,
    SHA-256 of the DER public key). A valid signature from some other,
    unpinned key proves nothing; there is no keyring trust and no
    warn-and-continue. Missing --pubkey/--fingerprint is a refusal,
    not a guess.
  * The only escape hatch is the explicit --allow-unsigned, for
    honestly-labeled unsigned experimental builds. It still checks
    hashes and metadata consistency, its result line says UNSIGNED
    (never "authenticated"), and it cannot be combined with a pin:
    ambiguous intent is refused instead of silently downgrading.
  * If metadata claims signed=true but signatures are missing/invalid,
    verification fails even with --allow-unsigned: an inconsistent
    claim is treated as tampering, not as an unsigned build. The
    reverse (signed=false with stray .sig files, or signing fields in
    unsigned metadata) is likewise an inconsistent directory.
  * Every small input (pubkey, SHA256SUMS, metadata, signatures,
    update-manifest envelope) is read ONCE, O_NOFOLLOW, regular-file
    only and size-capped, and exactly those bytes are parsed and
    signature-checked — hashing a multi-GB image takes minutes, and
    re-reading the live files afterwards would let a swap to an old
    genuinely-signed pair bless a malicious image (TOCTOU). The image
    itself is hashed from one open fd and must not change size/mtime
    while hashing.
  * JSON is parsed strictly: duplicate keys, NaN/Infinity and non-UTF-8
    are rejected, so this verifier cannot be shown a different document
    than the signer or the in-image updater saw. SHA256SUMS is strict
    '<64hex>  <basename>' LF lines; duplicates and unsafe names fail.
  * An update-manifest.json, if present, must also verify (embedded
    schema validation mirroring apps/.../marock/updates.py, canonical
    JSON signature, channel/key_id/version/tails_base/artifact
    agreement with the metadata). It is never silently ignored, and
    --require-update-manifest makes its absence a failure.
    --min-security-version N adds an anti-rollback floor for it.

Honest limits: this checks the artifacts you point it at against the
signed sums/metadata (extra SHA256SUMS entries are NOT verified unless
you pass each file with --extra-artifact, e.g. the installer .img);
it does not inspect image contents, Secure Boot state, or key
revocation (raw Ed25519 has no CRL — check releases/keys/README.md
status through an independent channel), and an expired update manifest
only warns, because verifying an old release's authenticity is still
legitimate even though it must no longer be offered as an update.
Finally, a verifier downloaded from the same place as the image cannot
authenticate itself: get this script, the public key and especially
the fingerprint through a channel independent of the download.

Usage:
  verify-release.py --iso PATH --dir DIR --pubkey PUB \
      --fingerprint HEX64 [--key-id ID] [--extra-artifact PATH ...]
      [--require-update-manifest] [--min-security-version N] [--json]
  verify-release.py --iso PATH --dir DIR --allow-unsigned [--json]

Exit codes: 0 verification passed, 1 verification failed, 2 usage error.
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

KEY_ID_RE = re.compile(r"marock-release-[0-9]{4}(-[a-z0-9]+)?\Z")
VERSION_RE = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\."
                        r"(0|[1-9][0-9]*)\Z")
MANIFEST_VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+"
                                 r"(-[0-9A-Za-z.-]+)?\Z")
UPSTREAM_RE = re.compile(r"[0-9]+(\.[0-9]+)+\Z")
HEX64_RE = re.compile(r"[0-9a-f]{64}\Z")
CANONICAL_RE = re.compile(
    r"marock-linux-([0-9]+\.[0-9]+\.[0-9]+)-tails([0-9.]+)-x86_64\.iso\Z")
SUMS_LINE_RE = re.compile(r"([0-9a-f]{64})  ([^/\\]+)\Z")
CHANNELS = ("experimental", "alpha", "beta", "stable")
MANIFEST_CHANNELS = ("stable", "experimental")  # updates.py CHANNELS
SCHEME = "ed25519-openssl-raw"
SIG_BYTES = 64
# Ed25519 SubjectPublicKeyInfo DER is a fixed 44 bytes: this 12-byte
# prefix (SEQUENCE / OID 1.3.101.112 / BIT STRING) + the 32-byte key.
# Parsing it ourselves means OpenSSL only ever sees a key we have
# already validated byte-for-byte, and the fingerprint is unambiguous.
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
PEM_RE = re.compile(
    r"-----BEGIN PUBLIC KEY-----\n"
    r"([A-Za-z0-9+/=\n]+)"
    r"-----END PUBLIC KEY-----\n?\Z")

MAX_SUMS_BYTES = 64 * 1024
MAX_METADATA_BYTES = 256 * 1024
MAX_MANIFEST_BYTES = 256 * 1024
MAX_PUBKEY_BYTES = 16 * 1024
MAX_SIG_BYTES = 4096  # a real detached Ed25519 sig is exactly 64
MAX_SUMS_ENTRIES = 512


class Fatal(Exception):
    """Abort before/without a verdict; carries the process exit code."""

    def __init__(self, message, code=1):
        super().__init__(message)
        self.code = code


class ReadError(Exception):
    """A small input could not be read as a bounded regular file."""


class Reporter:
    """Collects OK/WARN/FAIL lines; prints human or one JSON object."""

    def __init__(self, json_mode):
        self.json_mode = json_mode
        self.oks = []
        self.warnings = []
        self.failures = []
        self.fields = {}

    def ok(self, msg):
        self.oks.append(msg)
        if not self.json_mode:
            print("OK: " + msg)

    def warn(self, msg):
        self.warnings.append(msg)
        if not self.json_mode:
            print("WARNING: " + msg, file=sys.stderr)

    def fail(self, msg):
        self.failures.append(msg)
        if not self.json_mode:
            print("FAIL: " + msg, file=sys.stderr)

    def finish(self, authenticated, signed_claim):
        """Print the verdict; return 0 only on a clean pass."""
        passed = not self.failures
        if self.json_mode:
            result = {
                "ok": passed,
                "authenticated": bool(passed and authenticated),
                "signed_claim": bool(signed_claim),
                "checks_passed": self.oks,
                "warnings": self.warnings,
                "failures": self.failures,
            }
            result.update(self.fields)
            print(json.dumps(result, indent=2, sort_keys=True))
        elif not passed:
            print("RESULT: VERIFICATION FAILED (%d problem(s)) — do not "
                  "boot this image" % len(self.failures), file=sys.stderr)
        elif authenticated:
            print("RESULT: verification passed — signed release, "
                  "fingerprint pinned")
        else:
            print("RESULT: hash verification passed — UNSIGNED, "
                  "not authenticated")
        return 0 if passed else 1


# --------------------------------------------------------------------------
# Reading inputs: once, nofollow, regular-file only, size-capped.
# --------------------------------------------------------------------------

def read_regular(path, max_bytes, label):
    """Return the exact bytes of a bounded regular file, or ReadError.

    Symlinks, directories, FIFOs and oversized files are refused: the
    small trust inputs of a release must be plain files, and a FIFO at
    a .sig path must never hang or be mistaken for "absent".
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        # A dangling symlink is present-but-unreadable, not absent.
        if os.path.lexists(path):
            raise ReadError("%s exists but is not a readable regular "
                            "file: %s" % (label, path))
        raise ReadError("%s not found: %s" % (label, path))
    except OSError as exc:
        raise ReadError("cannot open %s %s: %s" % (label, path, exc))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ReadError("%s is not a regular file: %s" % (label, path))
        if st.st_size > max_bytes:
            raise ReadError("%s is %d bytes (limit %d): %s"
                            % (label, st.st_size, max_bytes, path))
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ReadError("%s exceeds %d bytes: %s"
                                % (label, max_bytes, path))
            chunks.append(chunk)
        if total != st.st_size:
            raise ReadError("%s changed size while reading: %s"
                            % (label, path))
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_release_file(rep, dirpath, name, max_bytes, required):
    """Read dir/name once; record a failure if required and unreadable.

    Returns bytes, or None if absent/unreadable. An optional file that
    exists but is unreadable is always a failure: treating it as
    absent would let an inconsistent directory pass as plain unsigned.
    """
    path = os.path.join(dirpath, name)
    try:
        return read_regular(path, max_bytes, name)
    except ReadError as exc:
        if required or os.path.lexists(path):
            rep.fail(str(exc))
        return None


def parse_json(data, label):
    """Strict JSON: UTF-8, no BOM, no duplicate keys, no NaN/Infinity."""
    if data.startswith(b"\xef\xbb\xbf"):
        raise ValueError("%s starts with a UTF-8 BOM" % label)

    def no_dupes(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError("duplicate key %r" % key)
            obj[key] = value
        return obj

    def no_constants(value):
        raise ValueError("non-JSON constant %s" % value)

    try:
        return json.loads(data.decode("utf-8"),
                          object_pairs_hook=no_dupes,
                          parse_constant=no_constants)
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("%s is not valid strict JSON: %s" % (label, exc))


def is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


# --------------------------------------------------------------------------
# Public key: PEM or DER Ed25519 SPKI only; private material refused.
# --------------------------------------------------------------------------

def parse_pubkey(data):
    """Validate an Ed25519 public key; return (der, pem, fingerprint)."""
    if b"PRIVATE KEY" in data:
        raise Fatal("--pubkey contains PRIVATE key material; refusing. "
                    "This verifier never needs a private key — pass the "
                    "public key (releases/keys/*.pub) and keep the "
                    "private key offline.")
    text = data.strip()
    if text.startswith(b"-----BEGIN"):
        try:
            pem_text = text.decode("ascii")
        except UnicodeDecodeError:
            raise Fatal("--pubkey PEM is not ASCII")
        m = PEM_RE.fullmatch(pem_text + "\n")
        if not m:
            raise Fatal("--pubkey is not a single canonical "
                        "'PUBLIC KEY' PEM block")
        try:
            der = base64.b64decode(m.group(1).replace("\n", ""),
                                   validate=True)
        except ValueError:
            raise Fatal("--pubkey PEM base64 is invalid")
    else:
        der = data  # raw DER; exact length checked below
    if len(der) != len(ED25519_SPKI_PREFIX) + 32 or \
            not der.startswith(ED25519_SPKI_PREFIX):
        raise Fatal("--pubkey is not an Ed25519 public key "
                    "(expected 44-byte SPKI DER, PEM or raw)")
    pem = (b"-----BEGIN PUBLIC KEY-----\n"
           + base64.encodebytes(der)
           + b"-----END PUBLIC KEY-----\n")
    return der, pem, hashlib.sha256(der).hexdigest()


def normalize_fingerprint(value):
    """Tolerate the grouped/upper-case form people copy from docs."""
    return re.sub(r"[\s:]", "", value or "").lower()


# --------------------------------------------------------------------------
# SHA256SUMS + release-metadata.json
# --------------------------------------------------------------------------

def parse_sums(rep, data):
    """Strict SHA256SUMS: '<64hex>  <basename>' LF lines. {} on failure."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        rep.fail("SHA256SUMS is not UTF-8: %s" % exc)
        return {}
    if not text or not text.endswith("\n") or "\r" in text:
        rep.fail("SHA256SUMS must be non-empty LF-terminated lines")
        return {}
    sums = {}
    lines = text[:-1].split("\n")
    if len(lines) > MAX_SUMS_ENTRIES:
        rep.fail("SHA256SUMS has %d entries (limit %d)"
                 % (len(lines), MAX_SUMS_ENTRIES))
        return {}
    for line in lines:
        m = SUMS_LINE_RE.fullmatch(line)
        if not m:
            rep.fail("SHA256SUMS line malformed (want "
                     "'<64hex>  <basename>'): %r" % line)
            continue
        name = m.group(2)
        if name in (".", "..") or name.startswith(("-", ".")) or \
                name != name.strip() or "  " in name or \
                any(ord(c) < 0x20 or ord(c) == 0x7f for c in name):
            rep.fail("SHA256SUMS unsafe name: %r" % name)
            continue
        if name in sums:
            rep.fail("SHA256SUMS duplicate entry: %r" % name)
            continue
        sums[name] = m.group(1)
    if not sums:
        rep.fail("SHA256SUMS has no valid entries")
    return sums


def parse_metadata(rep, data):
    """Validate metadata structure/internal consistency. {} on failure.

    Unknown fields are allowed (they are covered by the signature when
    signed); every field make-release.sh/sign-release.sh write is
    type-checked, and a 0.x image can never relabel itself stable.
    """
    try:
        meta = parse_json(data, "release-metadata.json")
    except ValueError as exc:
        rep.fail(str(exc))
        return {}
    if not isinstance(meta, dict):
        rep.fail("release-metadata.json is not a JSON object")
        return {}
    if meta.get("project") != "marock-linux":
        rep.fail("metadata project is not marock-linux")
    if not isinstance(meta.get("signed"), bool):
        # "true"/1/missing is an inconsistent claim, not "unsigned".
        rep.fail("metadata signed is not a boolean: %r"
                 % (meta.get("signed"),))
    version = meta.get("version")
    if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
        rep.fail("metadata version is not SemVer X.Y.Z: %r" % (version,))
        version = ""
    if meta.get("channel") not in CHANNELS:
        rep.fail("metadata channel invalid: %r" % (meta.get("channel"),))
    if version.startswith("0.") and meta.get("channel") == "stable":
        rep.fail("metadata claims 0.x channel=stable")
    upstream = meta.get("upstream_tails")
    if not isinstance(upstream, str) or not UPSTREAM_RE.fullmatch(upstream):
        rep.fail("metadata upstream_tails invalid: %r" % (upstream,))
    if meta.get("architecture") != "x86_64":
        rep.fail("metadata architecture is not x86_64: %r"
                 % (meta.get("architecture"),))
    if "firmware" in meta and meta["firmware"] != "UEFI":
        rep.fail("metadata firmware is not UEFI: %r" % (meta["firmware"],))
    if "build_date_utc" in meta:
        try:
            datetime.strptime(str(meta["build_date_utc"]),
                              "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            rep.fail("metadata build_date_utc invalid: %r"
                     % (meta["build_date_utc"],))
    if meta.get("source_commit") is not None and not re.fullmatch(
            r"[0-9a-fA-F]{7,64}", str(meta["source_commit"])):
        rep.fail("metadata source_commit invalid: %r"
                 % (meta["source_commit"],))
    art = meta.get("artifact")
    if not isinstance(art, dict):
        rep.fail("metadata artifact is not a JSON object")
        art = {}
    if not is_int(art.get("size_bytes")) or art["size_bytes"] <= 0:
        rep.fail("metadata artifact.size_bytes invalid: %r"
                 % (art.get("size_bytes"),))
    if not isinstance(art.get("sha256"), str) or \
            not HEX64_RE.fullmatch(art["sha256"]):
        rep.fail("metadata artifact.sha256 invalid")
    filename = art.get("filename")
    if not isinstance(filename, str) or not filename or \
            "/" in filename or "\\" in filename or \
            filename in (".", ".."):
        rep.fail("metadata artifact.filename invalid: %r" % (filename,))
    else:
        canon = CANONICAL_RE.fullmatch(filename)
        if canon:
            if canon.group(1) != version or \
                    canon.group(2) != str(upstream):
                rep.fail("metadata version/upstream (%s/%s) disagree "
                         "with canonical filename %s"
                         % (version, upstream, filename))
        else:
            rep.warn("artifact filename %r is not canonical "
                     "marock-linux-<version>-tails<upstream>-x86_64.iso"
                     % filename)
    if meta.get("signed") is True:
        if not isinstance(meta.get("signing_key_id"), str) or \
                not KEY_ID_RE.fullmatch(meta["signing_key_id"]):
            rep.fail("metadata claims signed but signing_key_id "
                     "invalid: %r" % (meta.get("signing_key_id"),))
        claimed = meta.get("signing_key_fingerprint_sha256")
        if not isinstance(claimed, str) or not HEX64_RE.fullmatch(claimed):
            rep.fail("metadata claims signed but signing fingerprint "
                     "missing/invalid")
        if meta.get("signature_scheme") != SCHEME:
            rep.fail("metadata claims signed but scheme is %r"
                     % (meta.get("signature_scheme"),))
    elif meta.get("signed") is False:
        for claim in ("signing_key_id",
                      "signing_key_fingerprint_sha256",
                      "signature_scheme"):
            if claim in meta:
                rep.fail("unsigned metadata carries %s; inconsistent "
                         "release directory" % claim)
    return meta


# --------------------------------------------------------------------------
# Update manifest envelope (embedded mirror of marock.updates validation)
# --------------------------------------------------------------------------

def validate_manifest(manifest):
    """Strict schema check; raises ValueError. Mirrors updates.py."""
    if not isinstance(manifest, dict):
        raise ValueError("manifest is not an object")
    if manifest.get("schema_version") != 1 or \
            isinstance(manifest.get("schema_version"), bool):
        raise ValueError("unsupported manifest schema_version")
    if manifest.get("product") != "marock-linux":
        raise ValueError("manifest product is not marock-linux")
    if manifest.get("channel") not in MANIFEST_CHANNELS:
        raise ValueError("manifest channel invalid")
    version = manifest.get("version")
    if not isinstance(version, str) or \
            not MANIFEST_VERSION_RE.fullmatch(version):
        raise ValueError("manifest version invalid: %r" % (version,))
    if manifest["channel"] == "stable" and "-" in version:
        raise ValueError("stable manifest announces a prerelease version")
    tails_base = manifest.get("tails_base")
    if tails_base is not None and not (
            isinstance(tails_base, str)
            and UPSTREAM_RE.fullmatch(tails_base)):
        raise ValueError("tails_base invalid")
    if manifest.get("notes_url") is not None and not str(
            manifest["notes_url"]).startswith("https://"):
        raise ValueError("notes_url must be https")
    sv = manifest.get("security_version")
    if not is_int(sv) or sv < 1:
        raise ValueError("security_version must be int >= 1")
    if not isinstance(manifest.get("key_id"), str) or \
            not KEY_ID_RE.fullmatch(manifest["key_id"]):
        raise ValueError("manifest key_id invalid: %r"
                         % (manifest.get("key_id"),))
    dates = {}
    for field in ("released_utc", "expires_utc"):
        try:
            dates[field] = datetime.strptime(
                manifest[field], "%Y-%m-%dT%H:%M:%SZ")
        except Exception:
            raise ValueError("%s must be YYYY-MM-DDTHH:MM:SSZ" % field)
    if dates["expires_utc"] <= dates["released_utc"]:
        raise ValueError("expires_utc must be after released_utc")
    arts = manifest.get("artifacts")
    if not isinstance(arts, list) or not arts:
        raise ValueError("artifacts must be a non-empty list")
    seen = set()
    for a in arts:
        if not isinstance(a, dict):
            raise ValueError("artifact is not an object")
        if a.get("kind") not in ("iso", "installer-img"):
            raise ValueError("artifact kind invalid: %r" % (a.get("kind"),))
        if not isinstance(a.get("name"), str) or not a["name"] or \
                a["name"] in (".", "..") or "/" in a["name"] or \
                "\\" in a["name"]:
            raise ValueError("artifact name invalid")
        if a["name"] in seen:
            raise ValueError("duplicate artifact name: %r" % a["name"])
        seen.add(a["name"])
        if not str(a.get("url", "")).startswith("https://"):
            raise ValueError("artifact url must be https")
        if not isinstance(a.get("sha256"), str) or \
                not HEX64_RE.fullmatch(a["sha256"]):
            raise ValueError("artifact sha256 invalid")
        if not is_int(a.get("size")) or a["size"] <= 0:
            raise ValueError("artifact size invalid")
    return manifest


def canonical_manifest(manifest):
    """Exact signed bytes: canonical JSON + LF (updates.canonical)."""
    return (json.dumps(manifest, sort_keys=True,
                       separators=(",", ":")) + "\n").encode("utf-8")


# --------------------------------------------------------------------------
# Hashing + OpenSSL Ed25519 verification
# --------------------------------------------------------------------------

def hash_artifact(rep, path, label):
    """SHA-256 one artifact from a single fd. (digest, size) or None.

    A symlink to the download is fine (it is the user's own file);
    what must not happen is the file changing under the hash.
    """
    try:
        fh = open(path, "rb")
    except OSError as exc:
        rep.fail("%s cannot be opened: %s" % (label, exc))
        return None
    with fh:
        before = os.fstat(fh.fileno())
        if not stat.S_ISREG(before.st_mode):
            rep.fail("%s is not a regular file: %s" % (label, path))
            return None
        h, total = hashlib.sha256(), 0
        try:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
                total += len(chunk)
        except OSError as exc:
            rep.fail("%s read failed while hashing: %s" % (label, exc))
            return None
        after = os.fstat(fh.fileno())
    if total == 0:
        rep.fail("%s is empty: %s" % (label, path))
        return None
    if total != before.st_size or \
            (before.st_ino, before.st_size, before.st_mtime_ns) != \
            (after.st_ino, after.st_size, after.st_mtime_ns):
        rep.fail("%s changed while hashing; refusing a verdict on "
                 "moving bytes" % label)
        return None
    return h.hexdigest(), total


def verify_signature(stage, pubkey_pem_path, data, sig, tag):
    """True iff sig is a valid raw Ed25519 signature over data."""
    if sig is None or len(sig) != SIG_BYTES:
        return False
    openssl = shutil.which("openssl")
    if not openssl:
        raise Fatal("openssl not found; cannot verify signatures")
    paths = {}
    for suffix, blob in (("data", data), ("sig", sig)):
        path = os.path.join(stage, "%s.%s" % (tag, suffix))
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(blob)
        paths[suffix] = path
    try:
        r = subprocess.run(
            [openssl, "pkeyutl", "-verify", "-pubin",
             "-inkey", pubkey_pem_path, "-rawin",
             "-sigfile", paths["sig"], "-in", paths["data"]],
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Fatal("cannot run openssl to verify %s: %s" % (tag, exc))
    return r.returncode == 0


# --------------------------------------------------------------------------
# Main verification flow
# --------------------------------------------------------------------------

def verify(args, rep):
    # --- argument posture: pin or explicit unsigned, never ambiguous ---
    fingerprint = normalize_fingerprint(args.fingerprint)
    if args.allow_unsigned and (args.pubkey or fingerprint or args.key_id
                                or args.require_update_manifest
                                or args.min_security_version is not None):
        raise Fatal("--allow-unsigned cannot be combined with "
                    "--pubkey/--fingerprint/--key-id/"
                    "--require-update-manifest/--min-security-version; "
                    "refusing ambiguous intent (drop --allow-unsigned "
                    "to verify signatures, or drop the pin to accept "
                    "an unsigned build)", code=2)
    if not args.allow_unsigned and not (args.pubkey and fingerprint):
        raise Fatal("signatures required but --pubkey/--fingerprint "
                    "not given. Confirm the fingerprint out-of-band "
                    "(releases/keys/README.md + an independent "
                    "channel), or pass --allow-unsigned for a build "
                    "that is honestly labeled unsigned. "
                    "Refusing to guess.")
    if fingerprint and not HEX64_RE.fullmatch(fingerprint):
        raise Fatal("--fingerprint must be 64 hex chars (SHA-256 of "
                    "the DER public key)", code=2)
    if args.key_id and not KEY_ID_RE.fullmatch(args.key_id):
        raise Fatal("--key-id must look like marock-release-2026, "
                    "got: %s" % args.key_id, code=2)
    if args.min_security_version is not None and \
            args.min_security_version < 1:
        raise Fatal("--min-security-version must be >= 1", code=2)
    if not os.path.isdir(args.dir):
        raise Fatal("--dir is not a directory: %s" % args.dir)

    # --- pin the public key before hashing gigabytes ---
    pubkey_pem = actual_fp = None
    if args.pubkey:
        try:
            pubkey_data = read_regular(args.pubkey, MAX_PUBKEY_BYTES,
                                       "--pubkey")
        except ReadError as exc:
            raise Fatal(str(exc))
        _, pubkey_pem, actual_fp = parse_pubkey(pubkey_data)
        if not hmac.compare_digest(actual_fp, fingerprint):
            raise Fatal("public key fingerprint mismatch\n"
                        "  pinned:   %s\n"
                        "  pubkey:   %s\n"
                        "Do not boot this image; the key is not the "
                        "one you confirmed." % (fingerprint, actual_fp))
        rep.ok("public key fingerprint sha256:%s" % actual_fp)
        rep.fields["fingerprint_sha256"] = actual_fp

    # --- read every small input once; verify exactly those bytes ---
    sums_data = read_release_file(rep, args.dir, "SHA256SUMS",
                                  MAX_SUMS_BYTES, required=True)
    meta_data = read_release_file(rep, args.dir, "release-metadata.json",
                                  MAX_METADATA_BYTES, required=True)
    sig_data = {
        name: read_release_file(rep, args.dir, name + ".sig",
                                MAX_SIG_BYTES, required=False)
        for name in ("SHA256SUMS", "release-metadata.json")
    }
    envelope_data = read_release_file(rep, args.dir,
                                      "update-manifest.json",
                                      MAX_MANIFEST_BYTES, required=False)
    if args.require_update_manifest and envelope_data is None and \
            not rep.failures:
        rep.fail("update-manifest.json required but absent")

    sums = parse_sums(rep, sums_data) if sums_data is not None else {}
    meta = parse_metadata(rep, meta_data) if meta_data is not None else {}
    art = meta.get("artifact") if isinstance(meta.get("artifact"),
                                             dict) else {}
    signed_claim = meta.get("signed") is True
    rep.fields.update({
        "version": meta.get("version"),
        "channel": meta.get("channel"),
        "signing_key_id": meta.get("signing_key_id"),
    })

    # --- image vs sums/metadata (hash once, from one fd) ---
    iso_name = os.path.basename(args.iso)
    if not iso_name or iso_name in (".", ".."):
        rep.fail("--iso has no usable filename: %s" % args.iso)
    hashed = hash_artifact(rep, args.iso, "image")
    actual_sha, actual_size = hashed if hashed else (None, None)
    rep.fields["artifact"] = iso_name
    rep.fields["sha256"] = actual_sha
    rep.fields["size_bytes"] = actual_size
    if actual_sha is not None:
        if sums.get(iso_name) is None:
            rep.fail("no SHA256SUMS entry for %s" % iso_name)
        elif not hmac.compare_digest(sums[iso_name], actual_sha):
            rep.fail("SHA256SUMS mismatch for %s: expected %s, got %s"
                     % (iso_name, sums[iso_name], actual_sha))
        else:
            rep.ok("SHA256SUMS matches %s (%s)" % (iso_name, actual_sha))
        if art.get("filename") != iso_name:
            rep.fail("metadata filename %r != actual %r"
                     % (art.get("filename"), iso_name))
        if art.get("size_bytes") != actual_size:
            rep.fail("metadata size_bytes %r != actual %d"
                     % (art.get("size_bytes"), actual_size))
        if art.get("sha256") != actual_sha:
            rep.fail("metadata sha256 disagrees with the image")
        if sums.get(iso_name) != art.get("sha256"):
            rep.fail("metadata sha256 disagrees with SHA256SUMS")
        if not rep.failures:
            rep.ok("release-metadata.json matches image "
                   "(filename, size, sha256)")

    # Extra artifacts (e.g. installer .img): only meaningful against
    # the sums, and authenticated only if the sums signature verifies.
    extra_names = set()
    for path in args.extra_artifact or []:
        name = os.path.basename(path)
        if name == iso_name or name in extra_names:
            rep.fail("duplicate artifact to verify: %s" % name)
            continue
        extra_names.add(name)
        got = hash_artifact(rep, path, "extra artifact %s" % name)
        if got is None:
            continue
        digest, _size = got
        if sums.get(name) is None:
            rep.fail("no SHA256SUMS entry for extra artifact %s" % name)
        elif not hmac.compare_digest(sums[name], digest):
            rep.fail("SHA256SUMS mismatch for extra artifact %s" % name)
        else:
            rep.ok("SHA256SUMS matches extra artifact %s (%s)"
                   % (name, digest))
    unchecked = sorted(set(sums) - {iso_name} - extra_names)
    if unchecked:
        rep.warn("SHA256SUMS entries not verified (file not given): %s"
                 % ", ".join(unchecked))

    # --- signed-claim consistency against the pin ---
    if signed_claim:
        claimed_fp = meta.get("signing_key_fingerprint_sha256")
        if actual_fp and isinstance(claimed_fp, str) and \
                HEX64_RE.fullmatch(claimed_fp) and \
                not hmac.compare_digest(claimed_fp, actual_fp):
            rep.fail("metadata signing fingerprint %s != pinned "
                     "pubkey %s" % (claimed_fp, actual_fp))
        if args.key_id and meta.get("signing_key_id") != args.key_id:
            rep.fail("metadata signing_key_id %r != expected %r"
                     % (meta.get("signing_key_id"), args.key_id))

    # --- signatures (or the explicitly unsigned path) ---
    authenticated = False
    with tempfile.TemporaryDirectory(
            prefix="marock-verify-") as stage:
        os.chmod(stage, 0o700)
        pubkey_path = None
        if pubkey_pem is not None:
            pubkey_path = os.path.join(stage, "release.pub")
            fd = os.open(pubkey_path,
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(pubkey_pem)

        def sig_result(name, data):
            if pubkey_path is None:
                return "no-pubkey"
            if data is None or sig_data[name] is None:
                return "missing"
            if len(sig_data[name]) != SIG_BYTES:
                return "bad-size"
            valid = verify_signature(stage, pubkey_path, data,
                                     sig_data[name],
                                     name.replace(".", "_"))
            return "valid" if valid else "invalid"

        results = {
            "SHA256SUMS": sig_result("SHA256SUMS", sums_data),
            "release-metadata.json": sig_result(
                "release-metadata.json", meta_data),
        }
        if signed_claim and any(v != "valid" for v in results.values()):
            # Inconsistent signed claim: fails even --allow-unsigned.
            rep.fail("metadata claims signed=true but signatures are "
                     "%s; treating as tampering, not as an unsigned "
                     "build" % results)
        elif args.allow_unsigned and not signed_claim:
            stray = [n for n, s in sig_data.items() if s is not None]
            if stray:
                rep.fail("metadata says unsigned but signature files "
                         "exist for %s; inconsistent release directory"
                         % stray)
            rep.warn("UNSIGNED build — hashes checked, authenticity "
                     "NOT established. Only acceptable for "
                     "honestly-labeled experimental builds.")
        else:
            for name, result in results.items():
                if result == "valid":
                    rep.ok("Ed25519 signature valid for %s" % name)
                else:
                    rep.fail("signature for %s: %s" % (name, result))
            if not signed_claim:
                rep.fail("metadata does not claim signed=true; "
                         "refusing to call this a signed release")
            elif all(v == "valid" for v in results.values()):
                authenticated = True

        # --- update manifest: present means verified, never ignored ---
        if envelope_data is not None:
            if pubkey_path is None:
                rep.fail("update-manifest.json present but no --pubkey "
                         "to verify it; refusing to ignore signed "
                         "metadata")
            else:
                check_envelope(rep, stage, pubkey_path, envelope_data,
                               meta, art, args)

    return rep.finish(authenticated, signed_claim)


def check_envelope(rep, stage, pubkey_path, envelope_data, meta, art,
                   args):
    try:
        envelope = parse_json(envelope_data, "update-manifest.json")
        if not isinstance(envelope, dict) or \
                set(envelope) != {"manifest", "signature_b64"}:
            raise ValueError("envelope must be exactly "
                             "{manifest, signature_b64}")
        manifest = validate_manifest(envelope["manifest"])
        sig = base64.b64decode(envelope["signature_b64"], validate=True)
    except Exception as exc:
        rep.fail("update-manifest.json unverifiable: %s" % exc)
        return
    expected_key_id = args.key_id or meta.get("signing_key_id")
    if expected_key_id and manifest["key_id"] != expected_key_id:
        rep.fail("update manifest key_id %r != expected %r"
                 % (manifest["key_id"], expected_key_id))
        return
    if manifest["channel"] != meta.get("channel"):
        rep.fail("update manifest channel %r != metadata channel %r"
                 % (manifest["channel"], meta.get("channel")))
        return
    version = str(meta.get("version", ""))
    if manifest["version"] != version and \
            not manifest["version"].startswith(version + "-"):
        rep.fail("update manifest version %r does not match release "
                 "metadata version %r" % (manifest["version"], version))
        return
    if manifest.get("tails_base") is not None and \
            manifest["tails_base"] != meta.get("upstream_tails"):
        rep.fail("update manifest tails_base %r != metadata "
                 "upstream_tails %r"
                 % (manifest["tails_base"], meta.get("upstream_tails")))
        return
    matches = [a for a in manifest["artifacts"]
               if a["name"] == art.get("filename")]
    if len(matches) != 1 or matches[0]["sha256"] != art.get("sha256") \
            or matches[0]["size"] != art.get("size_bytes"):
        rep.fail("update manifest has no artifact matching the "
                 "release metadata (name/sha256/size) for %r"
                 % (art.get("filename"),))
        return
    if not verify_signature(stage, pubkey_path,
                            canonical_manifest(manifest), sig,
                            "update-manifest"):
        rep.fail("update-manifest.json signature INVALID")
        return
    rep.ok("update-manifest.json signature valid (channel=%s "
           "version=%s security_version=%s)"
           % (manifest["channel"], manifest["version"],
              manifest["security_version"]))
    rep.fields["update_manifest"] = {
        "channel": manifest["channel"],
        "version": manifest["version"],
        "security_version": manifest["security_version"],
        "expires_utc": manifest["expires_utc"],
    }
    expires = datetime.strptime(
        manifest["expires_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
    if datetime.now(timezone.utc) > expires:
        rep.warn("update manifest expired %s; the release signature "
                 "above still authenticates this image, but it must "
                 "not be offered as a current update"
                 % manifest["expires_utc"])
    if args.min_security_version is not None and \
            manifest["security_version"] < args.min_security_version:
        rep.fail("ANTI-ROLLBACK: manifest security_version %d < "
                 "required floor %d; downgrade refused even though "
                 "the signature is valid"
                 % (manifest["security_version"],
                    args.min_security_version))


class Parser(argparse.ArgumentParser):
    def error(self, message):
        if "--json" in sys.argv[1:]:
            print(json.dumps({"ok": False, "authenticated": False,
                              "failures": ["usage: " + message]},
                             indent=2, sort_keys=True))
            sys.exit(2)
        super().error(message)


def build_parser():
    p = Parser(
        prog="verify-release.py",
        description="Verify a downloaded Marock release, fail closed. "
                    "Signatures + an out-of-band pinned fingerprint "
                    "are required unless --allow-unsigned is given "
                    "for an honestly-labeled unsigned build. No "
                    "private key is ever needed or accepted.")
    p.add_argument("--iso", required=True,
                   help="downloaded ISO/installer image to verify")
    p.add_argument("--dir", required=True,
                   help="directory with SHA256SUMS + "
                        "release-metadata.json (+ .sig signatures, "
                        "+ update-manifest.json if present)")
    p.add_argument("--pubkey",
                   help="Marock release PUBLIC key (PEM or DER "
                        "Ed25519; private key material is refused)")
    p.add_argument("--fingerprint",
                   help="SHA-256 of the DER public key, confirmed "
                        "through an independent channel "
                        "(spaces/colons/case tolerated). REQUIRED "
                        "with signatures: the pin is the trust anchor")
    p.add_argument("--key-id",
                   help="expected signing key id, "
                        "e.g. marock-release-2026")
    p.add_argument("--extra-artifact", action="append", default=[],
                   metavar="PATH",
                   help="additional downloaded file (e.g. installer "
                        ".img) to check against SHA256SUMS; repeatable")
    p.add_argument("--require-update-manifest", action="store_true",
                   help="fail if update-manifest.json is absent "
                        "(if present it is always verified)")
    p.add_argument("--min-security-version", type=int, metavar="N",
                   help="anti-rollback floor for the update "
                        "manifest's security_version")
    p.add_argument("--allow-unsigned", action="store_true",
                   help="hash/metadata check only, for unsigned "
                        "experimental builds; result is labeled "
                        "UNSIGNED. Never use for a release that "
                        "claims to be signed")
    p.add_argument("--json", action="store_true",
                   help="emit one JSON verdict object instead of "
                        "human-readable lines (exit code unchanged)")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    rep = Reporter(args.json)
    try:
        return verify(args, rep)
    except Fatal as exc:
        if args.json:
            print(json.dumps(
                {"ok": False, "authenticated": False,
                 "checks_passed": rep.oks, "warnings": rep.warnings,
                 "failures": rep.failures + [str(exc)]},
                indent=2, sort_keys=True))
        else:
            print("FAIL: %s" % exc, file=sys.stderr)
        return exc.code
    except BrokenPipeError:
        return 1


if __name__ == "__main__":
    sys.exit(main())
