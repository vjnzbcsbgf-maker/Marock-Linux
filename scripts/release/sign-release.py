#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""sign-release.py — sign/verify a Marock release directory, offline.

Python counterpart of sign-release.sh / verify-release.sh, byte-compatible
with them: raw Ed25519 signatures via the OpenSSL CLI (detached 64-byte
``.sig`` files over ``SHA256SUMS`` and ``release-metadata.json``), plus the
signed ``update-manifest.json`` envelope (``{"manifest": ...,
"signature_b64": ...}`` over the canonical JSON defined by the in-image
``marock.updates`` module, which is also the validator used here).

The private key is EXTERNAL and offline: this tool never generates keys,
never accepts a passphrase via argv/env (OpenSSL prompts on the tty), and
contains no key material. No real Marock release key exists until Mario's
offline ceremony (docs/product/release-signing-ceremony.md); until then
there is nothing legitimate to sign with, and tests must use throwaway
keys outside the repo.

Fail-closed rules (any violation aborts, nothing is published):
  * private key must live outside this repo and outside the release dir,
    be a regular non-symlink file owned by the invoking user, mode 600
    or stricter, and really be Ed25519;
  * inputs are read once (O_NOFOLLOW, size-capped) and exactly those
    bytes are validated, signed and self-verified before publishing
    (no TOCTOU re-reads); publishing creates new files O_EXCL and
    replaces the metadata last, rolling back on failure;
  * signing refuses an already-signed/inconsistent directory, a
    non-canonical artifact filename, metadata that relabels the image
    (version/upstream/channel disagreeing with the filename, 0.x as
    stable), or an update manifest that disagrees with the metadata;
  * verification requires the public key AND its out-of-band pinned
    SHA-256 fingerprint (of the DER key): a valid signature from an
    unpinned key proves nothing, so there is no --allow-unsigned here
    (that escape hatch lives only in verify-release.sh);
  * --dry-run (sign) validates every input and prints the plan but
    writes nothing and never touches the private key's passphrase;
    the key file need not exist yet, but if it does its placement and
    permissions are still checked so a rehearsal catches mistakes.
    Verification is read-only, so --dry-run there still runs the full
    check (a dry run must never print a false pass).

Usage:
  sign-release.py sign --dir DIR --key PRIV.pem --key-id ID
                       [--pubkey PUB] [--update-manifest MANIFEST.json]
                       [--dry-run]
  sign-release.py verify --dir DIR --pubkey PUB --fingerprint HEX64
                         [--key-id ID] [--iso PATH]
                         [--require-update-manifest] [--dry-run]

For compatibility with sign-release.sh, omitting the subcommand means
``sign``. Exit codes: 0 ok, 1 check/signing failure, 2 usage error.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
REPO_ROOT = os.path.realpath(os.path.join(SCRIPT_DIR, "..", ".."))
UPDATES_LIB = os.path.join(
    REPO_ROOT, "apps", "rootfs", "usr", "local", "lib")

KEY_ID_RE = re.compile(r"marock-release-[0-9]{4}(-[a-z0-9]+)?\Z")
VERSION_RE = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\."
                        r"(0|[1-9][0-9]*)\Z")
UPSTREAM_RE = re.compile(r"[0-9]+(\.[0-9]+)+\Z")
HEX64_RE = re.compile(r"[0-9a-f]{64}\Z")
CANONICAL_RE = re.compile(
    r"marock-linux-([0-9]+\.[0-9]+\.[0-9]+)-tails([0-9.]+)-x86_64\.iso\Z")
SUMS_LINE_RE = re.compile(r"([0-9a-f]{64})  ([^/\\]+)\Z")
CHANNELS = ("experimental", "alpha", "beta", "stable")
SCHEME = "ed25519-openssl-raw"
SIG_BYTES = 64

MAX_SUMS_BYTES = 64 * 1024
MAX_METADATA_BYTES = 256 * 1024
MAX_MANIFEST_BYTES = 256 * 1024
MAX_PUBKEY_BYTES = 16 * 1024


class Fail(Exception):
    """A check failed: abort, publish nothing, exit 1."""


# --------------------------------------------------------------------------
# Reading inputs: once, nofollow, regular-file only, size-capped.
# --------------------------------------------------------------------------

def read_regular(path, max_bytes, label):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        raise Fail("%s not found: %s" % (label, path))
    except OSError as exc:
        raise Fail("cannot open %s %s: %s" % (label, path, exc))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Fail("%s is not a regular file: %s" % (label, path))
        if st.st_size > max_bytes:
            raise Fail("%s is %d bytes (limit %d): %s"
                       % (label, st.st_size, max_bytes, path))
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise Fail("%s exceeds %d bytes: %s"
                           % (label, max_bytes, path))
            chunks.append(chunk)
        if total != st.st_size:
            raise Fail("%s changed size while reading: %s" % (label, path))
        return b"".join(chunks)
    finally:
        os.close(fd)


def parse_json(data, label):
    def no_dupes(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError("duplicate key %r" % key)
            obj[key] = value
        return obj
    try:
        return json.loads(data.decode("utf-8"),
                          object_pairs_hook=no_dupes)
    except (UnicodeDecodeError, ValueError) as exc:
        raise Fail("%s is not valid JSON: %s" % (label, exc))


def parse_sums(data):
    """Strict SHA256SUMS: '<64hex>  <basename>' lines, LF-terminated."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Fail("SHA256SUMS is not UTF-8: %s" % exc)
    if not text or not text.endswith("\n") or "\r" in text:
        raise Fail("SHA256SUMS must be non-empty LF-terminated lines")
    sums = {}
    for line in text[:-1].split("\n"):
        m = SUMS_LINE_RE.fullmatch(line)
        if not m:
            raise Fail("SHA256SUMS line malformed (want "
                       "'<64hex>  <basename>'): %r" % line)
        name = m.group(2)
        if name in (".", "..") or name.startswith("-") or \
                any(ord(c) < 0x20 or ord(c) == 0x7f for c in name):
            raise Fail("SHA256SUMS unsafe name: %r" % name)
        if name in sums:
            raise Fail("SHA256SUMS duplicate entry: %r" % name)
        sums[name] = m.group(1)
    return sums


def parse_metadata(data, expect_signed):
    """Validate release-metadata.json structure and internal consistency.

    Signing is the publishing gate, so the artifact filename must be
    canonical and agree with version/upstream: otherwise metadata could
    relabel any image as e.g. 9.9.9/stable under a valid signature.
    """
    meta = parse_json(data, "release-metadata.json")
    if not isinstance(meta, dict):
        raise Fail("release-metadata.json is not a JSON object")
    if meta.get("project") != "marock-linux":
        raise Fail("release-metadata.json: project is not marock-linux")
    if meta.get("signed") is not expect_signed:
        raise Fail("release-metadata.json signed=%r, expected %r — "
                   "already signed or inconsistent; refusing"
                   % (meta.get("signed"), expect_signed))
    version = meta.get("version")
    if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
        raise Fail("release-metadata.json version is not SemVer X.Y.Z: %r"
                   % (version,))
    if meta.get("channel") not in CHANNELS:
        raise Fail("release-metadata.json channel invalid: %r"
                   % (meta.get("channel"),))
    if version.startswith("0.") and meta.get("channel") == "stable":
        raise Fail("0.x metadata claims channel=stable — refusing")
    upstream = meta.get("upstream_tails")
    if not isinstance(upstream, str) or not UPSTREAM_RE.fullmatch(upstream):
        raise Fail("release-metadata.json upstream_tails invalid: %r"
                   % (upstream,))
    if meta.get("architecture") != "x86_64":
        raise Fail("release-metadata.json architecture is not x86_64: %r"
                   % (meta.get("architecture"),))
    art = meta.get("artifact")
    if not isinstance(art, dict):
        raise Fail("release-metadata.json artifact is not a JSON object")
    size = art.get("size_bytes")
    if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
        raise Fail("release-metadata.json artifact.size_bytes invalid: %r"
                   % (size,))
    if not isinstance(art.get("sha256"), str) or \
            not HEX64_RE.fullmatch(art["sha256"]):
        raise Fail("release-metadata.json artifact.sha256 invalid")
    canon = CANONICAL_RE.fullmatch(str(art.get("filename", "")))
    if not canon:
        raise Fail("metadata artifact filename %r is not canonical "
                   "marock-linux-<version>-tails<upstream>-x86_64.iso — "
                   "rename before signing" % (art.get("filename"),))
    if canon.group(1) != version or canon.group(2) != upstream:
        raise Fail("metadata version/upstream disagree with canonical "
                   "artifact filename %r — refusing a relabeled release"
                   % (art.get("filename"),))
    if expect_signed:
        if not isinstance(meta.get("signing_key_id"), str) or \
                not KEY_ID_RE.fullmatch(meta["signing_key_id"]):
            raise Fail("metadata claims signed but signing_key_id "
                       "invalid: %r" % (meta.get("signing_key_id"),))
        if not isinstance(meta.get("signing_key_fingerprint_sha256"), str) \
                or not HEX64_RE.fullmatch(
                    meta["signing_key_fingerprint_sha256"]):
            raise Fail("metadata claims signed but signing fingerprint "
                       "missing/invalid")
        if meta.get("signature_scheme") != SCHEME:
            raise Fail("metadata claims signed but scheme is %r"
                       % (meta.get("signature_scheme"),))
    else:
        for claim in ("signing_key_id", "signing_key_fingerprint_sha256",
                      "signature_scheme"):
            if claim in meta:
                raise Fail("unsigned metadata already carries %s — "
                           "inconsistent; refusing to sign over it" % claim)
    return meta


def check_sums_metadata_agree(sums, meta):
    art = meta["artifact"]
    if sums.get(art["filename"]) != art["sha256"]:
        raise Fail("metadata artifact %r has no matching SHA256SUMS entry "
                   "(missing or sha256 disagrees)" % art["filename"])


# --------------------------------------------------------------------------
# Update manifest: validated with the exact code the image runs.
# --------------------------------------------------------------------------

def load_updates():
    sys.dont_write_bytecode = True  # never litter the repo with .pyc
    if UPDATES_LIB not in sys.path:
        sys.path.insert(0, UPDATES_LIB)
    try:
        from marock import updates
    except Exception as exc:
        raise Fail("cannot load in-image manifest validator (%s); "
                   "refusing to sign/verify an unvalidated update "
                   "manifest" % exc)
    module_file = os.path.realpath(updates.__file__)
    if os.path.commonpath([module_file, REPO_ROOT]) != REPO_ROOT:
        raise Fail("manifest validator loaded from outside the repo: %s"
                   % module_file)
    return updates


def validate_update_manifest(manifest, meta, key_id):
    updates = load_updates()
    try:
        updates.validate_manifest(manifest, manifest.get("channel"))
    except Exception as exc:
        raise Fail("update manifest invalid: %s" % exc)
    if manifest["channel"] != meta["channel"]:
        raise Fail("update manifest channel %r != metadata channel %r"
                   % (manifest["channel"], meta["channel"]))
    if manifest["key_id"] != key_id:
        raise Fail("update manifest key_id %r != expected %r"
                   % (manifest["key_id"], key_id))
    if manifest["version"] != meta["version"] and \
            not manifest["version"].startswith(meta["version"] + "-"):
        raise Fail("update manifest version %r does not match release "
                   "metadata version %r"
                   % (manifest["version"], meta["version"]))
    if manifest.get("tails_base") is not None and \
            manifest["tails_base"] != meta["upstream_tails"]:
        raise Fail("update manifest tails_base %r != metadata "
                   "upstream_tails %r"
                   % (manifest["tails_base"], meta["upstream_tails"]))
    art = meta["artifact"]
    matches = [a for a in manifest["artifacts"]
               if a["name"] == art["filename"]]
    if len(matches) != 1 or matches[0]["sha256"] != art["sha256"] or \
            matches[0]["size"] != art["size_bytes"]:
        raise Fail("update manifest has no artifact matching the release "
                   "metadata (name/sha256/size) for %r" % art["filename"])
    return updates


# --------------------------------------------------------------------------
# OpenSSL: the only crypto. Minimal env, no passphrase via argv/env.
# --------------------------------------------------------------------------

def _openssl():
    path = shutil.which("openssl")
    if not path:
        raise Fail("openssl not found; cannot sign/verify")
    return path


def run_openssl(argv, timeout=60, interactive=False):
    """Run openssl. Interactive runs inherit stdin so OpenSSL can prompt
    for the key passphrase on the tty; the passphrase never passes
    through this process's argv or environment."""
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    try:
        return subprocess.run(
            [_openssl()] + argv, env=env, timeout=timeout,
            stdin=None if interactive else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except subprocess.TimeoutExpired:
        raise Fail("openssl timed out: %s" % argv[0])
    except OSError as exc:
        raise Fail("cannot run openssl: %s" % exc)


def check_ed25519_pubkey(pub_path, label):
    r = run_openssl(["pkey", "-pubin", "-in", pub_path,
                     "-text", "-noout"])
    first = r.stdout.decode("utf-8", "replace").splitlines()[:1]
    if r.returncode != 0 or not first or "ED25519" not in first[0]:
        raise Fail("%s is not a valid Ed25519 public key" % label)
    r = run_openssl(["pkey", "-pubin", "-in", pub_path,
                     "-outform", "DER"])
    if r.returncode != 0 or not r.stdout:
        raise Fail("cannot encode %s as DER" % label)
    return hashlib.sha256(r.stdout).hexdigest()


def stage_bytes(stage, name, data):
    path = os.path.join(stage, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    return path


def verify_signature(pub_path, data, sig, stage, tag):
    if len(sig) != SIG_BYTES:
        return False
    data_path = stage_bytes(stage, tag + ".data", data)
    sig_path = stage_bytes(stage, tag + ".sig", sig)
    r = run_openssl(["pkeyutl", "-verify", "-pubin", "-inkey", pub_path,
                     "-rawin", "-sigfile", sig_path, "-in", data_path])
    return r.returncode == 0


def sign_bytes(key_path, data, stage, tag, derived_pub):
    data_path = stage_bytes(stage, tag + ".data", data)
    sig_path = os.path.join(stage, tag + ".sig")
    r = run_openssl(["pkeyutl", "-sign", "-inkey", key_path, "-rawin",
                     "-in", data_path, "-out", sig_path],
                    timeout=600, interactive=True)
    if r.returncode != 0:
        raise Fail("signing failed for %s — nothing published: %s"
                   % (tag, r.stderr.decode("utf-8", "replace").strip()))
    sig = read_regular(sig_path, SIG_BYTES, "signature")
    if len(sig) != SIG_BYTES:
        raise Fail("signature for %s is %d bytes, expected %d — "
                   "nothing published" % (tag, len(sig), SIG_BYTES))
    if not verify_signature(derived_pub, data, sig, stage, tag + "-self"):
        raise Fail("self-verification failed for %s — nothing published"
                   % tag)
    return sig


# --------------------------------------------------------------------------
# Private-key placement/permissions (external, offline, owner-only).
# --------------------------------------------------------------------------

def check_private_key(key, release_dir_real, dry_run):
    """Returns True if the key file exists (and passed every check).

    In --dry-run the key may not exist yet (pre-ceremony rehearsal);
    if it does exist, placement/permissions are still enforced.
    """
    try:
        st = os.lstat(key)
    except FileNotFoundError:
        if dry_run:
            return False
        raise Fail("private key not found: %s" % key)
    except OSError as exc:
        raise Fail("cannot stat private key %s: %s" % (key, exc))
    if stat.S_ISLNK(st.st_mode):
        raise Fail("private key is a symlink: %s" % key)
    if not stat.S_ISREG(st.st_mode):
        raise Fail("private key is not a regular file: %s" % key)
    key_real = os.path.realpath(key)
    for forbidden, what in ((REPO_ROOT, "inside the repo"),
                            (release_dir_real, "inside the release dir")):
        if os.path.commonpath([key_real, forbidden]) == forbidden:
            raise Fail("private key is %s (%s) — refusing. The release "
                       "key lives offline, never in git/CI/workspace."
                       % (what, key_real))
    if st.st_mode & 0o077:
        raise Fail("private key mode %03o is group/other-accessible; "
                   "chmod 600 it" % stat.S_IMODE(st.st_mode))
    if hasattr(os, "geteuid") and os.geteuid() != 0 and \
            st.st_uid != os.geteuid():
        raise Fail("private key is not owned by the invoking user: %s"
                   % key)
    return True


def check_release_dir(dirpath):
    if not os.path.isdir(dirpath):
        raise Fail("--dir not a directory: %s" % dirpath)
    return os.path.realpath(dirpath)


def read_release_inputs(dirpath, expect_signed):
    sums_data = read_regular(os.path.join(dirpath, "SHA256SUMS"),
                             MAX_SUMS_BYTES, "SHA256SUMS")
    meta_data = read_regular(
        os.path.join(dirpath, "release-metadata.json"),
        MAX_METADATA_BYTES, "release-metadata.json")
    sums = parse_sums(sums_data)
    meta = parse_metadata(meta_data, expect_signed)
    check_sums_metadata_agree(sums, meta)
    return sums_data, meta_data, sums, meta


# --------------------------------------------------------------------------
# sign
# --------------------------------------------------------------------------

def cmd_sign(args):
    if not KEY_ID_RE.fullmatch(args.key_id):
        raise Fail("--key-id must look like marock-release-2026, got: %s"
                   % args.key_id)
    dir_real = check_release_dir(args.dir)
    for name in ("SHA256SUMS.sig", "release-metadata.json.sig"):
        if os.path.lexists(os.path.join(args.dir, name)):
            raise Fail("%s already exists — refusing to re-sign/overwrite"
                       % os.path.join(args.dir, name))
    if args.update_manifest and os.path.lexists(
            os.path.join(args.dir, "update-manifest.json")):
        raise Fail("%s already exists — refusing to overwrite"
                   % os.path.join(args.dir, "update-manifest.json"))

    key_exists = check_private_key(args.key, dir_real, args.dry_run)
    pubkey_data = None
    if args.pubkey:
        pubkey_data = read_regular(args.pubkey, MAX_PUBKEY_BYTES,
                                   "--pubkey")

    # Read each input ONCE; validate/sign exactly these bytes.
    sums_data, _meta_data, sums, meta = read_release_inputs(
        args.dir, expect_signed=False)
    manifest = updates = None
    if args.update_manifest:
        manifest = parse_json(
            read_regular(args.update_manifest, MAX_MANIFEST_BYTES,
                         "--update-manifest"),
            "update manifest")
        updates = validate_update_manifest(manifest, meta, args.key_id)
    print("inputs validated: SHA256SUMS (%d entries), metadata unsigned%s"
          % (len(sums), ", update manifest" if manifest else ""))

    if args.dry_run:
        print("[dry-run] would sign %s -> SHA256SUMS.sig"
              % os.path.join(args.dir, "SHA256SUMS"))
        print("[dry-run] would sign %s (signed=true, key_id=%s) -> "
              "release-metadata.json.sig"
              % (os.path.join(args.dir, "release-metadata.json"),
                 args.key_id))
        if manifest:
            print("[dry-run] would emit signed envelope %s"
                  % os.path.join(args.dir, "update-manifest.json"))
        print("[dry-run] key: %s (%s)"
              % (args.key, "placement/permissions OK" if key_exists
                 else "does not exist yet; not checked"))
        print("[dry-run] nothing written")
        return 0

    with tempfile.TemporaryDirectory(
            prefix="marock-sign-stage.") as stage:
        os.chmod(stage, 0o700)
        derived_pub = os.path.join(stage, "derived.pub")
        r = run_openssl(["pkey", "-in", args.key, "-pubout",
                         "-out", derived_pub],
                        timeout=600, interactive=True)
        if r.returncode != 0:
            raise Fail("cannot read private key (wrong passphrase or "
                       "bad file): %s"
                       % r.stderr.decode("utf-8", "replace").strip())
        fingerprint = check_ed25519_pubkey(
            derived_pub, "private key (derived public key)")
        if pubkey_data is not None:
            expected = stage_bytes(stage, "expected.pub", pubkey_data)
            pub_fp = check_ed25519_pubkey(expected, "--pubkey")
            if pub_fp != fingerprint:
                raise Fail("--pubkey fingerprint (%s) != private key's "
                           "(%s); wrong key for this release — refusing"
                           % (pub_fp, fingerprint))
        print("signing with key_id=%s fingerprint=sha256:%s"
              % (args.key_id, fingerprint))
        print("(OpenSSL will prompt for the key passphrase for each "
              "signature)")

        signed_meta = dict(meta)
        signed_meta["signed"] = True
        signed_meta["signing_key_id"] = args.key_id
        signed_meta["signing_key_fingerprint_sha256"] = fingerprint
        signed_meta["signature_scheme"] = SCHEME
        signed_meta_data = (json.dumps(signed_meta, indent=2,
                                       sort_keys=True) + "\n").encode()

        outputs = [
            ("SHA256SUMS.sig",
             sign_bytes(args.key, sums_data, stage, "sums", derived_pub)),
            ("release-metadata.json.sig",
             sign_bytes(args.key, signed_meta_data, stage, "meta",
                        derived_pub)),
        ]
        if manifest:
            sig = sign_bytes(args.key, updates.canonical(manifest),
                             stage, "manifest", derived_pub)
            envelope = {"manifest": manifest,
                        "signature_b64":
                            base64.b64encode(sig).decode("ascii")}
            outputs.append((
                "update-manifest.json",
                (json.dumps(envelope, indent=2, sort_keys=True)
                 + "\n").encode()))

        publish(args.dir, outputs, signed_meta_data)

    print("signed %s -> SHA256SUMS.sig"
          % os.path.join(args.dir, "SHA256SUMS"))
    print("signed %s -> release-metadata.json.sig"
          % os.path.join(args.dir, "release-metadata.json"))
    if manifest:
        print("signed envelope %s"
              % os.path.join(args.dir, "update-manifest.json"))
    print("next: sign-release.py verify --dir %s --pubkey <pub> "
          "--fingerprint %s --key-id %s"
          % (args.dir, fingerprint, args.key_id))
    return 0


def publish(dirpath, new_files, signed_meta_data):
    """Create signature/envelope files O_EXCL|O_NOFOLLOW (a symlink
    planted during the passphrase prompts fails the publish instead of
    being followed), then replace metadata last via temp+rename. On
    failure, remove the files created here so the directory is left
    unsigned and consistent, never half-signed."""
    created = []
    try:
        for name, data in new_files:
            fd = os.open(os.path.join(dirpath, name),
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | os.O_NOFOLLOW, 0o644)
            created.append(name)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
        fd, tmp = tempfile.mkstemp(dir=dirpath, prefix=".marock-publish-")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(signed_meta_data)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o644)
            os.rename(tmp, os.path.join(dirpath, "release-metadata.json"))
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
    except BaseException:
        for name in created:
            try:
                os.unlink(os.path.join(dirpath, name))
            except OSError:
                pass
        raise


# --------------------------------------------------------------------------
# verify
# --------------------------------------------------------------------------

def normalize_fingerprint(value):
    fp = re.sub(r"[\s:]", "", value or "").lower()
    if not HEX64_RE.fullmatch(fp):
        raise Fail("--fingerprint must be 64 hex chars (SHA-256 of the "
                   "DER public key), confirmed out-of-band")
    return fp


def hash_iso(path, meta, sums):
    """Hash the image from one open; it must be the metadata artifact."""
    art = meta["artifact"]
    if os.path.basename(path) != art["filename"]:
        raise Fail("image name %r != metadata artifact %r"
                   % (os.path.basename(path), art["filename"]))
    h, total = hashlib.sha256(), 0
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise Fail("cannot open image %s: %s" % (path, exc))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Fail("image is not a regular file: %s" % path)
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
        if os.fstat(fd).st_size != st.st_size or total != st.st_size:
            raise Fail("image changed size while hashing: %s" % path)
    finally:
        os.close(fd)
    if total == 0 or total != art["size_bytes"]:
        raise Fail("image size %d != metadata size_bytes %d"
                   % (total, art["size_bytes"]))
    if h.hexdigest() != art["sha256"] or \
            sums.get(art["filename"]) != h.hexdigest():
        raise Fail("image sha256 %s disagrees with metadata/SHA256SUMS"
                   % h.hexdigest())
    print("OK: image matches metadata and SHA256SUMS (%s)"
          % h.hexdigest())


def cmd_verify(args):
    if args.dry_run:
        print("[dry-run] verification is read-only; running the full "
              "check, writing nothing")
    check_release_dir(args.dir)
    pinned = normalize_fingerprint(args.fingerprint)
    if args.key_id and not KEY_ID_RE.fullmatch(args.key_id):
        raise Fail("--key-id must look like marock-release-2026, got: %s"
                   % args.key_id)

    # Read every small input once; verify exactly those bytes.
    sums_data, meta_data, sums, meta = read_release_inputs(
        args.dir, expect_signed=True)
    if meta["signing_key_fingerprint_sha256"] != pinned:
        raise Fail("metadata signing fingerprint %s != pinned %s"
                   % (meta["signing_key_fingerprint_sha256"], pinned))
    if args.key_id and meta["signing_key_id"] != args.key_id:
        raise Fail("metadata signing_key_id %r != expected %r"
                   % (meta["signing_key_id"], args.key_id))
    sigs = {}
    for name in ("SHA256SUMS", "release-metadata.json"):
        sigs[name] = read_regular(os.path.join(args.dir, name + ".sig"),
                                  SIG_BYTES, name + ".sig")
        if len(sigs[name]) != SIG_BYTES:
            raise Fail("%s.sig is %d bytes, expected %d"
                       % (name, len(sigs[name]), SIG_BYTES))
    envelope = None
    envelope_path = os.path.join(args.dir, "update-manifest.json")
    if os.path.lexists(envelope_path):
        envelope = parse_json(
            read_regular(envelope_path, MAX_MANIFEST_BYTES,
                         "update-manifest.json"),
            "update-manifest.json")
    elif args.require_update_manifest:
        raise Fail("update-manifest.json required but missing in %s"
                   % args.dir)
    pubkey_data = read_regular(args.pubkey, MAX_PUBKEY_BYTES, "--pubkey")

    with tempfile.TemporaryDirectory(
            prefix="marock-verify-stage.") as stage:
        os.chmod(stage, 0o700)
        pub_path = stage_bytes(stage, "release.pub", pubkey_data)
        actual_fp = check_ed25519_pubkey(pub_path, "--pubkey")
        if actual_fp != pinned:
            raise Fail("public key fingerprint mismatch\n"
                       "  pinned: %s\n  pubkey: %s\n"
                       "Do not boot this image; the key is not the one "
                       "you confirmed." % (pinned, actual_fp))
        print("OK: public key fingerprint sha256:%s" % actual_fp)
        for name, data in (("SHA256SUMS", sums_data),
                           ("release-metadata.json", meta_data)):
            tag = "verify-" + re.sub(r"[^A-Za-z0-9]+", "-", name)
            if not verify_signature(pub_path, data, sigs[name],
                                    stage, tag):
                raise Fail("Ed25519 signature INVALID for %s" % name)
            print("OK: Ed25519 signature valid for %s" % name)
        if envelope is not None:
            if not isinstance(envelope, dict) or \
                    set(envelope) != {"manifest", "signature_b64"}:
                raise Fail("update-manifest.json is not a "
                           "{manifest, signature_b64} envelope")
            manifest = envelope["manifest"]
            if not isinstance(manifest, dict):
                raise Fail("update manifest is not a JSON object")
            updates = validate_update_manifest(
                manifest, meta, meta["signing_key_id"])
            try:
                sig = base64.b64decode(envelope["signature_b64"],
                                       validate=True)
            except Exception:
                raise Fail("update-manifest.json signature_b64 is not "
                           "valid base64")
            if not verify_signature(pub_path,
                                    updates.canonical(manifest), sig,
                                    stage, "verify-manifest"):
                raise Fail("update-manifest.json signature INVALID")
            print("OK: update-manifest.json signature valid "
                  "(channel=%s version=%s security_version=%s)"
                  % (manifest["channel"], manifest["version"],
                     manifest["security_version"]))

    if args.iso:
        hash_iso(args.iso, meta, sums)
    print("RESULT: verification passed — signed release, fingerprint "
          "pinned (key_id=%s)" % meta["signing_key_id"])
    return 0


# --------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        prog="sign-release.py",
        description="Sign/verify a Marock release directory with an "
                    "external offline Ed25519 key (fail-closed; never "
                    "generates keys). No real release key exists until "
                    "the offline ceremony.")
    sub = parser.add_subparsers(dest="command", required=True)

    sign = sub.add_parser(
        "sign", help="sign SHA256SUMS + release-metadata.json "
                     "(+ update-manifest envelope)")
    sign.add_argument("--dir", required=True,
                      help="directory with unsigned SHA256SUMS + "
                           "release-metadata.json (from make-release.sh)")
    sign.add_argument("--key", required=True,
                      help="offline Ed25519 private key PEM, outside the "
                           "repo, mode 600 (passphrase prompted by "
                           "OpenSSL on the tty)")
    sign.add_argument("--key-id", required=True,
                      help="e.g. marock-release-2026")
    sign.add_argument("--pubkey",
                      help="optional public key; abort if it does not "
                           "match the private key")
    sign.add_argument("--update-manifest",
                      help="unsigned update manifest JSON; written as "
                           "signed DIR/update-manifest.json envelope")
    sign.add_argument("--dry-run", action="store_true",
                      help="validate inputs and print the plan; write "
                           "nothing (key need not exist)")
    sign.set_defaults(func=cmd_sign)

    verify = sub.add_parser(
        "verify", help="verify signatures against a pinned fingerprint")
    verify.add_argument("--dir", required=True,
                        help="signed release directory")
    verify.add_argument("--pubkey", required=True,
                        help="Marock release public key")
    verify.add_argument("--fingerprint", required=True,
                        help="SHA-256 of the DER public key, confirmed "
                             "out-of-band (spaces/colons/case tolerated)")
    verify.add_argument("--key-id",
                        help="expected signing key id, e.g. "
                             "marock-release-2026")
    verify.add_argument("--iso",
                        help="also hash this image and check it against "
                             "metadata + SHA256SUMS")
    verify.add_argument("--require-update-manifest", action="store_true",
                        help="fail if DIR/update-manifest.json is absent")
    verify.add_argument("--dry-run", action="store_true",
                        help="accepted; verification is read-only and "
                             "still runs in full")
    verify.set_defaults(func=cmd_verify)
    return parser


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0].startswith("-") and argv[0] not in ("-h", "--help"):
        argv.insert(0, "sign")  # sign-release.sh-compatible invocation
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except Fail as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    except BrokenPipeError:
        return 1


if __name__ == "__main__":
    sys.exit(main())
