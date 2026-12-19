#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# sign-release.sh — Ed25519-sign a Marock release directory, offline.
#
# One release key for everything (docs/product/release-signing-ceremony.md):
# raw Ed25519 via OpenSSL, the same scheme updates.py verifies in-image.
# Signs SHA256SUMS and release-metadata.json (detached 64-byte .sig files)
# and, with --update-manifest, emits the signed update-manifest.json
# envelope. This script never generates keys, never reads a passphrase
# from argv/env (OpenSSL prompts on the tty), and refuses — fail closed —
# a key inside the repo, with open permissions, of the wrong type, or a
# directory that is already signed. On any failure the originals are left
# untouched: work happens in a staging dir and is published only after
# every signature self-verifies against the derived public key.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: sign-release.sh --dir DIR --key PRIV.pem --key-id ID
                       [--pubkey PUB] [--update-manifest MANIFEST.json]
                       [--dry-run]

  --dir DIR               Directory with SHA256SUMS + release-metadata.json
                          (from make-release.sh, still unsigned)
  --key PRIV.pem          Offline Ed25519 private key (passphrase-encrypted;
                          OpenSSL prompts per operation). Must live OUTSIDE
                          this repo, mode 600 or stricter, not a symlink.
  --key-id ID             e.g. marock-release-2026 (recorded in metadata;
                          must match the pinned key-id users verify)
  --pubkey PUB            Optional public key; signing aborts if it does not
                          match the private key (catches wrong-key mistakes)
  --update-manifest PATH  Unsigned update manifest JSON (schema in
                          docs/product/updates.md). Validated with the same
                          code the image runs, then written as signed
                          envelope DIR/update-manifest.json
  --dry-run               Validate inputs and print the plan; sign nothing,
                          write nothing (key file need not exist)

Produces: SHA256SUMS.sig, release-metadata.json.sig (raw 64-byte Ed25519),
metadata updated to signed=true, and update-manifest.json if requested.
No real Marock release key exists until Mario's offline ceremony; until
then this script has nothing legitimate to sign with.
EOF
}

dir="" key="" key_id="" pubkey="" update_manifest="" dry_run=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --dir) dir="${2:?--dir needs a value}"; shift 2 ;;
        --key) key="${2:?--key needs a value}"; shift 2 ;;
        --key-id) key_id="${2:?--key-id needs a value}"; shift 2 ;;
        --pubkey) pubkey="${2:?--pubkey needs a value}"; shift 2 ;;
        --update-manifest) update_manifest="${2:?--update-manifest needs a value}"; shift 2 ;;
        --dry-run) dry_run=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

[[ -n "$dir" && -n "$key" && -n "$key_id" ]] || {
    echo "error: --dir, --key and --key-id are required" >&2; usage >&2; exit 2
}
[[ "$key_id" =~ ^marock-release-[0-9]{4}(-[a-z0-9]+)?$ ]] || {
    echo "error: --key-id must look like marock-release-2026, got: $key_id" >&2
    exit 2
}
[[ -d "$dir" ]] || { echo "error: --dir not a directory: $dir" >&2; exit 1; }
for f in SHA256SUMS release-metadata.json; do
    [[ -f "${dir}/${f}" && ! -L "${dir}/${f}" ]] || {
        echo "error: missing (or symlinked) ${dir}/${f} (run make-release.sh first)" >&2
        exit 1
    }
    [[ ! -e "${dir}/${f}.sig" && ! -L "${dir}/${f}.sig" ]] || {
        echo "error: ${dir}/${f}.sig already exists — refusing to re-sign/overwrite" >&2
        exit 1
    }
done
if [[ -n "$update_manifest" ]]; then
    [[ -f "$update_manifest" && ! -L "$update_manifest" ]] || {
        echo "error: --update-manifest not found: $update_manifest" >&2; exit 1
    }
    [[ ! -e "${dir}/update-manifest.json" && ! -L "${dir}/update-manifest.json" ]] || {
        echo "error: ${dir}/update-manifest.json already exists — refusing to overwrite" >&2
        exit 1
    }
fi

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
repo_root="$(cd -- "${script_dir}/../.." && pwd -P)"

# --- private key placement/permissions (checked even for --dry-run when
# the file exists, so a rehearsal catches a misplaced key) ---
if [[ -e "$key" || "$dry_run" -eq 0 ]]; then
    [[ -f "$key" ]] || { echo "error: private key not found: $key" >&2; exit 1; }
    [[ ! -L "$key" ]] || { echo "error: private key is a symlink: $key" >&2; exit 1; }
    key_real="$(cd -- "$(dirname -- "$key")" && pwd -P)/$(basename -- "$key")"
    case "$key_real" in
        "$repo_root"/*)
            echo "error: private key is INSIDE the repo ($key_real) — refusing." >&2
            echo "The release key lives offline, never in git/CI/workspace." >&2
            exit 1 ;;
    esac
    key_mode="$(stat -c %a -- "$key")"
    if (( (8#$key_mode & 8#077) != 0 )); then
        echo "error: private key mode $key_mode is group/other-accessible; chmod 600 it" >&2
        exit 1
    fi
fi
if [[ -n "$pubkey" && ! -f "$pubkey" ]]; then
    echo "error: --pubkey not found: $pubkey" >&2; exit 1
fi

# --- stage private copies FIRST, then validate and sign exactly
# those bytes. Validating the live directory and re-reading it later
# (after passphrase prompts) would let a swapped SHA256SUMS/metadata/
# manifest get signed unvalidated (TOCTOU). Stage is 0700 in system
# tmp so --dry-run writes nothing into the release dir.
stage="$(mktemp -d "${TMPDIR:-/tmp}/marock-sign-stage.XXXXXX")"
trap 'rm -rf -- "$stage"' EXIT
chmod 700 "$stage"
python3 - "$dir" "$update_manifest" "$stage" <<'PYEOF'
import os, stat, sys
dirpath, manifest_path, stage = sys.argv[1:4]
def copy_once(src, dst):
    fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        print("error: not a regular file: %s" % src, file=sys.stderr)
        sys.exit(1)
    with os.fdopen(fd, "rb") as fh, open(dst, "wb") as out:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            out.write(chunk)
    os.chmod(dst, 0o600)
copy_once(os.path.join(dirpath, "SHA256SUMS"),
          os.path.join(stage, "SHA256SUMS"))
copy_once(os.path.join(dirpath, "release-metadata.json"),
          os.path.join(stage, "release-metadata.json"))
if manifest_path:
    copy_once(manifest_path,
              os.path.join(stage, "update-manifest-input.json"))
PYEOF
staged_manifest=""
[[ -n "$update_manifest" ]] && staged_manifest="${stage}/update-manifest-input.json"

# --- strict validation of the STAGED bytes ---
python3 - "$stage" "$staged_manifest" "$repo_root" "$key_id" <<'PYEOF'
import json, os, re, sys
dirpath, manifest_path, repo_root, key_id = sys.argv[1:5]

def fail(msg):
    print("error: " + msg, file=sys.stderr); sys.exit(1)

lines = open(os.path.join(dirpath, "SHA256SUMS"), encoding="utf-8").read().splitlines()
if not lines:
    fail("SHA256SUMS is empty")
seen = set()
for line in lines:
    m = re.fullmatch(r"([0-9a-f]{64})  ([^/\\]+)", line)
    if not m:
        fail("SHA256SUMS line malformed (want '<64hex>  <basename>'): %r" % line)
    if m.group(2) in (".", "..") or m.group(2) in seen:
        fail("SHA256SUMS duplicate/unsafe name: %r" % m.group(2))
    seen.add(m.group(2))

try:
    meta = json.load(open(os.path.join(dirpath, "release-metadata.json"),
                          encoding="utf-8"))
except Exception as exc:
    fail("release-metadata.json is not valid JSON: %s" % exc)
if not isinstance(meta, dict) or meta.get("project") != "marock-linux":
    fail("release-metadata.json: project is not marock-linux")
if meta.get("signed") is not False:
    fail("release-metadata.json signed != false — already signed or "
         "inconsistent; refusing to sign over it")
if not re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)",
                    str(meta.get("version", ""))):
    fail("release-metadata.json version is not SemVer X.Y.Z: %r"
         % meta.get("version"))
if meta.get("channel") not in ("experimental", "alpha", "beta", "stable"):
    fail("release-metadata.json channel invalid: %r" % meta.get("channel"))
if str(meta.get("version", "")).startswith("0.") and \
        meta.get("channel") == "stable":
    fail("0.x metadata claims channel=stable — refusing to sign that claim")
if not re.fullmatch(r"[0-9]+(\.[0-9]+)+", str(meta.get("upstream_tails", ""))):
    fail("release-metadata.json upstream_tails invalid: %r"
         % meta.get("upstream_tails"))
if meta.get("architecture") != "x86_64":
    fail("release-metadata.json architecture is not x86_64: %r"
         % meta.get("architecture"))
art = meta.get("artifact") or {}
if not isinstance(art.get("size_bytes"), int) or \
        isinstance(art.get("size_bytes"), bool) or art["size_bytes"] <= 0:
    fail("release-metadata.json artifact.size_bytes invalid: %r"
         % art.get("size_bytes"))
if not re.fullmatch(r"[0-9a-f]{64}", str(art.get("sha256", ""))):
    fail("release-metadata.json artifact.sha256 invalid")
if art.get("filename") not in seen:
    fail("metadata artifact filename %r has no SHA256SUMS entry"
         % art.get("filename"))
canon = re.fullmatch(
    r"marock-linux-([0-9]+\.[0-9]+\.[0-9]+)-tails([0-9.]+)-x86_64\.iso",
    str(art.get("filename", "")))
if not canon:
    # Signing is the publishing gate: a non-canonical name lets
    # metadata relabel any image as e.g. 9.9.9/stable, and the
    # canonical-name cross-check in verify would never fire.
    fail("metadata artifact filename %r is not canonical "
         "marock-linux-<version>-tails<upstream>-x86_64.iso — rename "
         "before signing" % art.get("filename"))
if canon.group(1) != meta.get("version") or \
        canon.group(2) != meta.get("upstream_tails"):
    fail("metadata version/upstream disagree with canonical artifact "
         "filename %r — refusing to sign a relabeled release"
         % art.get("filename"))
for claim in ("signing_key_id", "signing_key_fingerprint_sha256",
              "signature_scheme"):
    if claim in meta:
        fail("unsigned metadata already carries %s — inconsistent; "
             "refusing to sign over it" % claim)
sums = dict(reversed(re.fullmatch(r"([0-9a-f]{64})  (.+)", l).groups())
            for l in lines)
if sums.get(art.get("filename")) != art.get("sha256"):
    fail("metadata sha256 disagrees with SHA256SUMS")

if manifest_path:
    sys.path.insert(0, os.path.join(
        repo_root, "apps", "rootfs", "usr", "local", "lib"))
    try:
        from marock import updates
    except Exception as exc:
        fail("cannot load in-image manifest validator (%s); refusing to "
             "sign an unvalidated update manifest" % exc)
    try:
        manifest = json.load(open(manifest_path, encoding="utf-8"))
        updates.validate_manifest(manifest, manifest.get("channel"))
    except Exception as exc:
        fail("update manifest invalid: %s" % exc)
    if manifest.get("channel") != meta.get("channel"):
        fail("update manifest channel %r != metadata channel %r"
             % (manifest.get("channel"), meta.get("channel")))
    if manifest.get("key_id") != key_id:
        fail("update manifest key_id %r != --key-id %r"
             % (manifest.get("key_id"), key_id))
    if manifest.get("version") != meta.get("version") and \
            not str(manifest.get("version", "")).startswith(
                str(meta.get("version", "")) + "-"):
        fail("update manifest version %r does not match release "
             "metadata version %r" % (manifest.get("version"),
                                      meta.get("version")))
print("inputs validated: SHA256SUMS (%d entries), metadata unsigned%s"
      % (len(lines), ", update manifest" if manifest_path else ""))
PYEOF

if [[ "$dry_run" -eq 1 ]]; then
    echo "[dry-run] would sign ${dir}/SHA256SUMS -> SHA256SUMS.sig"
    echo "[dry-run] would sign ${dir}/release-metadata.json (signed=true, key_id=${key_id}) -> release-metadata.json.sig"
    [[ -n "$update_manifest" ]] && \
        echo "[dry-run] would emit signed envelope ${dir}/update-manifest.json"
    echo "[dry-run] key: $key (existence/permissions checked above if present)"
    echo "[dry-run] nothing written"
    exit 0
fi

command -v openssl >/dev/null 2>&1 || { echo "error: openssl not found" >&2; exit 1; }

# Derive the public key (prompts for the passphrase if encrypted) and
# prove the key really is Ed25519 before signing anything.
if ! openssl pkey -in "$key" -pubout -out "${stage}/derived.pub" 2>"${stage}/err"; then
    echo "error: cannot read private key (wrong passphrase or bad file):" >&2
    cat "${stage}/err" >&2; exit 1
fi
if ! openssl pkey -pubin -in "${stage}/derived.pub" -text -noout 2>/dev/null \
        | head -n 1 | grep -q "ED25519"; then
    echo "error: private key is not Ed25519 — refusing" >&2; exit 1
fi
fingerprint="$(openssl pkey -pubin -in "${stage}/derived.pub" -outform DER \
    | sha256sum | awk '{print $1}')"
if [[ -n "$pubkey" ]]; then
    python3 - "$pubkey" "${stage}/expected.pub" <<'PYEOF'
import os, stat, sys
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
if not stat.S_ISREG(os.fstat(fd).st_mode):
    print("error: --pubkey is not a regular file", file=sys.stderr)
    sys.exit(1)
with os.fdopen(fd, "rb") as fh, open(sys.argv[2], "wb") as out:
    out.write(fh.read())
PYEOF
    pub_fp="$(openssl pkey -pubin -in "${stage}/expected.pub" -outform DER 2>/dev/null \
        | sha256sum | awk '{print $1}')" || pub_fp=""
    [[ "$pub_fp" == "$fingerprint" ]] || {
        echo "error: --pubkey fingerprint ($pub_fp) != private key's ($fingerprint)" >&2
        echo "Wrong key for this release — refusing to sign." >&2; exit 1
    }
fi
echo "signing with key_id=${key_id} fingerprint=sha256:${fingerprint}"
echo "(OpenSSL will prompt for the key passphrase for each signature)"

# Signed metadata copy: the signed bytes must state signed=true truthfully.
python3 - "${stage}/release-metadata.json" "${stage}/release-metadata-signed.json" \
    "$key_id" "$fingerprint" <<'PYEOF'
import json, sys
src, dst, key_id, fingerprint = sys.argv[1:5]
meta = json.load(open(src, encoding="utf-8"))
meta["signed"] = True
meta["signing_key_id"] = key_id
meta["signing_key_fingerprint_sha256"] = fingerprint
meta["signature_scheme"] = "ed25519-openssl-raw"
with open(dst, "w", encoding="utf-8") as fh:
    json.dump(meta, fh, indent=2, sort_keys=True)
    fh.write("\n")
PYEOF

sign_one() {  # sign_one INPUT OUTPUT_SIG
    openssl pkeyutl -sign -inkey "$key" -rawin -in "$1" -out "$2" || {
        echo "error: signing failed for $1 — nothing published" >&2; exit 1
    }
    [[ "$(stat -c %s -- "$2")" -eq 64 ]] || {
        echo "error: signature for $1 is not 64 bytes — nothing published" >&2
        exit 1
    }
    openssl pkeyutl -verify -pubin -inkey "${stage}/derived.pub" -rawin \
        -sigfile "$2" -in "$1" >/dev/null || {
        echo "error: self-verification failed for $1 — nothing published" >&2
        exit 1
    }
}
sign_one "${stage}/SHA256SUMS" "${stage}/SHA256SUMS.sig"
sign_one "${stage}/release-metadata-signed.json" "${stage}/release-metadata.json.sig"

if [[ -n "$update_manifest" ]]; then
    python3 - "$staged_manifest" "${stage}/manifest.canonical.json" \
        "$repo_root" <<'PYEOF'
import json, os, sys
src, dst, repo_root = sys.argv[1:4]
sys.path.insert(0, os.path.join(
    repo_root, "apps", "rootfs", "usr", "local", "lib"))
from marock import updates
manifest = json.load(open(src, encoding="utf-8"))
with open(dst, "wb") as fh:
    fh.write(updates.canonical(manifest))
PYEOF
    sign_one "${stage}/manifest.canonical.json" "${stage}/manifest.sig"
    python3 - "$staged_manifest" "${stage}/manifest.sig" \
        "${stage}/update-manifest.json" <<'PYEOF'
import base64, json, sys
src, sig_path, dst = sys.argv[1:4]
manifest = json.load(open(src, encoding="utf-8"))
sig = open(sig_path, "rb").read()
assert len(sig) == 64
envelope = {"manifest": manifest,
            "signature_b64": base64.b64encode(sig).decode()}
with open(dst, "w", encoding="utf-8") as fh:
    json.dump(envelope, fh, indent=2, sort_keys=True)
    fh.write("\n")
PYEOF
fi

chmod 644 "${stage}/SHA256SUMS.sig" "${stage}/release-metadata.json.sig" \
    "${stage}/release-metadata-signed.json"
[[ -n "$update_manifest" ]] && chmod 644 "${stage}/update-manifest.json"
# Publish: signatures first, signed metadata last. A crash in between
# leaves an inconsistency verify-release.sh rejects, never a false claim.
# New files are created O_EXCL|O_NOFOLLOW in the target dir: a symlink
# planted at a .sig path during the passphrase prompts must fail the
# publish, never be followed/truncated by mv across filesystems.
# Metadata goes via a fresh temp + rename (rename replaces a symlink
# itself, never its target).
python3 - "$stage" "$dir" "$update_manifest" <<'PYEOF'
import os, sys, tempfile
stage, dirpath, has_manifest = sys.argv[1:4]
def publish_new(src_name, dst_name):
    data = open(os.path.join(stage, src_name), "rb").read()
    fd = os.open(os.path.join(dirpath, dst_name),
                 os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o644)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data); fh.flush(); os.fsync(fh.fileno())
def publish_replace(src_name, dst_name):
    data = open(os.path.join(stage, src_name), "rb").read()
    fd, tmp = tempfile.mkstemp(dir=dirpath, prefix=".marock-publish-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data); fh.flush(); os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)
        os.rename(tmp, os.path.join(dirpath, dst_name))
    except BaseException:
        try: os.unlink(tmp)
        except OSError: pass
        raise
publish_new("SHA256SUMS.sig", "SHA256SUMS.sig")
publish_new("release-metadata.json.sig", "release-metadata.json.sig")
if has_manifest:
    publish_new("update-manifest.json", "update-manifest.json")
publish_replace("release-metadata-signed.json", "release-metadata.json")
PYEOF
trap - EXIT
rm -rf -- "$stage"

echo "signed ${dir}/SHA256SUMS -> SHA256SUMS.sig"
echo "signed ${dir}/release-metadata.json -> release-metadata.json.sig"
[[ -n "$update_manifest" ]] && echo "signed envelope ${dir}/update-manifest.json"
echo "next: verify-release.sh --iso <iso> --dir ${dir} --pubkey <pub> --fingerprint ${fingerprint} --key-id ${key_id}"
