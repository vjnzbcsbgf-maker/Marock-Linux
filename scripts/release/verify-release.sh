#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# verify-release.sh — verify a downloaded Marock release, fail closed.
#
# Default posture: signatures are REQUIRED and the public key must match
# the fingerprint the user confirmed out-of-band (--fingerprint). A valid
# signature from some other key proves nothing, so there is no keyring
# trust and no warn-and-continue. The only escape hatch is the explicit
# --allow-unsigned, for today's pre-ceremony experimental builds; it
# still checks hashes/metadata consistency and its result line says
# UNSIGNED, never "authenticated". If metadata claims signed=true but
# signatures are missing/invalid, verification fails even with
# --allow-unsigned: an inconsistent claim is treated as tampering.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: verify-release.sh --iso PATH --dir DIR
                         --pubkey PUB --fingerprint HEX64 [--key-id ID]
       verify-release.sh --iso PATH --dir DIR --allow-unsigned

  --iso PATH          Downloaded ISO/installer image to verify
  --dir DIR           Directory with SHA256SUMS + release-metadata.json
                      (+ .sig signatures, + update-manifest.json if present)
  --pubkey PUB        Marock release public key (releases/keys/*.pub)
  --fingerprint HEX   SHA-256 of the DER public key, confirmed through an
                      independent channel (spaces/colons/case tolerated).
                      REQUIRED with signatures: the pin is the trust anchor.
  --key-id ID         Expected signing key id, e.g. marock-release-2026
  --allow-unsigned    Hash/metadata check only, for unsigned experimental
                      builds. Result is labeled UNSIGNED. Never use this
                      for a release that claims to be signed.

Exit 0 only if every required check passes.
EOF
}

iso="" dir="" pubkey="" fingerprint="" key_id="" allow_unsigned=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --iso) iso="${2:?--iso needs a value}"; shift 2 ;;
        --dir) dir="${2:?--dir needs a value}"; shift 2 ;;
        --pubkey) pubkey="${2:?--pubkey needs a value}"; shift 2 ;;
        --fingerprint) fingerprint="${2:?--fingerprint needs a value}"; shift 2 ;;
        --key-id) key_id="${2:?--key-id needs a value}"; shift 2 ;;
        --allow-unsigned) allow_unsigned=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

[[ -n "$iso" && -n "$dir" ]] || {
    echo "error: --iso and --dir are required" >&2; usage >&2; exit 2
}
[[ -f "$iso" ]] || { echo "FAIL: image not found: $iso" >&2; exit 1; }
for f in SHA256SUMS release-metadata.json; do
    [[ -f "${dir}/${f}" && ! -L "${dir}/${f}" ]] || {
        echo "FAIL: missing (or symlinked) ${dir}/${f}" >&2; exit 1
    }
done

# Normalize the pinned fingerprint: strip spaces/colons, lowercase.
fingerprint="$(printf '%s' "$fingerprint" | tr -d ' :\t' | tr 'A-F' 'a-f')"
if [[ "$allow_unsigned" -eq 0 ]]; then
    [[ -n "$pubkey" && -n "$fingerprint" ]] || {
        echo "FAIL: signatures required but --pubkey/--fingerprint not given." >&2
        echo "Confirm the fingerprint out-of-band (releases/keys/README.md + an" >&2
        echo "independent channel), or pass --allow-unsigned for a build that" >&2
        echo "is honestly labeled unsigned. Refusing to guess." >&2
        exit 1
    }
fi
# A pubkey without the out-of-band pin proves nothing, and must never
# produce a "fingerprint pinned" result (e.g. --allow-unsigned on a
# directory whose metadata claims signed=true).
if [[ -z "$pubkey" && ( -n "$fingerprint" || -n "$key_id" ) ]]; then
    echo "FAIL: --fingerprint/--key-id given without --pubkey; refusing" >&2
    echo "to silently ignore a pin the user expected to be checked." >&2
    exit 1
fi
if [[ -n "$pubkey" && -z "$fingerprint" ]]; then
    echo "FAIL: --pubkey given without --fingerprint pin; refusing to" >&2
    echo "verify signatures against an unpinned key." >&2
    exit 1
fi
if [[ -n "$fingerprint" && ! "$fingerprint" =~ ^[0-9a-f]{64}$ ]]; then
    echo "FAIL: --fingerprint must be 64 hex chars (SHA-256 of DER pubkey)" >&2
    exit 2
fi
# Private stage: every small input (pubkey, sums, metadata, sigs,
# envelope) is copied ONCE and parsed/verified from those exact
# bytes. Hashing the ISO takes minutes; re-reading the live files
# afterwards would let a swap to an old genuinely-signed pair pass
# a malicious image (TOCTOU).
stage="$(mktemp -d "${TMPDIR:-/tmp}/marock-verify-stage.XXXXXX")"
trap 'rm -rf -- "$stage"' EXIT
chmod 700 "$stage"
if [[ -n "$pubkey" ]]; then
    [[ -f "$pubkey" && ! -L "$pubkey" ]] || {
        echo "FAIL: public key not found (or symlinked): $pubkey" >&2; exit 1
    }
    python3 - "$pubkey" "${stage}/release.pub" <<'PYEOF'
import os, stat, sys
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
if not stat.S_ISREG(os.fstat(fd).st_mode):
    print("FAIL: public key is not a regular file", file=sys.stderr)
    sys.exit(1)
with os.fdopen(fd, "rb") as fh, open(sys.argv[2], "wb") as out:
    out.write(fh.read())
PYEOF
    pubkey="${stage}/release.pub"
    command -v openssl >/dev/null 2>&1 || {
        echo "FAIL: openssl not found; cannot verify signatures" >&2; exit 1
    }
    if ! openssl pkey -pubin -in "$pubkey" -text -noout 2>/dev/null \
            | head -n 1 | grep -q "ED25519"; then
        echo "FAIL: public key is not a valid Ed25519 key: $pubkey" >&2; exit 1
    fi
    actual_fp="$(openssl pkey -pubin -in "$pubkey" -outform DER \
        | sha256sum | awk '{print $1}')"
    if [[ -n "$fingerprint" && "$actual_fp" != "$fingerprint" ]]; then
        echo "FAIL: public key fingerprint mismatch" >&2
        echo "  pinned:   $fingerprint" >&2
        echo "  pubkey:   $actual_fp" >&2
        echo "Do not boot this image; the key is not the one you confirmed." >&2
        exit 1
    fi
    echo "OK: public key fingerprint sha256:${actual_fp}"
fi

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
repo_root="$(cd -- "${script_dir}/../.." && pwd -P)"

python3 - "$iso" "$dir" "$pubkey" "$key_id" "$allow_unsigned" \
    "$repo_root" "$stage" "${actual_fp:-}" <<'PYEOF'
import hashlib, json, os, re, stat, subprocess, sys, tempfile
iso, dirpath, pubkey, key_id, allow_unsigned, repo_root, stage, actual_fp = \
    sys.argv[1:9]
allow_unsigned = allow_unsigned == "1"
failures = []

def fail(msg):
    failures.append(msg)
    print("FAIL: " + msg, file=sys.stderr)

def ok(msg):
    print("OK: " + msg)

def read_once(name, required=True):
    """Copy dir/name into the private stage once; return staged path
    or None. All parsing and signature checks use the staged bytes."""
    src = os.path.join(dirpath, name)
    dst = os.path.join(stage, name)
    try:
        fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        # Genuinely absent is the only "missing" case. A dangling
        # symlink, directory or FIFO at a .sig/manifest path is
        # present-but-unreadable: treating it as absent would let an
        # inconsistent release dir pass as plain unsigned.
        if os.path.lexists(src):
            fail("%s exists but is not a readable regular file" % name)
        elif required:
            fail("cannot read %s" % name)
        return None
    except OSError as exc:
        fail("cannot read %s: %s" % (name, exc))
        return None
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        fail("%s is not a regular file" % name)
        return None
    try:
        with os.fdopen(fd, "rb") as fh, open(dst, "wb") as out:
            while True:
                chunk = fh.read(1 << 20)
                if not chunk:
                    break
                out.write(chunk)
    except OSError as exc:
        fail("cannot stage %s: %s" % (name, exc))
        return None
    os.chmod(dst, 0o600)
    return dst

staged = {name: read_once(name)
          for name in ("SHA256SUMS", "release-metadata.json")}
for name in ("SHA256SUMS.sig", "release-metadata.json.sig",
             "update-manifest.json"):
    staged[name] = read_once(name, required=False)

# --- strict SHA256SUMS (staged bytes) ---
sums = {}
try:
    raw = open(staged["SHA256SUMS"], encoding="utf-8").read() \
        if staged["SHA256SUMS"] else ""
except (OSError, UnicodeDecodeError) as exc:
    fail("SHA256SUMS is not readable UTF-8: %s" % exc)
    raw = ""
for line in raw.splitlines():
    m = re.fullmatch(r"([0-9a-f]{64})  ([^/\\]+)", line)
    if not m or m.group(2) in (".", ".."):
        fail("SHA256SUMS line malformed: %r" % line)
        continue
    if m.group(2) in sums:
        fail("SHA256SUMS duplicate entry: %r" % m.group(2))
    sums[m.group(2)] = m.group(1)
if not sums:
    fail("SHA256SUMS has no valid entries")

iso_name = os.path.basename(iso)
h = hashlib.sha256()
bytes_read = 0
with open(iso, "rb") as fh:
    if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
        fail("image is not a regular file")
    actual_size = os.fstat(fh.fileno()).st_size
    for chunk in iter(lambda: fh.read(1 << 20), b""):
        h.update(chunk); bytes_read += len(chunk)
    if os.fstat(fh.fileno()).st_size != actual_size:
        fail("image changed size while hashing")
actual_sha = h.hexdigest()
if actual_size == 0 or bytes_read != actual_size:
    fail("image is empty or changed while hashing "
         "(size=%d read=%d)" % (actual_size, bytes_read))
if sums.get(iso_name) is None:
    fail("no SHA256SUMS entry for %s" % iso_name)
elif sums[iso_name] != actual_sha:
    fail("SHA256SUMS mismatch for %s: expected %s, got %s"
         % (iso_name, sums[iso_name], actual_sha))
else:
    ok("SHA256SUMS matches %s (%s)" % (iso_name, actual_sha))

# --- metadata consistency ---
try:
    meta = json.load(open(staged["release-metadata.json"],
                          encoding="utf-8"))
except Exception as exc:
    fail("release-metadata.json is not valid JSON: %s" % exc)
    meta = {}
if not isinstance(meta, dict):
    fail("release-metadata.json is not a JSON object")
    meta = {}
if meta.get("project") != "marock-linux":
    fail("metadata project is not marock-linux")
art = meta.get("artifact")
if not isinstance(art, dict):
    fail("metadata artifact is not a JSON object")
    art = {}
if not isinstance(meta.get("signed"), bool):
    # "true"/1/missing is an inconsistent claim, not "unsigned".
    fail("metadata signed is not a boolean: %r" % meta.get("signed"))
if art.get("filename") != iso_name:
    fail("metadata filename %r != actual %r" % (art.get("filename"), iso_name))
if art.get("size_bytes") != actual_size:
    fail("metadata size_bytes %r != actual %d"
         % (art.get("size_bytes"), actual_size))
if art.get("sha256") != actual_sha:
    fail("metadata sha256 disagrees with the image")
if sums.get(iso_name) != art.get("sha256"):
    fail("metadata sha256 disagrees with SHA256SUMS")
if not failures:
    ok("release-metadata.json matches image (filename, size, sha256)")

# Internal consistency: version/channel/upstream must be well-formed,
# 0.x is never stable, and a canonical artifact name must agree with
# the metadata (an unsigned dir must not relabel a 0.3 experimental
# image as e.g. 9.9.9 stable).
version = str(meta.get("version", ""))
if not re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)",
                    version):
    fail("metadata version is not SemVer X.Y.Z: %r" % meta.get("version"))
if meta.get("channel") not in ("experimental", "alpha", "beta", "stable"):
    fail("metadata channel invalid: %r" % meta.get("channel"))
if version.startswith("0.") and meta.get("channel") == "stable":
    fail("metadata claims 0.x channel=stable")
if not re.fullmatch(r"[0-9]+(\.[0-9]+)+",
                    str(meta.get("upstream_tails", ""))):
    fail("metadata upstream_tails invalid: %r" % meta.get("upstream_tails"))
canon = re.fullmatch(
    r"marock-linux-([0-9]+\.[0-9]+\.[0-9]+)-tails([0-9.]+)-x86_64\.iso",
    iso_name)
if canon and (canon.group(1) != version or
              canon.group(2) != str(meta.get("upstream_tails", ""))):
    fail("metadata version/upstream (%s/%s) disagree with canonical "
         "filename %s" % (version, meta.get("upstream_tails"), iso_name))

signed_claim = meta.get("signed") is True
if signed_claim:
    if not re.fullmatch(r"marock-release-[0-9]{4}(-[a-z0-9]+)?",
                        str(meta.get("signing_key_id", ""))):
        fail("metadata claims signed but signing_key_id invalid: %r"
             % meta.get("signing_key_id"))
    claimed_fp = str(meta.get("signing_key_fingerprint_sha256", ""))
    if not re.fullmatch(r"[0-9a-f]{64}", claimed_fp):
        fail("metadata claims signed but signing fingerprint missing/invalid")
    elif actual_fp and claimed_fp != actual_fp:
        fail("metadata signing fingerprint %s != pinned pubkey %s"
             % (claimed_fp, actual_fp))
    if meta.get("signature_scheme") != "ed25519-openssl-raw":
        fail("metadata claims signed but scheme is %r"
             % meta.get("signature_scheme"))
    if key_id and meta.get("signing_key_id") != key_id:
        fail("metadata signing_key_id %r != expected %r"
             % (meta.get("signing_key_id"), key_id))

# --- signatures ---
def verify_sig(name):
    data_path = staged[name]
    sig_path = staged[name + ".sig"]
    if not data_path or not sig_path:
        return "missing"
    if os.path.getsize(sig_path) != 64:
        return "bad-size"
    r = subprocess.run(
        ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pubkey,
         "-rawin", "-sigfile", sig_path, "-in", data_path],
        capture_output=True)
    return "valid" if r.returncode == 0 else "invalid"

sig_results = {}
for name in ("SHA256SUMS", "release-metadata.json"):
    sig_results[name] = verify_sig(name) if pubkey else "no-pubkey"

if signed_claim and any(v != "valid" for v in sig_results.values()):
    # An inconsistent signed claim fails even under --allow-unsigned.
    fail("metadata claims signed=true but signatures are %s; treating "
         "as tampering, not as an unsigned build" % sig_results)
elif allow_unsigned and not signed_claim:
    stray = [n for n in ("SHA256SUMS", "release-metadata.json")
             if staged[n + ".sig"]]
    if stray:
        fail("metadata says unsigned but signature files exist for %s; "
             "inconsistent release directory" % stray)
    print("WARNING: UNSIGNED build — hashes checked, authenticity NOT "
          "established. Only acceptable for honestly-labeled "
          "experimental builds.", file=sys.stderr)
else:
    for name, result in sig_results.items():
        if result == "valid":
            ok("Ed25519 signature valid for %s" % name)
        else:
            fail("signature for %s: %s" % (name, result))
    if not signed_claim:
        fail("metadata does not claim signed=true; refusing to call "
             "this a signed release")

# --- update manifest envelope, if present it must verify too ---
envelope_path = staged["update-manifest.json"]
if envelope_path:
    if not pubkey:
        fail("update-manifest.json present but no --pubkey to verify it; "
             "refusing to ignore signed metadata")
    else:
        sys.path.insert(0, os.path.join(
            repo_root, "apps", "rootfs", "usr", "local", "lib"))
        try:
            from marock import updates
            envelope = json.load(open(envelope_path, encoding="utf-8"))
            manifest = envelope["manifest"]
            updates.validate_manifest(manifest, manifest.get("channel"))
            if key_id and manifest.get("key_id") != key_id:
                fail("update manifest key_id %r != expected %r"
                     % (manifest.get("key_id"), key_id))
            elif not updates.verify_signature(
                    manifest, envelope["signature_b64"], pubkey):
                fail("update-manifest.json signature INVALID")
            else:
                ok("update-manifest.json signature valid "
                   "(channel=%s version=%s security_version=%s)"
                   % (manifest["channel"], manifest["version"],
                      manifest["security_version"]))
        except SystemExit:
            raise
        except Exception as exc:
            fail("update-manifest.json unverifiable: %s" % exc)

if failures:
    print("RESULT: VERIFICATION FAILED (%d problem(s)) — do not boot "
          "this image" % len(failures), file=sys.stderr)
    sys.exit(1)
if allow_unsigned and not signed_claim:
    print("RESULT: hash verification passed — UNSIGNED, not authenticated")
else:
    print("RESULT: verification passed — signed release, fingerprint pinned")
PYEOF
