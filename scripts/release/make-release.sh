#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# make-release.sh — generate SHA256SUMS + release-metadata.json for a Marock ISO.
# Agent 29 (Release Engineer). The ISO itself is never copied into git; only
# the small text artifacts are written to --out.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: make-release.sh --iso PATH --version X.Y.Z --upstream VERSION \
           --channel CHANNEL --out DIR [--source-commit SHA] [--dry-run]

  --iso PATH          ISO file to checksum (read-only; never modified/copied)
  --version X.Y.Z     Marock SemVer version, e.g. 0.1.0
  --upstream VERSION  Pinned upstream Tails version, e.g. 7.19
  --channel CHANNEL   experimental|alpha|beta|stable
  --out DIR           Directory for SHA256SUMS + release-metadata.json
  --source-commit SHA Source git commit the ISO was built from (optional)
  --dry-run           Print what would be written; write nothing

Environment:
  SOURCE_DATE_EPOCH   If set, used as build timestamp (reproducible metadata).

This script does NOT sign. Signing is sign-release.sh, with a real offline
key; an unsigned release must be labeled unsigned.
EOF
}

iso="" version="" upstream="" channel="" out="" source_commit="" dry_run=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --iso) iso="${2:?--iso needs a value}"; shift 2 ;;
        --version) version="${2:?--version needs a value}"; shift 2 ;;
        --upstream) upstream="${2:?--upstream needs a value}"; shift 2 ;;
        --channel) channel="${2:?--channel needs a value}"; shift 2 ;;
        --out) out="${2:?--out needs a value}"; shift 2 ;;
        --source-commit) source_commit="${2:?--source-commit needs a value}"; shift 2 ;;
        --dry-run) dry_run=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

[[ -n "$iso" && -n "$version" && -n "$upstream" && -n "$channel" && -n "$out" ]] || {
    echo "error: --iso, --version, --upstream, --channel and --out are required" >&2
    usage >&2; exit 2
}
[[ -f "$iso" ]] || { echo "error: ISO not found: $iso" >&2; exit 1; }
[[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || {
    echo "error: --version must be SemVer X.Y.Z, got: $version" >&2; exit 2
}
[[ "$upstream" =~ ^[0-9]+(\.[0-9]+)+$ ]] || {
    echo "error: --upstream must look like 7.19, got: $upstream" >&2; exit 2
}
case "$channel" in
    experimental|alpha|beta|stable) ;;
    *) echo "error: --channel must be experimental|alpha|beta|stable" >&2; exit 2 ;;
esac
if [[ -n "$source_commit" && ! "$source_commit" =~ ^[0-9a-fA-F]{7,64}$ ]]; then
    echo "error: --source-commit must be a hex git commit id (7-64 chars)" >&2
    exit 2
fi
if [[ -n "${SOURCE_DATE_EPOCH:-}" && ! "$SOURCE_DATE_EPOCH" =~ ^[0-9]{1,12}$ ]]; then
    echo "error: SOURCE_DATE_EPOCH must be a non-negative integer epoch" >&2
    exit 2
fi
# BASELINE honesty rule: 0.x is never stable.
if [[ "$version" == 0.* && "$channel" == "stable" ]]; then
    echo "error: 0.x versions cannot be channel=stable" >&2; exit 2
fi

expected_name="marock-linux-${version}-tails${upstream}-x86_64.iso"
iso_name="$(basename -- "$iso")"
# The name goes verbatim into SHA256SUMS: a newline/backslash/control
# character would forge extra sums lines or break every verifier.
if [[ "$iso_name" == *[$'\n\r\t\\']* || "$iso_name" == -* ]]; then
    echo "error: ISO filename contains characters unsafe for SHA256SUMS: $iso_name" >&2
    exit 2
fi
if [[ "$iso_name" != "$expected_name" ]]; then
    echo "warning: ISO filename '$iso_name' != expected '$expected_name'" >&2
    echo "warning: metadata will record the actual filename; rename before publishing" >&2
fi

# Hash and size from ONE open, counting bytes actually read: separate
# sha256sum/stat calls can describe two different files if the ISO is
# swapped or still being written between them. An empty "ISO" is
# never a release (sign-release refuses size 0; refuse here too so an
# unsigned empty image cannot pass verify --allow-unsigned).
hash_line="$(python3 - "$iso" <<'PYEOF'
import hashlib, os, sys
h = hashlib.sha256(); total = 0
with open(sys.argv[1], "rb") as fh:
    before = os.fstat(fh.fileno())
    for chunk in iter(lambda: fh.read(1 << 20), b""):
        h.update(chunk); total += len(chunk)
    after = os.fstat(fh.fileno())
if total == 0:
    print("error: ISO is empty: %s" % sys.argv[1], file=sys.stderr); sys.exit(1)
if (before.st_size, before.st_mtime_ns, before.st_ino) != \
        (after.st_size, after.st_mtime_ns, after.st_ino) or \
        total != after.st_size:
    print("error: ISO changed while hashing; refusing inconsistent "
          "metadata", file=sys.stderr); sys.exit(1)
print(h.hexdigest(), total)
PYEOF
)"
read -r sha256 size_bytes <<< "$hash_line"
epoch="${SOURCE_DATE_EPOCH:-$(date -u +%s)}"
build_date="$(date -u -d "@${epoch}" +%Y-%m-%dT%H:%M:%SZ)"

metadata="$(python3 - "$version" "$channel" "$upstream" "$iso_name" \
    "$size_bytes" "$sha256" "$build_date" "$source_commit" <<'PYEOF'
import json, sys
version, channel, upstream, iso_name, size, sha256, build_date, commit = sys.argv[1:9]
meta = {
    "project": "marock-linux",
    "version": version,
    "channel": channel,
    "upstream_tails": upstream,
    "architecture": "x86_64",
    "firmware": "UEFI",
    "artifact": {
        "filename": iso_name,
        "size_bytes": int(size),
        "sha256": sha256,
    },
    "build_date_utc": build_date,
    "source_commit": commit or None,
    "signed": False,
    "notes": (
        "ISO is not encrypted; SHA-256 here proves integrity only "
        "against this file. Authenticity requires signed=true metadata "
        "verified against a pinned release-key fingerprint. Encryption "
        "applies to the installed-USB LUKS2 layout. "
        "Secure Boot only with an enrolled Marock/MOK key."
    ),
}
print(json.dumps(meta, indent=2, sort_keys=True))
PYEOF
)"
sums_line="${sha256}  ${iso_name}"

if [[ "$dry_run" -eq 1 ]]; then
    echo "[dry-run] would write ${out}/SHA256SUMS:"
    echo "$sums_line"
    echo "[dry-run] would write ${out}/release-metadata.json:"
    echo "$metadata"
    exit 0
fi

# Never clobber a signed release directory: fresh unsigned sums/metadata
# next to stale .sig files is an inconsistent (and destructive) state.
mkdir -p -- "$out"
[[ -d "$out" ]] || { echo "error: --out is not a directory: $out" >&2; exit 1; }
for f in SHA256SUMS.sig release-metadata.json.sig update-manifest.json; do
    if [[ -e "${out}/${f}" || -L "${out}/${f}" ]]; then
        echo "error: ${out}/${f} exists — refusing to overwrite a signed release dir" >&2
        exit 1
    fi
done
for f in SHA256SUMS release-metadata.json; do
    if [[ -L "${out}/${f}" ]]; then
        echo "error: ${out}/${f} is a symlink — refusing to write through it" >&2
        exit 1
    fi
done
# Write with O_NOFOLLOW: the symlink check above and a plain `>`
# truncation race -- a symlink swapped in between would truncate its
# target. O_NOFOLLOW makes the open itself refuse a symlink.
python3 - "$out" "$sums_line" "$metadata" <<'PYEOF'
import os, sys
out, sums_line, metadata = sys.argv[1:4]
for name, text in (("SHA256SUMS", sums_line),
                   ("release-metadata.json", metadata)):
    fd = os.open(os.path.join(out, name),
                 os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
                 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text + "\n")
PYEOF
echo "wrote ${out}/SHA256SUMS"
echo "wrote ${out}/release-metadata.json"
echo "sha256: $sha256"
echo "size_bytes: $size_bytes"
echo "note: unsigned — run sign-release.sh with the real release key, or label the release unsigned"
