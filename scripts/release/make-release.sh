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
# BASELINE honesty rule: 0.x is never stable.
if [[ "$version" == 0.* && "$channel" == "stable" ]]; then
    echo "error: 0.x versions cannot be channel=stable" >&2; exit 2
fi

expected_name="marock-linux-${version}-tails${upstream}-x86_64.iso"
iso_name="$(basename -- "$iso")"
if [[ "$iso_name" != "$expected_name" ]]; then
    echo "warning: ISO filename '$iso_name' != expected '$expected_name'" >&2
    echo "warning: metadata will record the actual filename; rename before publishing" >&2
fi

sha256="$(sha256sum -- "$iso" | awk '{print $1}')"
size_bytes="$(stat -c %s -- "$iso")"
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
        "ISO is integrity-protected by SHA-256 + signed metadata, not "
        "encrypted. Encryption applies to the installed-USB LUKS2 layout. "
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

mkdir -p -- "$out"
printf '%s\n' "$sums_line" > "${out}/SHA256SUMS"
printf '%s\n' "$metadata" > "${out}/release-metadata.json"
echo "wrote ${out}/SHA256SUMS"
echo "wrote ${out}/release-metadata.json"
echo "sha256: $sha256"
echo "size_bytes: $size_bytes"
echo "note: unsigned — run sign-release.sh with the real release key, or label the release unsigned"
