#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# sign-release.sh — detached-sign SHA256SUMS + release-metadata.json.
# Agent 29 (Release Engineer). Requires a real release key supplied by the
# release manager via MAROCK_GPG_KEY_ID. Refuses to run without one: this
# script never generates keys and never fakes a signature.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: MAROCK_GPG_KEY_ID=<keyid> sign-release.sh --dir DIR [--dry-run]

  --dir DIR    Directory containing SHA256SUMS and release-metadata.json
  --dry-run    Show the gpg commands; sign nothing

Environment:
  MAROCK_GPG_KEY_ID   Key ID/fingerprint of the Marock release signing key
                      (required; see releases/keys/README.md)

Produces SHA256SUMS.asc and release-metadata.json.asc (detached, armored)
next to the inputs. The private key must already exist in the local GPG
keyring — ideally on an offline machine. This script never creates keys.
EOF
}

dir="" dry_run=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --dir) dir="${2:?--dir needs a value}"; shift 2 ;;
        --dry-run) dry_run=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

[[ -n "$dir" ]] || { echo "error: --dir is required" >&2; usage >&2; exit 2; }
for f in SHA256SUMS release-metadata.json; do
    [[ -f "${dir}/${f}" ]] || { echo "error: missing ${dir}/${f} (run make-release.sh first)" >&2; exit 1; }
done

key_id="${MAROCK_GPG_KEY_ID:-}"
if [[ -z "$key_id" ]]; then
    echo "error: MAROCK_GPG_KEY_ID is not set — refusing to sign." >&2
    echo "No real Marock release key exists yet (see releases/keys/README.md)." >&2
    echo "Label the release unsigned instead of implying a signature." >&2
    exit 1
fi
if ! gpg --list-secret-keys -- "$key_id" >/dev/null 2>&1; then
    echo "error: no secret key for '$key_id' in this keyring — refusing to sign." >&2
    exit 1
fi

# Mark metadata as signed BEFORE signing it, so the signed content is truthful.
if [[ "$dry_run" -eq 0 ]]; then
    python3 - "${dir}/release-metadata.json" <<'PYEOF'
import json, sys
path = sys.argv[1]
with open(path, encoding="utf-8") as fh:
    meta = json.load(fh)
meta["signed"] = True
with open(path, "w", encoding="utf-8") as fh:
    json.dump(meta, fh, indent=2, sort_keys=True)
    fh.write("\n")
PYEOF
fi

for f in SHA256SUMS release-metadata.json; do
    if [[ "$dry_run" -eq 1 ]]; then
        echo "[dry-run] gpg --detach-sign --armor --local-user $key_id --output ${dir}/${f}.asc ${dir}/${f}"
    else
        gpg --batch --yes --detach-sign --armor --local-user "$key_id" \
            --output "${dir}/${f}.asc" -- "${dir}/${f}"
        echo "signed ${dir}/${f} -> ${dir}/${f}.asc"
    fi
done
