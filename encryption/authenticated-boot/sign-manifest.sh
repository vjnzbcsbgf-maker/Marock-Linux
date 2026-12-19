#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Sign a Marock authenticated-boot manifest with an Ed25519 release key.
#
# Preferred backend: minisign (Ed25519, trusted comments, tiny verifier).
# Fallback backend:  OpenSSL raw Ed25519 detached signature (64 bytes),
#                    for hosts/initramfs images without minisign.
# Both sign the exact manifest bytes. Signing gives authenticity/integrity,
# NOT encryption: the manifest stays readable by anyone.
#
# The private key must live OUTSIDE this repository (offline release host).
set -euo pipefail

usage() { echo "usage: $0 [--backend auto|minisign|openssl] MANIFEST PRIVATE_KEY OUT_SIG" >&2; exit 2; }

backend=auto
if [[ "${1:-}" == "--backend" ]]; then backend="${2:-}"; shift 2; fi
[[ $# -eq 3 ]] || usage
manifest="$1"; key="$2"; out="$3"

for f in "$manifest" "$key"; do
  # No symlinks (verify-manifest.sh already refuses them): a symlinked
  # key outside the repo pointing at a key inside it would defeat the
  # repo check below, and the perms check would stat the link target.
  [[ -f "$f" && ! -L "$f" ]] \
    || { echo "error: not a regular file (or symlink): $f" >&2; exit 1; }
done
# A symlinked output would make openssl/minisign overwrite the target.
[[ ! -L "$out" ]] || { echo "error: output is a symlink: $out" >&2; exit 1; }

# Refuse keys stored inside the repo tree (script dir is <repo>/encryption/authenticated-boot).
repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
key_abs="$(readlink -f "$key")"
case "$key_abs" in
  "$repo_root"/*) echo "error: private key must not be inside the repository" >&2; exit 1 ;;
esac
# Refuse group/world-readable private keys.
perms="$(stat -c '%a' "$key")"
if (( (8#$perms & 8#077) != 0 )); then
  echo "error: private key permissions $perms too open; chmod 600 it" >&2; exit 1
fi

if [[ "$backend" == auto ]]; then
  if command -v minisign >/dev/null 2>&1 && head -n1 "$key" | grep -q 'untrusted comment'; then
    backend=minisign
  else
    backend=openssl
  fi
fi

case "$backend" in
  minisign)
    command -v minisign >/dev/null 2>&1 || { echo "error: minisign not installed" >&2; exit 1; }
    # Trusted comment is covered by the signature; bind it to the manifest hash.
    digest="$(sha256sum "$manifest" | cut -d' ' -f1)"
    minisign -S -s "$key" -m "$manifest" -x "$out" \
      -t "marock-manifest sha256:$digest"
    ;;
  openssl)
    command -v openssl >/dev/null 2>&1 || { echo "error: openssl not installed" >&2; exit 1; }
    # Ed25519 in OpenSSL requires -rawin (pure Ed25519, no pre-hash).
    openssl pkeyutl -sign -inkey "$key" -rawin -in "$manifest" -out "$out"
    ;;
  *) usage ;;
esac
echo "signed ($backend): $out"
