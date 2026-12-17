#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Install Marock initramfs pieces into a target root (build host chroot,
# live-build includes.chroot tree, or a staging DESTDIR).
#
#   ./install.sh [--dry-run] --destdir DIR
#
# Layout produced under DIR:
#   etc/initramfs-tools/hooks/marock
#   etc/initramfs-tools/scripts/marock
#   etc/initramfs-tools/scripts/init-top/marock-lockdown
#   lib/marock/marock-common.sh + marock-verity-gate.sh
#   etc/marock/initramfs.conf.example   (never overwrites a real config/key)
# For the Tails source path, DIR is config/includes.chroot in the Tails tree.
# For the ISO-remaster prototype, DIR is the unpacked squashfs root before
# update-initramfs is run inside it. See README.md.
set -euo pipefail

dry_run=0
destdir=""
while [[ $# -gt 0 ]]; do
    case $1 in
        --dry-run) dry_run=1; shift ;;
        --destdir) destdir=${2:?--destdir needs a value}; shift 2 ;;
        *) echo "usage: $0 [--dry-run] --destdir DIR" >&2; exit 2 ;;
    esac
done
[[ -n $destdir ]] || { echo "usage: $0 [--dry-run] --destdir DIR" >&2; exit 2; }

src=$(cd "$(dirname "$0")" && pwd)

run() {
    if [[ $dry_run -eq 1 ]]; then
        printf 'DRY-RUN: %s\n' "$*"
    else
        "$@"
    fi
}

install_file() { # src dst mode
    run install -D -m "$3" "$1" "$destdir/$2"
}

install_file "$src/hooks/marock" etc/initramfs-tools/hooks/marock 0755
install_file "$src/scripts/marock" etc/initramfs-tools/scripts/marock 0755
install_file "$src/scripts/init-top/marock-lockdown" \
    etc/initramfs-tools/scripts/init-top/marock-lockdown 0755
install_file "$src/lib/marock-common.sh" lib/marock/marock-common.sh 0644
install_file "$src/lib/marock-verity-gate.sh" \
    lib/marock/marock-verity-gate.sh 0755
install_file "$src/etc/marock/initramfs.conf.example" \
    etc/marock/initramfs.conf.example 0644

if [[ $dry_run -eq 0 && ! -f $destdir/etc/marock/marock-release.pubkey.pem ]]; then
    echo "NOTE: place the pinned release public key at:" >&2
    echo "  $destdir/etc/marock/marock-release.pubkey.pem" >&2
    echo "  and a real config at $destdir/etc/marock/initramfs.conf" >&2
    echo "  before running update-initramfs (hook fails closed without key)." >&2
fi
echo "marock initramfs pieces installed under $destdir"
