#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Shared helpers for Marock Linux build scripts. Sourced, not executed.
# shellcheck shell=bash

set -euo pipefail

# Deterministic build environment (reproducibility): every build script
# that sources this file gets the same locale collation (sort/find order),
# timezone (date/touch/FAT timestamps), Python hash seed (set/dict order
# in generators) and umask (modes of staged files), regardless of the
# builder's shell. SOURCE_DATE_EPOCH itself is pinned in config.env and
# mtools/xorriso honor it for embedded timestamps.
export LC_ALL=C
export TZ=UTC
export PYTHONHASHSEED=0
umask 022

# Resolve repo root from this file's location: build/scripts/common.sh
_common_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
MAROCK_REPO_ROOT="$(cd -- "${_common_dir}/../.." && pwd)"
MAROCK_BUILD_DIR="${MAROCK_REPO_ROOT}/build"
MAROCK_CACHE_DIR="${MAROCK_CACHE_DIR:-${MAROCK_REPO_ROOT}/.cache}"
MAROCK_OUT_DIR="${MAROCK_OUT_DIR:-${MAROCK_BUILD_DIR}/out}"
# Absolutize env-provided dirs: later stages cd into staging, where a
# relative cache/out path would silently point somewhere else.
case "${MAROCK_CACHE_DIR}" in /*) ;; *) MAROCK_CACHE_DIR="${PWD}/${MAROCK_CACHE_DIR}" ;; esac
case "${MAROCK_OUT_DIR}" in /*) ;; *) MAROCK_OUT_DIR="${PWD}/${MAROCK_OUT_DIR}" ;; esac
export MAROCK_REPO_ROOT MAROCK_BUILD_DIR MAROCK_CACHE_DIR MAROCK_OUT_DIR

# shellcheck source=../config.env
# shellcheck disable=SC1091
source "${MAROCK_BUILD_DIR}/config.env"

DRY_RUN="${DRY_RUN:-0}"

log() { printf '[marock-build] %s\n' "$*"; }
warn() { printf '[marock-build] WARNING: %s\n' "$*" >&2; }
die() { printf '[marock-build] ERROR: %s\n' "$*" >&2; exit 1; }

# run CMD... — execute, or only print under --dry-run.
run() {
    if [ "${DRY_RUN}" = "1" ]; then
        printf '[dry-run]'
        printf ' %q' "$@"
        printf '\n'
    else
        "$@"
    fi
}

require_cmd() {
    local cmd
    for cmd in "$@"; do
        command -v "${cmd}" >/dev/null 2>&1 || die "required tool not found: ${cmd}"
    done
}

# sha256_of FILE -> hex digest on stdout
sha256_of() {
    sha256sum -- "$1" | awk '{print $1}'
}

# xorriso_find_paths ISO [find-args...] -> unquoted ISO paths, one per line.
# xorriso quotes paths in -exec echo output ('/EFI/...'); strip the quotes.
xorriso_find_paths() {
    local iso="$1" raw
    shift
    # Fail closed: a xorriso error must not look like "path not found"
    # (that once risked silently degrading the BIOS menu).
    raw="$(xorriso -indev "${iso}" -find "$@" -exec echo -- 2>/dev/null)" \
        || return 1
    if [ -n "${raw}" ]; then
        printf '%s\n' "${raw}" | sed -n "s|^'\(/.*\)'$|\1|p"
    fi
}

# parse_common_flags "$@" — sets DRY_RUN; remaining args in REMAINING_ARGS.
REMAINING_ARGS=()
parse_common_flags() {
    REMAINING_ARGS=()
    local arg
    for arg in "$@"; do
        case "${arg}" in
            --dry-run) DRY_RUN=1 ;;
            -h|--help) usage; exit 0 ;;
            *) REMAINING_ARGS+=("${arg}") ;;
        esac
    done
    export DRY_RUN
}
