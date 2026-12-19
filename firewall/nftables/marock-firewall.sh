#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Marock Linux firewall loader / validator (Agent 18).
#
#   marock-firewall.sh --check     render + structural lint + nft -c
#   marock-firewall.sh --dry-run   same as --check, plus show rendered rules
#   marock-firewall.sh --apply     load table inet marock (root, Secure Mode)
#   marock-firewall.sh --unload    delete ONLY table inet marock (root)
#   marock-firewall.sh --counters  dump Anti-Chupon counters as JSON
#
# Options: --tor-user NAME (default debian-tor) | --tor-uid N
#          --rules FILE  (default: marock.nft next to this script)
#
# Safety: never flushes the ruleset, never touches upstream Tails tables.
# --apply refuses to run if validation fails or the Tor UID is root/unknown.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RULES="$SCRIPT_DIR/marock.nft"
TOR_USER="debian-tor"
TOR_UID=""
MODE=""
# Exactly one mode flag: last-wins parsing meant `--check --apply`
# silently applied. Refuse ambiguous invocations instead.
set_mode() {
    [ -z "$MODE" ] || { echo "conflicting modes: --$MODE and --$1 (pick one)" >&2; exit 2; }
    MODE="$1"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --check)    set_mode check ;;
        --dry-run)  set_mode dry-run ;;
        --apply)    set_mode apply ;;
        --unload)   set_mode unload ;;
        --counters) set_mode counters ;;
        --tor-user|--tor-uid|--rules)
            [ $# -ge 2 ] || { echo "$1 requires a value" >&2; exit 2; }
            case "$1" in
                --tor-user) TOR_USER="$2" ;;
                --tor-uid)  TOR_UID="$2" ;;
                --rules)    RULES="$2" ;;
            esac
            shift ;;
        -h|--help)  sed -n '2,16p' "${BASH_SOURCE[0]}"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done
[ -n "$MODE" ] || MODE="check"

if [ "$MODE" = "unload" ]; then
    [ "$(id -u)" -eq 0 ] || { echo "--unload requires root" >&2; exit 1; }
    if nft delete table inet marock 2>/dev/null; then
        echo "table inet marock deleted (upstream tables untouched)"
    elif nft list table inet marock >/dev/null 2>&1; then
        echo "ERROR: table inet marock exists but could not be deleted" >&2
        exit 1
    else
        echo "table inet marock already absent (nothing to unload)"
    fi
    exit 0
fi

if [ "$MODE" = "counters" ]; then
    nft -j list counters table inet marock
    exit 0
fi

# Resolve Tor UID: explicit flag wins, else look the user up. Refusing
# root/unknown is deliberate: a wrong UID here would open clearnet egress
# for the wrong principal or silently break Tor.
if [ -z "$TOR_UID" ]; then
    TOR_UID="$(id -u "$TOR_USER" 2>/dev/null || true)"
fi
case "$TOR_UID" in
    ''|*[!0-9]*)
        echo "ERROR: cannot resolve Tor UID (user '$TOR_USER' not found)." >&2
        echo "On a non-Tails host pass --tor-uid N explicitly (validation only)." >&2
        exit 1 ;;
    0*)
        # Also rejects 00/0109: a leading zero is not the canonical
        # decimal UID and must never reach the rendered ruleset.
        echo "ERROR: Tor UID must be a canonical non-root decimal UID." >&2
        exit 1 ;;
esac
# uid_t range: an out-of-range value would render a ruleset nft
# rejects at apply time (after --check passed wherever netlink is
# unavailable and nft -c could not run). 4294967295 is (uid_t)-1.
if [ "${#TOR_UID}" -gt 10 ] || [ "$TOR_UID" -gt 4294967294 ]; then
    echo "ERROR: Tor UID $TOR_UID is outside the valid uid_t range." >&2
    exit 1
fi

[ -f "$RULES" ] || { echo "ERROR: rules file not found: $RULES" >&2; exit 1; }

RENDERED="$(mktemp)"
trap 'rm -f "$RENDERED"' EXIT
sed "s/__TOR_UID__/$TOR_UID/g" "$RULES" > "$RENDERED"

echo "== structural validation (validate_rules.py) =="
python3 "$SCRIPT_DIR/validate_rules.py" "$RENDERED"

echo "== nft syntax check (nft -c -f) =="
if command -v nft >/dev/null 2>&1; then
    if nft_out="$(nft -c -f "$RENDERED" 2>&1)"; then
        echo "PASS  nft -c accepted the rendered ruleset"
    elif printf '%s' "$nft_out" | grep -qi 'netlink.*operation not permitted'; then
        echo "WARN  nft -c unavailable here (no netlink permission): $nft_out"
        echo "      Syntax is UNVERIFIED by nft in this environment;"
        echo "      re-run --check on the target system before --apply."
    else
        echo "FAIL  nft -c rejected the ruleset:" >&2
        printf '%s\n' "$nft_out" >&2
        exit 1
    fi
else
    echo "WARN  nft binary not found; syntax UNVERIFIED by nft"
fi

if [ "$MODE" = "dry-run" ]; then
    echo "== rendered ruleset (dry-run, nothing loaded) =="
    cat "$RENDERED"
    echo "== dry-run complete: no kernel state changed =="
    exit 0
fi

if [ "$MODE" = "check" ]; then
    echo "check complete: nothing loaded"
    exit 0
fi

# --apply
[ "$(id -u)" -eq 0 ] || { echo "--apply requires root" >&2; exit 1; }
command -v nft >/dev/null 2>&1 || { echo "ERROR: nft not found; nothing loaded" >&2; exit 1; }
# Atomic reload in ONE nft transaction: create-if-absent + flush of
# OUR table only + the rendered definition. The old delete-then-load
# sequence left a window with no Marock table at all (and, if the
# load failed after the delete, left Secure Mode unprotected until a
# human re-ran --apply). A single `nft -f` either commits the whole
# replacement or changes nothing; upstream tables are never touched.
APPLY_FILE="$(mktemp)"
trap 'rm -f "$RENDERED" "$APPLY_FILE"' EXIT
{
    echo "table inet marock { }"
    echo "flush table inet marock"
    cat "$RENDERED"
} > "$APPLY_FILE"
# Fail closed: prove the exact transaction parses before committing it.
nft -c -f "$APPLY_FILE" || { echo "ERROR: nft -c rejected ruleset; existing table left untouched" >&2; exit 1; }
nft -f "$APPLY_FILE" || { echo "ERROR: atomic load failed; previous Marock table left untouched" >&2; exit 1; }
echo "loaded: table inet marock (Tor UID $TOR_UID)"
echo "verify with: nft list table inet marock"
echo "counters:    $0 --counters"
