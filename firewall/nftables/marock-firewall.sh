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
MODE="check"

while [ $# -gt 0 ]; do
    case "$1" in
        --check)    MODE="check" ;;
        --dry-run)  MODE="dry-run" ;;
        --apply)    MODE="apply" ;;
        --unload)   MODE="unload" ;;
        --counters) MODE="counters" ;;
        --tor-user) TOR_USER="$2"; shift ;;
        --tor-uid)  TOR_UID="$2"; shift ;;
        --rules)    RULES="$2"; shift ;;
        -h|--help)  sed -n '2,16p' "${BASH_SOURCE[0]}"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done

if [ "$MODE" = "unload" ]; then
    [ "$(id -u)" -eq 0 ] || { echo "--unload requires root" >&2; exit 1; }
    nft delete table inet marock
    echo "table inet marock deleted (upstream tables untouched)"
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
    0)
        echo "ERROR: Tor UID must not be 0 (root)." >&2
        exit 1 ;;
esac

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
# Idempotent reload of OUR table only; upstream tables are never flushed.
nft delete table inet marock 2>/dev/null || true
nft -f "$RENDERED"
echo "loaded: table inet marock (Tor UID $TOR_UID)"
echo "verify with: nft list table inet marock"
echo "counters:    $0 --counters"
