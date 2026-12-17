#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Simulation test for marock-overlay.sh in temp dirs.
# Uses a user+mount namespace (unshare -rm) so real tmpfs+OverlayFS mounts
# happen without touching the host. Falls back to plan-only checks with a
# loud SKIP if namespaces are unavailable. Exit 0 = all executed tests pass.
set -eu
DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
SCRIPT="$DIR/marock-overlay.sh"
fail=0
ok()   { printf 'PASS: %s\n' "$1"; }
bad()  { printf 'FAIL: %s\n' "$1"; fail=1; }
expect() { # expect <desc> <expected> <actual>
    if [ "$2" = "$3" ]; then ok "$1 ($3)"; else bad "$1: expected $2 got $3"; fi
}

echo "== plan policy =="
# 8 GiB RAM -> 40% = 3276 MiB; 16 GiB -> capped 4096; 1 GiB -> 40% = 409
expect "8GiB plan"  3276 "$("$SCRIPT" plan --memtotal-kib 8388608  | sed -n 's/overlay_size_mib=//p')"
expect "16GiB plan" 4096 "$("$SCRIPT" plan --memtotal-kib 16777216 | sed -n 's/overlay_size_mib=//p')"
expect "1GiB plan"   409 "$("$SCRIPT" plan --memtotal-kib 1048576  | sed -n 's/overlay_size_mib=//p')"
expect "percent>50 clamped" 4096 "$("$SCRIPT" plan --memtotal-kib 8388608 --percent 90 | sed -n 's/overlay_size_mib=//p')"

echo "== dry-run / guards =="
if "$SCRIPT" mount --lower /nonexistent --merged /tmp/x --dry-run >/dev/null 2>&1; then
    bad "dry-run with missing lower should fail"; else ok "missing lower rejected"; fi
if "$SCRIPT" teardown --merged / --dry-run >/dev/null 2>&1; then
    bad "teardown / should be refused"; else ok "teardown / refused"; fi

if ! unshare -rm true 2>/dev/null; then
    echo "SKIP: user namespaces unavailable; mount simulation not executed"
    exit "$fail"
fi

echo "== mount simulation (unshare -rm, real tmpfs+overlay) =="
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/lower/etc" "$TMP/lower/home/user" "$TMP/persist"
echo "base-config" > "$TMP/lower/etc/app.conf"
echo "base-home"   > "$TMP/lower/home/user/readme"

# Inner script runs inside the namespace; prints KEY=value results.
cat > "$TMP/inner.sh" <<'INNER'
#!/bin/sh
set -eu
SCRIPT=$1; TMP=$2
"$SCRIPT" mount --lower "$TMP/lower" --merged "$TMP/merged" \
    --run-dir "$TMP/run" --size-mib 16 >/dev/null
# modify + delete + create in merged; lower must stay pristine
echo "session-change" > "$TMP/merged/etc/app.conf"
rm "$TMP/merged/home/user/readme"
echo "volatile" > "$TMP/merged/home/user/session.txt"
# persistence simulation: bind-mount allowlisted dir AFTER overlay
mkdir -p "$TMP/merged/home/user/Persistent"
mount --bind "$TMP/persist" "$TMP/merged/home/user/Persistent"
echo "keep-me" > "$TMP/merged/home/user/Persistent/note.txt"
echo "lower_conf=$(cat "$TMP/lower/etc/app.conf")"
echo "merged_conf=$(cat "$TMP/merged/etc/app.conf")"
echo "whiteout=$([ -e "$TMP/merged/home/user/readme" ] && echo present || echo deleted)"
# fill the 16 MiB upper -> ENOSPC, no spill anywhere
if dd if=/dev/zero of="$TMP/merged/big" bs=1M count=64 2>/dev/null; then
    echo "fill=unexpectedly-succeeded"
else
    echo "fill=enospc"
fi
set +e; "$SCRIPT" check --run-dir "$TMP/run" >/dev/null 2>&1; echo "check_exit=$?"; set -e
rm -f "$TMP/merged/big"
umount "$TMP/merged/home/user/Persistent"
"$SCRIPT" teardown --merged "$TMP/merged" --run-dir "$TMP/run" >/dev/null
echo "persist_after=$(cat "$TMP/persist/note.txt")"
# fresh session: remount, volatile change must be gone
"$SCRIPT" mount --lower "$TMP/lower" --merged "$TMP/merged" \
    --run-dir "$TMP/run" --size-mib 16 >/dev/null
echo "next_session_conf=$(cat "$TMP/merged/etc/app.conf")"
echo "next_session_volatile=$([ -e "$TMP/merged/home/user/session.txt" ] && echo present || echo gone)"
"$SCRIPT" teardown --merged "$TMP/merged" --run-dir "$TMP/run" >/dev/null
INNER
chmod +x "$TMP/inner.sh"
OUT=$(unshare -rm "$TMP/inner.sh" "$SCRIPT" "$TMP")
printf '%s\n' "$OUT"
get() { printf '%s\n' "$OUT" | sed -n "s/^$1=//p"; }
expect "lower untouched"        "base-config"    "$(get lower_conf)"
expect "merged sees change"     "session-change" "$(get merged_conf)"
expect "delete = whiteout"      "deleted"        "$(get whiteout)"
expect "fill upper"             "enospc"         "$(get fill)"
expect "check critical exit"    "2"              "$(get check_exit)"
expect "persistence survives"   "keep-me"        "$(get persist_after)"
expect "next session clean"     "base-config"    "$(get next_session_conf)"
expect "volatile file gone"     "gone"           "$(get next_session_volatile)"
expect "lower pristine on disk" "base-config"    "$(cat "$TMP/lower/etc/app.conf")"

[ "$fail" = 0 ] && echo "ALL TESTS PASSED" || echo "SOME TESTS FAILED"
exit "$fail"
