#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Marock Linux — LSM enforcement tests (Agent 21). Run ON the booted system.
# Default: read-only checks. --active adds confined-process probes (aa-exec).
# Exit 0 = all executed checks passed; skipped checks are reported as SKIP.
set -euo pipefail

ACTIVE=0
MODE="normal"
for arg in "$@"; do
  case "$arg" in
    --active) ACTIVE=1 ;;
    --secure) MODE="secure" ;;
    --dry-run) echo "dry-run: would run read-only LSM checks (mode=$MODE)"; exit 0 ;;
    *) echo "usage: $0 [--secure] [--active] [--dry-run]" >&2; exit 2 ;;
  esac
done

FAIL=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAIL=1; }
skip() { echo "SKIP: $*"; }

# 1. Active LSM stack
if [ -r /sys/kernel/security/lsm ]; then
  LSM_LIST="$(cat /sys/kernel/security/lsm)"
  echo "lsm: $LSM_LIST"
  for m in apparmor lockdown landlock yama; do
    case ",$LSM_LIST," in
      *",$m,"*) pass "LSM active: $m" ;;
      *) fail "LSM missing from active stack: $m" ;;
    esac
  done
else
  fail "/sys/kernel/security/lsm unreadable (securityfs not mounted?)"
fi

# 2. Lockdown level
if [ -r /sys/kernel/security/lockdown ]; then
  LOCKDOWN="$(cat /sys/kernel/security/lockdown)"
  echo "lockdown: $LOCKDOWN"
  if [ "$MODE" = "secure" ]; then
    case "$LOCKDOWN" in
      *"[integrity]"*|*"[confidentiality]"*) pass "lockdown enforced in Secure Mode" ;;
      *) fail "Secure Mode must boot with lockdown=integrity (got: $LOCKDOWN)" ;;
    esac
  else
    skip "lockdown level is report-only in Normal Mode"
  fi
else
  fail "/sys/kernel/security/lockdown unreadable"
fi

# 3. Kernel command line actually used
echo "cmdline: $(cat /proc/cmdline)"
case " $(cat /proc/cmdline) " in
  *" lsm="*) echo "WARN: custom lsm= present; verify it reproduces the full upstream list" ;;
esac

# 4. AppArmor profiles enforced (aa-status needs root for full output)
if command -v aa-status >/dev/null 2>&1; then
  if [ "$(id -u)" -eq 0 ]; then
    AA_OUT="$(aa-status 2>/dev/null || true)"
    echo "$AA_OUT" | grep -E 'profiles are loaded|profiles are in enforce|profiles are in complain' || true
    for p in marock-anti-chupon marock-verify; do
      if echo "$AA_OUT" | grep -q "$p"; then
        pass "profile loaded: $p"
      else
        fail "profile not loaded: $p (binary path contract broken?)"
      fi
    done
  else
    skip "aa-status full check needs root; re-run with sudo"
  fi
else
  skip "aa-status not installed"
fi

# 5. Marock binaries exist (profile attachment contract)
for b in /usr/local/lib/marock/marock-anti-chupon /usr/local/lib/marock/marock-verify; do
  if [ -x "$b" ]; then pass "binary present: $b"; else fail "binary missing: $b"; fi
done

# 6. Tor Browser process confined (if running)
TB_PID="$(pgrep -f 'firefox|torbrowser' | head -n 1 || true)"
if [ -n "$TB_PID" ] && [ -r "/proc/$TB_PID/attr/current" ]; then
  LABEL="$(tr -d '\0' < "/proc/$TB_PID/attr/current")"
  echo "tor-browser label (pid $TB_PID): $LABEL"
  case "$LABEL" in
    unconfined*) fail "Tor Browser running unconfined" ;;
    *) pass "Tor Browser confined" ;;
  esac
else
  skip "Tor Browser not running; launch it and re-run"
fi

# 7. Yama ptrace scope
if [ -r /proc/sys/kernel/yama/ptrace_scope ]; then
  SCOPE="$(cat /proc/sys/kernel/yama/ptrace_scope)"
  echo "yama ptrace_scope: $SCOPE"
  if [ "$SCOPE" -ge 1 ]; then pass "ptrace_scope >= 1"; else fail "ptrace_scope = 0"; fi
else
  skip "yama ptrace_scope unreadable"
fi

# 8. Active probes under marock-verify profile
if [ "$ACTIVE" -eq 1 ]; then
  if command -v aa-exec >/dev/null 2>&1; then
    if aa-exec -p marock-verify -- cat "$HOME/.gnupg/pubring.kbx" >/dev/null 2>&1; then
      fail "marock-verify could read ~/.gnupg"
    else
      pass "marock-verify denied ~/.gnupg read"
    fi
    if aa-exec -p marock-verify -- python3 -c \
        'import socket; socket.create_connection(("127.0.0.1", 9050), 2)' >/dev/null 2>&1; then
      fail "marock-verify could open an inet socket"
    else
      pass "marock-verify denied inet socket"
    fi
  else
    skip "--active needs aa-exec (apparmor-utils)"
  fi
else
  skip "active probes not requested (use --active)"
fi

echo "manual: unsigned-module load + kexec must fail in Secure Mode;"
echo "manual: Tor Browser smoke test (launch, download, portal open/upload)."

exit "$FAIL"
