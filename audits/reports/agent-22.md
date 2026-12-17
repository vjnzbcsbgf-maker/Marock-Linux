# Agent 22 — Syscall Isolation Engineer — report

## Files changed
- `security/seccomp-namespaces.md` (new) — evaluation, policy, audit script.
- `audits/reports/agent-22.md` (this file).
- No other paths touched. No git commit/push, no apt installs.

## Implementation details
- Evaluated seccomp/namespaces in Tails 7.x from upstream design docs
  (Application isolation, Tor network configuration, Persistent Storage,
  kernel hardening; URLs in the main doc): AppArmor-centric isolation,
  Tor Browser = AppArmor + Flatpak/bubblewrap + Firefox seccomp-bpf,
  `debian-tor` user separation, privileged netns for Tor Connection,
  root `tps` D-Bus backend, admin-password-gated sudo. Documented the
  upstream-admitted gaps: D-Bus/dconf sandbox escapes for non-Flatpak apps
  in 7.x (no Unix-socket mediation until AppArmor 5.x/Tails 8.x), `cupsd`
  probable root escape, most other apps unconfined, uneven Debian systemd
  unit sandboxing.
- Defined Marock Secure Mode policy: additive-only, per-service systemd
  drop-in tiers A (Marock/leaf daemons, full seccomp+ns+caps profile given),
  B (untrusted-input daemons: tor, onion-grater, tps, cupsd-if-kept),
  C (NetworkManager/wpa_supplicant/udevd/logind/polkit/udisks2: bounded
  CapabilityBoundingSet + written justification per retained cap).
  Desktop session explicitly left unfiltered in phase 1–3.
- Namespaces policy: keep upstream netns design; keep unprivileged user
  namespaces enabled (Flatpak/Firefox depend on them; disabling forces
  setuid bubblewrap and weakens Tor Browser), mitigate via AppArmor userns
  mediation + finite `user.max_user_namespaces`, both to verify on boot.
- Privileges to remove in Secure Mode, ordered: cupsd/cups-browsed off by
  default; audit/disable avahi, bluetooth, ModemManager, fwupd, packagekit
  class daemons; strip setuid from chsh/chfn/newgrp/gpasswd, evaluate
  pkexec, nosuid/nodev(/noexec) on persistence/tmp; Tier-B/C drop-ins for
  every root daemon with full CapBnd; remove ambient caps on high-port
  services; audit `amnesia` groups (`disk` = release blocker).
- Audit script `marock-priv-audit.sh` embedded in §6 of the main doc
  (ownership map allows only that file, so no standalone script file):
  read-only, `set -euo pipefail`, `--strict`/`--dry-run`/`--help`.
  Reports sysctls (userns, ptrace, bpf, protected_*), per-process
  uid/comm/Seccomp mode/NoNewPrivs/CapEff+CapBnd decoded to names/AppArmor
  label, FINDING lines for root processes with effective caps and for
  dangerous effective caps, namespace diversity counts, setuid/setgid +
  file-capability inventory, listening sockets, `systemd-analyze security`,
  AppArmor status, `amnesia` groups.

## Tests executed
Script extracted from the doc to `/tmp/marock-priv-audit.sh` and run on this
workspace VM (kernel 7.0.0-57-generic — **not** Tails; proves the tool runs,
not anything about Tails):
- `shellcheck /tmp/marock-priv-audit.sh` → clean (`SHELLCHECK_OK`).
- `./marock-priv-audit.sh --dry-run` → exit 0, 201 lines: sysctls read
  (incl. `kernel.apparmor_restrict_unprivileged_userns = 1` present here),
  per-process table with decoded caps, namespace counts
  (mnt 6, net 1, pid 1, user 1, ipc 1, uts 1, cgroup 5), setuid inventory
  (chfn/chsh/gpasswd/mount/newgrp/passwd/su…), systemd-analyze scores,
  `findings: 100` (expected: this VM runs many root processes with caps).
- `./marock-priv-audit.sh --strict` → exit 1 (findings present), as designed.
- `./marock-priv-audit.sh --bogus` → exit 2 with usage error on stderr.

## Test results
Tooling works and is shellcheck-clean. **No test on a booted Tails 7.19 or
Marock image was possible** (none available to this agent); the §1 upstream
evaluation rests on Tails design documentation, and every runtime claim in
the main doc is marked *verify on boot* with the §6 script as the instrument.

## Known limitations
- Seccomp cannot inspect pointer arguments (paths, socket addresses); it
  complements AppArmor/firewall/Tor, never replaces them.
- D-Bus/dconf escapes for non-Flatpak GUI apps remain in the 7.x base;
  this design does not fix them and Marock must not claim those apps are
  sandboxed. Fix path: AppArmor 5.x (Tails 8.x) or Flatpak-izing.
- User namespaces kept deliberately: larger kernel attack surface vs.
  Tor Browser sandbox dependency. AppArmor mediation is a mitigation to
  verify on the 6.12 Debian kernel, not a solved problem.
- `systemd-analyze security` scores unit files, not runtime enforcement,
  and ignores self-sandboxing daemons; heuristic only, not a release gate.
- Audit script: incomplete without root, races short-lived processes,
  sees seccomp mode but not filter contents, dangerous-cap list is a
  heuristic (Tier-C daemons will flag until justified).
- Hardening breakage risk (JIT vs MemoryDenyWriteExecute, setuid helpers
  vs NoNewPrivileges, LUKS/USB vs PrivateDevices): drop-ins must land one
  directive at a time with boot + Tor + Persistent Storage tests.

## Remaining risks
- Unmeasured baseline: until §6 runs on stock Tails 7.19 and on Marock
  Secure Mode (idle and with Tor Browser/OnionShare/Unsafe Browser open),
  all confinement claims are design intent, not evidence.
- Tier-B/C deviations could quietly re-accumulate privileges; each removal
  from Tier A needs a logged boot-test justification (Agent 24/30 review).
- If `kernel.apparmor_restrict_unprivileged_userns` is absent in the
  shipped kernel, userns mitigation falls back to caps on
  `user.max_user_namespaces` only — weaker; re-evaluate then.
- Removing pkexec/setuid bits or disabling daemons (§5) can break
  Persistent Storage unlock, captive-portal flow or printing expectations;
  each item is gated on its boot test before shipping.
