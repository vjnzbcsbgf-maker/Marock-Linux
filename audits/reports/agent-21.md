# Agent 21 — Linux Security Modules Engineer: report

## Files changed (only owned paths)
- `security/lsm.md` — full evaluation: AppArmor/lockdown/LSM stack in
  Tails 7.x/Debian 13, decisions, delta policy, tests, limitations.
- `kernel/lsm/README.md` — contents, install/integration contract.
- `kernel/lsm/apparmor.d/usr.local.lib.marock.marock-anti-chupon` — enforce
  profile for the Anti-Chupón accounting daemon (no inet/inet6, no home/
  persistence/Tor data, no capabilities, writes only /run/marock +
  /var/log/marock).
- `kernel/lsm/apparmor.d/usr.local.lib.marock.marock-verify` — enforce
  profile for post-boot manifest re-verifier (read-only, no network).
- `kernel/lsm/apparmor.d/local/torbrowser.deny-credentials` — OPTIONAL
  candidate, not installed by default, gated on upstream local-include
  check + Tor Browser smoke test.
- `kernel/lsm/tests/test-lsm-enforcement.sh` — booted-system tests
  (read-only default, `--secure`, `--active` aa-exec probes, `--dry-run`).
- `kernel/lsm/tests/check-profiles.py` — static profile checks.
- `audits/reports/agent-21.md` — this report.

## Implementation details / decisions
- Keep upstream AppArmor + profiles untouched, incl. Tor Browser
  (AppArmor + Flatpak since Tails 7.8). No v1 Tor/Tor Browser delta:
  breaking it risks users disabling confinement.
- Reject SELinux/SMACK/TOMOYO (no policy in Tails, exclusive vs AppArmor,
  would destroy tested isolation). No custom `lsm=` (replaces built-in
  list; a typo silently drops AppArmor). No BPF-LSM programs, no IMA
  appraisal in v1 (dm-verity covers rootfs; IMA breaks overlay/persistence).
  Landlock recommended per-process for Marock daemons (with Agent 22).
- Secure Mode: explicit `lockdown=integrity` (Debian auto-enables it only
  under Secure Boot; remastered prototype would otherwise get `none`).
  `confidentiality` experimental pending Lenovo validation (Agent 26).
  Agent 06 must wire the parameter into the Secure Mode boot entry.
- Delta profiles confine only Marock's own tools, avoid the D-Bus session
  abstraction (documented 7.x sandbox-escape route), include live-overlay
  deny paths, and forbid `capability net_admin` for Anti-Chupón (separate
  privileged helper if nftables counters are ever needed).
- Provisional binary path contract `/usr/local/lib/marock/marock-*`;
  integration must rename profiles in the same commit if paths change,
  or confinement silently does not attach (test script checks this).

## Tests executed (this VM, real output)
- `shellcheck kernel/lsm/tests/test-lsm-enforcement.sh` → clean.
- `python3 kernel/lsm/tests/check-profiles.py` →
  `OK: 2 enforce profiles pass static checks`
  (braces, enforce flag, no capability grants, no broad `/**` writes,
  required network/home denies, rule commas).
- `test-lsm-enforcement.sh --dry-run` → OK.
- `test-lsm-enforcement.sh` on this workspace VM → exit 1 as expected
  (not Tails: no securityfs LSM files, no aa-status, Marock binaries
  absent; yama ptrace_scope=1 PASS). Proves the script fails closed
  instead of reporting false passes.

## Known limitations
- NOT validated on Tails 7.19/Marock: no `apparmor_parser`, no booted
  Tails, no KVM in this VM. Release gate: parse profiles on the real
  image, complain-mode soak, then enforce; run enforcement script in
  both modes + Tor Browser smoke test (launch/download/portal flows).
- Debian 13 `CONFIG_LSM` list and 7.19 cmdline (`apparmor=`/`security=`
  legacy params) taken from upstream docs/secondary sources; must be
  re-verified via `/proc/config.gz`, `/sys/kernel/security/lsm`,
  `/proc/cmdline` on the actual 7.19 image (script reports all three).
- Inherited upstream risk: D-Bus/dconf sandbox escapes in several 7.x
  AppArmor profiles (Evince/Papers, Pidgin, Thunderbird, OnionShare,
  cupsd) per Tails design doc; delta does not fix them. Tor Browser is
  largely protected by Flatpak D-Bus proxying.
- Lockdown without Secure Boot + signed UKI does not stop boot-line
  tampering; it only stops a compromised running system (root in-session)
  from modifying the kernel. Claims must keep that split.

## Remaining risks
- AppArmor overlay-alias path mismatch could make a deny silently not
  apply; complain-mode denial logs on the real image are the only proof.
- If Anti-Chupón later needs nftables access, pressure to add
  `net_admin` to its profile must be resisted (helper-process split).
- `lockdown=confidentiality` may break debugging/BPF observability;
  keep opt-in until hardware-validated.
