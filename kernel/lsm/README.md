# kernel/lsm — Marock LSM delta (Agent 21)

Design and rationale: `security/lsm.md`. Summary:

- Keep Tails/Debian AppArmor + upstream profiles untouched (incl. Tor
  Browser Flatpak+AppArmor confinement). No SELinux/SMACK/TOMOYO, no custom
  `lsm=` list, no BPF-LSM programs in v1.
- Secure Mode boot entry adds `lockdown=integrity` (Agent 06 to wire into
  the GRUB/UKI entry; `lockdown=confidentiality` experimental only).
- Delta profiles confine only Marock's own tools.

## Contents

- `apparmor.d/usr.local.lib.marock.marock-anti-chupon` — accounting daemon
- `apparmor.d/usr.local.lib.marock.marock-verify` — manifest re-verifier
- `apparmor.d/local/torbrowser.deny-credentials` — OPTIONAL candidate,
  not installed by default; see security/lsm.md §4
- `tests/test-lsm-enforcement.sh` — run on the booted system
  (read-only; `--active` for confined-process probes)
- `tests/check-profiles.py` — static checks runnable anywhere

## Install (integration, source path)

Copy `apparmor.d/usr.local.lib.marock.*` to
`config/chroot_local-includes/etc/apparmor.d/` in the Tails source overlay
(or into the remastered squashfs at `/etc/apparmor.d/`), ensure
`/run/marock` and `/var/log/marock` exist (tmpfiles.d), load in complain
mode first, soak, then enforce. Path contract:
`/usr/local/lib/marock/marock-{anti-chupon,verify}` — if integration
renames the binaries, rename profile attachment paths in the same commit.
