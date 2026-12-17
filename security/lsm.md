# Marock Linux — LSM evaluation (Agent 21)

Status: phase 1–3 design + delta policy for Marock's own tools.
Not yet validated on a booted Marock/Tails 7.19 system (see Limitations).

## 1. What Tails 7.x already provides (do not reinvent)

- Tails is Debian 13 (Trixie) based; the `apparmor` package is installed and
  AppArmor is enabled by default in Debian's kernel. Confinement profiles come
  from Debian packages (e.g. Tor), `apparmor-profiles`,
  `apparmor-profiles-extra`, the torbrowser-launcher repo, and Tails'
  `config/chroot_local-includes/etc/apparmor.d/`. The authoritative list on a
  running system is `aa-status` as root.
  Source: https://www1.tails.net/contribute/design/application_isolation/
- Since Tails 7.8, Tor Browser is confined by AppArmor **and** runs as a
  Flatpak (bubblewrap namespaces + `xdg-dbus-proxy` + portals). AppArmor is
  the second line of defense if Flatpak confinement fails. Marock must not
  weaken, replace, or "tighten" that profile blindly: a broken Tor Browser
  profile either breaks browsing/downloads or, worse, pushes users to
  disable confinement. **Decision: no Tor Browser or Tor profile changes in
  v1.** Only an optional, disabled-by-default local-additions candidate is
  shipped for evaluation (`kernel/lsm/apparmor.d/local/`).
- Known upstream caveat (Tails design doc, Debian 13 / Tails 7.x): AppArmor
  goals are primarily filesystem isolation. Unix-socket/D-Bus mediation is
  not enforced (needs AppArmor userspace 5.x / ABI 5.0, expected Debian 14 /
  Tails 8.x), and several profiles (Evince/Papers, Pidgin, Thunderbird,
  OnionShare, cupsd) are documented upstream as ineffective against sandbox
  escape via D-Bus/dconf. Marock inherits these holes in Normal Mode and in
  Secure Mode until upstream fixes them; we must not claim otherwise.
  Flatpak apps (Tor Browser) are largely unaffected thanks to the D-Bus proxy.
- Live-overlay caveat: AppArmor cannot distinguish overlay upper/lower
  layers; Tails uses alias rules for `/lib/live/mount/overlay/rw/...` paths.
  Any Marock profile touching `$HOME` or persistence paths must be tested
  against both the normal and the aliased path, or it will silently not
  apply (or not compile due to overlapping `ix`/`Pix` rules).

## 2. LSMs available in the Debian 6.12 kernel — evaluation

Debian 13's kernel is built with a broad LSM list (reported for the
6.12.121 Debian 13 kernel, the same version as Tails 7.19 per BASELINE.md):

```
CONFIG_LSM="landlock,lockdown,yama,loadpin,safesetid,integrity,apparmor,selinux,smack,tomoyo,bpf,ipe"
```

This must be re-verified on the actual Tails 7.19 image
(`/proc/config.gz`, `/sys/kernel/security/lsm`) before release; the test
script in `kernel/lsm/tests/` does exactly that. Compiled-in ≠ active ≠
policy-loaded: several LSMs below are inert without userspace policy.

| LSM | State in Tails/Debian | Marock decision |
|---|---|---|
| capability | Always on | Keep (baseline DAC/caps). |
| apparmor | Active, profiles enforced | **Primary MAC. Keep upstream profiles; add delta only for Marock tools.** |
| lockdown | Built in; `integrity` auto-enabled under UEFI Secure Boot on Debian; otherwise `none` unless `lockdown=` is passed | **Secure Mode: `lockdown=integrity` explicitly** (see §3). `confidentiality` experimental only. |
| landlock | Active, no system policy (per-process, unprivileged) | Recommended for Marock's own daemons as defense-in-depth (coordinate with Agent 22); no system-wide policy exists to enable. |
| yama | Active (ptrace scope) | Keep; verify `kernel.yama.ptrace_scope >= 1` in tests. Do not raise to 3 without checking debuggers/crash handlers. |
| integrity (IMA/EVM) | Built in, no appraisal policy in Tails | Defer. dm-verity (Agent 11) already authenticates the rootfs; IMA appraisal would require signing every file and breaks overlay/persistence workflows. Revisit post-v1. |
| loadpin / safesetid | Built in, typically inert without config | Leave as upstream; do not claim protection. Verify presence only. |
| selinux / smack / tomoyo | Compiled in, no policy shipped in Tails; SELinux/SMACK/AppArmor are mutually exclusive "major" LSMs | **Reject.** Enabling any of them means writing a full-system policy from scratch and disabling AppArmor — it would break Tor Browser confinement and Tails' tested isolation. No benefit over AppArmor here. |
| bpf (BPF LSM) | Active on Debian 13, no programs loaded by default | Do not add BPF LSM programs in v1: complexity + audit burden, and `lockdown=confidentiality` restricts BPF kernel-memory reads. Anti-Chupón accounting belongs in nftables (Agents 16/18), not BPF LSM. |
| ipe | Built in, no policy | Future candidate for verified-exec with fs-verity; needs policy design + testing. Not v1. |

Rule: **do not pass a custom `lsm=` list** in either mode. `lsm=` replaces
the built-in list; a typo silently drops AppArmor/Yama/Landlock. Pinning the
stack is only acceptable in the signed UKI (Secure Mode, Agent 05/08) after
the exact Debian list is verified on 7.19, and even then it must reproduce
the full upstream list minus nothing.

Legacy parameters `apparmor=1 security=apparmor` were used by old Tails
boot configs; whether 7.19 still passes them must be checked in
`/proc/cmdline` on the real image (test script reports it). Do not add them
if upstream dropped them — `security=` selects among exclusive LSMs and is
redundant when AppArmor is already the active major LSM.

## 3. Kernel lockdown

- `integrity`: blocks unsigned module loading, unsigned kexec, `/dev/mem`
  and I/O-port writes, custom ACPI tables, MSR writes, etc. — i.e. root
  cannot modify the running kernel. Debian auto-enables it under Secure
  Boot; the remastered prototype (no enrolled MOK, per BASELINE.md) would
  boot with `none`, so **Secure Mode must pass `lockdown=integrity`
  explicitly** in its boot entry. Normal Mode keeps upstream behavior.
- `confidentiality`: additionally blocks kernel-memory disclosure
  (`/proc/kcore`, kprobes, tracefs, parts of perf/BPF). Stronger, but it
  breaks debugging/tracing and must be validated on the Lenovo L340-15API
  (GPU/Wi-Fi drivers are signed Debian modules, so module loading is not
  the risk; observability and any DKMS-style module are). Ship as an
  opt-in experimental entry only, after Agent 26 hardware tests.
- Lockdown is a one-way ratchet (raise at runtime via
  `/sys/kernel/security/lockdown`, never lower without reboot).
- Honesty boundary: without Secure Boot + signed UKI, an attacker with
  physical access can edit the kernel command line and remove
  `lockdown=integrity`. Lockdown then protects against a compromised
  running system (root in-session), not against boot tampering. That claim
  split must appear wherever Secure Mode is described.

## 4. Marock delta policy (this deliverable)

New profiles confine **only Marock's own components** — the code with no
upstream profile. Provisional path contract for integration (Agents 16/29
to confirm or rename in one place):

- `/usr/local/lib/marock/marock-anti-chupon` — accounting/alert daemon.
  Read-only access to `/proc/net`, `/sys/class/net`; writes only under
  `/run/marock/` and `/var/log/marock/` (tmpfs); **no inet/inet6 network**,
  no `$HOME`, no persistence, no Tor data dir, no capabilities. If the
  daemon later needs nftables counters, it must read them via a separate
  privileged helper with its own profile — never grant `capability
  net_admin` to this profile.
- `/usr/local/lib/marock/marock-verify` — post-boot manifest/verity
  re-verification tool. Read-only, no network, writes only its status file
  under `/run/marock/`. (Initramfs-time verification happens before AppArmor
  policy loads; this profile does not cover it — Agent 07/08 own that.)

Both profiles: `flags=(enforce)`, explicit `deny` on credential stores
(`~/.gnupg`, `~/.ssh`, Tor Browser profile, persistence mount) as
belt-and-braces on top of default-deny, no `capability` grants, no broad
`/**` write rules, no D-Bus session-bus abstraction (avoids the documented
7.x escape route; alerting goes through a unix socket in `/run/marock/`).

Optional candidate (NOT installed by default):
`apparmor.d/local/torbrowser.deny-credentials` — deny Tor Browser reads of
`~/.gnupg`/`~/.ssh` via local additions, *only if* the upstream profile
includes `local/<name>` and after the full Tor Browser smoke test in §5
passes (launch, download to `~/Downloads`, file-chooser open, portal
upload). If any step regresses, drop the candidate; upstream confinement
already stands on its own.

Rollout procedure for any delta: load in complain mode first
(`aa-complain`), run the §5 tests + a normal session, inspect
`journalctl`/audit denials, then enforce. Never ship a profile that has
only been parse-checked.

## 5. Enforcement tests (run on the booted system)

`kernel/lsm/tests/test-lsm-enforcement.sh` (read-only by default;
`--active` adds confined-process probes via `aa-exec` if available):

1. `/sys/kernel/security/lsm` contains `apparmor`, `lockdown`, `landlock`,
   `yama`; report full list.
2. `/sys/kernel/security/lockdown` shows `[integrity]` in Secure Mode
   (report-only in Normal Mode).
3. `aa-status` (root): AppArmor enabled, Tor and Tor Browser profiles in
   enforce mode, Marock profiles in enforce mode, zero unexpected complain.
4. `/proc/cmdline`: report `lockdown=`, `apparmor=`, `security=`, `lsm=`
   parameters actually used.
5. Tor Browser process label (`/proc/<pid>/attr/current`) is confined, not
   `unconfined` (skipped with a clear message if not running).
6. `--active`: under `marock-verify`, reading `~/.gnupg` and opening an
   inet socket must both fail; reading `/run/marock/` status must succeed.
7. Manual (documented, not automated): unsigned-module load and
   `kexec` attempts must fail with lockdown messages in Secure Mode;
   Tor Browser smoke test above; download/open-file portal flows.

## 6. Limitations and remaining risks

- Nothing here was run on Tails 7.19/Marock yet: this VM has no
  `apparmor_parser`, no booted Tails, and no KVM. Profiles are
  syntax-conservative and statically checked only (see agent-21 report).
  Parse + complain-mode soak on the real image is a release gate.
- D-Bus/dconf sandbox escapes in several upstream profiles (7.x) are
  inherited; Marock delta does not fix them. Mitigation is upstream
  (Tails 8.x / AppArmor 5.x) or Flatpak-izing apps — out of scope here.
- AppArmor path-based mediation + live overlay aliases: a profile can
  look correct and still not match the aliased path. Tests must cover
  overlay paths before enforcement.
- Lockdown without Secure Boot/UKI does not stop boot-line tampering (§3).
- Provisional Marock binary paths: if integration renames them, profiles
  attach to nothing and silently do not confine. The test script checks
  that the binaries exist and are confined when running.
