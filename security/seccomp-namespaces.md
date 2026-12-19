# Seccomp, namespaces and privilege isolation — Agent 22

Status: design + audit tooling for phase 1–3, updated 2026-12-18 against
the 0.3.0-experimental tree (base Tails 7.19.1). **Not yet measured on a
booted Marock image or the Lenovo.** All eleven shipped Marock units now
declare seccomp/capability bounds (§3 inventory, read from the unit
files) — none of them is Tier A (all run as root, no `User=`), and only
agentd has an AppArmor profile. Every other statement about the running
system is sourced upstream or marked *verify on boot* (§6). Nothing here
is "stable" or externally audited; open gates: `docs/product/grietas.md`.

## 1. What Tails 7.x already does (upstream baseline)

Base: originally Tails 7.19 (2026-12-08), Debian 13 "Trixie", kernel
6.12.121; current base 7.19.1 — re-verify versions on that image
(see `docs/BASELINE.md`).

| Mechanism | Upstream state | Source / verify |
|---|---|---|
| AppArmor | Primary app-isolation tool. Profiles from Debian packages (e.g. Tor), `apparmor-profiles(-extra)`, torbrowser-launcher, and Tails' own `config/chroot_local-includes/etc/apparmor.d/`. Goal is mainly filesystem isolation (PDF reader must not read the GnuPG keyring); AppArmor also mediates mounts, signals, user namespaces. | Tails design doc "Application isolation"; `aa-status` as root on boot |
| Known AppArmor gaps in 7.x | Unix-socket/D-Bus access is **not mediated** in Tails 7.x (needs AppArmor userspace 5.x / ABI 5.0, expected Tails 8.x). Upstream itself lists sandbox escapes via D-Bus and dconf for Evince/Papers, Thunderbird, Pidgin, OnionShare; `cupsd` profile presumably allows arbitrary code as root via system bus. "Everything else generally runs unconfined." | Same design doc, "Implementation details and caveats" |
| Tor Browser | Confined by AppArmor since Tails 7.8 **and** run as a Flatpak (bubblewrap namespaces + seccomp + `xdg-dbus-proxy` + portals). Firefox content processes additionally self-apply seccomp-bpf. XDG user dirs (incl. `~/Downloads`) are fully accessible to it by design. | Same design doc, "Tor Browser" |
| Tor daemon | Runs as unprivileged `debian-tor`, AppArmor-confined, no D-Bus daemon for that user. Tor itself supports an internal seccomp sandbox (`Sandbox 1`); whether Tails' torrc enables it is *verify on boot* (`grep -i sandbox /etc/tor/torrc*`). | Design doc; torrc check |
| Network namespaces | Tor Connection (tca) runs in a dedicated **privileged** network namespace because configuring Tor is privileged; upstream explicitly rejected unprivileged netns for this. Onion-grater access control no longer needs AppArmor where netns separation is used (OnionCircuits note). Unsafe Browser is separated so it can reach the LAN/captive portal without Tor. | Tails design docs "Tor network configuration", "Application isolation" |
| Privilege separation | Desktop user `amnesia` is unprivileged; `sudo` exists only if the user sets an administration password at the Welcome Screen. Persistent Storage backend (`tps`) is a root D-Bus-activated systemd service with an API restricted to the frontend/Welcome Screen; `amnesia` may only read properties. | Tails design doc "Persistent Storage" |
| systemd sandboxing | Inherited from Debian 13 units, i.e. **uneven**: some units ship `User=`/`ProtectSystem=`, many ship almost nothing. Tails does not document a systematic `SystemCallFilter=`/namespace hardening pass over all units. This is Marock's main opportunity (§3) — and must be measured per unit, not assumed. | `systemd-analyze security` on boot (§6) |
| User namespaces | Must stay usable: Flatpak/bubblewrap and Firefox's sandbox depend on unprivileged user namespaces (or fall back to a setuid helper, which is worse). Do **not** blanket-disable `kernel.unprivileged_userns_clone` in Secure Mode without a replacement confinement story and a Tor Browser regression test. | §4 |
| Kernel hardening | Upstream already passes e.g. `init_on_free=1`, `slab_nomerge`, `slub_debug=FZ`, `vsyscall=none`, `kernel.kexec_load_disabled=1` (Agent 20's area; listed here because seccomp/ns policy interacts with it). | Tails design doc "kernel hardening" |

**Conclusion:** Tails' isolation is AppArmor-centric with strong spots
(Tor Browser Flatpak, tor user separation, netns for Tor config) and openly
documented holes (D-Bus/dconf escapes, unconfined apps, uneven systemd unit
sandboxing). Seccomp coverage outside Tor Browser/Flatpak/systemd defaults is
thin and *unmeasured* — that measurement is deliverable §6, and closing the
systemd-unit gap is §3. Marock must not claim "seccomp-isolated desktop":
there is no such thing upstream today.

## 2. Design principles for Marock Secure Mode

1. **Additive only.** Never remove AppArmor, Flatpak, netns or Tor enforcement
   to make a seccomp profile "fit". If a filter breaks an upstream mechanism,
   the filter is wrong.
2. **Per-service, not global.** There is no safe global seccomp filter for a
   GNOME desktop. Confinement is applied per systemd unit (drop-ins) and per
   already-sandboxed app; GUI apps keep AppArmor/Flatpak as primary control.
3. **Measure, then tighten.** Ship the audit (§6) first, record the 7.19.1
   baseline, then land drop-ins unit by unit with a boot + function test each.
   `systemd-analyze security` score is a checklist heuristic, not proof: it
   ignores self-sandboxing daemons (tor, Firefox) and kernel enforcement.
4. **No fingerprinting side effects.** Confinement must not change Tor Browser
   behaviour visible to websites (Agent 19). Kernel-local restrictions that
   only turn `EPERM` on exotic syscalls are invisible remotely; anything that
   changes fonts, window size, timing or feature availability is out of scope.
5. **Fail closed for Marock's own code.** New Marock daemons ship with the
   full Tier-A profile (§3) from day one *unless the job itself is
   privileged* — in which case the deviation is written down, bounded by
   AppArmor + capability set + seccomp, and never described as Tier A.
   Today *every* shipped Marock unit is such an exception (root, §3
   inventory); agentd is merely the most privileged. None of them must
   be cited as proof that "Marock daemons are Tier-A confined".

## 3. systemd unit hardening tiers (drop-ins, Secure Mode)

Drop-ins live in `/etc/systemd/system/<unit>.d/10-marock-hardening.conf`
(source path, Agent 03/04 to place; this agent owns the policy, not the
packaging). Never edit vendor units in `/lib/systemd/system/`.

**Reality check — `marock-agentd` (shipped, root by design).** It loads
nft rules, mounts persistence and unloads modules, so Tier A is
impossible for it. What actually bounds it (unit + AppArmor profile in
tree): `CapabilityBoundingSet=CAP_NET_ADMIN CAP_SYS_ADMIN CAP_SYS_MODULE
CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER CAP_KILL` (no setuid/setgid),
seccomp allowlist `@system-service` + mount/module/keyring syscalls with
`io_uring_*`, `bpf`, `ptrace`, `perf_event_open`, `userfaultfd` denied
(EPERM), `IPAddressDeny=any` except localhost, `RestrictNamespaces=yes`,
`MemoryDenyWriteExecute=yes`, `UMask=0027`, and the named AppArmor
allowlist (`security/lsm.md` §4). Deliberately **off**, with reasons in
the unit: `ProtectHome`/`PrivateTmp`/`PrivateMounts` (persistence mounts
must propagate to the session; a private tmpfs would propagate over the
host one) and `NoNewPrivileges=no`. Residual truth: `CAP_SYS_ADMIN` +
`CAP_SYS_MODULE` + `CAP_DAC_OVERRIDE` in a root Python daemon is close
to root-equivalent if the daemon is compromised; the AppArmor allowlist
and seccomp filter narrow, they do not neutralise. Enforce-mode
behaviour on the Lenovo is unproven (G-06), and seccomp/AppArmor do
nothing about the session-bus presence-code leak (G-04, reopened):
channel choice does, confinement doesn't.

**Shipped-unit inventory (read from `apps/rootfs/lib/systemd/system/`,
2026-12-18; declared, not runtime-measured).** All eleven units run as
root (no `User=`/`DynamicUser=`), declare a two-line seccomp filter
(`@system-service` allowlist, then a deny line covering
`io_uring_*`/`bpf`/`ptrace`/`perf_event_open`/`userfaultfd`, EPERM),
`RestrictNamespaces=yes` and `IPAddressDeny=any` (agentd,
killswitch-guard and tor-rotate add `IPAddressAllow=localhost`).
Ten set `NoNewPrivileges=yes`, `ProtectSystem=strict` and `UMask=0077`;
agentd is the exception on all three (`NoNewPrivileges=no`, no
`ProtectSystem`, `UMask=0027`, reasons in its unit). Only agentd sets
`AppArmorProfile=`; the other ten have **no MAC profile** — seccomp +
capability bound is their whole confinement, and seccomp cannot mediate
paths (§7).

| Unit | Type | CapabilityBoundingSet |
|---|---|---|
| marock-agentd | simple | NET_ADMIN SYS_ADMIN SYS_MODULE DAC_OVERRIDE CHOWN FOWNER KILL |
| marock-amnesia | oneshot | SYS_ADMIN |
| marock-antichupon | oneshot | NET_ADMIN |
| marock-bluetooth-off | oneshot | DAC_OVERRIDE |
| marock-dns-guard | simple | DAC_OVERRIDE |
| marock-firewall | oneshot | NET_ADMIN DAC_OVERRIDE |
| marock-killswitch-guard | simple | NET_ADMIN DAC_OVERRIDE **SETUID SETGID** |
| marock-killswitch-log | oneshot | DAC_OVERRIDE |
| marock-stingray-guard | simple | NET_ADMIN DAC_OVERRIDE **SETUID SETGID** |
| marock-tor-hardening | oneshot | *(empty)* |
| marock-tor-rotate | oneshot | *(empty)* |

Residuals this table makes explicit: the two guards hold
`CAP_SETUID`/`CAP_SETGID` (to drop to the session user for
notifications) with no AppArmor profile — a compromise there is
root-equivalent in a way the agentd write-up alone did not show;
`marock-amnesia` holds `CAP_SYS_ADMIN` (swapoff/mount work) likewise
unprofiled; several oneshots keep `CAP_DAC_OVERRIDE` where a narrower
`ReadWritePaths=`/group grant might do. Each retained capability needs
its §3 Tier-C-style justification in the unit file, and dropping the
guards' setuid/setgid (e.g. a session-side notify helper over the
agent socket) is the highest-value reduction. Until §6 output from a
booted system is archived, this is a declaration audit, not evidence
the filters load (a bad syscall name makes systemd refuse the unit —
which at least fails loud, not silent).

**Tier A — Marock leaf services and simple daemons** (no hardware, no
D-Bus system-bus admin API, no setuid helpers; agentd is *not* in this
tier):

```ini
[Service]
User=<dedicated>            # or DynamicUser=yes if stateless
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
PrivateTmp=yes
PrivateDevices=yes
PrivateNetwork=yes          # only if truly no sockets; else RestrictAddressFamilies
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes  # drop only if JIT is proven necessary
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictNamespaces=~user ~mnt ~net   # deny creating new namespaces
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources @mount @reboot @swap @obsolete
SystemCallErrorNumber=EPERM
UMask=0077
```

**Tier B — upstream daemons that parse untrusted input** (tor, onion-grater,
tps backend, NetworkManager dispatcher helpers, cupsd if kept): start from
Tier A and remove only what a logged boot test proves necessary, one directive
at a time, recording each removal in the unit's drop-in comment. Expected
deviations: tor needs its state dir (`ReadWritePaths=`/`StateDirectory=`) and
`AF_INET/AF_INET6/AF_UNIX`; it binds only high ports (SOCKS 9050 etc.), so it
needs **no** `CAP_NET_BIND_SERVICE` and no `CAP_NET_ADMIN` — firewall rules
belong to a separate privileged unit, never to tor. tps needs device access
for LUKS (no `PrivateDevices=`, explicit `DeviceAllow=` instead) but can
still take `ProtectSystem=strict` + seccomp + empty bounding set beyond
`CAP_SYS_ADMIN` only if mount operations are proven to require it — prefer
splitting mount work into a tiny helper so the D-Bus-facing process holds no
`CAP_SYS_ADMIN` at all.

**Tier C — genuinely privileged infrastructure** (NetworkManager,
wpa_supplicant, systemd-udevd, logind, polkit, udisks2): do not force Tier A.
Bound the damage: `CapabilityBoundingSet=` trimmed to the proven set
(NetworkManager/wpa_supplicant: `CAP_NET_ADMIN CAP_NET_RAW` and little else;
never `CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`, `CAP_SYS_TIME`),
`SystemCallFilter=~@reboot @swap @obsolete @cpu-emulation`,
`ProtectHome=yes`, `PrivateTmp=yes` where compatible, `NoNewPrivileges=yes`
only after testing polkit/udisks interactions (it breaks setuid helpers some
of these spawn). Each Tier-C unit gets a written justification for every
capability retained; "Debian shipped it that way" is not a justification.

**Desktop session** (`user@1000.service`, GNOME shell, portals): no seccomp
filter and no mount-namespace tricks in phase 1–3 — breakage risk is high,
gain is low because the session is the user's own trust domain. Protect it
instead by keeping other things out of it (D-Bus proxying for Flatpaks,
AppArmor for apps) and by §4/§5.

## 4. Namespaces policy

- **Mount:** via systemd `Protect*`/`PrivateTmp` per §3. No custom mount-ns
  wrapper for GUI apps (AppArmor alias hacks for the live overlay are already
  fragile; adding another layer risks silent profile mismatch).
- **Network:** keep upstream netns design untouched (Tor Connection privileged
  netns, Unsafe Browser separation). Marock additions (Anti-Chupón) observe
  and account; they must not move apps between namespaces. Leaf daemons with
  no network need get `PrivateNetwork=yes`; daemons that only talk to
  localhost Tor get `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` plus
  firewall default-deny (Agents 16/18), not a private netns that would cut
  them off from Tor.
- **User:** keep unprivileged user namespaces **enabled** (Flatpak/Firefox
  depend on them; disabling pushes bubblewrap to a setuid helper and weakens
  Tor Browser). Mitigate the known userns kernel-attack surface instead:
  evaluate AppArmor-mediated userns restrictions
  (`kernel.apparmor_restrict_unprivileged_userns`, if present in the 6.12
  Debian kernel — *verify on boot*) so only confined/approved binaries
  (bwrap, Firefox) may create user namespaces, and cap
  `user.max_user_namespaces` to a sane finite value. Any change here needs a
  Tor Browser + Unsafe Browser + OnionShare regression pass before release.
- **PID/IPC/UTS/cgroup:** `PrivatePIDs=`/`RemoveIPC=`/`ProtectHostname=` for
  Tier-A/B daemons where supported by the shipped systemd; not for the
  desktop session (breaks portals, screen sharing, debugging) and not as a
  substitute for `hidepid` evaluation (Agent 20/21: `proc` `hidepid=2` would
  help against cross-user `/proc` snooping but breaks polkit/udisks in known
  ways — test, don't assume).

## 5. Unnecessary privileges to remove (Secure Mode)

Ordered by value/risk. Each item needs a boot test before it ships; "remove"
means in the Marock image/drop-ins, never by patching upstream behaviour in
Normal Mode.

1. **Printing stack (`cupsd`, `cups-browsed`)** — disable by default in Secure
   Mode. Upstream flags its AppArmor profile as a probable root escape via
   D-Bus; printing also leaks metadata (Agent 19). Re-enable only on explicit
   user action with a Tier-B drop-in. Highest value, lowest breakage.
2. **Discovery/auto-config daemons not needed for Tor-only use** — audit and
   disable in Secure Mode unless a feature needs them: `avahi-daemon`
   (mDNS leaks presence on LAN), `bluetooth` (keep only if user enables;
   radio + root daemon), `ModemManager` (keep if WWAN is a supported path on
   the L340, else mask), `fwupd` (firmware flashing from a live amnesic
   system is out of scope; also a network client), `packagekit` (the Debian
   Packages feature uses apt directly; PackageKit's D-Bus root API is pure
   surface), `accountsservice`/`realmd`/`sssd`-class daemons if present.
   Verify actual unit list on boot (§6) before claiming any of these ship.
3. **Setuid/setgid and file-capability binaries** — inventory on boot (§6).
   Expected Debian set includes `sudo`, `su`, `mount`, `umount`, `passwd`,
   `chsh`, `chfn`, `newgrp`, `gpasswd`, `pkexec`, `fusermount3`, possibly
   `bwrap`, and file-cap `ping` (`cap_net_raw`). Secure Mode policy:
   keep the administration-password model (no password ⇒ no sudo path);
   strip setuid from `chsh`/`chfn`/`newgrp`/`gpasswd` (no use in a live
   single-user system); evaluate removing `pkexec` setuid if polkit prompts
   can cover the same flows (test tps/Welcome Screen first — do not break
   Persistent Storage unlock); keep `fusermount3` (Flatpak/portal flows) and
   `mount`/`umount` only if user-mounting encrypted volumes requires them.
   Mount persistence and any user-writable volume `nosuid,nodev`; add
   `noexec` where Tor Browser/Flatpak do not need to execute from it
   (test: `~/Downloads` noexec is desirable, Persistent Storage exec may be
   needed by Debian Packages — decide with Agent 14).
4. **Root processes with full capability bounding set** — every root daemon
   found by §6 with `CapBnd` = full set gets a Tier-B/C drop-in or a written
   exemption. `CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`,
   `CAP_SYS_PTRACE`, `CAP_DAC_OVERRIDE` outside Tier C are release blockers.
5. **Ambient capabilities and `CAP_NET_BIND_SERVICE` on high-port services**
   — tor, onion-grater and Marock daemons bind >1024 or Unix sockets; any
   ambient cap found on them is removed.
6. **`amnesia` group memberships** — audit `id amnesia` on boot; remove
   memberships that grant device/disk access not needed by the desktop
   (`disk`, `docker`-class, raw `video`/`render` only if GPU accel requires
   it on Vega 10 — Agent 26 to confirm). `disk` group membership is
   root-equivalent and must never be present.
7. **Writable + executable tmpfs** — `/tmp`, `/dev/shm` `nosuid,nodev,noexec`
   in Secure Mode if Flatpak/bwrap temp-exec flows still pass (test, Agent
   12 owns overlay/tmpfs layout).

Explicitly **not** removing: unprivileged userns (§4), AppArmor profiles that
look "ineffective" upstream (they still mediate filesystem access; removing
them only helps an attacker), the Unsafe Browser (captive portals need it;
confine it, don't delete it), or Tor's own privileges beyond §3 (never break
Tor enforcement for a cleaner audit score).

## 6. Audit script for the booted system

Read-only, no root required (root or `CAP_DAC_READ_SEARCH` gives complete
`/proc` coverage; without it, other users' processes may be partially
hidden — the script says so). Save as `marock-priv-audit.sh`, `chmod +x`,
run inside booted Tails/Marock, keep output with the release evidence.
Exit code: `0` normally, `1` with `--strict` if any `FINDING` was printed,
`2` on usage error. It changes nothing; `--dry-run` is accepted as a no-op
for consistency with Marock script conventions.

```bash
#!/usr/bin/env bash
# marock-priv-audit.sh - read-only privilege/seccomp/namespace audit.
# Agent 22, Marock Linux. Run on the booted system; changes nothing.
set -euo pipefail

strict=0
for arg in "$@"; do
  case "$arg" in
    --strict) strict=1 ;;
    --dry-run) : ;;  # read-only tool: accepted, no effect
    -h|--help) echo "usage: $0 [--strict] [--dry-run]"; exit 0 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

findings=0
finding() { findings=$((findings + 1)); printf 'FINDING %s\n' "$*"; }
section() { printf '\n== %s ==\n' "$*"; }

cap_names=(
  CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_FSETID
  CAP_KILL CAP_SETGID CAP_SETUID CAP_SETPCAP CAP_LINUX_IMMUTABLE
  CAP_NET_BIND_SERVICE CAP_NET_BROADCAST CAP_NET_ADMIN CAP_NET_RAW
  CAP_IPC_LOCK CAP_IPC_OWNER CAP_SYS_MODULE CAP_SYS_RAWIO CAP_SYS_CHROOT
  CAP_SYS_PTRACE CAP_SYS_PACCT CAP_SYS_ADMIN CAP_SYS_BOOT CAP_SYS_NICE
  CAP_SYS_RESOURCE CAP_SYS_TIME CAP_SYS_TTY_CONFIG CAP_MKNOD CAP_LEASE
  CAP_AUDIT_WRITE CAP_AUDIT_CONTROL CAP_SETFCAP CAP_MAC_OVERRIDE
  CAP_MAC_ADMIN CAP_SYSLOG CAP_WAKE_ALARM CAP_BLOCK_SUSPEND CAP_AUDIT_READ
  CAP_PERFMON CAP_BPF CAP_CHECKPOINT_RESTORE
)
decode_caps() { # hex mask -> space-separated names (or "none")
  local mask=$((16#$1)) i out=""
  for i in "${!cap_names[@]}"; do
    if (( mask & (1 << i) )); then out+=" ${cap_names[$i]}"; fi
  done
  printf '%s' "${out:- none}"
}

section "identity and kernel"
printf 'uid=%s user=%s\n' "$(id -u)" "$(id -un)"
uname -a
if [[ $(id -u) -ne 0 ]]; then
  echo "NOTE: not root; other users' processes may be hidden or unreadable."
fi

section "sysctls"
for key in kernel.unprivileged_userns_clone user.max_user_namespaces \
           kernel.apparmor_restrict_unprivileged_userns \
           kernel.yama.ptrace_scope kernel.dmesg_restrict \
           kernel.kptr_restrict kernel.perf_event_paranoid \
           kernel.unprivileged_bpf_disabled net.core.bpf_jit_harden \
           fs.protected_hardlinks fs.protected_symlinks \
           fs.protected_fifos fs.protected_regular \
           dev.tty.ldisc_autoload kernel.kexec_load_disabled; do
  path="/proc/sys/${key//.//}"
  if [[ -r $path ]]; then printf '%s = %s\n' "$key" "$(cat "$path")";
  else printf '%s = (absent)\n' "$key"; fi
done

section "processes: uid comm seccomp NoNewPrivs CapEff CapBnd apparmor"
# Seccomp: 0=off 1=strict 2=filter. Flag root with effective caps,
# and any process holding dangerous effective capabilities.
dangerous=" CAP_SYS_ADMIN CAP_SYS_MODULE CAP_SYS_RAWIO CAP_SYS_PTRACE CAP_DAC_OVERRIDE CAP_SETUID CAP_SETGID "
for proc in /proc/[0-9]*; do
  pid=${proc#/proc/}
  [[ -r $proc/status ]] || continue
  uid="" seccomp="" nnp="" capeff="" capbnd="" comm=""
  while read -r k v _; do
    case "$k" in
      Uid:) uid=$v ;; Seccomp:) seccomp=$v ;; NoNewPrivs:) nnp=$v ;;
      CapEff:) capeff=$v ;; CapBnd:) capbnd=$v ;; Name:) comm=$v ;;
    esac
  done < "$proc/status" 2>/dev/null || continue
  [[ -n $uid ]] || continue
  label=$(cat "$proc/attr/current" 2>/dev/null || echo "?")
  eff_names=$(decode_caps "${capeff:-0}")
  printf '%s\tuid=%s\t%s\tseccomp=%s\tnnp=%s\tCapEff:%s\tCapBnd:%s\t%s\n' \
    "$pid" "$uid" "$comm" "${seccomp:-?}" "${nnp:-?}" \
    "$eff_names" "$(decode_caps "${capbnd:-0}")" "$label"
  if [[ $uid -eq 0 && $eff_names != " none" && $pid -ne 1 ]]; then
    finding "root process pid=$pid comm=$comm CapEff:$eff_names"
  fi
  # A root daemon with no seccomp filter at all is a §5.4 finding even
  # when its effective caps look trimmed (Marock units must show 2).
  if [[ $uid -eq 0 && ${seccomp:-0} -eq 0 && $pid -ne 1 ]]; then
    finding "root process without seccomp pid=$pid comm=$comm"
  fi
  for cap in $dangerous; do
    case " $eff_names " in
      *" $cap "*) [[ $pid -ne 1 ]] && \
        finding "dangerous effective cap $cap pid=$pid comm=$comm uid=$uid" ;;
    esac
  done
done

section "namespace diversity (distinct ns ids per type)"
for ns in mnt net pid user ipc uts cgroup; do
  count=$(for proc in /proc/[0-9]*; do
            readlink "$proc/ns/$ns" 2>/dev/null || true
          done | sort -u | wc -l)
  printf '%s namespaces in use: %s\n' "$ns" "$count"
done

section "setuid/setgid binaries and file capabilities"
for dir in /usr/bin /usr/sbin /bin /sbin /usr/libexec; do
  [[ -d $dir ]] || continue
  find "$dir" -xdev -perm /6000 -type f \
    -printf '%m %u:%g %p\n' 2>/dev/null || true
done
if command -v getcap >/dev/null 2>&1; then
  getcap -r /usr/bin /usr/sbin /bin /sbin 2>/dev/null || true
else
  echo "getcap not installed; file capabilities NOT audited."
fi

section "listening sockets (owner shown only with privileges)"
if command -v ss >/dev/null 2>&1; then ss -tulnp 2>/dev/null || ss -tuln;
else echo "ss not installed."; fi

section "systemd unit exposure (heuristic checklist, not proof)"
if command -v systemd-analyze >/dev/null 2>&1; then
  systemd-analyze security --no-pager 2>/dev/null || \
    echo "systemd-analyze security failed (not a systemd boot?)."
else
  echo "systemd-analyze not installed."
fi

section "apparmor"
if command -v aa-status >/dev/null 2>&1; then
  aa-status 2>/dev/null || echo "aa-status needs root for full output."
elif [[ -r /sys/kernel/security/apparmor/profiles ]]; then
  wc -l < /sys/kernel/security/apparmor/profiles
else
  echo "AppArmor status unavailable."
fi

section "desktop user groups"
id amnesia 2>/dev/null || echo "user amnesia not present."
case " $(id -nG amnesia 2>/dev/null || true) " in
  *" disk "*) finding "amnesia is in group disk (root-equivalent)" ;;
esac

printf '\nfindings: %s\n' "$findings"
if [[ $strict -eq 1 && $findings -gt 0 ]]; then exit 1; fi
exit 0
```

How to use the output: (1) record the full run on stock Tails 7.19.1 as the
baseline; (2) every `FINDING` on Marock Secure Mode must map to a Tier-B/C
justification or a fix; (3) diff `seccomp=`/namespace counts before/after
each drop-in; (4) re-run after Tor Browser, OnionShare and Unsafe Browser
have been launched, not only at idle desktop — confinement that only exists
for processes nobody starts is not confinement.

## 7. Honest limits

- **Not measured yet.** No booted Tails 7.19.1/Marock system evidence is
  archived; §1 rests on upstream design docs and §6 is the instrument that
  turns it into evidence. The only defensible claim today is narrow:
  "the eleven shipped Marock units declare seccomp allowlists and
  capability bounds" (readable in tree, §3). "Marock services are
  seccomp-confined" as a runtime claim is false until §6 output from
  the Lenovo is archived — and even then the two guards' unprofiled
  `CAP_SETUID`/`CAP_SETGID` and amnesia's `CAP_SYS_ADMIN` remain
  root-equivalent residuals, not Tier-A confinement.
- **System-wide surfaces remain open** (grietas G-24/G-25): no `hidepid`
  /proc remount, `io_uring` and unprivileged user namespaces enabled
  system-wide (io_uring is denied only inside agentd). Shipped sysctl
  does set `ptrace_scope=2`, `unprivileged_bpf_disabled=2`,
  `kexec_load_disabled=1` in both modes via the apps overlay — which
  also means Normal Mode is not stock Tails (privacy-model §0).
- **Seccomp filters syscalls, not intent.** It cannot inspect pathnames or
  socket addresses (pointer arguments), so it complements — never replaces —
  AppArmor, firewall rules and Tor enforcement. A Tier-A daemon can still
  abuse every syscall it legitimately needs.
- **D-Bus/dconf escapes remain** for non-Flatpak GUI apps in the 7.x base
  (upstream-documented). Seccomp/namespaces in this design do not fix them;
  the fix is AppArmor 5.x/ABI 5.0 (Tails 8.x) or Flatpak-izing the app.
  Marock must not claim these apps are sandboxed.
- **User namespaces are a trade-off, kept deliberately.** They enlarge kernel
  attack surface and have a history of privilege-escalation CVEs; they also
  underpin Tor Browser's sandbox. §4's AppArmor mediation is a mitigation to
  verify, not a solved problem.
- **Kernel compromise ends the story.** Seccomp, namespaces, capabilities
  and AppArmor are all enforced by the same kernel; a kernel exploit or
  malicious firmware/hardware is outside this layer (Agents 20/23/24).
- **`systemd-analyze security` can be gamed and misread.** It scores unit
  files, not runtime enforcement, and ignores self-sandboxing. Use it to
  find unhardened units, never as a release gate by itself.
- **Breakage risk is real.** `MemoryDenyWriteExecute=` breaks JITs,
  `NoNewPrivileges=` breaks setuid helpers, `PrivateDevices=` breaks LUKS/
  printing/USB flows, seccomp allowlists break on library updates. Hence
  one-directive-at-a-time with boot tests; a hardening drop-in that breaks
  Tor connection or Persistent Storage unlock is a security regression, not
  a feature.
- **Audit script limits:** races with short-lived processes, incomplete
  without root, cannot see seccomp filter *contents* (only mode), cannot
  prove a namespace boundary is correctly configured (only that distinct
  namespaces exist), and its dangerous-cap list is a heuristic — Tier-C
  daemons will legitimately appear as findings until justified.

## References

- Tails design: Application isolation —
  https://www1.tails.net/contribute/design/application_isolation/
- Tails design: Tor network configuration —
  https://tails.net/contribute/design/Tor_network_configuration/
- Tails design: Persistent Storage —
  https://www1.tails.net/contribute/design/persistence/
- Tails design: kernel hardening —
  https://www2.tails.net/contribute/design/kernel_hardening/
- `systemd.exec(5)`, `systemd-analyze(1)` (Debian 13 / systemd 257) —
  sandboxing directives and exposure scoring.
- `seccomp(2)`, `capabilities(7)`, `user_namespaces(7)` man pages.
