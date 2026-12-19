# Hardware security: USB, DMA and IOMMU

> **Design/model document, reconciled with the tree 2026-12-18**
> (Marock 0.3.0-experimental, Tails 7.19.1 base). Where this document
> and the shipped config disagree, the config wins and this document
> is the bug. Nothing here is leak-/hardware-tested end to end on the
> physical Lenovo yet (grietas G-06); devices present at boot are
> trusted by design (G-13, open). Not "stable", not externally
> audited. Current state: `README.md` honest limits and
> `docs/product/grietas.md`.

Applies to the installed-USB layout (see `docs/BASELINE.md`). Mode
split, precisely: Normal Mode's kernel cmdline is upstream-identical
(plus the `marock.mode` marker), but the apps overlay
(`0060-marock-apps`) installs the same USBGuard/sysctl/modprobe
policy in **both** modes — so Normal is not byte-identical runtime
to stock Tails, and this policy is part of that difference. Secure
Mode adds the hardening cmdline (§3.2) and fails closed if the
overlay cannot install completely. Target: Lenovo IdeaPad
L340-15API (AMD Ryzen 7 3700U, Radeon Vega 10) and compatible
x86_64 machines.

> Scope limit, stated plainly: nothing here protects against compromised
> firmware (UEFI/EC), malicious or implanted hardware, a hardware keylogger,
> or an attacker who can open the machine. Those are outside the demonstrated
> capability of this design. This document covers devices plugged in during
> a session and DMA-capable buses the OS can mediate.

## 1. Threats in scope

| Threat | Example | Mitigation below |
|---|---|---|
| Malicious USB device inserted after boot | BadUSB HID injecting keystrokes, rogue USB Ethernet/Wi-Fi bypassing Tor-only policy, storage with autorun-style payloads, composite device (storage + HID) | USBGuard blocks hot-plug by default; approval is per-device (interface pinning only via hand-written permanent rule) |
| Device present before/at boot | Same, but plugged in before power-on | Trusted for the whole session: see §2.3 (G-13, open) |
| DMA from a bus device | PCIe/Thunderbolt/FireWire device reading RAM (keys, Tor state) while unlocked | IOMMU on, no passthrough for untrusted buses, module policy §3 |
| Data exfiltration to removable media | Copying session data to a random stick | Blocked by default; explicit per-device approval; persistence stays separate |
| Fingerprinting / metadata | USB serials stored in a persistent allowlist | Temporary approvals only by default; no serials persisted (§2.4) |

Out of scope: firmware implants, evil-maid replacement of the whole USB
stick (that is boot-integrity, Agents 05–09), side channels, physical
extraction from a running unlocked machine.

## 2. USB device handling (both modes; overlay policy)

### 2.1 Mechanism: USBGuard, kernel fallback

Primary: **USBGuard**, as already shipped by Tails 7.19.1
(usbguard 1.1.3+ds-3 in the signed image; no package is added). The
apps overlay replaces `/etc/usbguard/usbguard-daemon.conf` and
`rules.conf` before systemd starts, in both modes, with the deltas
marked MAROCK in the shipped file. USBGuard authorizes devices at
the kernel USB core level before drivers bind, which is the correct
layer: a blocked HID never becomes a keyboard, a blocked network
adapter never becomes an interface that could route around Tor.
That statement covers devices inserted **after** the daemon starts;
present-at-boot devices are allowed (§2.3).

Design fallback only — **not shipped**: if USBGuard were unavailable
in a build, boot with `usbcore.authorized_default=0` and authorize
explicitly via `/sys/bus/usb/devices/<dev>/authorized`. That flag is
in neither the shipped Secure/Setup cmdline (§3.2) nor Normal Mode
today, so a build without a working USBGuard daemon has no such
fallback until someone implements and tests it; do not describe it
as current behaviour. It would in any case be a degraded mode (no
policy language, no interface pinning, no user prompt) and would
have to be labelled as such in the UI/log.

### 2.2 Policy

Shipped `apps/rootfs/etc/usbguard/usbguard-daemon.conf` (both modes;
this is the actual file, abridged — earlier revisions of this
document wrongly showed `PresentDevicePolicy=apply-policy`):

```ini
RuleFile=/etc/usbguard/rules.conf
RuleFolder=/etc/usbguard/rules.d/
ImplicitPolicyTarget=block
PresentDevicePolicy=allow        # present at boot = trusted (G-13)
PresentControllerPolicy=keep
InsertedDevicePolicy=block       # MAROCK delta vs upstream apply-policy
AuthorizedDefault=none
RestoreControllerDeviceState=false
DeviceManagerBackend=uevent
IPCAllowedUsers=root             # MAROCK delta: desktop user cannot
IPCAllowedGroups=root            # allow-device or flip policy
DeviceRulesWithPort=false
HidePII=true                     # MAROCK delta: no serials in audit log
```

`InsertedDevicePolicy=block` is evaluated before rules, so GNOME's
unlocked-session auto-allow cannot silently re-open hot-plug; root-
only IPC is what keeps a compromised desktop session from flipping
it back. Approvals therefore go through root/agentd, not a desktop
prompt.

Shipped rules (`apps/rootfs/etc/usbguard/rules.conf`): exactly one
auto-allow, pure hubs only; **no per-install boot-medium rule is
generated** (the boot stick works via `PresentDevicePolicy=allow`,
not via an interface-pinned rule — so a composite boot stick
presenting extra interfaces at boot is trusted as-is, part of
G-13). Interface-pinned per-device rules exist only as commented
templates for explicit permanent approvals:

```
allow with-interface equals { 09:00:* }
# Template only, not active:
# allow id <vid>:<pid> serial "<serial>" with-interface equals { 08:*:* }
# Everything else: implicit block (no catch-all allow, ever).
```

Design rules:

1. **Default-deny for hot-plug.** A newly inserted device is blocked
   before rules run; silence is never consent. There is no shipped
   desktop notifier claim here: approval is an explicit root/agentd
   action (`usbguard list-devices`, then `allow-device <id>`).
2. **Interface pinning is a template, not the shipped default.**
   Session approval (`allow-device <id>`) approves the device as a
   whole, composite interfaces included — approving a storage+HID
   stick for the session also trusts its HID. Only a hand-written
   permanent rule using the commented template pins interfaces
   (`equals { 08:*:* }`). Do not claim interface-pinned approval as
   the normal flow; VID:PID alone is trivially spoofed either way.
3. **Temporary approval by default.** `usbguard allow-device <id>` for the
   session; permanent rules only on explicit user request (§2.4).
4. **No class-wide allows for HID, network (`02/0a/e0`), or storage.**
   Allowing a class re-opens exactly the attack the policy exists to stop.
5. **Boot medium exception is broad, honestly:** everything present
   when the daemon starts — boot stick, internal webcam/Bluetooth,
   any keyboard/mouse/dongle plugged in before power-on — is allowed
   (`PresentDevicePolicy=allow`, G-13). It is not interface-pinned.
   Any device inserted later needs approval. Removing and
   re-inserting the boot medium mid-session is unsupported (live
   root is on it) and will be blocked as a new insertion.

Example session approval (storage stick, this session only):

```sh
usbguard list-devices            # find the blocked id, check VID:PID/name
usbguard allow-device <id>       # temporary; gone at shutdown
```

### 2.3 Honest limitation: devices present at boot

USBGuard starts after the kernel has enumerated USB, and the shipped
policy then **allows** everything already present
(`PresentDevicePolicy=allow`): a BadUSB device plugged in before
power-on stays trusted for the whole session, and may be usable at
the LUKS passphrase prompt before the daemon even runs. This is
grieta G-13, open by design trade-off (blocking present devices
would break the boot medium and built-in devices); the firmware/
GRUB phase is entirely outside USBGuard, and Secure Boot today
authenticates only shim/GRUB/kernel of Tails, not Marock's
grub.cfg/cmdline/initrd (G-01, MOK flow `protected=false`). The only
mitigation shipped is procedural: boot with nothing untrusted
plugged in (checklist §5). Do not claim "BadUSB-proof" or
"interface-pinned on approval"; the honest claim is: "devices
inserted after boot are blocked by default and need explicit
root/agentd approval; devices present at boot are trusted".

### 2.4 Privacy of the allowlist

Permanent rules contain VID:PID and often serial numbers — a fingerprint of
the user's hardware. Therefore: approvals are session-only by default,
permanent rules are written only on explicit request, and if written they
belong in the encrypted persistence volume, never in the (read-only,
shared) base image. There is no exception: no per-install boot-medium
rule is generated (§2.2) — the boot stick works via
`PresentDevicePolicy=allow`, and its serial is not persisted by this
policy. (`HidePII=true` also keeps serials/names out of the USBGuard
audit log; it does not hide them from root or from `list-devices`.)

### 2.5 Usability / failure modes

- External keyboard/mouse, accessibility devices, phone tethering and
  printers inserted after boot will be blocked until approved via
  root/agentd; there is no verified desktop approval prompt, so
  approval usability with only the built-in keyboard/trackpad is a
  §5 checklist item to prove on the Lenovo, not a shipped fact.
- If the daemon dies, `AuthorizedDefault=none` keeps new devices blocked
  (fail closed); already-authorized devices keep working so the session is
  not bricked. This must be tested, not assumed (§5).
- USBGuard must not be weakened to make a demo work. If a device cannot be
  approved safely, document it as unsupported in Secure Mode.

## 3. DMA and IOMMU

### 3.1 What the target hardware offers

The Ryzen 7 3700U (Picasso) includes an AMD IOMMU (AMD-Vi). Whether it is
usable depends on the Lenovo firmware exposing the IVRS ACPI table and not
disabling it — this varies by BIOS version and **must be verified on the
physical machine** (§5); it cannot be verified in this workspace VM (no
IOMMU exposed, see test report). The L340-15API has no Thunderbolt/USB4
port in its standard configuration, which removes the classic external
PCIe-DMA vector; remaining DMA-capable surfaces are internal PCIe devices
(NVMe, Wi-Fi card), the xHCI controllers themselves, and anything on an
internal slot an attacker with the machine open could reach — the last is
out of scope (§1). USB devices as such do not DMA into host RAM; the xHCI
controller does, under kernel/IOMMU control. Verify the exact port set on
the unit in hand; do not trust this paragraph over the physical machine.

### 3.2 Required configuration (Secure Mode)

Kernel command line actually shipped in Secure/Setup entries
(`HARDENING_PARAMS` in `build/scripts/make-grub-entries.py`,
`make-installer-image.sh`, and the wizard-generated BOOT menu;
Normal Mode deliberately does not carry it):

```
lockdown=integrity iommu=force init_on_free=1 slab_nomerge pti=on
vsyscall=none debugfs=off
```

- `iommu=force`, **not** `iommu=pt`: passthrough identity-maps host
  devices and gives up DMA isolation for performance Marock does not
  need. If `iommu=pt` turns out to be required for Vega 10 stability
  on this machine, that is a documented security downgrade requiring
  sign-off, not a silent tweak. `amd_iommu=` is not set explicitly:
  AMD-Vi enablement therefore depends on firmware IVRS + kernel
  defaults, which is exactly what §5 must verify on the Lenovo —
  cmdline presence is not evidence the IOMMU is active (G-06).
- Do not ship `amd_iommu=off`, `iommu=off` or `iommu=soft` fallbacks.
- Kernel must have `CONFIG_AMD_IOMMU=y` (verify against the Tails 7.19
  kernel 6.12.121 config; Agent 20 owns the check). With the IOMMU active,
  untrusted devices get translated, isolated DMA domains; check
  `/sys/kernel/iommu_groups/` is populated (§5 script).
- Pre-boot DMA (firmware phase, before the kernel IOMMU driver loads) is
  controlled by firmware, not by Marock. AMD platforms may offer firmware
  DMA protections depending on BIOS; if a BIOS option exists, enable it
  and record the setting. No claim is made here about the pre-boot window.

### 3.3 Bus/module policy

Shipped static policy (`apps/rootfs/etc/modprobe.d/marock-privacy.conf`,
installed by the overlay in both modes; each entry also has an
`install … /bin/false` line):

```
blacklist firewire-ohci
blacklist firewire-sbp2
blacklist firewire-core
blacklist thunderbolt-net
```

Note what is **not** there: the `thunderbolt` core module itself is
deliberately left loadable (docks/displays), so Thunderbolt storage /
PCIe tunnelling is **not** blocked by module policy — the config
comment claiming storage-over-Thunderbolt is blocked overstates the
file, and this document follows the file. On the L340-15API (no
Thunderbolt port in standard configuration, §3.1) that is mostly
moot; on other hardware the DMA defence for Thunderbolt is the IOMMU
plus firmware security level, neither yet evidenced (G-06). Do not
claim "Thunderbolt blocked".

(`usb_storage`/`uas` stay: the boot medium needs them; USBGuard, not module
blacklisting, is the control there.) Kernel lockdown complements
this by restricting module loading and `/dev/mem`-style access; neither
replaces the IOMMU. A blacklist also does not unload a module already
loaded or built into the kernel — §5 checks loaded state, not just
the file.

### 3.4 Suspend, hibernation, swap

DMA risk peaks when RAM holds keys and the machine is unattended.
Shipped policy: swap/hibernation off (Tails design), suspend and
hibernate masked, and lid close = **lock, never suspend**
(`HandleLidSwitch=lock` in
`apps/rootfs/etc/systemd/logind.conf.d/99-marock-amnesia.conf`, all
power states). Be precise about what that buys: a locked machine
with the lid closed is still powered, keys still in RAM, and still
DMA-exposed to a device that gets authorized — lock is not shutdown,
and there is no shutdown-on-lid. USBGuard blocking a newly plugged
device is the mitigation for the hot-plug case; the honest guidance
for leaving the machine unattended is full shutdown, and user-facing
text must not imply closing the lid powers it off.

## 4. Hardware attack surface summary (L340-15API)

| Surface | Exposure | Control | Residual risk |
|---|---|---|---|
| USB-A ports | HID/network/storage injection | USBGuard blocks devices inserted after boot; explicit root/agentd approval | Devices present at boot are trusted (§2.3, G-13); an approved composite device is trusted with all its interfaces |
| Internal PCIe (NVMe, Wi-Fi) | DMA if device/firmware malicious | AMD IOMMU on, no passthrough | Malicious internal hardware is out of scope |
| Firmware (UEFI/EC) | Pre-boot compromise | Today: Secure Boot authenticates only Tails shim/GRUB/kernel; Marock grub.cfg/cmdline/initrd unauthenticated, MOK flow `protected=false`, no signed UKI chain (G-01). BIOS password is guidance, not shipped | Evil-maid / compromised firmware defeats everything below it; not claimed otherwise |
| SD/card reader (if fitted) | Storage injection | Treat like USB storage: blocked until approved (verify reader is USB-attached vs PCIe on the unit) | PCIe-attached reader bypasses USBGuard; then it is an internal-device risk |
| Webcam/microphone | Surveillance if OS compromised | Runtime privacy switch (module blacklist toggled by agentd); physical cover guidance. **On by default** — only Bluetooth starts off (G-09) | No hardware kill switch assumed; default-on is an open gap, not a feature |
| HDMI/external display | Shoulder-surfing, EDID parsing | Kernel/DRM hardening (Agent 20) | Low; documented, not solved |
| Network ports/radios | Traffic bypassing Tor | Tor enforcement + firewall (Agents 15–18); rogue USB NIC blocked by USBGuard | Built-in Wi-Fi firmware is trusted-by-necessity |

## 5. Verification

Automated, read-only: `tests/hardware/check-hardware-security.sh`
(exit 0 = no FAIL, 1 = FAIL present, 2 = usage error). It checks IOMMU
presence/groups, kernel cmdline flags, USBGuard daemon/policy if
present, loaded dangerous-bus modules, lockdown state, and enumerates
USB devices with their authorization state. It changes nothing.

> **Known script drift (2026-12-18) — not a release gate until fixed:**
> the script still expects `iommu=on` on the cmdline while Secure/
> Setup ship `iommu=force` (§3.2), so `--strict` FAILs a correct
> Secure boot; it also FAILs if the `thunderbolt` module is loaded
> although shipped policy leaves it loadable (§3.3); and it does not
> check `PresentDevicePolicy`, `AuthorizedDefault`, root-only IPC or
> `HidePII`. Treat its output as partial evidence, fix the script
> (accept `iommu=force`, align the module list with §3.3, add the
> missing policy checks) before using `--strict` to gate anything,
> and do not "fix" a FAIL by weakening the shipped cmdline to match
> the script.

Manual checklist on the physical Lenovo (record BIOS version, results and
date in the audit report; none of this can be done from the workspace VM):

- [ ] BIOS: version recorded; Secure Boot state recorded; IOMMU/SVM
      options (if exposed) enabled; boot order USB-first only when intended.
- [ ] Boot Secure Mode; `dmesg | grep -i -e iommu -e amd-vi` shows AMD-Vi
      enabled; `/sys/kernel/iommu_groups/` non-empty; script `--strict` passes.
- [ ] Insert unknown USB stick after boot → blocked and not mounted.
      (No desktop notifier is shipped/verified: record how the user
      actually learns it was blocked — silence is a usability finding,
      not a pass.)
- [ ] Approve it temporarily (`allow-device <id>` as root) → works for
      the session **as a whole device, all interfaces** (§2.2 — not
      "storage only"); unplug/replug → blocked again.
- [ ] Composite/HID test device (or a second keyboard) inserted after boot →
      blocked; no keystrokes reach the session before approval.
- [ ] USB Ethernet adapter inserted → blocked; no new interface, no traffic.
- [ ] Kill `usbguard-daemon` → new devices still blocked (fail closed).
- [ ] Reboot with the test device already plugged in → behaviour matches
      §2.3/G-13 (allowed for the whole session, incl. possible HID use at
      the passphrase prompt); record it as the known open limitation, and
      confirm user-facing text says "boot with nothing untrusted plugged
      in" rather than implying it will be blocked.
- [ ] Vega 10 graphics, Wi-Fi, built-in keyboard/trackpad all work with
      `iommu=force` (no `iommu=pt` needed), or the downgrade is
      documented and signed off. Lid close locks and does **not**
      suspend or shut down (§3.4); verify that, and that waking from
      lock does not re-authorize blocked devices.
- [ ] Normal Mode: cmdline upstream-identical, but USBGuard/sysctl overlay policy present as documented in the header (hot-plug blocked there too); record any surprise as a doc or code bug, not as expected stock-Tails behaviour.

## 6. Open gates (not handoffs to imaginary owners)

- G-13: present-at-boot trust. Real closure needs per-port/serial
  approval stored in encrypted persistence, or a documented decision
  to keep the procedural mitigation; software alone cannot undo
  pre-daemon enumeration.
- G-06: §5 executed on the physical Lenovo with archived evidence
  (IOMMU groups populated, hot-plug blocked, daemon-kill fail-closed,
  Vega 10 stable under `iommu=force`). QEMU can test USBGuard policy
  logic with emulated devices, not AMD-Vi on real firmware.
- G-01: pre-OS phase stays unauthenticated for Marock's
  grub.cfg/cmdline/initrd until a signed chain exists; USBGuard and
  IOMMU do not cover it.
- Verification tooling: fix the §5 script drift (`iommu=force`,
  thunderbolt module expectation, missing USBGuard policy checks)
  before `--strict` gates a release; a green run today would not
  prove the shipped policy, and a red run may only prove the script
  is stale.
- Claim allowed today: "hot-plugged USB devices are blocked by
  default in both modes; Secure Mode requests IOMMU enforcement on
  the kernel cmdline". Claims not allowed: "BadUSB-proof",
  "DMA-proof", "stable", externally audited, or any price/value
  figure derived from these controls before G-06 evidence exists.
