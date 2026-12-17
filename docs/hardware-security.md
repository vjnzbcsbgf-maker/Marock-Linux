# Hardware security: USB, DMA and IOMMU

> **Design/model document** (Tails 7.19 baseline; current base 7.19.1).
> Present-tense statements describe the intended model; implementation
> is experimental and not yet leak-/hardware-tested end to end. Current
> state: `README.md` honest limits.

Owner: Agent 23. Applies to Marock Secure Mode on the installed-USB layout
(see `docs/BASELINE.md`); Normal Mode keeps upstream Tails behaviour
unchanged. Target: Lenovo IdeaPad L340-15API (AMD Ryzen 7 3700U, Radeon
Vega 10) and compatible x86_64 machines.

> Scope limit, stated plainly: nothing here protects against compromised
> firmware (UEFI/EC), malicious or implanted hardware, a hardware keylogger,
> or an attacker who can open the machine. Those are outside the demonstrated
> capability of this design. This document covers devices plugged in during
> a session and DMA-capable buses the OS can mediate.

## 1. Threats in scope

| Threat | Example | Mitigation below |
|---|---|---|
| Malicious USB device inserted after boot | BadUSB HID injecting keystrokes, rogue USB Ethernet/Wi-Fi bypassing Tor-only policy, storage with autorun-style payloads, composite device (storage + HID) | USBGuard default-block, interface-pinned approval |
| Device present before/at boot | Same, but plugged in before power-on | Partial only: see §2.3 |
| DMA from a bus device | PCIe/Thunderbolt/FireWire device reading RAM (keys, Tor state) while unlocked | IOMMU on, no passthrough for untrusted buses, module policy §3 |
| Data exfiltration to removable media | Copying session data to a random stick | Blocked by default; explicit per-device approval; persistence stays separate |
| Fingerprinting / metadata | USB serials stored in a persistent allowlist | Temporary approvals only by default; no serials persisted (§2.4) |

Out of scope: firmware implants, evil-maid replacement of the whole USB
stick (that is boot-integrity, Agents 05–09), side channels, physical
extraction from a running unlocked machine.

## 2. USB device handling (Secure Mode)

### 2.1 Mechanism: USBGuard, kernel fallback

Primary: **USBGuard** (`usbguard-daemon`, in Debian; to be added by the
distribution owner, Agent 03, in the source-build overlay — the remastered
prototype ISO cannot add packages cleanly, so there this is documented, not
claimed). USBGuard authorizes devices at the kernel USB core level before
drivers bind, which is the correct layer: a blocked HID never becomes a
keyboard, a blocked network adapter never becomes an interface that could
route around Tor.

Fallback if USBGuard is unavailable in a build: boot with
`usbcore.authorized_default=0` and authorize explicitly via
`/sys/bus/usb/devices/<dev>/authorized`. This is in-kernel and dependency
free, but has no policy language, no interface pinning and no user prompt,
so it is a degraded mode and must be labelled as such in the UI/log.

### 2.2 Policy

`usbguard-daemon.conf` (Secure Mode):

```ini
RuleFile=/etc/usbguard/rules.conf
InsertedDevicePolicy=block
PresentDevicePolicy=apply-policy
PresentControllerPolicy=keep
ImplicitPolicyTarget=block
AuthorizedDefault=none
RestoreControllerDeviceState=false
DeviceManagerBackend=uevent
IPCAllowedUsers=root
# IPCAllowedGroups=usbguard   # only if a GUI notifier is shipped
```

Rules (`/etc/usbguard/rules.conf`), generated at install/first boot for the
boot medium and shipped defaults only for hubs:

```
# USB hubs are plumbing, not endpoints; still pinned to hub interface only.
allow with-interface equals { 09:00:* }
# Boot/persistence medium: generated per-install, interface-pinned to
# mass-storage so the same stick cannot also present as HID/network.
# allow id <vid>:<pid> serial "<serial>" with-interface equals { 08:*:* }
# Everything else: implicit block (no catch-all allow, ever).
```

Design rules:

1. **Default-deny.** A newly inserted device is blocked and the user is told
   (notifier or `usbguard list-devices`); silence is never consent.
2. **Interface pinning.** Approval is for the interfaces the user asked for
   (e.g. `08:*:*` storage), not for the device as a whole. A composite
   storage+HID device approved as storage must not gain HID. This is the
   single most important rule; VID:PID alone is trivially spoofed.
3. **Temporary approval by default.** `usbguard allow-device <id>` for the
   session; permanent rules only on explicit user request (§2.4).
4. **No class-wide allows for HID, network (`02/0a/e0`), or storage.**
   Allowing a class re-opens exactly the attack the policy exists to stop.
5. **Boot medium exception is narrow:** the installed Marock USB (and the
   optional persistence partition on it) is allowlisted by the generated
   rule above; any *other* storage device needs approval. Removing and
   re-inserting the boot medium mid-session is unsupported (live root is on
   it) and must fail closed, not re-authorize silently.

Example session approval (storage stick, this session only):

```sh
usbguard list-devices            # find the blocked id, check VID:PID/name
usbguard allow-device <id>       # temporary; gone at shutdown
```

### 2.3 Honest limitation: devices present at boot

USBGuard starts after the kernel has enumerated USB. A device plugged in
before power-on may be enumerated (and, for HID, potentially usable at the
LUKS passphrase prompt) before the daemon applies policy.
`PresentDevicePolicy=apply-policy` blocks non-allowlisted present devices
once the daemon runs, but it cannot retroactively undo early-boot exposure,
and the firmware/GRUB phase is entirely outside USBGuard. Mitigations are
procedural and architectural, not magical: boot with nothing unnecessary
plugged in (checklist §5), keep the passphrase prompt free of unknown HID
devices, and rely on Secure Boot/UKI (Agents 05–08) for the pre-OS phase.
Do not claim "BadUSB-proof"; claim "new devices after boot are blocked by
default, interface-pinned on approval".

### 2.4 Privacy of the allowlist

Permanent rules contain VID:PID and often serial numbers — a fingerprint of
the user's hardware. Therefore: approvals are session-only by default,
permanent rules are written only on explicit request, and if written they
belong in the encrypted persistence volume, never in the (read-only,
shared) base image. The generated boot-medium rule is the one exception,
and it lives on that same medium.

### 2.5 Usability / failure modes

- External keyboard/mouse, accessibility devices, phone tethering and
  printers will be blocked until approved. The prompt must show name,
  VID:PID and interface classes in plain language, and approval must be
  possible with the built-in keyboard/trackpad alone (true on the L340).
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

Kernel command line (set by Agents 06/20 in the UKI/boot entry; this
document is the requirement, not the implementation):

```
amd_iommu=on iommu=on
```

- `iommu=on`, **not** `iommu=pt`: passthrough mode identity-maps host
  devices and gives up DMA isolation for performance Marock does not need.
  If `iommu=pt` turns out to be required for Vega 10 stability on this
  machine, that is a documented security downgrade requiring sign-off, not
  a silent tweak.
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

In Secure Mode, blacklist modules for buses the target does not need and
that historically enable DMA or unaudited device classes, unless a
documented need appears (Agent 20/21 own module policy; requirement here):

```
blacklist thunderbolt
blacklist firewire_core
blacklist firewire_ohci
blacklist firewire_sbp2
```

(`usb_storage`/`uas` stay: the boot medium needs them; USBGuard, not module
blacklisting, is the control there.) Kernel lockdown (Agent 21) complements
this by restricting module loading and `/dev/mem`-style access; neither
replaces the IOMMU.

### 3.4 Suspend, hibernation, swap

DMA risk peaks when RAM holds keys and the machine is unattended. Tails
disables swap/hibernation by design (Agent 13 owns memory policy); Secure
Mode must not re-enable hibernation to an unencrypted image, and closing
the lid should lock/shut down per the session policy rather than leave an
unlocked, DMA-exposed machine. A suspended-but-unlocked machine with a
plugged-in attacker device is a known residual risk, mitigated by
USBGuard blocking the new device and by shutdown-on-lid guidance.

## 4. Hardware attack surface summary (L340-15API)

| Surface | Exposure | Control | Residual risk |
|---|---|---|---|
| USB-A ports | HID/network/storage injection | USBGuard default-block, interface pinning | Devices present at boot (§2.3); approved device misbehaving within its approved interfaces |
| Internal PCIe (NVMe, Wi-Fi) | DMA if device/firmware malicious | AMD IOMMU on, no passthrough | Malicious internal hardware is out of scope |
| Firmware (UEFI/EC) | Pre-boot compromise | Secure Boot + signed UKI (Agents 05–08); BIOS password guidance | Compromised firmware defeats everything; not claimed otherwise |
| SD/card reader (if fitted) | Storage injection | Treat like USB storage: blocked until approved (verify reader is USB-attached vs PCIe on the unit) | PCIe-attached reader bypasses USBGuard; then it is an internal-device risk |
| Webcam/microphone | Surveillance if OS compromised | OS-level permissions; physical cover guidance | No hardware kill switch assumed |
| HDMI/external display | Shoulder-surfing, EDID parsing | Kernel/DRM hardening (Agent 20) | Low; documented, not solved |
| Network ports/radios | Traffic bypassing Tor | Tor enforcement + firewall (Agents 15–18); rogue USB NIC blocked by USBGuard | Built-in Wi-Fi firmware is trusted-by-necessity |

## 5. Verification

Automated, read-only: `tests/hardware/check-hardware-security.sh`
(`--strict` for release gating; exit 0 = no FAIL, 1 = FAIL present,
2 = usage error). It checks IOMMU presence/groups, kernel cmdline flags,
USBGuard daemon/policy if present, blacklisted modules, lockdown state,
and enumerates USB devices with their authorization state. It changes
nothing.

Manual checklist on the physical Lenovo (record BIOS version, results and
date in the audit report; none of this can be done from the workspace VM):

- [ ] BIOS: version recorded; Secure Boot state recorded; IOMMU/SVM
      options (if exposed) enabled; boot order USB-first only when intended.
- [ ] Boot Secure Mode; `dmesg | grep -i -e iommu -e amd-vi` shows AMD-Vi
      enabled; `/sys/kernel/iommu_groups/` non-empty; script `--strict` passes.
- [ ] Insert unknown USB stick after boot → blocked, user notified, not mounted.
- [ ] Approve it temporarily → works as storage only; unplug/replug → blocked again.
- [ ] Composite/HID test device (or a second keyboard) inserted after boot →
      blocked; no keystrokes reach the session before approval.
- [ ] USB Ethernet adapter inserted → blocked; no new interface, no traffic.
- [ ] Kill `usbguard-daemon` → new devices still blocked (fail closed).
- [ ] Reboot with the test device already plugged in → behaviour matches
      §2.3 documentation (blocked once daemon runs; early-boot exposure noted).
- [ ] Vega 10 graphics, Wi-Fi, built-in keyboard/trackpad, suspend/resume
      (or shutdown-on-lid) all work with `iommu=on` (no `iommu=pt` needed),
      or the downgrade is documented and signed off.
- [ ] Normal Mode still behaves as upstream Tails (no USBGuard surprises).

## 6. Handoffs

- Agent 03 (distribution): add `usbguard` package + config/rules above to
  the source overlay; generate the boot-medium rule at install time.
- Agents 06/20 (bootloader/kernel): `amd_iommu=on iommu=on` in the Secure
  Mode entry/UKI; verify `CONFIG_AMD_IOMMU=y` in the 6.12.121 config.
- Agents 20/21: module blacklist §3.3, lockdown interaction.
- Agent 26 (compatibility): physical L340-15API run of §5.
- Agent 27 (testing): wire `check-hardware-security.sh --strict` into the
  harness for Secure Mode images; QEMU can test USBGuard policy logic with
  emulated devices but not AMD-Vi on real firmware.
