# Compatibility — Lenovo IdeaPad L340-15API (target hardware)

Status: desk research (2026-12-16) **plus one physical data point**: on
2026-12-17 the founder's L340-15API booted the 0.1.0 ISO via UEFI/Rufus
ISO mode, reached the Greeter/desktop, and Wi-Fi + audio worked.
Wizard provisioning, Secure Mode, persistence and the app suite are
**not yet proven on the physical machine**; acceptance still requires
the on-device matrix in §8. Baseline written for Tails 7.19; current
base is 7.19.1. Updated 2026-12-18 for the audit-300 findings
(`docs/product/grietas.md` G-04/G-31/G-32): dm-verity enforcement, the
guided MOK flow (`protected=false`) and full-partition wipe exist in
code/QEMU, but none of that is physical evidence on this Lenovo, and
the sale NO-GO stands.

## 1. Verdict summary

| Subsystem | Expected on Marock/Tails 7.19 | Confidence | Main caveat |
|---|---|---|---|
| CPU Ryzen 7 3700U (Picasso, Zen+, 4C/8T) | Works, x86_64 | High | `amd64-microcode` presence in image must be verified |
| GPU Radeon RX Vega 10 (PCI `1002:15d8`) | Works via `amdgpu` + `firmware-amd-graphics` | High | Tails documents a Vega-family GDM failure workaround: `iommu=soft` [6] |
| Wi-Fi variant A: Qualcomm QCA9377 (`168c:0042`) | Works via `ath10k_pci` + `firmware-atheros` | High | 1×1 802.11ac only |
| Wi-Fi variant B: Realtek RTL8821CE (`10ec:c821`) | Works via `rtw88_8821ce` + `firmware-realtek` | Medium | Upstream reports of power-save-related freezes/wedges on this chip [9][10] |
| Ethernet Realtek RTL8111/8168 (`10ec:8168`) | Works via `r8169` | High | Best fallback if Wi-Fi fails |
| UEFI boot from USB | Works (F12 / Novo button) | High | — |
| Secure Boot, Normal Mode (unmodified upstream) | Should boot with SB **on** (Tails supports SB since 4.5) [7] | Medium-high | Must be proven on this unit/BIOS version |
| Secure Boot, remastered Marock | **May boot with SB on** (shim/GRUB/kernel are Tails-signed), but `grub.cfg`/cmdline/initrd/squashfs are **not authenticated** without a Marock MOK chain (`protected=false`, G-01) | High | Booting ≠ protected; do not instruct users to disable SB as the default path, and do not claim SB protection from a successful boot |
| USB ports | 2× USB-A 3.1 Gen 1 + 1× USB-C 3.1 Gen 1 (data only) [1] | High | Prefer a USB-A port for the boot stick |
| Bluetooth | Detected in probes (`btusb`) | Medium | Marock/Tails policy may keep it off; not a release requirement |
| Audio | Worked on founder unit (2026-12-17) | Medium | One unit, one boot; retest in Secure + after updates |
| Suspend/resume, camera, touchpad | Plausible, unproven on Tails 7.19 | Low | Test on device; Tails amnesic model makes suspend a security question, not just compatibility |

The single most important unknown is **which Wi-Fi card the specific unit
has** — Lenovo shipped this model with at least two different cards (§4).
Identify it before debugging anything network-related.

## 2. Machine identification

- Model: IdeaPad L340-15API, machine type **81LW** (2019). Lenovo PSREF
  lists Ryzen 7 3700U (4C/8T, 2.3/4.0 GHz, DDR4-2400) with integrated
  Radeon RX Vega 10, up to 16 GB RAM on R5/R7 models, Gigabit Ethernet,
  802.11ac 1×1 Wi-Fi + Bluetooth M.2 card, 2× USB 3.1 Gen 1, 1× USB-C
  3.1 Gen 1 (data only), HDMI 1.4b, firmware TPM 2.0, power-on /
  supervisor / HDD passwords, camera privacy shutter [1].
- Identify the exact unit on-device (any Linux live session):
  `cat /sys/devices/virtual/dmi/id/product_name /sys/devices/virtual/dmi/id/bios_version`,
  `lspci -nnk`, `lsusb`, `mokutil --sb-state`.
- Do not trust retail listings for the Wi-Fi card: listings omit the chip,
  and at least one low-quality spec aggregator claims Intel AC-9560 /
  RTL8822BE for "L340 15" generally — that conflates the Intel sibling
  models (L340-15IWL/IRH) and is **not** evidence for the 15API. The
  probes in §4 are the evidence base.

## 3. CPU / GPU: Ryzen 7 3700U + Vega 10 (Picasso)

- Picasso is a Raven Ridge derivative; AMD's own driver patches describe
  it as "a new APU similar to Raven" [5]. The GPU enumerates as
  `1002:15d8` "Picasso/Raven 2 [Radeon Vega Series]" and probes of this
  exact model show driver `amdgpu`, status *works*, on kernels 5.15–6.1
  [3][4] — well below the current 7.19.1 base (kernel 6.12.122), so kernel support is not the risk.
- `amdgpu` needs non-free firmware blobs. For Picasso the kernel loads
  e.g. `amdgpu/picasso_gpu_info.bin`, `picasso_sdma.bin`, `picasso_asd.bin`,
  `picasso_ta.bin`, `picasso_pfp.bin`, `picasso_me.bin`, `picasso_ce.bin`,
  `picasso_rlc.bin` (observed `dmesg` direct-loading lines on a Picasso
  ThinkPad) [8]. In Debian these ship in **`firmware-amd-graphics`**
  (non-free-firmware), whose contents list includes the `picasso_*` set
  [11]. Tails ships non-free firmware blobs [12], and Tails' own package
  snapshots list `firmware-amd-graphics` with the Picasso files [11] —
  but the **7.19 image manifest must still be checked file-by-file**
  (§8, test F1); a remaster that prunes firmware would break graphics.
- Known Tails issue: "Graphics cards in the Radeon RX Vega series, as
  found in some AMD Ryzen processors, might be affected" by an
  *Error starting GDM* failure; documented workaround boot option
  `iommu=soft` [6]. Marock policy: ship **without** `iommu=soft` by
  default (it weakens IOMMU DMA isolation);
  document it as a fallback boot entry only if the target unit actually
  exhibits the failure. Record which path the unit needs in the test log.
- CPU microcode: Debian package `amd64-microcode` exists in Tails'
  snapshots [11]; verify presence/version in the 7.19 image. Microcode
  and GPU/Wi-Fi firmware are closed blobs inside the trust boundary —
  state this in the threat model, do not claim a fully free
  stack.

## 4. Wi-Fi: two shipped variants (identify before assuming)

Both variants are 802.11ac 1×1 + Bluetooth combo M.2 cards [1]. Probes of
L340-15API 81LW units show each one in the wild:

| | Variant A | Variant B |
|---|---|---|
| Card | Qualcomm Atheros QCA9377 | Realtek RTL8821CE |
| PCI ID | `168c:0042`, subsystem `17aa:0901` | `10ec:c821`, subsystem `17aa:c024` |
| Kernel driver | `ath10k_pci` | `rtw88_8821ce` (older kernels: `rtw_8821ce`) |
| Debian firmware pkg | `firmware-atheros` (ath10k family) [13] | `firmware-realtek` (Realtek Wi-Fi/BT) [13] |
| Firmware files | `ath10k/QCA9377/hw1.0/firmware-6.bin`, `board-2.bin` (+ BT `qca/rampatch_usb_...` / `nvm_usb_...`) | `rtw88/rtw8821c_fw.bin` (+ BT `rtl_bt/rtl8821c_fw.bin`, `rtl8821c_config.bin`) |
| Probe evidence | Mint 19.3/k5.3 and ArcoLinux/k5.13: `ath10k_pci`, *works* [2] | Red OS/k5.15–6.1 and Arch: `rtw88_8821ce`, *works* [3][4] |
| Bluetooth USB ID | `0cf3:e500` (Atheros) | `0bda:c024` (Realtek) |

Consequences for Marock:

1. The image must carry **both** `firmware-atheros` and
   `firmware-realtek` (plus `firmware-amd-graphics`); dropping either
   silently bricks networking on half the fleet. Same for any initramfs
   firmware subset if Wi-Fi is ever needed pre-unlock (it should not be).
2. **RTL8821CE power-save risk:** upstream reports describe hard freezes
   (LPS deep + PCIe ASPM L1 race, kernels 6.13/6.19-rc, HP/ASUS units)
   and connection wedges tied to station power save, with workarounds
   `iw dev wlan0 set power_save off`, `rtw88_core disable_lps_deep=y`,
   `rtw88_pci disable_aspm=y` [9][10]. These are **not** L340-15API
   reports and not kernel 6.12, so do not pre-apply workarounds blindly
   (they change power/fingerprint behaviour);
   instead run the soak test in §8 (W3) and only then decide.
3. MAC randomization (Tails default) must be verified per driver:
   `ath10k` and `rtw88` both support it in principle; test on device
   (W2) because a driver that ignores randomization is a privacy bug,
   not a cosmetic one.
4. Ethernet (`10ec:8168`, `r8169`, *works* in probes [2][3]) is the
   documented fallback and the preferred medium for first-boot
   provisioning tests.

## 5. UEFI / Secure Boot / firmware settings

- Enter UEFI setup: **F2** (or Fn+F2 with hotkey mode) at the Lenovo
  logo; one-time boot menu: **F12** (Fn+F12), or the **Novo button**
  with the machine off → Boot Menu [14][15]. Lenovo's own USB-boot
  guidance: Secure Boot toggle lives under the **Security** tab; on
  2019-or-older models it also lists Boot Mode / USB Boot options [14].
- Guided MOK flow exists in the app, but `protected` is always False
  until a MOK-signed chain exists: enrolling today authenticates only
  the Tails shim/GRUB/kernel, **not** `grub.cfg`, cmdline, initrd or
  squashfs (grietas G-01). Record `mokutil --sb-state` and
  `--list-enrolled` fingerprints in the evidence pack; never report
  "Secure Boot protected" from enrollment alone.
- Recommended firmware configuration for Marock testing:
  UEFI mode (not Legacy/CSM), USB Boot enabled, Secure Boot **on** for
  Normal Mode. For Secure Mode there is today no Marock signing key and
  no enrolled MOK, so SB authenticates only the Tails shim/GRUB/kernel
  chain; disabling SB, if a test needs it, is an explicitly labelled
  experimental step — never present "disable Secure Boot" as the
  product instructions, and never report a booting Secure Mode as
  "Secure Boot protected". Warn that toggling SB can trigger BitLocker
  recovery on a Windows dual-boot disk [14].
- Set a supervisor (UEFI admin) password and keep the camera shutter
  closed [1]; note the firmware TPM 2.0 is AMD fTPM (PSP-based) — if
  if Marock ever seals keys to it, that trust decision belongs to
  the crypto/threat-model owners, not to compatibility.
- Unknowns to record on the unit: BIOS version/date, whether SB key
  enrollment (custom mode / MOK via shim) is accepted by this firmware,
  and whether the firmware honours `\EFI\BOOT\BOOTX64.EFI` fallback on
  USB (expected, but prove it — test B2).

## 6. USB and storage

- Ports: 2× USB-A 3.1 Gen 1 (5 Gbit/s), 1× USB-C 3.1 Gen 1 data-only
  (no DP alt-mode / charging claims) [1]. Probes show Raven xHCI root
  hubs (USB 2.0 + 3.0) working under Linux [3].
- Use a USB-A port and a quality USB 3.x stick. Tails' floor is an
  8 GB stick [16], but Marock's provisioned layout is larger: installer
  image 2,824 MiB (ESP 256 + MAROCKLIVE 2,560 + slack) plus wizard
  BOOT 512 MiB + SYSTEM 4,096 MiB (the wizard itself demands ≥4,624 MiB
  free and says "16 GiB or more"). **Minimum 16 GB, recommend ≥32 GB**
  so optional persistence and wear headroom exist. Slow sticks make
  Argon2id unlock, squashfs reads and the full-partition wipe (G-32)
  painful; measure boot-to-Welcome and wipe time in tests B3/B10, on
  AC power, and never quote QEMU timings for this machine.
- The internal disk must never be written by Marock (Tails amnesic
  property); compatibility testing includes confirming the internal
  NVMe/SATA device is untouched (test B4, checksum/partition table
  before-after).
- Provisioned layout on the same stick: ESP + MAROCKLIVE (FAT32, short
  blkid serial such as `4D41-524C` — not a long UUID; rejecting it was
  G-31 and killed Secure on the real layout) + LUKS2 BOOT 512 MiB +
  LUKS2 SYSTEM 4096 MiB + optional PERSIST. Secure must block the
  installer-medium fallback for **every** MAROCKLIVE present and fail
  closed (poweroff), never fall back to Normal/live.
- Reused sticks (G-32): the wizard now zeroes BOOT/SYSTEM/PERSIST in
  full before `luksFormat`, but that is logical overwrite — flash
  wear-leveling may retain unreachable old cells, and unallocated space
  outside the partitions is not wiped by default. Measure wipe time on
  the actual Kingston/Lenovo pair; do not quote a time from QEMU.

## 7. Known-issue watchlist

1. Vega GDM failure → `iommu=soft` fallback only if reproduced [6].
2. RTL8821CE power-save freeze/wedge reports on other vendors' laptops
   [9][10] → soak test before shipping any workaround.
3. Firmware pruning during remaster → graphics or Wi-Fi silently dead.
   Mitigation: manifest check F1 in CI.
4. SBAT/shim revocation: Tails 6.7 notes a shim SBAT error can break
   booting an outdated regular Linux after running Tails [17] — relevant
   if the L340 dual-boots; document, don't "fix" by disabling SB.
5. Suspend: unproven on this unit under Tails; also a RAM-exposure
   question. Default expectation: shutdown, not suspend.
6. Presence confirmation (G-04): the one-time code must never travel
   over the session D-Bus (any uid-1000 process can `BecomeMonitor` and
   capture a notification body). Code now tries verified Marock GUI,
   then tty, with notification as codeless notice only — unproven in a
   real GNOME session on this machine, where a console tty may not be
   visible. If no channel delivers, it must fail closed.
7. dm-verity in Secure uses a per-installation key inside encrypted
   BOOT: it detects SYSTEM writes made without the boot passphrase, it
   does not prove official origin, and anti-rollback is still pending.
   Tamper evidence must be physical (B8), not only QEMU.
8. Bluetooth, camera (`uvcvideo` detected in probes [3]), audio
   (Realtek ALC257 reported on a 3700U unit [18]), touchpad: plausible,
   all require on-device confirmation; none are release blockers except
   input devices needed to enter the LUKS passphrase (keyboard layout in
   initramfs: the wizard assumes a **US layout** and a ≥14-character
   passphrase typed without echo, so ES/LatAm symbols may not match the
   printed key — test passphrase entry on the physical keyboard, caps
   lock included, before provisioning).

## 8. On-device test matrix (acceptance evidence)

Run on the physical L340-15API; record BIOS version, Wi-Fi variant,
stick model, and full logs. No result = not compatible, regardless of
this document.

| ID | Test | Pass criterion |
|---|---|---|
| B1 | Boot Normal Mode, SB on, via F12 | Reaches Welcome Screen, no SB violation |
| B2 | Boot via Novo button; fallback `BOOTX64.EFI` path | Same as B1 |
| B3 | Cold boot timing, USB-A vs USB-C port | Recorded; no port-specific failure |
| B4 | Internal disk untouched | Partition table + hashes identical before/after |
| B5 | Secure Mode (installed USB): passphrase unlock, wrong passphrase | Unlock works; wrong passphrase fails closed, no Normal/live fallback |
| B6 | SB on + enrolled MOK boots Secure Mode; unenrolled stick refused | Both behaviours observed |
| B7 | Real provisioned layout ESP+MAROCKLIVE(FAT short serial)+BOOT+SYSTEM, incl. a second MAROCKLIVE stick inserted | Secure boots; installer fallback blocked for every MAROCKLIVE (G-31) |
| B8 | Tampered SYSTEM/squashfs or dm-verity tree | Verification fails closed (poweroff) before exposing squashfs |
| B9 | Presence confirmation in real GNOME: GUI channel, tty channel, notification carries no code; `BecomeMonitor` attempt as uid 1000 | Code not capturable from session bus; no channel = fail closed (G-04) |
| B10 | Provision a stick pre-seeded with a plaintext pattern inside future BOOT/SYSTEM/PERSIST + unallocated space | Pattern absent raw inside partitions; unallocated remanence documented; wipe time recorded (G-32) |
| B11 | Interrupted install, then BORRAR retry without reflashing; stale LUKS headers at old offsets | Retry completes; SETUP COMPLETE photographed |
| B12 | Normal Mode with provisioned stick | Boots usable, BOOT/SYSTEM/PERSIST stay sealed/unmounted |
| F1 | Image manifest contains `picasso_*`, QCA9377, `rtw8821c_fw.bin` firmware | All files present, versions recorded |
| G1 | `lspci -nnk` shows `amdgpu` on `1002:15d8`; native panel res; HDMI out | No `nomodeset`, no GDM error (else test `iommu=soft` and log it) |
| W1 | Identify Wi-Fi variant; associate 2.4 + 5 GHz; Tor bootstrap | Works on the unit's actual card |
| W2 | MAC randomization across two boots | Different MAC each boot |
| W3 | Wi-Fi soak ≥4 h incl. idle periods (RTL8821CE units especially) | No freeze/wedge; else evaluate §4 workarounds |
| W4 | Ethernet fallback; Wi-Fi off (airplane/Fn key) respected | `r8169` link works; radio truly off |
| P1 | Battery/AC behaviour, shutdown clean, RAM-wipe on shutdown | Clean poweroff, no hang |
| P2 | Keyboard (incl. Fn row), touchpad, audio, camera shutter | Usable; passphrase entry correct layout |

## 9. Sources

1. Lenovo PSREF, ideapad L340-15API spec sheet (2022-02-11):
   https://psref.lenovo.com/syspool/Sys/PDF/IdeaPad/ideapad_L340_15API/ideapad_L340_15API_Spec.pdf
2. linux-hardware.org probes, L340-15API 81LW (QCA9377 variant):
   https://linux-hardware.org/?probe=39f23e53b5 and
   https://linux-hardware.org/?probe=e9d2ccb049
3. linux-hardware.org probes, L340-15API 81LW (RTL8821CE variant,
   `1002:15d8` amdgpu *works*, kernels 5.15–6.1):
   https://linux-hardware.org/?probe=b85adec006 and
   https://linux-hardware.org/?probe=7f8e650618 and
   https://linux-hardware.org/?probe=39e7d93f02
4. linux-hardware.org probe (RTL8821CE, inxi):
   https://linux-hardware.org/?probe=39e7d93f02&log=inxi
5. Tom's Hardware, Ryzen 7 3700U / Picasso APU:
   https://www.tomshardware.com/news/amd-ryzen-7-3700u-picasso-apu-specs,38075.html
6. Tails, Known issues with graphics cards (RX Vega → `iommu=soft`):
   https://tails.net/support/known_issues/graphics/index.en.html
7. Tails, Secure Boot support since 4.5:
   https://tails.net/news/test_4.5-rc1/
8. Hartwork blog, Debian on Picasso ThinkPad E495 (firmware file list
   from `dmesg`):
   https://blog.hartwork.org/posts/how-to-get-debian-wifiwlan-and-amd-graphics-running-on-lenovo-thinkpad-e495/
9. linux-wireless report, rtw88 8821ce power-save wedge:
   https://lore.kernel.org/linux-wireless/9d64e207c4434411981bc133ef820d7e@realtek.com/T/
10. rtw88 RTL8821CE LPS/ASPM freeze report:
    https://patchew.org/linux/CALdGYqSQ1Ko2TTBhUizMu._5FFvLMUAuQfFrVwS10n._5FC-LSQJQQkQ@mail.gmail.com/
11. Tails package snapshots (`firmware-amd-graphics` Picasso contents,
    `amd64-microcode`):
    https://tagged.snapshots.deb.tails.net/4.21/debian/dists/sid/non-free/binary-amd64/Packages
12. Tails overview (non-free firmware blobs; Wi-Fi/graphics caveats):
    https://en.wikipedia.org/wiki/The_Amnesic_Incognito_Live_System
13. Debian firmware-nonfree package descriptions (`firmware-atheros`
    ath10k, `firmware-realtek`, `firmware-amd-graphics`):
    https://tracker.debian.org/media/packages/f/firmware-nonfree/control-20260916-1bpo131
14. Lenovo Support, boot from USB / Secure Boot (generic ideapad
    guidance, written for a different model — verify menu names on the
    L340-15API itself before quoting them to a user):
    https://support.lenovo.com/vn/en/products/laptops-and-netbooks/100-series/110-15ibr/solutions/ht500207
15. Lenovo IdeaPad L340 Series user guide (F2/F12/Novo), via a manual
    aggregator — prefer Lenovo's own copy when citing to users:
    https://www.manualslib.com/manual/2263011/Lenovo-Ideapad-L340-Series.html?page=20
16. Tails install requirements (8 GB USB minimum):
    https://www2.tails.net/install/windows/index.en.html
17. Tails 6.7 release notes (shim SBAT issue):
    https://tails.net/news/version_6.7/
18. Community spec list for a Ryzen 7 3700U L340-15API unit (ALC257,
    RTL8821CE) — single-unit report, low weight:
    https://github.com/BlackPantherSL/Lenovo-Ideapad-L340-Ryzen-7-Hackintosh-OpenCore-EFI

Evidence pack per run (attach to the §7 row in
`docs/product/hardware.md`): date, BIOS version, Wi-Fi variant + PCI ID,
stick model/lot/capacity, image SHA-256, `mokutil --sb-state` output,
photos of SETUP COMPLETE and each fail-closed negative, and timings
(cold boot, unlock, wipe). A test without its evidence pack is ⬜,
however green QEMU was.
