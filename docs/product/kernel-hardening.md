# Marock Linux — Kernel Hardening Audit (productization 09/30)

Target: Lenovo IdeaPad L340-15API (Ryzen 7 3700U / Radeon Vega 10 Picasso,
Wi-Fi QCA9377 ath10k or RTL8821CE rtw88). Base: stock Tails 7.19.1 kernel —
Marock does **not** ship a custom kernel; hardening is cmdline + sysctl +
modprobe policy on the upstream signed kernel. That is a deliberate product
choice (signed modules, upstream CVE cadence) and a claim limit: no
"hardened kernel" marketing beyond this page.

## 1. Cmdline matrix (audited 2026-12-17)

| Entry | Source | Hardening |
|---|---|---|
| Normal (ISO + installer) | cloned upstream + `marock.mode=normal` | upstream set only: `slab_nomerge slub_debug=FZ vsyscall=none init_on_free=1 mds=full,nosmt page_alloc.shuffle=1 randomize_kstack_offset=on spec_store_bypass_disable=on efi_pstore/erst off proc_mem.force_override=ptrace` |
| Secure (ISO marker) | `make-grub-entries.py` | upstream + `lockdown=integrity iommu=force init_on_free=1 slab_nomerge pti=on vsyscall=none debugfs=off` |
| Setup (ISO) | `make-grub-entries.py` | same set (**fixed in this audit**: previously no hardening on ISO Setup) |
| Setup (installer ESP) | `make-installer-image.sh` `HARDENING_PARAMS` | same set |
| Secure (real, encrypted BOOT menu) | wizard `marock-wizard` / `provision-installed-usb.sh` | upstream set + same hardening set |
| Secure (ESP stub) | installer ESP grub.cfg | exports `marock_hardening` var; kernel line is wizard-generated |

Consistency rule: the hardening string must stay identical in
`make-grub-entries.py:HARDENING_PARAMS`,
`make-installer-image.sh:HARDENING_PARAMS`, and the wizard/provision
BOOT menu lines. Duplicates vs upstream params are harmless.

### Parameter rationale / Lenovo implications

- `lockdown=integrity` — blocks unsigned modules, /dev/mem, kexec of
  unsigned kernels, hibernation. Debian-signed amdgpu/ath10k/rtw88 load
  fine; firmware loading (Vega Picasso, Wi-Fi) is allowed under
  integrity (only *confidentiality* mode restricts more). Any
  out-of-tree driver (e.g. vendor RTL8821CE dkms) will **not** load —
  in-tree rtw88 only. Secure Boot MOK enrollment is still pending, so
  lockdown is cmdline-asserted, not Secure-Boot-asserted: an attacker
  editing the ESP grub.cfg could remove it in Normal/Setup; the real
  Secure menu lives inside encrypted BOOT.
- `iommu=force` — AMD IOMMU (Picasso) on for DMA isolation
  (Thunderbolt/USB DMA). Risk: Vega 10 GPU + IOMMU translation can
  cause display/perf regressions on some BIOS versions; **needs Lenovo
  soak evidence** (display, suspend is N/A live, Wi-Fi throughput).
  Fallback if broken: `iommu=pt` (passthrough, weaker) — do not ship
  silently.
- `pti=on` — Meltdown PTI; on Zen+ mostly redundant, small perf cost,
  kept for defense-in-depth uniformity.
- `debugfs=off` — removes debugfs attack/info surface; breaks some
  Wi-Fi/GPU debug tooling only.
- `init_on_free=1 slab_nomerge vsyscall=none` — already upstream;
  repeated explicitly so the set survives upstream changes.
- Not set, deliberately: `module.sig_enforce=1` (lockdown covers the
  practical case; sig_enforce can brick boot if a needed module is
  unsigned in a future Tails), `mitigations=off` (never),
  `lockdown=confidentiality` (experimental until Lenovo validation),
  `nosmt` beyond upstream `mds=full,nosmt`.

## 2. sysctl (`apps/rootfs/etc/sysctl.d/99-marock-hardening.conf`)

Applied by systemd-sysctl in **both** modes (apps overlay installs in
Normal too). Groups: info-leak (kptr/dmesg/perf/bpf), ptrace_scope=2,
fs protected_*, mmap_min_addr, swappiness=0 (no swap by design),
network anti-spoof (rp_filter=1 strict, redirects/source-route off,
syncookies, tcp_rfc1337). Added in this audit:
`kernel.kexec_load_disabled=1`, `vm.unprivileged_userfaultfd=0`,
`dev.tty.ldisc_autoload=0`, `kernel.randomize_va_space=2`,
`kernel.core_pattern=|/bin/false` (no core dumps to disk).

Known trade-offs to regression-test on Lenovo:
- `rp_filter=1` strict can break captive-portal / asymmetric LAN
  routing in Normal Mode; if it bites, drop to 2 (loose) in Normal.
- `ptrace_scope=2` breaks user debuggers/strace of own processes —
  acceptable, documented in-file.
- `hidepid` is **not applied** (comment corrected in this audit; no
  /proc remount unit ships). Do not claim it.
- User namespaces are **not** disabled: Tor Browser sandbox and
  Tails tooling need them; disabling would weaken the browser story.

## 3. modprobe blacklists (`apps/rootfs/etc/modprobe.d/`)

| File | Modules | Strength |
|---|---|---|
| marock-cellular.conf | qmi_wwan, cdc_mbim, cdc_ncm, option, usb_wwan, qcserial | blacklist + `install /bin/false` (hard) |
| marock-privacy.conf | firewire-ohci/sbp2/core, thunderbolt-net | blacklist + install false |
| marock-bluetooth.conf | btusb, bluetooth, hci_uart | blacklist only (GUI toggle re-enables via explicit modprobe) |
| runtime (privacy.py) | uvcvideo, snd-usb-audio | written on toggle, not static |

Notes: `thunderbolt` core stays loadable (docks/displays); DMA defence
is IOMMU + USBGuard, not module removal. Camera/mic are runtime-managed
so the GUI switch works. Blacklists apply in both modes via apps
overlay — Normal Mode is therefore not byte-identical to stock Tails
at runtime (cmdline is; module policy is stricter). Product copy must
say "upstream boot parameters", not "identical to Tails".

## 4. Gaps / product gates

1. Lenovo physical evidence: Secure boot with full cmdline, Vega
   display + Wi-Fi (both variants) under `iommu=force` +
   `lockdown=integrity`, ≥4 h soak (RTL8821CE power-save freeze risk).
2. MOK enrollment so lockdown/Secure Boot are firmware-asserted.
3. hidepid unit or drop the claim everywhere (security-policy.json
   mentions hidepid — align or implement).
4. IMA appraisal / dm-verity enforcement still pending (auditor NO-GO
   for stable stands; kernel hardening alone doesn't change that).
5. Add a CI grep test pinning the three HARDENING_PARAMS copies equal.

## 5. Changes in this audit

- `build/scripts/make-grub-entries.py`: single `HARDENING_PARAMS`
  constant; ISO Secure entry now lists the full set; ISO Setup entry
  gains hardening (was missing).
- `apps/rootfs/etc/sysctl.d/99-marock-hardening.conf`: kexec off,
  userfaultfd/ldisc restrictions, ASLR explicit, core dumps to
  /bin/false, tcp_rfc1337, honest hidepid comment.
