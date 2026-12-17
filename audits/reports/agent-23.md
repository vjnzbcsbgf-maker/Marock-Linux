# Agent 23 — USB and Hardware Security Engineer: report

## Files changed (only owned paths)
- `docs/hardware-security.md` (new) — USB handling, DMA/IOMMU, attack
  surface, verification checklist, handoffs.
- `tests/hardware/check-hardware-security.sh` (new, executable) — read-only
  verification script, `--strict` release gate.
- `tests/hardware/README.md` (new) — how to run tests + manual checklist.
- `audits/reports/agent-23.md` (this report).
No git commit/push, no apt, no other paths touched.

## Implementation details
- **USB (Secure Mode):** USBGuard as primary control (default-block new
  devices, `InsertedDevicePolicy=block`, `ImplicitPolicyTarget=block`,
  `AuthorizedDefault=none` fail-closed), approval **interface-pinned**
  (e.g. storage `08:*:*` only, so a composite BadUSB cannot gain HID),
  session-temporary approvals by default, no class-wide HID/network/storage
  allows, boot medium allowlisted by a per-install generated rule.
  Fallback documented: `usbcore.authorized_default=0`, labelled degraded.
  Permanent allowlist entries (VID:PID/serial = fingerprint) only on
  explicit request and only inside encrypted persistence.
- **DMA/IOMMU (Lenovo L340-15API, Ryzen 7 3700U):** AMD-Vi required via
  `amd_iommu=on iommu=on`; `iommu=pt` explicitly rejected as a silent
  downgrade (needs sign-off if Vega 10 requires it). No Thunderbolt/USB4
  in standard config removes the classic external PCIe-DMA vector
  (verify on the unit); USB devices themselves do not DMA, xHCI does
  under kernel/IOMMU. Blacklist requirement: `thunderbolt`,
  `firewire_core/ohci/sbp2`. Pre-boot DMA is firmware-controlled; no
  claim made about that window.
- **Attack-surface table** for the target (USB, internal PCIe, firmware,
  card reader, webcam/mic, HDMI, radios) with control + residual risk.
- **Explicit non-claims:** no protection against compromised firmware,
  malicious/implanted hardware, hardware keyloggers, or an attacker who
  can open the machine. Devices present before boot are only partially
  covered (USBGuard starts after enumeration; firmware/GRUB phase is
  outside it) — documented, not hidden.

## Tests executed (this workspace VM, 2026-12-16)
- `shellcheck tests/hardware/check-hardware-security.sh` → clean
  (`SHELLCHECK_OK`, after fixing SC2012/SC2043).
- `./tests/hardware/check-hardware-security.sh` → exit 0; WARNs as
  expected here: no IOMMU, no IOMMU groups, no `iommu=on`, usbguard not
  installed; PASS: thunderbolt/firewire modules not loaded; no USB
  devices enumerated in this VM.
- `./tests/hardware/check-hardware-security.sh --strict` → exit 1,
  `RESULT: 4 FAIL(s)` (same four items promoted to FAIL) — correct
  release-gate behaviour outside Secure Mode.
- `./tests/hardware/check-hardware-security.sh --bogus` → exit 2;
  `--help` → usage, exit 0.

## Known limitations
- Nothing was tested on the physical Lenovo: AMD-Vi exposure depends on
  its BIOS/IVRS, USBGuard is not installed here and cannot be added to
  the remastered prototype ISO cleanly (source-overlay path, Agent 03).
  The §5 manual checklist in `docs/hardware-security.md` is the exact
  test that would prove it; QEMU can test USBGuard policy logic but not
  Lenovo firmware IOMMU behaviour.
- Exact port/card-reader configuration of Mario's unit unverified
  (PCIe-attached card reader would bypass USBGuard; flagged in doc).
- `CONFIG_AMD_IOMMU=y` in the Tails 7.19 kernel 6.12.121 not verified
  here (Agent 20 owns kernel config check).

## Remaining risks / handoffs
- Agent 03: add `usbguard` package + config/rules; generate boot-medium
  rule at install. Agents 06/20: `amd_iommu=on iommu=on` in Secure Mode
  entry/UKI. Agents 20/21: module blacklist + lockdown. Agent 26:
  physical L340 checklist run. Agent 27: wire `--strict` into harness.
- Residual: early-boot HID exposure, approved device abusing its
  approved interfaces, suspended-unlocked machine, firmware trust.
