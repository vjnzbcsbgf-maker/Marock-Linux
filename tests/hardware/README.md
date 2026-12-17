# Hardware security tests (Agent 23)

Design: `docs/hardware-security.md`.

## Automated (read-only)

```sh
tests/hardware/check-hardware-security.sh            # dev/Normal Mode: WARN-level
tests/hardware/check-hardware-security.sh --strict   # Secure Mode release gate
```

Checks: IOMMU presence and groups, `iommu=on` (and absence of `iommu=pt` /
`iommu=off`) on the kernel cmdline, USBGuard presence/daemon reachability
and default-block policy, thunderbolt/firewire modules not loaded, kernel
lockdown state, and per-device USB authorization state. Changes nothing.
Exit 0 = no FAIL, 1 = FAIL present, 2 = usage error.

Expected outside Secure Mode (e.g. this workspace VM, QEMU without IOMMU):
WARNs for missing IOMMU/USBGuard, exit 0 in default mode, exit 1 with
`--strict`. On the physical Lenovo in Secure Mode, `--strict` must exit 0.

## Manual checklist (physical Lenovo IdeaPad L340-15API)

The full checklist is §5 of `docs/hardware-security.md`. In short: record
BIOS version/settings; verify AMD-Vi in `dmesg` and IOMMU groups; unknown
USB storage/HID/Ethernet inserted after boot must be blocked and reported;
temporary approval works, reinsertion blocks again; killing
`usbguard-daemon` fails closed; device present at boot behaves as
documented (blocked once daemon runs, early-boot exposure acknowledged);
Vega 10/Wi-Fi/input work with `iommu=on` without `iommu=pt`; Normal Mode
unchanged from upstream Tails. Record results in
`audits/reports/agent-23.md` (or the compatibility report, Agent 26).

QEMU note: emulated USB devices can exercise USBGuard policy logic, but
QEMU does not prove AMD-Vi behaviour of the Lenovo firmware. No result
from a VM may be reported as hardware verification.
