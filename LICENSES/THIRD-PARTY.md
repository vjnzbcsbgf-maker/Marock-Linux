# Third-party components (inherited, unmodified unless noted)

Status: inventory skeleton. Before any release, complete it from the
extracted Tails 7.19 image: `packages.manifest.tsv`
(rootfs/config/reproducibility.md) + `/usr/share/doc/*/copyright` scan,
and record firmware packages explicitly. Do not ship with this note
unresolved.

| Component | Origin | License | Modified by Marock? |
|---|---|---|---|
| Tails system (Greeter, persistence, Tor enforcement, live config) | Tails 7.19 | GPL-3.0-or-later | Config/boot additions only, recorded in this repo |
| Debian userland packages | Debian snapshot pinned per release | Per-package (see in-image copyright files) | No (delta: rootfs/config/packages.delta.yaml) |
| Linux kernel 6.12.121 | Via Tails/Debian | GPL-2.0-only (with syscall exception) | No |
| Tor client 0.4.9.18 | Via Tails | BSD-3-Clause | No |
| Tor Browser 16.0.4 | Via Tails | MPL-2.0 and components | No |
| Non-free firmware blobs (Wi-Fi/GPU/etc., incl. Lenovo target) | Via Tails/Debian non-free-firmware | Vendor licenses, binary-only | No; redistributed as-is, no source |
| Conditional additions (cryptsetup-bin, nftables) | Same Debian snapshot | GPL-2.0 / GPL-2.0-or-later respectively (verify from copyright file at build) | No, only if absent upstream |
