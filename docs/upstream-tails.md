# Upstream Tails — verified baseline for Marock Linux

> **Historical snapshot checked 2026-12-16.** Tails 7.19.1 (2026-12-17,
> kernel 6.12.122) superseded 7.19 and is Marock's current pinned base
> (`build/config.env`). "Latest" below means latest on the check date.

Agent 02 (Tails Upstream Researcher), checked 2026-12-16 against official
sources only: tails.net and gitlab.tails.net. No upstream code was executed.

## 1. Latest stable release: Tails 7.19

- tails.net news/install pages list **Tails 7.19, released 2026-12-08**, as the
  latest version, with Tor Browser 16.0.4, Tor client 0.4.9.18 and Linux
  kernel 6.12.121. Automatic upgrades are offered from Tails 7.0 or later.
  Source: https://tails.net/news/index.en.html
- Source repository: `https://gitlab.tails.net/tails/tails.git`
- Verified with `git ls-remote` on 2026-12-16:
  - Annotated tag `refs/tags/7.19` → tag object
    `0ccb6dcd06c511878dabcded422adc2c2937b6a9`, peeled commit
    `72cffdbe304008c03d9bafb4224b57b6200c7568`
    ("Mark Tails 7.19 as released.", 2026-12-08).
  - Previous tag `7.18` → peeled `752411410de34b2db1146673c43fd69c60c3309c`.
  - Branches: `stable` = `3967b1530e4622615334a8a28d301a262e2608b3`
    (also the remote `HEAD`), `master` =
    `819dbf842d2a6af89e0aa4c86c2ba5beaf86c7e8`, plus `devel`.
    Note: `stable` has already moved past the 7.19 tag; Marock must pin the
    **tag/commit**, not the branch, for a reproducible 7.19 base.
- Build requirements (official): Debian Trixie or newer, KVM, Rake +
  Vagrant/vagrant-libvirt; `git checkout stable`, `git submodule update
  --init`, `rake build`. Source: https://www2.tails.net/contribute/build/
  This matches BASELINE.md: no `/dev/kvm` here, so the source path needs a
  Debian+KVM host; locally only the remaster prototype path is possible.

## 2. Boot mechanism

- Boot loaders: **GRUB 2.x for 64-bit and 32-bit UEFI**, syslinux for legacy
  BIOS from USB, isolinux for legacy BIOS from DVD. The UEFI loader is
  installed as the fallback loader (`EFI/BOOT/BOOTX64.EFI`); Tails deliberately
  adds **no NVRAM boot entries** to avoid leaving traces on the host.
  Source: https://www2.tails.net/contribute/design/UEFI/
- Upstream paths that implement this (cite these as modification points):
  - `config/binary_local-hooks/50-grub-efi`
  - `config/binary_local-includes/EFI/BOOT/grub/grub.cfg`
  - `config/binary_local-includes/EFI/debian/grub.cfg` (the user-editable
    menu on an installed stick; `menuentry 'Tails …'` = default,
    `… (Troubleshooting Mode)` = failsafe)
  - `config/chroot_local-hooks/60-copy-syslinux-modules`
  - On the medium: `syslinux/live64.cfg` (`label live`, `label livefailsafe`),
    `live/vmlinuz`, `live/initrd.img`.
- Kernel command line (from upstream grub.cfg, as quoted in Tor Project
  forum): `boot=live config live-media=removable nopersistence noprompt
  timezone=Etc/UTC splash noautologin module=Tails` plus hardening flags
  (`slab_nomerge slub_debug=FZ mce=0 vsyscall=none init_on_free=1
  mds=full,nosmt page_alloc.shuffle=1 randomize_kstack_offset=on
  efi_pstore.pstore_disable=1 erst_disable spec_store_bypass_disable=on`).
  `nopersistence` is key: live-boot persistence is off; Tails persistence is
  handled later, in userspace (see §4).
- Secure Boot: upstream's manual test suite boots the USB stick on a 64-bit
  machine with Secure Boot enabled, i.e. the shipped UEFI chain is signed for
  Secure Boot. Any Marock remaster that changes GRUB/kernel/initrd breaks
  those signatures unless a Marock MOK is enrolled (per BASELINE.md).
  Source: https://tails.net/contribute/release_process/test/
- The installed system partition is a FAT32 EFI System Partition (GPT,
  `hidden` flag), created by Tails Cloner; the rest of the device is left
  unpartitioned for the encrypted persistence partition. The system partition
  is **not encrypted and not integrity-verified at boot** upstream — this is
  precisely the gap Marock Secure Mode addresses.
  Source: https://tails.net/contribute/design/installation/

## 3. Root filesystem

- Built with Debian live-build: `auto/config` sets `--architecture amd64`,
  `--distribution trixie`, `--binary-images iso`, `--initramfs=live-boot`,
  `--bootappend-live "${CMDLINE_APPEND}"`, syslinux vesamenu.
  Evidence: `auto/config` in the upstream tree.
- The rootfs ships as a read-only SquashFS, `live/filesystem.squashfs`,
  listed in `live/Tails.module` (incremental upgrades add a second
  `live/*.squashfs` diff listed there). live-boot mounts it read-only with a
  volatile overlay in RAM; nothing is written to the host disk and RAM is
  wiped on shutdown (amnesia). There is **no dm-verity / authenticated rootfs**
  upstream: SquashFS gives immutability-by-convention, not cryptographic
  integrity against someone who can rewrite the FAT32 partition.
  Sources: https://www1.tails.net/contribute/design/upgrades/ ,
  https://staging.tails.net/about/index.en.html
- Customization points in the source tree:
  - `config/chroot_local-includes/` — files copied verbatim into `/`
    (main place for static config and custom scripts).
  - `config/chroot_local-includes/lib/live/config/` — early-boot scripts run
    in lexical order (live-config stage).
  - `config/chroot_local-includes/etc/skel/` — `amnesia` user defaults.
  - `config/chroot_local-includes/usr/share/tails/`,
    `config/chroot_local-includes/usr/local/` — Tails' own data/scripts.
  - `config/chroot_local-hooks/`, `config/chroot_local-patches/`,
    `config/chroot_sources/`, `config/binary_*`.
  - Reproducibility: `config/chroot_local-includes/usr/share/tails/build/mksquashfs-excludes`,
    `config/chroot_local-hooks/99-zzzzzz_reproducible-builds-post-processing`,
    `config/binary_rootfs/squashfs.sort`.
  Source: https://www1.tails.net/contribute/how/code/HACKING/

## 4. Persistence

- Optional, opt-in per feature, on a **separate LUKS2 partition**
  (Argon2id since Tails 5.14, June 2023) holding an ext4 filesystem;
  unlocked from the Welcome Screen, not in the initramfs.
- Implemented by the `tps` backend: a D-Bus-activated systemd service
  (`org.boum.tails.PersistentStorage`) plus a GTK settings app. Features are
  defined in
  `config/chroot_local-includes/usr/lib/python3/dist-packages/tps/configuration/features.py`;
  device handling in `.../tps/device.py`; D-Bus policy in
  `config/chroot_local-includes/etc/dbus-1/system.d/org.boum.tails.PersistentStorage.conf`;
  CLI in `config/chroot_local-includes/usr/local/bin/tails-persistent-storage`;
  activation hooks in
  `config/chroot_local-includes/usr/local/lib/persistent-storage/on-{activated,deactivated}-hooks`.
- Runtime config: `/live/persistence/TailsData_unlocked/persistence.conf`
  lists bind-mount / symlink bindings (e.g. `/home/amnesia/Persistent
  source=Persistent`). Only pre-configured features can persist.
  Sources: https://www1.tails.net/contribute/design/persistence/ ,
  https://www1.tails.net/doc/persistent_storage/configure/index.en.html
- Marock implication: upstream persistence already matches the "separate
  LUKS2 persistence partition" in BASELINE.md. Marock must not reuse the
  persistence passphrase for the system partition, and must keep `tps`
  features from persisting anything that weakens Secure Mode.

## 5. Upstream security assumptions (what Tails does and does not promise)

- Amnesia by default: no writes to host disk, no swap use, RAM erased at
  shutdown; persistence only for explicitly enabled features.
- All Internet traffic forced through Tor (including additionally installed
  software); non-TCP traffic is dropped because Tor carries TCP only.
  MAC address anonymization is on by default, with documented restrictions
  (IMEI, pre-OS/BIOS network activity, chipset/driver profiling).
  Source: https://tails.net/contribute/design/MAC_address/
- Explicit non-goals / warnings ("Tails is safe but not magic"):
  - No protection against compromised BIOS/UEFI firmware or altered hardware
    (e.g. hardware keyloggers); every OS depends on firmware to start.
  - Installing from a compromised OS, or plugging the stick into a running
    untrusted OS, can corrupt Tails; the unencrypted FAT32 system partition
    is writable by anything that can mount it.
  - Tor limitations remain: no concealment that Tor is being used, no defence
    against end-to-end timing/intersection attacks, exit nodes can observe
    unencrypted traffic; user behaviour/metadata can deanonymize.
  Sources: https://www1.tails.net/doc/about/warnings/computer/index.en.html ,
  https://tails.net/install/download-iso/index.en.html
- Upgrades: automatic upgrades use signed Incremental Upgrade Kits (IUKs);
  code in `config/chroot_local-includes/usr/src/iuk`,
  `config/chroot_local-includes/usr/local/bin/tails-upgrade-frontend-wrapper`.
  A Marock remaster cannot use upstream IUKs unchanged — Marock needs its own
  signed update path or full reinstalls.
- None of these guarantees transfer automatically to Marock: changing the
  boot chain, rootfs, or network stack invalidates upstream testing until
  Marock re-tests it (per project directive).

## 6. Security advisories status (as of 2026-12-16)

- The latest entry on the official "security/fixed" index is
  **"Known security vulnerabilities in Tails 7.18", posted 2026-12-06**,
  fixed by 7.19 ("upgrade as soon as possible"; details delegated to Tor
  Browser / application release notes and Debian security advisories).
  Source: https://www1.tails.net/tags/security/fixed/
- **No "known vulnerabilities in Tails 7.19" advisory exists yet** as of this
  check. That is absence of a published advisory, not proof of no flaws:
  the recent cadence is a security-fix release roughly every two weeks
  (7.16 → 7.17 → 7.17.1 emergency uBlock Origin XSS → 7.18 → 7.19), so
  Marock must re-check advisories at every release and be ready to rebase.
- Recent emergency context: 7.17.1 removed uBlock Origin over a one-click
  universal XSS in Tor Browser; earlier 2026 emergency releases fixed kernel
  privilege-escalation CVEs and a compromised CA (eMudhra). Browser/kernel
  churn is the dominant upstream risk, not the live-system design.

## 7. Modification points for Marock (summary for other agents)

| Area | Upstream path | Marock note |
|---|---|---|
| UEFI menu | `config/binary_local-includes/EFI/debian/grub.cfg`, `config/binary_local-hooks/50-grub-efi` | Add Normal/Secure entries; re-signing/MOK needed |
| BIOS menu | `syslinux/live64.cfg` on medium | Secure Mode is UEFI-only; say so |
| Kernel cmdline | `auto/config` (`CMDLINE_APPEND`), grub.cfg | Keep hardening flags; never put secrets here |
| Early boot | `config/chroot_local-includes/lib/live/config/` | live-config stage, post-initramfs |
| Rootfs content | `config/chroot_local-includes/`, `config/chroot_local-hooks/` | Overlay path for source builds |
| Rootfs image | `live/filesystem.squashfs`, `live/Tails.module` | Add dm-verity + signed manifest in Secure Mode |
| Persistence | `config/chroot_local-includes/usr/lib/python3/dist-packages/tps/` | Keep separate LUKS2 + passphrase |
| Upgrades | `config/chroot_local-includes/usr/src/iuk` | Upstream IUKs won't fit a remaster |

## 8. Limitations of this research

- Verified via official web pages and `git ls-remote` (tags/branches/HEAD)
  plus a blob-less, no-checkout clone used only to confirm the 7.19 commit
  subject/date and top-level tree. No upstream code was executed, built, or
  booted; file contents inside the SquashFS/initrd of the 7.19 ISO were not
  inspected here (that is for the build/remaster agents with the verified ISO).
- Design pages can lag the code; paths above are as documented upstream and
  should be re-confirmed against the pinned commit `72cffdbe…` when the
  source overlay is written.
