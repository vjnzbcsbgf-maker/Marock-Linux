# Marock Linux — Chief Architect baseline decisions (2026-12-16)

> **Historical design baseline, not a status report.** Written against
> Tails 7.19; the current base is **Tails 7.19.1**, Marock
> **0.3.0-experimental** — not stable, not externally audited, and no
> monetary valuation is claimed as proven. Implemented in code since
> (local/QEMU evidence only, physical Lenovo Secure proof still pending):
> dm-verity + Ed25519 manifest enforcement in Secure (per-install key
> inside encrypted BOOT — authenticates SYSTEM against writes without
> the boot password, does **not** prove official origin), init-bottom
> fail-closed in Secure, presence confirmation in `marock-agentd`
> (**reopened**, see Amendment v7), guided MOK flow (`protected=false`
> until a MOK-signed chain exists), and fail-closed release-signing
> tooling with **no real release key yet**. Still not proven: signed
> stage-0/UKI chain, TPM2 sealing, signed release metadata, anti-rollback
> floor. Current state and honest limits: `README.md`,
> `docs/product/grietas.md`, `THREAT_MODEL.md` §10.

These decisions bind all 30 agents in phase 1–3. Challenge them in your report
with evidence; do not silently design a different system.

## Verified starting facts
- Latest stable Tails: **7.19**, released 2026-12-08 (tails.net news/install pages).
  Tor Browser 16.0.4, Tor client 0.4.9.18, Linux kernel 6.12.121.
- Upstream source: https://gitlab.tails.net/tails/tails.git (verify the 7.19 tag/branch).
- Official Tails build needs Debian Trixie+ with KVM + Vagrant/libvirt. This
  workspace VM has **no /dev/kvm**, so a full from-source Tails build cannot run
  here. Two build paths therefore exist:
  1. **Prototype path (here):** remaster the official, signature-verified Tails
     7.19 ISO with the Marock boot entries, initramfs hooks and tools. Labeled
     experimental. Remastering breaks upstream Secure Boot signatures unless the
     user enrolls a Marock MOK key — state this wherever it matters.
  2. **Source path (documented, for a Debian+KVM host):** overlay patches on the
     Tails source tree so `rake build` produces Marock directly and reproducibly.

## Artifact model (encryption honesty)
An ISO9660 image cannot itself be LUKS-encrypted and still boot. Therefore:
- **Marock ISO** = transport + live medium. Normal Mode = upstream Tails behavior.
  The ISO is integrity-protected by published SHA-256 checksums (target design: signed release metadata; no Marock release key exists yet, current sums are unsigned),
  not by encryption.
- **Installed Marock USB** = ESP (FAT32: shim/GRUB/UKI) + **LUKS2 system
  partition** holding the verified squashfs + dm-verity tree + signed manifest,
  provisioned at install/first boot with a **user-chosen passphrase** (never a
  shared/embedded secret), + optional **separate LUKS2 persistence partition**
  with its own passphrase.
- Marock Secure Mode boots only from the installed layout: initramfs asks the
  passphrase, unlocks LUKS2 (Argon2id), verifies the dm-verity root hash against
  a signed manifest (pinned public key in initramfs), mounts squashfs read-only,
  tmpfs overlay on top. Encryption ≠ authentication; both are required and
  documented separately.
- Secure Boot claim holds only with a signed UKI and an enrolled Marock/MOK key.
  Without enrollment, say so plainly.

## Network model
Preserve Tails' Tor enforcement untouched. Anti-Chupón = transparent
anti-data-drain layer on top: nftables default-deny additions that never bypass
Tor, per-process/interface byte accounting, unexpected-traffic detection and
alerts, DNS/IPv6 leak tests. No carrier-billing circumvention, ever.

## Rules for every agent
- Work only in your owned paths (see AGENT_OWNERSHIP.md) plus your own report
  `audits/reports/agent-XX.md`. No git commit/push. No apt installs (tools
  present: git, python3, curl, gpg, jq, xorriso, squashfs-tools, cryptsetup,
  qemu-system-x86_64, OVMF, shellcheck, mtools).
- No plaintext secrets anywhere. No simulated security features: if it cannot be
  implemented/tested here, document the limitation and the exact test that would
  prove it on proper hardware.
- Docs in English (upstream-compatible); README will be bilingual EN/ES.
- Report must contain: files changed, implementation details, tests executed,
  test results (real output), known limitations, remaining risks.
- Shell scripts: `set -euo pipefail`, shellcheck-clean, `--dry-run` where destructive.

## Amendment v2 (2026-12-16, Mario's clarification): encrypted BOOT, TOP stack

Mario clarified: not an encrypted ISO — **encrypted boot**. The boot/EFI
payload itself must be encrypted, readable only by Marock's integrated tools.

Hard technical fact: stock UEFI firmware cannot read LUKS. Something must run
first in clear. The TOP design therefore minimizes the clear stage to almost
nothing and encrypts everything after it:

1. **Stage-0 ESP (clear, minimal, signed):** only `shim` (Microsoft-signed) +
   Marock GRUB (MOK-signed) with **embedded config** (no external grub.cfg),
   cryptodisk modules compiled in. No kernel, no initramfs, no manifest,
   no user data in clear. Secure Boot + enrolled MOK authenticates this stage;
   without enrollment, evil-maid replacement of stage-0 is the documented
   residual risk (FA-01/R-01).
2. **Encrypted BOOT partition (LUKS2):** GRUB cryptodisk asks the **boot
   passphrase** and unlocks it. Inside, encrypted at rest: kernel, initramfs
   (with pinned manifest public key), signed manifest, GRUB menu/theme.
   GRUB only supports LUKS2 **PBKDF2** (not Argon2id): mitigate with high
   iteration count calibrated on the target Lenovo + strong passphrase
   requirement + an Argon2id slot on the same header for initramfs/recovery
   unlock paths. Never a weak PBKDF2 slot for convenience.
3. **Encrypted SYSTEM partition (LUKS2, Argon2id):** initramfs asks the
   **system passphrase** (distinct from boot passphrase in TOP profile;
   single-passphrase convenience profile only if Mario chooses it, with the
   weaker guarantee documented), verifies signed manifest + dm-verity root
   hash, mounts squashfs read-only + tmpfs overlay.
4. **Encrypted PERSISTENCE (LUKS2, own passphrase, optional, off by default).**

Result: at rest, an attacker with the USB sees only a signed stage-0 stub;
boot payload, system and data are all ciphertext. Encryption (LUKS2) and
authentication (Secure Boot/MOK + signed manifest + dm-verity) remain separate
properties, both enforced, fail-closed at every stage, no rescue shell.

### TOP firewall / network stack (Secure Mode, all additive over Tails Tor)
- nftables default-deny table loaded before NetworkManager; only `debian-tor`
  UID may egress to public IPv4; apps loopback-only (SOCKS/TransPort/DNSPort).
- IPv6 egress denied; DNS/DoT/mDNS/LAN destinations dropped before Tor accept;
  LAN lockdown (upstream Tails leaves LAN open; Secure Mode closes it).
- Anti-Chupón accounting + alerts on top (counters, conntrack, hashed
  destinations, no destination logs, no telemetry, never ACCEPT/REDIRECT).
- Unsafe Browser / captive portal blocked+counted in Secure Mode.
- MAC randomization pre-association, no hostname/mDNS/LLMNR leaks, radios off
  by default, no auto-join.
- Plus: AppArmor enforce + kernel lockdown=integrity, USBGuard default-block,
  AMD IOMMU strict, no swap/hibernation, init_on_free, fingerprint
  indistinguishability from stock Tails 7.19 (F-01..F-28 prohibitions).

## Amendment v3 (2026-12-16, Mario): first-boot TTY password setup

- **First boot** (from the Marock ISO / installer medium) runs a **TTY setup
  wizard before any OS boot**: it provisions the installed USB and asks the
  user to create the **boot password** (typed twice, strength-checked, never
  echoed, never logged, never stored in plaintext). That password becomes the
  LUKS2 passphrase of the encrypted BOOT partition and locks the boot menu:
  GRUB `superuser` + `password_pbkdf2` hash generated in the wizard and stored
  only inside the encrypted boot partition's config, so menu entries cannot be
  edited (`e`) or a rescue shell opened without it.
- **Every subsequent boot:** firmware → signed stage-0 stub → **TTY password
  prompt before the boot menu and before the OS** → GRUB cryptodisk unlocks
  the encrypted BOOT partition → menu (Normal / Marock Secure) → kernel +
  initramfs from ciphertext → initramfs verifies signed manifest + dm-verity
  → system LUKS2 unlock → squashfs ro + tmpfs overlay.
- Wrong password: fail-closed, limited retries with delay, then poweroff.
  No rescue shell, no fallback to Normal from a failed Secure unlock.
- Forgotten boot password = encrypted boot is unrecoverable by design
  (optional offline recovery slot created in the wizard, user's choice).

## Amendment v4 (2026-12-16, Mario): single key + extreme security level

Mario's decision: **one single key** (the boot password from the first-boot
TTY wizard) + **extreme security level** everywhere else.

Single-key mechanics, honestly: the password is typed once at the TTY prompt.
GRUB cryptodisk unlocks the encrypted BOOT partition; inside it lives a
random **keyfile** that the initramfs uses to unlock the SYSTEM LUKS2 volume
(Argon2id header, keyfile slot). The password is never passed on the kernel
cmdline. Consequence, documented to the user: whoever learns the single key
and has the USB can boot the whole system — therefore the wizard enforces a
strong passphrase (length + entropy check) and GRUB's PBKDF2 slot uses the
highest iteration count the target Lenovo tolerates (~2 s unlock target).

Extreme compensations, all default-on in Secure Mode:
- Secure Boot + enrolled MOK; signed stage-0 stub, embedded GRUB config,
  menu lock, no rescue shell, retry limit + delay + poweroff.
- Optional-but-recommended **TPM2 sealing** of the system keyfile to PCRs
  (firmware + Secure Boot state): a copied USB booted on another machine
  cannot unseal the system key even with the boot password. Enabling it
  requires creating an offline recovery slot first (portability trade-off
  stated in the wizard). Measured boot values recorded for audit.
- Signed manifest (Ed25519) + dm-verity root hash + anti-rollback
  security_version; fail-closed verification before mounting anything.
- Kernel lockdown=integrity (confidentiality experimental until Lenovo
  validation), AppArmor enforce, seccomp/namespaces tiers, AMD IOMMU strict,
  USBGuard default-block with interface pinning.
- Firewall TOP stack (Amendment v2) + Anti-Chupón accounting/alerts.
- No swap, no hibernation, init_on_free, tmpfs overlay, MAC randomization,
  fingerprint indistinguishability from stock Tails 7.19.
- Persistence separate LUKS2, off by default, own passphrase (data key is
  deliberately NOT the single boot key: booting must not expose stored data).

## Amendment v5 (2026-12-16, Mario): maximum armor — anti-extraction, anti-malware, anti-spyware, anti-rootkit

Mario: "blindadísimo". Secure Mode defaults, mapped to threats:

**Anti data-extraction**
- Everything at rest is ciphertext (BOOT + SYSTEM + optional PERSISTENCE,
  separate data passphrase); single boot key + optional TPM2 PCR sealing.
- Amnesia by default: tmpfs overlay wiped on shutdown, no swap/hibernation,
  init_on_free RAM clearing, persistence opt-in per feature, metadata
  cleaning (MAT2) for files leaving the system, clipboard/session hygiene.
- Egress is extraction's road: nftables default-deny, Tor-only, IPv6/DNS/LAN
  denied, Anti-Chupón accounting + alerts on unexpected traffic.
- DMA closed: AMD IOMMU strict, Thunderbolt/FireWire blacklisted, USBGuard
  default-block with interface pinning (BadUSB cannot become keyboard+storage).

**Anti-malware / anti-spyware**
- Immutable verified root: squashfs read-only + dm-verity + signed manifest;
  malware cannot persist in the base system; reboot returns to a known-good
  image. No package installation at runtime in Secure Mode, no third-party
  repos, signed updates only with anti-rollback.
- Confinement: AppArmor enforce (Tor Browser untouched), seccomp/namespaces
  tiers, Landlock for Marock daemons, setuid reduction, cupsd and unused
  services off, no admin password by default (no root in session).
- No telemetry, no phoning home, radios off by default, no auto-join,
  camera/mic gated by OS permissions, fingerprint indistinguishability.
- Honest limit: no signature antivirus theater. Defense is immutability +
  confinement + egress denial + amnesia; a malicious document can still
  attack its viewer app inside its sandbox until reboot wipes it.

**Anti-rootkit**
- Secure Boot + MOK + signed stage-0/UKI path; kernel lockdown=integrity:
  no unsigned modules, no /dev/mem, no kexec, no raw MSR/IO port access.
- Module signature enforcement in source-path kernel config; IMA measurement
  of Marock binaries (appraisal in source path), measured boot PCR log.
- dm-verity detects any rootfs tampering at boot; manifest anti-rollback
  blocks downgrade to a vulnerable signed release; fail-closed everywhere.
- hidepid, ptrace_scope, dmesg_restrict, kptr_restrict, sysctl hardening set.
- Honest limit: compromised firmware/hardware (incl. AMD PSP, closed Wi-Fi
  firmware) and coercion are outside what software can armor against;
  documented in THREAT_MODEL.md, never claimed otherwise.

## Amendment v6 (2026-12-16, Mario): GitHub Actions Debian build environment

Mario authorized using GitHub Actions with Debian in the Marock-Linux repo as
the build environment this workspace lacks (no /dev/kvm here).

- Workflow `.github/workflows/build-marock.yml`: manual dispatch + version
  tags; `debian:trixie` container on the hosted runner; minimal permissions
  (`contents: read`), no secrets in the build, pinned upstream Tails 7.19
  ISO fetched and verified (SHA-256 + OpenPGP) inside the job.
- CI runs the test harness (shellcheck, dry-runs, unit tests), then the
  remaster build, then publishes SHA-256 + build metadata as artifacts.
  The ISO is a release asset, never committed to git.
- Full from-source Tails build (`rake build`, Vagrant/libvirt/KVM) is a
  separate experimental manual job: hosted runners expose /dev/kvm but disk
  (~14 GB free) and the 6 h limit make it best-effort until proven; the
  remaster path is the supported CI build. No claim until a green run exists.
- Known blocker from earlier projects: the Muse GitHub App may lack
  permission to create workflow files (403 on AEGIS-V). If upload is blocked,
  Mario adds the provided file at `.github/workflows/build-marock.yml`
  himself; everything else uploads normally.

## Amendment v7 (2026-12-18, audit 300): reopened/new gates — do not claim closed

These bind every claim, UI string and sales surface until each gate has
the named evidence. Full register: `docs/product/grietas.md`.

1. **G-04 presence confirmation is REOPENED (P0).** The one-time code
   (90 s, bound to action+params+uid+pid) was delivered in the body of
   `org.freedesktop.Notifications.Notify` on the session bus. That bus
   is monitorable by any process of the same uid (`BecomeMonitor` /
   eavesdrop is allowed by the default `session.conf` policy;
   `dbus-monitor --session` needs no privilege), and the rootfs ships
   no bus policy restricting it. Authenticating the bus peer and the
   notification owner does not detect monitors, so a compromised
   uid-1000 process could request a de-protecting action, capture the
   code, and return it from its own pid — satisfying the binding with
   no human present. **Rule: a presence secret must never travel on
   the session bus.** Current code orders verified Marock GUI → tty
   and demotes the notification to a code-free notice; if no verified
   channel can deliver, it must fail closed, never fall back to a
   code-bearing notification. Closure needs: a real-session-bus test
   attempting `BecomeMonitor` as uid 1000 proving the code is not
   capturable, tests updated so none expects the old insecure channel,
   and evidence in a real GNOME session on the Lenovo.
2. **G-31 MAROCKLIVE FAT UUID (P0, code-fixed, evidence pending).**
   `block_installer_fallback` required a long 8-4-4-4-12 UUID, but
   MAROCKLIVE is FAT32 (`mformat -N 4d41524c`), so blkid reports the
   short serial `4D41-524C` and Secure died after full verification
   in the real provisioned layout (ESP+MAROCKLIVE+BOOT+SYSTEM on one
   stick). The test masked it with a long-UUID blkid stub a FAT
   filesystem never produces. Code now accepts the FAT `XXXX-XXXX`
   form (without widening the LUKS/ext UUID check), writes it verbatim
   to `devices-already-tried-to-mount`, and blocks every MAROCKLIVE
   present. The blkid stub now returns `4D41-524C` with a must-succeed
   case (installer suite 38 OK / 1 skipped, 2026-12-18); closure still
   needs QEMU re-run and physical Lenovo Secure boot in the real layout.
3. **G-32 plaintext remanence inside BOOT/SYSTEM/PERSIST (P1).**
   Zeroing only the first/last 16 MiB before `luksFormat` left the
   interior of a reused stick readable in raw form outside the
   encryption (worst in PERSIST, never opened/formatted inside by the
   wizard) while the summary claimed the space was overwritten.
   Code now overwrites each whole partition with zeros before
   `luksFormat`, with readback checks, and the summary states the
   time cost and the honest limit: logical overwrite only — flash
   wear-levelling may retain unreachable old cells, so this is not a
   physical-erasure guarantee for a previously used stick, and
   unassigned space outside the partitions is not wiped by default.
   A local seeded-pattern regression over a 64 MiB partition interior
   passes; closure still needs a QEMU seeded-pattern provisioning test
   and real wipe timing on the target Kingston/Lenovo.
4. **G-33 BORRAR / disk-validation coverage (P1, partial).** The
   interrupted-install recovery (`BORRAR`), duplicate-label rejection
   and identity-change refusals previously had only text asserts; they
   now have behavioural PATH-stub tests (happy-path deletion order;
   marker present, unreadable ESP, foreign partlabel, changed identity
   or answer != `BORRAR` must not call `parted rm`). Still missing:
   QEMU `wizard-interrupted` (provision halfway, reboot into Setup,
   type `BORRAR`, complete), wizard recovery/persistence branches
   exercised with real answers (today `wizard-full` answers `n`/`n`),
   and physical Lenovo evidence. A green stub does not prove
   kernel/udev timing on hardware, so BORRAR must not be described as
   hardware-proven.
5. **No claim upgrades from code alone.** dm-verity Secure,
   init-bottom fail-closed, backup symlink chain, duress PIN ≥ 6
   (app-level, not a LUKS decoy slot), `boot_slots` metadata and the
   guided MOK flow are code+local-test state. `protected=false` until
   a MOK-signed chain authenticates grub.cfg/cmdline/initrd/squashfs;
   enrolling a MOK alone authenticates none of them. Release signing
   tooling fails closed because no real offline key exists yet.
   Physical Lenovo evidence, the offline key ceremony, external audit
   and legal review remain release gates; GPL licensing permits
   selling without closing the code, and any price must be justified
   by hardware, support and audit work actually delivered.
