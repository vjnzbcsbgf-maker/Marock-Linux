# Marock Linux — UEFI boot security

Status: 0.3.0-experimental, base Tails 7.19.1 (see `docs/BASELINE.md`).
This document separates the **current** boot chain (§1–§2.0) from the
**target** signed chain (§2.1 onwards, design + tooling only). **Nothing
here is a Secure Boot claim for a given machine until a real Marock key is
enrolled on that machine and a Marock-signed chain is verified there**
(see §4 and §7). Today there is no real Marock signing key, no enrolled
MOK on the target Lenovo, and the guided MOK flow reports
`protected=false` always; the ESP `grub.cfg` is unsigned, so evil-maid
passphrase capture (grieta G-01, `docs/product/grietas.md`) remains open.
See `docs/product/evil-maid.md` for the user-facing procedure.

## 1. Two boot profiles, two trust stories

| | Normal Mode (current) | Marock Secure Mode (current) | Secure Mode (target, not built) |
|---|---|---|---|
| Medium | Installer USB / ISO (MAROCKLIVE, FAT32, plaintext) | Installed USB: ESP + MAROCKLIVE + LUKS2 BOOT + LUKS2 SYSTEM (+ optional LUKS2 persistence) | Installed USB, ESP carrying only signed stage-0 |
| Boot binaries | Upstream Tails shim/GRUB/kernel | Upstream shim/GRUB from the ESP; **unsigned** ESP `grub.cfg` runs `cryptomount` on BOOT; kernel/initrd/cmdline live inside encrypted BOOT | Marock-signed GRUB with embedded config + signed UKI |
| Secure Boot | Whatever upstream Tails provides for unmodified files | Authenticates only upstream shim/GRUB/kernel. It does **not** authenticate Marock's `grub.cfg`, cmdline, initrd or squashfs; MOK enrollment alone changes none of that (`protected=false`) | Only with enrolled Marock MOK/db key (§4) and signed binaries verified on that machine |
| System at rest | Public contents; integrity via published SHA-256 checksums (unsigned: no Marock release key exists yet; signing tooling fails closed without one), **not encryption** | Squashfs + dm-verity tree + Ed25519-signed manifest v2 inside LUKS2 SYSTEM; signing key is **per-install**, private half inside encrypted BOOT | Same, plus offline release key proving origin and authenticated anti-rollback |
| Root filesystem | Upstream Tails behaviour (+ Marock apps overlay; not claimed identical to stock) | dm-verity-enforced squashfs in code (`marock-secure-unlock`, fail-closed, no fallback to Normal/MAROCKLIVE), tmpfs overlay, optional separate LUKS2 persistence. No physical-Lenovo evidence yet | Read-only verified squashfs as current, with the target chain in front of it |

Remastering the Tails ISO (prototype path) **breaks upstream Secure Boot
signatures for any file we modify**. A remastered image must never be
described as "Secure Boot compatible" unless every modified PE binary is
re-signed and the signing key is enrolled on the target machine.

## 2. Boot chains: current, then target

### 2.0 Current chain (0.3.0-experimental, in code)

```
UEFI firmware ──(Secure Boot, if on)──▶ upstream shim ──▶ upstream GRUB
  │  ESP (FAT32, plaintext): unsigned grub.cfg, cryptomount -u <BOOT UUID>
  ▼  ◀── evil-maid surface: this prompt is NOT authenticated (G-01)
GRUB cryptodisk prompt ── boot passphrase ──▶ LUKS2 BOOT
  │  menu, kernel, initrd, cmdline (marock.require_verity=1,
  │  marock.require_manifest=1), SYSTEM keyfile, verity public key
  ▼
initramfs (marock-secure-unlock): unlock SYSTEM with keyfile from BOOT,
  verify manifest v2 Ed25519 signature + full dm-verity tree fail-closed
  (poweroff on any failure; installer-medium fallback blocked in code —
  see G-31 below),
  expose verified squashfs to live-boot
```

G-31 (audit 300, P0): the fallback block originally demanded a long
8-4-4-4-12 UUID from MAROCKLIVE, but MAROCKLIVE is FAT32 and blkid reports
the short serial (e.g. `4D41-524C`), so Secure died on every real
provisioned layout (ESP+MAROCKLIVE+BOOT+SYSTEM on one stick); the test stub
masked it by returning a long UUID no FAT produces. Code now accepts the
FAT `XXXX-XXXX` form (`is_fat_uuid`, without widening the LUKS/ext
`is_uuid` guard), writes it verbatim to `devices-already-tried-to-mount`,
and blocks **all** MAROCKLIVE devices present. Unit evidence only: QEMU
re-run and a physical Secure boot on the Lenovo are still pending, so
"fallback blocked" is a code claim, not a hardware-proven one.

Limits of the current chain, plainly: LUKS2 gives confidentiality, not
integrity authentication, for BOOT; the per-install verity key authenticates
SYSTEM only against someone who cannot unlock BOOT (whoever learns the boot
passphrase can extract it and re-sign), proves no official origin, and has
no authenticated anti-rollback floor. The offline ESP-manifest check in
`docs/product/evil-maid.md` is the only pre-passphrase control available
today, and it covers ESP files only — not MAROCKLIVE, the partition table,
LUKS headers, or firmware.

### 2.1 Target chain: firmware → shim → GRUB → UKI (design, not shipped)

```
UEFI firmware (PK / KEK / db / dbx in NVRAM)
  │  verifies shim against db (typically Microsoft UEFI CA)
  ▼
shimx64.efi            (signed by Microsoft UEFI CA; carries Marock vendor cert
  │                     and reads the MOK list from shim NVRAM variables)
  │  verifies GRUB against vendor cert / MOK / db, honours dbx + MOKX
  ▼
grubx64.efi            (standalone image, config EMBEDDED at build time,
  │                     signed with the Marock key; no trusted external grub.cfg)
  │  chainloads the UKI as a PE image; signature checked via shim/firmware
  │  LoadImage path against MOK/db; refuses unsigned or revoked images
  ▼
marock-secure.efi      UKI = systemd-stub + .linux (kernel) + .initrd
  │                    (initramfs) + .cmdline (embedded) + .osrel,
  │                    signed as ONE PE binary with the Marock key
  ▼
initramfs              asks LUKS2 passphrase → unlocks system partition →
                       verifies dm-verity root hash against signed manifest
                       (public key pinned inside the initramfs, hence inside
                       the signed UKI) → mounts squashfs ro + tmpfs overlay
```

Why a UKI instead of separate kernel/initrd files: kernel, initramfs and
kernel command line are signed **together** as one PE binary. An attacker who
can write the (unencrypted, FAT32) ESP cannot swap the initramfs, inject a
`init=/bin/sh`-style command line, or point the kernel at a different root
without invalidating the signature. With loose files, GRUB would have to
verify each one separately and the command line would come from an unsigned
config file — a much weaker story.

UKI sections used: `.osrel`, `.cmdline`, `.linux`, `.initrd` (optionally
`.splash`, `.pcrsig` if/when TPM PCR signing is added — not implemented).
The `.cmdline` must never contain secrets (no passphrases, keys or tokens);
`boot/uefi/build-uki.sh` refuses obvious secret patterns.

Target GRUB requirements (security contract for §2.1; none of this describes the current unsigned ESP grub.cfg):

- Standalone image (`grub-mkstandalone`-style) with the menu **embedded**;
  an external `grub.cfg` on the ESP is not trusted input.
- Menu offers exactly: Normal Mode (upstream entries, where present) and
  Marock Secure Mode (chainload `marock-secure.efi`). No GRUB shell, no
  entry editing (`e`/`c` disabled or password-locked with a hash — and even
  then, editing must not be able to alter the UKI command line, which it
  cannot, since the command line lives inside the signed UKI).
- GRUB must not load unsigned modules or kernels; `shim_lock` verification
  stays enabled. Never build GRUB with verification disabled "for testing"
  in a release image.

## 3. ESP layout: current vs target

Current installed USB (provisioned by the TTY wizard): ESP (`MAROCKESP`,
upstream shim/GRUB + unsigned `grub.cfg` pointing `cryptomount` at BOOT +
`marock-provisioned.txt`), MAROCKLIVE (FAT32 installer/Normal medium),
LUKS2 BOOT (512 MiB), LUKS2 SYSTEM (4096 MiB), optional LUKS2 persistence.
Because provisioning rewrites the ESP `grub.cfg` with the per-USB BOOT UUID
and adds the marker file, an ESP integrity manifest is per-USB and must be
generated **after** provisioning; a release manifest cannot match it.

Target layout (design only, requires the signed chain of §2.1):

```
ESP (FAT32, unencrypted by necessity — integrity comes from signatures)
└── EFI/
    ├── BOOT/BOOTX64.EFI        copy of shim (removable-media fallback path)
    └── marock/
        ├── shimx64.efi
        ├── grubx64.efi         signed, embedded config
        ├── marock-secure.efi   signed UKI (Secure Mode)
        ├── marock-mok.cer      public cert, for (re-)enrollment convenience
        └── mmx64.efi           MokManager (from shim package), if shipped
LUKS2 system partition          squashfs + dm-verity tree + signed manifest
LUKS2 persistence partition     optional, separate passphrase
```

The ESP is world-writable to anyone with physical access. That is acceptable
**only** because every executable on it is signature-checked before running
and everything else (system image) is encrypted + verity-checked. Files on
the ESP that are not signed (e.g. `marock-mok.cer`) are conveniences, never
trust anchors: enrolling a certificate found on the same USB you are trying
to trust proves nothing (see §4, step 0).

## 4. Secure Boot compatibility and MOK enrollment

### 4.1 What "compatible" means here

- Firmware with Secure Boot **enabled**, Microsoft UEFI CA in `db` (the
  common case, incl. the target Lenovo IdeaPad L340-15API class of machine —
  still to be confirmed on the physical machine), can verify an unmodified,
  Microsoft-signed shim.
- Shim then verifies GRUB/UKI against (a) the vendor certificate compiled
  into shim, (b) the machine's MOK list, or (c) `db`. Marock does not have a
  Microsoft-signed shim of its own, so the practical route is:
  use a distro shim whose vendor cert we do not control, and enroll the
  **Marock signing certificate as a MOK** on each machine. The alternative —
  enrolling the Marock cert directly into firmware `db` via firmware setup —
  is stronger (no shim MOK variables involved) but more invasive and not
  available on all firmware; documented as an option, not the default.
- **Without enrollment, target Secure Mode binaries will be rejected by
  firmware/shim, or — worse — boot only because Secure Boot was turned
  off. In that state there is no Secure Boot protection and none may be
  claimed.** The installer/first-boot flow must say this plainly and offer
  enrollment. Conversely, **enrollment alone is not protection**: the
  guided flow in code (`apps/rootfs/usr/local/lib/marock/mok.py`,
  `docs/product/mok-secure-boot.md`) always reports `protected=false`,
  because until a Marock-signed chain exists, enrolling a MOK authenticates
  neither `grub.cfg` nor cmdline/initrd/squashfs.

### 4.2 Enrollment, step by step (MOK route)

0. **Obtain the Marock certificate fingerprint out-of-band** (release notes /
   signed release metadata, verified on a second device). Never trust a
   `.cer` file taken from the USB being enrolled without comparing its
   SHA-256 fingerprint: `openssl x509 -inform DER -in marock-mok.cer
   -fingerprint -sha256 -noout`.
1. Boot any trusted Linux with Secure Boot on (e.g. Normal Mode / upstream
   Tails, or the installed system before enabling enforcement) and run:
   `sudo mokutil --import marock-mok.cer`
   Set a **one-time** enrollment password when prompted. It is used once at
   next boot; it is not the LUKS passphrase and must not reuse it.
2. Reboot. MokManager (blue screen) appears before the OS: choose
   *Enroll MOK → Continue → Yes*, enter the one-time password, then *Reboot*.
   If MokManager does not appear, shim/`mmx64.efi` is missing or firmware
   skipped it — stop and diagnose; do not disable Secure Boot as a shortcut.
3. After reboot, verify enrollment:
   `mokutil --list-enrolled` (Marock cert present, fingerprint matches step 0)
   and `mokutil --sb-state` (SecureBoot enabled).
4. Verify the binaries against the enrolled cert before first Secure boot:
   `sbverify --cert marock-mok.pem EFI/marock/grubx64.efi` and the same for
   `marock-secure.efi` (or `boot/uefi/verify-uki.sh --cert …`). Both must
   report "Signature verification OK".
5. Boot Marock Secure Mode from the firmware boot menu. Reaching the LUKS2
   passphrase prompt with Secure Boot still enabled is the first real proof
   the chain works on that machine; record it in the hardware test report.
6. Revocation: `mokutil --delete marock-mok.cer` (same MokManager dance) or
   firmware `dbx`/MOKX update if a key is compromised. A compromised Marock
   signing key means re-signing everything with a new key and re-enrolling —
   there is no silent fix.

Generating a key (release engineering only, offline machine):
`boot/uefi/generate-mok-key.sh` creates an RSA-3072 self-signed cert
(DER `.cer` for mokutil + PEM for `sbsign`), private key mode 0600, refuses
to overwrite. The private key never goes in the repo, the ISO, or the ESP.

### 4.3 Build/sign tooling

`boot/uefi/build-uki.sh` assembles the UKI (`ukify` if present, else
`objcopy` section assembly onto a systemd stub) and signs it with `sbsign`
when `--sign-key/--sign-cert` are given. `--check-deps` reports exactly what
is missing; `--dry-run` prints every command without writing. The pipeline
has been exercised only with throwaway/dummy keys: **no real Marock signing
key exists, no Marock-signed UKI/GRUB ships, and release-signing tooling
fails closed without a real offline key** (grieta G-03). Dummy-key success
is tooling evidence, never a Secure Boot claim.

## 5. Firmware trust boundaries

Trusted, in order, and only as far as stated:

1. **Firmware + NVRAM variables (PK/KEK/db/dbx).** Root of trust. If firmware
   is compromised or in Setup Mode, Secure Boot guarantees are void.
2. **Microsoft UEFI CA** (in `db` on most machines): trusted to have signed
   shim; also a standing third-party trust Marock cannot remove without
   replacing `db` contents (possible on some firmware, risky, out of scope).
3. **Shim**: trusted to verify the next stage against vendor cert/MOK/db and
   to honour revocations (dbx, MOKX). Shim/GRUB have had serious CVEs
   historically (e.g. BootHole-class GRUB flaws); keeping shim+GRUB current
   and applying dbx revocation updates is part of the security posture, not
   optional maintenance.
4. **MOK list**: whoever can enroll a MOK (physical presence + one-time
   password at MokManager) can authorize arbitrary boot code on that machine.
   That is by design; it is also why enrollment must be a deliberate,
   fingerprint-checked act (§4.2 step 0).
5. **GRUB (signed, embedded config)**: trusted to chainload only the intended
   UKI. An *unsigned external* `grub.cfg` would break this boundary — hence
   the embedded-config requirement in §2.
6. **UKI (target)**: kernel+initramfs+cmdline as one signed unit; the
   initramfs in turn pins the manifest public key that authenticates the
   dm-verity root hash. **Current** equivalent: kernel/initrd/cmdline sit
   inside LUKS2 BOOT (confidentiality only) and the verity public key sits
   beside them, with the per-install private key also in BOOT — storage
   authenticity therefore holds only against attackers who cannot unlock
   BOOT.
7. **ESP contents** beyond signed PEs: untrusted — today that includes
   Marock's own `grub.cfg`. **LUKS2 partitions**: confidentiality from the
   passphrase; SYSTEM authenticity from dm-verity + signed manifest within
   the limit above. Encryption alone authenticates nothing.

## 6. What this does NOT protect against

- **Compromised/malicious firmware, SMM implants, malicious hardware, DMA
  attacks** (Thunderbolt/USB4/PCIe) before IOMMU lockdown, hardware keyloggers.
  Secure Boot verifies signatures; it does not make firmware honest.
- **Evil-maid with enrollment access**: an attacker with unattended physical
  access can enroll their own MOK, replace the ESP binaries with ones signed
  by it, and present a fake LUKS prompt. Mitigations are procedural (never
  leave the machine/USB unattended, check fingerprints, consider firmware
  admin password + db enrollment instead of MOK) — not cryptographic magic.
- **Rollback**: an older, validly signed but vulnerable UKI/GRUB will still
  boot unless revoked via dbx/MOKX or version policy. There is no
  anti-rollback counter, and the current per-install dm-verity manifest has
  no authenticated version floor: restoring an older BOOT+SYSTEM pair (or
  whole partitions) is not detected. Documented limitation.
- **Current-chain specifics**: unsigned ESP `grub.cfg` (fake cryptodisk
  prompt, G-01); MAROCKLIVE and the partition table outside every integrity
  check above; per-install verity key extractable by anyone who learns the
  boot passphrase, so dm-verity proves neither official origin nor
  protection after passphrase capture; no complete physical-Lenovo evidence
  (wizard SETUP COMPLETE, Secure/Normal, tamper negatives) yet. The GRUB
  menu inside encrypted BOOT carries an edit lock
  (`superusers`/`password_pbkdf2`, same boot passphrase) only when the
  wizard could generate the hash (needs `python3` in the initrd; otherwise
  it warns and continues unlocked) — defence in depth after unlock, never
  authentication of the ESP prompt, PBKDF2 cost unmeasured on the Lenovo.
- **Reused-media remanence (G-32)**: `luksFormat` does not encrypt
  unwritten sectors. The wizard previously zeroed only the first/last
  16 MiB of BOOT/SYSTEM/PERSIST, so prior plaintext could survive raw-
  readable inside the encrypted partitions (worst in PERSIST, never
  formatted inside by the wizard). Code now overwrites each whole
  partition with zeros before `luksFormat`, with start/middle/end readback
  and a passing seeded-interior unit test; the seeded QEMU test and real
  Kingston/Lenovo wipe timing are pending. It is a **logical** overwrite:
  flash wear-leveling may retain unreachable old cells, unassigned space
  outside the partitions is not wiped by default, and sticks provisioned
  before this fix are not retroactively sanitised. Encryption must never
  be sold as secure erasure of a reused stick.
- **Passphrase attacks**: weak LUKS2 passphrase, coercion, shoulder-surfing,
  cold-boot/RAM remanence after unlock, swap/hibernation leaks if
  misconfigured downstream.
- **Secure Boot disabled / Setup Mode / custom keys enrolled by someone
  else**: no chain of trust exists; the OS cannot reliably detect all of
  these from inside, and must not claim protection it cannot verify.
- **Runtime compromise after boot**: kernel exploits, Tor/browser flaws,
  malicious USB devices plugged in post-boot. Boot integrity is
  necessary, not sufficient.
- **Metadata/availability**: ESP layout reveals "this is a Marock USB";
  anyone can wipe the ESP or LUKS header (denial of service). Backups of the
  LUKS header and a tested recovery procedure are separate, still-open work.
- **TPM measured boot** is not implemented: no PCR policy, no sealed
  secrets. Do not describe the design as "measured boot". A TPM would in
  any case protect a sealed secret, not stop a fake prompt from capturing
  what the user types.

## 7. Honesty rules for claims

1. "Secure Boot" may be claimed for a specific machine only after §4.2
   steps 3–5 are verified on that machine.
2. "Encrypted boot" must never be used to imply the ESP/UKI are encrypted —
   they are signed, not encrypted; the system partition is encrypted.
3. Encryption ≠ authentication, everywhere, in every document.
4. If a test has not run on real hardware (Lenovo L340-15API), say
   "designed for / to be verified", not "works on".
5. "dm-verity enforced" must carry its qualifiers: in code, per-install
   key inside BOOT, no official-origin proof, no authenticated
   anti-rollback, no physical-Lenovo evidence yet. "MOK enrolled" must
   never be shortened to "protected" (`protected=false` until a signed
   chain is verified on that machine).
6. Nothing in this document authorizes "stable", "verified boot",
   "anti-evil-maid", or any external-audit claim.
7. "Fallback blocked" (G-31) and "partition overwritten" (G-32) must carry
   their qualifiers: code+unit evidence, QEMU/physical-Lenovo evidence
   pending, logical overwrite only, unassigned space not wiped.
