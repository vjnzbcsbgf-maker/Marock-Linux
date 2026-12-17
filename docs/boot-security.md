# Marock Linux — UEFI boot security

Status: phase 1–3 design + tooling (Agent 05). Base: Tails 7.19 (see
`docs/BASELINE.md`). This document describes the intended boot chain and its
limits. **Nothing here is a Secure Boot claim for a given machine until a
Marock key is actually enrolled on that machine and the signed binaries are
verified there** (see §4 and §7).

## 1. Two boot profiles, two trust stories

| | Normal Mode | Marock Secure Mode |
|---|---|---|
| Medium | Marock ISO (transport/live) | Installed Marock USB only |
| Boot binaries | Upstream Tails shim/GRUB/kernel, unmodified | Marock-signed shim-chain binaries + UKI |
| Secure Boot | Whatever upstream Tails provides, only if the ISO is bit-identical to upstream for those files | Only with enrolled Marock MOK/db key (§4) |
| System at rest | ISO contents are public; integrity via published SHA-256 checksums (target design: signed release metadata; no Marock release key exists yet, current sums are unsigned), **not encryption** | Squashfs + dm-verity tree inside a LUKS2 partition (user passphrase) |
| Root filesystem | Upstream Tails behaviour | Read-only verified squashfs, tmpfs overlay, optional separate LUKS2 persistence |

Remastering the Tails ISO (prototype path) **breaks upstream Secure Boot
signatures for any file we modify**. A remastered image must never be
described as "Secure Boot compatible" unless every modified PE binary is
re-signed and the signing key is enrolled on the target machine.

## 2. Boot chain: firmware → shim → GRUB → UKI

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
`.splash`, `.pcrsig` if/when TPM PCR signing is added — not in phase 1–3).
The `.cmdline` must never contain secrets (no passphrases, keys or tokens);
`boot/uefi/build-uki.sh` refuses obvious secret patterns.

GRUB requirements (owned by Agent 06, stated here as security contract):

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

## 3. ESP layout (installed USB)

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
  to be confirmed on hardware by Agent 26), can verify an unmodified,
  Microsoft-signed shim.
- Shim then verifies GRUB/UKI against (a) the vendor certificate compiled
  into shim, (b) the machine's MOK list, or (c) `db`. Marock does not have a
  Microsoft-signed shim of its own in phase 1–3, so the practical route is:
  use a distro shim whose vendor cert we do not control, and enroll the
  **Marock signing certificate as a MOK** on each machine. The alternative —
  enrolling the Marock cert directly into firmware `db` via firmware setup —
  is stronger (no shim MOK variables involved) but more invasive and not
  available on all firmware; documented as an option, not the default.
- **Without enrollment, Secure Mode binaries will be rejected by firmware/
  shim, or — worse — boot only because Secure Boot was turned off. In that
  state there is no Secure Boot protection and none may be claimed.** The
  installer/first-boot flow must say this plainly and offer enrollment.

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
is missing; `--dry-run` prints every command without writing. On this
workspace VM, `ukify`, `sbsign`, `sbverify`, `mokutil` and shim are **not
installed** (and apt installs are out of scope), so no signed UKI has been
produced here yet — see `audits/reports/agent-05.md` for the exact test
evidence and the host requirements to finish this.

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
6. **UKI**: kernel+initramfs+cmdline as one signed unit; the initramfs in
   turn pins the manifest public key that authenticates the dm-verity root
   hash. This is where boot integrity hands over to storage integrity
   (Agents 08/10/11).
7. **ESP contents** beyond signed PEs: untrusted. **LUKS2 partitions**:
   confidentiality from the passphrase; authenticity from dm-verity + signed
   manifest. Encryption alone authenticates nothing.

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
  boot unless revoked via dbx/MOKX or version policy. Phase 1–3 has no
  anti-rollback counter; documented limitation.
- **Passphrase attacks**: weak LUKS2 passphrase, coercion, shoulder-surfing,
  cold-boot/RAM remanence after unlock (Agent 13), swap/hibernation leaks if
  misconfigured downstream.
- **Secure Boot disabled / Setup Mode / custom keys enrolled by someone
  else**: no chain of trust exists; the OS cannot reliably detect all of
  these from inside, and must not claim protection it cannot verify.
- **Runtime compromise after boot**: kernel exploits, Tor/browser flaws,
  malicious USB devices plugged in post-boot (Agent 23). Boot integrity is
  necessary, not sufficient.
- **Metadata/availability**: ESP layout reveals "this is a Marock USB";
  anyone can wipe the ESP or LUKS header (denial of service). Backups of the
  LUKS header and recovery procedure are Agent 10/28 territory.
- **TPM measured boot** is not implemented in phase 1–3: no PCR policy, no
  sealed secrets. Do not describe the design as "measured boot".

## 7. Honesty rules for claims

1. "Secure Boot" may be claimed for a specific machine only after §4.2
   steps 3–5 are verified on that machine.
2. "Encrypted boot" must never be used to imply the ESP/UKI are encrypted —
   they are signed, not encrypted; the system partition is encrypted.
3. Encryption ≠ authentication, everywhere, in every document.
4. If a test has not run on real hardware (Lenovo L340-15API), say
   "designed for / to be verified", not "works on".
