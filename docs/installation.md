# Marock Linux — Installation

> **Status: experimental.** Marock Linux is derived from Tails 7.19.1
> (released 2026-12-08). The prototype image is a remaster of the official,
> signature-verified Tails ISO. Remastering breaks the upstream Secure Boot
> signatures: Secure Boot only works again after you enroll the Marock MOK
> key (section 5). Do not treat Marock as production-ready until the release
> notes and the independent audit say so. See `docs/BASELINE.md`.
>
> **Current-state warning (0.3.0-experimental):** parts of this document
> describe the target design, not the shipped image. Today there is **no
> Marock release signing key** (SHA256SUMS are unsigned), **no signed UKI**,
> and **dm-verity/signed-manifest enforcement is not wired** into the
> Secure boot path. The shipped flow is a single-stick installer `.img`
> (Rufus DD/balenaEtcher, 16+ GiB) whose first-boot TTY wizard provisions
> encrypted BOOT+SYSTEM on the same stick — follow
> `docs/prueba-apps-0.3.0.md` for the current procedure. Sections below
> that mention a release key, signed metadata, a provisioning tool on a
> second stick, or verity verification describe gates still to close.

## 0. What you are installing (read this first)

An ISO9660 image cannot itself be LUKS-encrypted and still boot. Marock
therefore has two artifacts, with different trust properties:

| Artifact | What it is | Protection |
|---|---|---|
| **Marock ISO** | Transport + live medium. Boots **Normal Mode** (upstream-compatible Tails behavior). | SHA-256 checksum (unsigned today; signed metadata is a target gate). **Not encrypted.** Anyone can read it. |
| **Installed Marock USB** | ESP (FAT32: upstream shim/GRUB + Marock grub.cfg; signed UKI is a target) + **LUKS2 BOOT + SYSTEM partitions** (dm-verity + signed manifest designed, not yet enforced) + optional **separate LUKS2 persistence partition**. Boots **Marock Secure Mode**. | Your single boot passphrase (GRUB PBKDF2 slot + Argon2id slot). Integrity authentication is **not** yet enforced. |

Encryption and authentication are separate properties. LUKS2 hides content;
dm-verity + the signed manifest detect tampering. Secure Mode's target design requires both; the current experimental image provides encryption without enforced authentication.

### Explicit security assumptions

- You verify the ISO (section 2) on a machine you already trust. Verification
  on a compromised machine proves nothing.
- The firmware (UEFI) and hardware are not malicious. Marock does **not**
  protect against compromised firmware, malicious hardware, hardware
  keyloggers, or an attacker who observes you typing your passphrase.
- Your passphrases are strong, unique, and never shared or embedded. There is
  no default, master, or recovery passphrase — by design.
- The ESP is unencrypted FAT32 (UEFI requires it). Its integrity comes from
  Secure Boot with the enrolled MOK key, not from encryption. **Without MOK
  enrollment there is no Secure Boot claim** (section 5).
- Normal Mode preserves upstream Tails behavior and its security mechanisms;
  it does not gain Secure Mode's encrypted-system guarantees.
- Anti-Chupón is a transparent anti-data-drain accounting/default-deny layer
  over Tails' Tor enforcement. It never bypasses Tor and never circumvents
  carrier billing or telecommunications access controls.

### You need

- x86_64 computer with UEFI (target: Lenovo IdeaPad L340-15API, Ryzen 7
  3700U / Vega 10; other compatible x86_64 machines may work, untested).
- Two USB sticks if you want Secure Mode: one for the ISO (live/installer),
  one **separate** target for the installed layout. Provisioning erases the
  target completely.
- A trusted computer with `sha256sum` and `openssl` (Linux/macOS) or
  equivalent tools to verify the download before writing it.

## 1. Download

Download from the official Marock release location only:

- `marock-linux-<version>-amd64.iso`
- `marock-linux-<version>-amd64.iso.sha256`
- the detached signatures / signed release metadata (`SHA256SUMS.sig`,
  `release-metadata.json.sig`; exact names in the release notes). Until
  Mario's offline key ceremony is done, releases are **unsigned** and
  must say so — then only the hash check below applies and authenticity
  is not established.
- the Marock release public key and, if you will use Secure Boot, the MOK
  certificate (`marock-mok.der` or as named in the release notes)

Exact filenames are defined by the release notes in `releases/`; if a file
named there is missing from your download, stop — do not substitute files
from another source.

## 2. Verify the ISO (mandatory)

A checksum only proves the file matches the checksum file. A signature only
proves it matches whoever holds the signing key. You need both, plus the
key fingerprint confirmed through an independent channel.

```sh
cd <download-directory>

# 1) Compare the public key fingerprint with the one published through
#    an independent channel (not the same page/server) and in
#    releases/keys/README.md. STOP if it differs in any character.
openssl pkey -pubin -in marock-release-<year>.pub -outform DER | sha256sum

# 2) Verify the Ed25519 signatures over the sums and the metadata.
openssl pkeyutl -verify -pubin -inkey marock-release-<year>.pub -rawin \
    -sigfile SHA256SUMS.sig -in SHA256SUMS
openssl pkeyutl -verify -pubin -inkey marock-release-<year>.pub -rawin \
    -sigfile release-metadata.json.sig -in release-metadata.json
#    Each must say: Signature Verified Successfully. Anything else
#    means: delete and re-download.

# 3) Verify the checksum.
sha256sum -c SHA256SUMS
#    Expect: "<iso filename>: OK"
```

If any step fails, do not boot the image, do not "try it anyway", and do not
disable verification to make it pass. Re-download from the official location;
if it still fails, report it as a possible supply-chain incident.

> Honest limit: if both the ISO and its checksum/signature were replaced by
> the same attacker and you never confirmed the key fingerprint out-of-band,
> these checks cannot save you. The fingerprint comparison is the load-bearing
> step.

## 3. Create the live USB (Normal Mode / installer)

> **Warning: writing the image erases the entire target USB stick.**
> Double-check the device; writing to your internal disk destroys it.

### Linux

```sh
lsblk -o NAME,SIZE,MODEL,TRAN,MOUNTPOINTS   # identify the USB stick
# Unmount any of its partitions first (udisksctl unmount -b /dev/sdX1, etc.)
sudo dd if=marock-linux-<version>-amd64.iso of=/dev/sdX \
        bs=16M status=progress oflag=direct conv=fsync
sync
```

Replace `/dev/sdX` with the whole-device name of the USB stick (no partition
number). Verify size and model against `lsblk` output before pressing Enter.

### Windows / macOS

Use a raw-image writer (e.g. Rufus in **DD image mode** on Windows, or `dd`
on macOS with `/dev/rdiskN`). Do not use ISO/extraction modes that rewrite
the boot layout. Note that some writers phone home with telemetry; prefer a
tool you trust — that choice is part of your threat model.

### Boot it

1. Shut down, insert the USB stick, power on.
2. Open the one-time boot menu and select the USB device in UEFI mode.
   On the Lenovo IdeaPad L340-15API this is typically **F12** (or Fn+F12);
   firmware setup is typically **F2** (or Fn+F2). Confirm in your manual —
   keys vary by firmware settings (hotkey mode).
3. Choose **Normal Mode** for upstream-compatible Tails behavior, or proceed
   to section 4 to provision Secure Mode onto a second stick.

If the stick does not appear or Secure Boot rejects it, see
`docs/recovery.md` ("Boot failures") before disabling anything.

## 4. Provision Marock Secure Mode (installed USB)

Secure Mode does not run from the ISO. It is provisioned onto a separate
target USB with this layout:

```text
Installed Marock USB
├── ESP (FAT32, unencrypted): shim / GRUB / signed UKI
├── LUKS2 system partition: verified squashfs + dm-verity tree + signed manifest
└── (optional) LUKS2 persistence partition: separate passphrase
```

### Procedure

1. Boot the live USB in Normal Mode on a machine you trust, ideally offline.
2. Insert the **target** USB stick. Confirm it is not the live stick and
   contains nothing you need — provisioning repartitions and erases it.
3. Start the Marock provisioning tool shipped with the release (exact name in
   the release notes) and select the target device. Verify the device model
   and size shown against the physical stick before confirming.
4. Choose a **strong, unique system passphrase**. It is set by you, at
   provisioning time; Marock ships no shared or embedded secret. Use a long
   passphrase you can type reliably on the boot keyboard layout (test special
   characters — early-boot layouts may differ from your desktop layout).
5. If you enable persistence, choose a **different** passphrase for the
   persistence partition. Reusing the system passphrase merges two trust
   boundaries into one.
6. Let provisioning finish without removing the stick. It creates the ESP,
   formats the LUKS2 system partition (Argon2id key derivation), copies the
   verified squashfs, builds the dm-verity tree, and writes the signed
   manifest.
7. **Back up the LUKS headers now** (see `docs/recovery.md`). A header backup
   plus the passphrase can unlock the volume even after passphrase changes,
   so store backups encrypted, offline, and separately from the USB stick.
   Re-back-up after every passphrase change and destroy old backups.
8. Reboot from the installed USB and select **Marock Secure Mode**. The
   initramfs must ask for your passphrase before accessing encrypted system
   content, then verify the dm-verity root hash against the signed manifest
   before mounting the squashfs read-only with a tmpfs overlay.

If Secure Mode boots without asking for a passphrase, or mounts the system
after a manifest/verity failure, that is a critical bug: stop using it and
report it. Fail-closed is the design; fail-open is a defect.

### Passphrase warnings (no exceptions)

- **Forgotten passphrase = data lost.** There is no reset, backdoor, escrow,
  or support recovery. This is true for the system partition and, separately,
  for persistence.
- Argon2id slows guessing; it does not make a weak passphrase safe against
  an attacker with the USB stick and time.
- Never type the passphrase into a machine or boot screen you do not trust.
  A fake passphrase prompt ("evil maid" style) defeats encryption entirely;
  Secure Boot + MOK (section 5) is the mitigation, and only if enrolled.

## 5. Enroll the MOK key (Secure Boot)

The remastered prototype is not signed by the upstream Tails/Microsoft chain.
For Secure Boot you must enroll the Marock Machine Owner Key (MOK) so the
shim trusts the signed Marock UKI. Until you do, either Secure Boot blocks
Marock or you boot with Secure Boot off — in both cases, **do not claim
Secure Boot protection**.

Enrolling a key permanently expands what your firmware trusts. Only enroll
the key whose fingerprint matches the release notes confirmed out-of-band.

1. Verify the MOK certificate fingerprint against the release notes:
   ```sh
   openssl x509 -inform DER -in marock-mok.der -noout -fingerprint -sha256
   ```
   Stop on any mismatch.
2. From a running Linux system with `mokutil` (e.g. Marock Normal Mode or
   another trusted Linux), request enrollment:
   ```sh
   sudo mokutil --import marock-mok.der
   ```
   Set a one-time enrollment password when asked. It is used once at the
   next boot; it is not your LUKS passphrase — do not reuse it.
3. Reboot. The shim's MokManager should appear before the OS loads:
   **Enroll MOK → Continue → Yes**, enter the one-time password, then reboot.
   If MokManager does not appear, enrollment did not happen; do not assume
   it did.
4. Verify after boot:
   ```sh
   mokutil --sb-state          # expect: SecureBoot enabled
   mokutil --list-enrolled     # expect: the Marock key, fingerprint as above
   ```
5. In firmware setup (typically F2/Fn+F2 on the target Lenovo), confirm
   Secure Boot is **enabled** and boot mode is UEFI (not Legacy/CSM).

To undo: `sudo mokutil --delete marock-mok.der`, confirm in MokManager on
reboot, and verify with `mokutil --list-enrolled`. Deleting the key means
Secure Mode will no longer boot under Secure Boot until re-enrolled.

> Honest limits: MOK enrollment trusts everything signed by that key, on
> every boot, until you delete it. It does not protect against compromised
> firmware, a stolen unlocked session, or you enrolling an attacker's key.
> Changing Secure Boot settings may make other installed systems (e.g.
> Windows with BitLocker) ask for their recovery keys — have them ready
> before changing firmware settings.

## 6. First-boot checklist

- [ ] ISO signature **and** checksum verified; key fingerprint confirmed
      out-of-band.
- [ ] Normal Mode boots from the live USB.
- [ ] Secure Mode (installed USB) asks for the passphrase, then boots.
- [ ] Wrong passphrase is rejected; correct passphrase still works after.
- [ ] Persistence, if enabled, asks for its own separate passphrase.
- [ ] LUKS header backups stored encrypted, offline, away from the stick.
- [ ] `mokutil --sb-state` shows SecureBoot enabled and the Marock key is
      enrolled (if you claim Secure Boot protection).
- [ ] You know where your passphrases are recorded (password manager /
      sealed offline copy) — because nobody can recover them for you.

## 7. Updating

Treat every new release as a new installation: download, verify signature +
checksum + fingerprint (section 2), and follow the release notes for whether
Secure Mode must be re-provisioned. Never copy a new squashfs/UKI onto the
installed USB by hand to "update" it — that bypasses the signed manifest and
dm-verity chain and voids the integrity guarantee. Keep the previous verified
USB until the new one boots in both modes.
