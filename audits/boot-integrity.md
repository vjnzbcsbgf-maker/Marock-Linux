# Boot Integrity Audit — Marock Linux (Agent 09, independent)

Scope: the boot chain defined in `docs/BASELINE.md` (Tails 7.19 base,
remastered prototype ISO + installed-USB Secure Mode). This audit is
independent of Agents 05–08: it states what must hold, how each link can be
attacked, what mitigation is required, and what risk remains even if every
mitigation is implemented correctly. Executable evidence lives in
`tests/boot-integrity/`.

## The chain, and where trust actually starts

```
UEFI firmware ──► shim/GRUB or UKI (ESP, FAT32, plaintext)
              ──► kernel + initramfs (ESP or UKI sections)
              ──► initramfs: passphrase prompt ──► LUKS2 unlock (Argon2id)
              ──► signed manifest check (pinned Ed25519 key in initramfs)
              ──► dm-verity root hash from manifest ──► squashfs RO
              ──► tmpfs overlay ──► system
```

Two facts dominate everything below:

1. **The ESP is plaintext and writable by anyone holding the USB.** Nothing
   on it is trustworthy until something outside the attacker's control
   verifies it: UEFI Secure Boot (firmware db / enrolled MOK) for the
   bootloader/UKI, and the signed manifest for everything after.
2. **Encryption ≠ authentication.** LUKS2 hides the system partition; it
   does not prove the squashfs inside is the one Marock shipped. Only the
   manifest signature + dm-verity root hash do that. Conversely, verity
   proves integrity but hides nothing. Both are required; neither
   substitutes for the other.

Trust root, honestly stated: with Secure Boot + enrolled Marock MOK + signed
UKI, the root is the firmware key database. Without enrollment (the
remastered prototype default), the root is **the user's own out-of-band
check of the ISO SHA-256/signature before writing the USB** — after that,
an attacker with the USB can replace the whole ESP and the chain verifies
nothing. That configuration must never be described as authenticated boot.

## Attack-surface table

| Surface | Attack | Required mitigation | Residual risk |
|---|---|---|---|
| ESP (FAT32) | Replace/add EFI binaries, plant a second bootloader, swap USB contents wholesale | Secure Boot with signed shim/UKI + enrolled MOK; manifest lists every ESP file and verifier rejects unlisted files (tested); minimal ESP contents | Without MOK enrollment: **total** — no mitigation exists. With it: firmware bugs, dbx not updated, shim CVEs |
| GRUB config | Edit `grub.cfg`: add `init=/bin/sh`, change kernel cmdline, point at attacker initramfs, disable verity/LUKS params | Prefer UKI (cmdline embedded + signed); if GRUB is used, `grub.cfg` hash in signed manifest **and** GRUB must verify before use, or config embedded in signed GRUB image; lock GRUB shell/edit with password as speed bump only | Manifest check happens in initramfs — **after** GRUB already ran the (possibly edited) config. A cfg-hash check in initramfs detects, it does not prevent. Only UKI/embedded config prevents. This is the audit's top design finding (F-1) |
| Kernel | Swap/patch `vmlinuz` (backdoored Tor, keylogger for passphrase) | Kernel inside signed UKI, or Secure Boot signature on kernel; hash in manifest as second layer | Same ordering problem as GRUB cfg if kernel is a loose ESP file verified only later; kernel CVEs after boot are out of scope of boot integrity |
| Initramfs | Swap/patch initrd: fake passphrase prompt harvesting the LUKS passphrase, skip manifest/verity checks, pin attacker key | Initramfs inside signed UKI (strongly preferred) — it holds the pinned manifest key and the passphrase prompt, so it is the most sensitive artifact; hash in manifest is **not** sufficient (a replaced initramfs simply won't check) | If initramfs is a loose unsigned ESP file, Secure Mode integrity is **void** regardless of manifest/verity quality (F-2). Even signed: passphrase typed into a compromised *firmware*/keyboard path is lost |
| Signed manifest | Alter verity root hash / file hashes to match attacker image; strip fields; parser confusion (duplicate keys, huge ints, non-canonical JSON) | Ed25519 signature over exact bytes, verified **before** parsing; pinned public key in initramfs; strict schema (format version, required files, hex digests); canonical JSON at signing time | Signing-key compromise = total break (key custody is Agent 08/29's problem; needs offline key + documented rotation). Parser bugs in initramfs verifier — keep it tiny, test malformed inputs |
| dm-verity | Swap squashfs + hash tree together; corrupt blocks to force fallback; `veritysetup` options that ignore corruption | Root hash only from signed manifest; open with `--panic-on-corruption` (or restart-on-corruption) — never ignore; no fallback to unverified mount, ever; FEC optional | Verity detects at read time, block by block: a tampered block not yet read is not yet detected (fine — it also hasn't executed). Hash-tree/salt are public; security rests entirely on root-hash authenticity |
| LUKS2 system partition | Offline passphrase brute force; header tampering/rollback to old header; evil-maid re-encryption with attacker passphrase after capturing user's | Argon2id with strong params (Agent 10); user-chosen passphrase, never embedded; header backup + documented recovery; manifest/verity check after unlock catches content swap | Weak user passphrase = offline crack at Argon2id cost; LUKS gives no integrity — a bit-flipped ciphertext decrypts to garbage that verity must catch (it does, if F-2 is fixed). No protection once passphrase is captured |
| Rollback | Reinstall an older, validly signed Marock (known-vulnerable kernel/Tor) — signature and verity both pass | Monotonic counter in signed manifest + stored minimum the attacker cannot lower: TPM NV counter, or Secure Boot dbx-style revocation; verifier enforces `counter >= min` (tested) | **Where the minimum lives decides everything.** A counter file on the ESP/LUKS partition can be rolled back with the image. Without TPM NV or firmware storage, anti-rollback is advisory only (F-3) |
| Evil maid (physical access, unattended USB/laptop) | Replace ESP bootloader with look-alike that records passphrase then boots genuine system; hardware keylogger; firmware implant; swap whole USB for clone | Secure Boot + MOK (clone won't boot signed chain… unless it copies the signed ESP verbatim and only adds a logger stage — UKI prevents the extra stage); tamper-evident storage; user habit: never type passphrase after unexpected boot behavior | Cannot be fully solved in software. A verbatim-cloned signed ESP + modified LUKS partition fails verity — good. But firmware/hardware implants and passphrase capture at the keyboard are **out of scope** and must be documented as such, not implied away |
| Normal Mode (ISO/live) | Tampered ISO/USB boots upstream-looking Tails with backdoor | Published SHA-256 + signed release metadata; user verifies before writing; upstream Tails Secure Boot signatures where preserved | Remastering breaks upstream signatures unless MOK enrolled (BASELINE). Normal Mode has **no** runtime integrity check — trust is entirely pre-boot verification by the user |
| Boot parameters / secrets | Passphrase or keys in kernel cmdline, GRUB env, logs | Never; passphrase only via initramfs prompt into cryptsetup stdin/keyring; no secrets in manifest (it is public data) | Memory remanence / cold boot after passphrase entry — Agent 13's domain; boot integrity cannot fix RAM exposure |

## Findings (for Agents 05–08, 29; release-blocking marked ⛔)

- **F-1 ⛔ GRUB-config ordering.** Checking `grub.cfg`'s hash in the
  initramfs is detection after execution. Secure Mode must use a signed UKI
  with embedded cmdline, or a signed GRUB with embedded config. A loose
  editable `grub.cfg` + later hash check must not be shipped as "verified".
- **F-2 ⛔ Initramfs authenticity is the whole game.** The pinned manifest
  key and passphrase prompt live there. Loose unsigned initrd on ESP ⇒
  attacker replaces it, harvests passphrase, skips all checks, and every
  downstream guarantee (manifest, verity, LUKS) is theatre. UKI or Secure
  Boot-signed initramfs is mandatory for any Secure Mode claim.
- **F-3 ⚠ Anti-rollback storage.** Manifest counter + verifier logic are
  implemented and tested, but enforcement needs a rollback-resistant store
  (TPM NV index preferred; document per-machine availability on the Lenovo
  L340-15API — Agent 26). Until then, claim only "rollback detection if the
  stored minimum is intact".
- **F-4 ⚠ Key custody & rotation.** One Ed25519 signing key = single point
  of total compromise. Require: offline signing, published fingerprint,
  rotation procedure that re-pins the key via a Secure-Boot-signed update,
  and a revocation story. (Agents 08/29.)
- **F-5 ⚠ Fail-closed behavior.** Every check failure (signature, hash,
  verity corruption, missing file, unlisted ESP file) must halt boot with a
  clear message — no "press Enter to continue anyway", no fallback mount.
  The reference verifier already exits non-zero on all of these; initramfs
  must mirror it.
- **F-6 ℹ Manifest scope.** Manifest must cover ESP binaries too (done in
  reference format), not just the squashfs — otherwise the ESP is verified
  by nobody once past Secure Boot.

## What was actually tested here

`tests/boot-integrity/` — synthetic layout, ephemeral Ed25519 key, real
`veritysetup`:

- `test_tamper.sh`: **12/12 pass** — valid layout accepted; altered manifest
  (flipped verity hash) rejected on signature; tampered squashfs, kernel,
  initramfs, and `grub.cfg` each rejected on hash; rollback to older signed
  manifest rejected; attacker re-signed manifest rejected against pinned
  key; planted unlisted ESP binary rejected; deleted kernel rejected; wrong
  expected verity root rejected; restored layout accepted again.
- `test_verity.sh`: **4/4 pass** — real dm-verity format/verify on files;
  one flipped byte in data or hash tree rejected; wrong root hash rejected.

## Limitations of this audit

- No real UKI, Secure Boot, TPM, or Lenovo hardware was available in this
  VM; F-1/F-2/F-3 mitigations are specified and their *logic* is tested,
  but firmware enforcement is **not** demonstrated. Required hardware tests:
  boot signed UKI with MOK enrolled; confirm modified UKI/cfg is refused by
  firmware; confirm TPM NV counter survives USB rollback; evil-maid drill
  (clone USB, modify each stage, confirm refusal or detection).
- Kernel dm-verity device-open needs root; only `veritysetup format/verify`
  on files was exercised.
- Agents 05–08 outputs did not exist yet at audit time; this document is
  the requirement they must meet, and must be re-run against their actual
  artifacts before release (Agent 30 gate).
- Firmware, hardware implants, side channels, and post-boot kernel/app
  compromise are out of scope and remain residual risks by design.
