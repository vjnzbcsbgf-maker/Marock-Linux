# boot/uefi — UEFI / Secure Boot tooling

Design and trust boundaries: `docs/boot-security.md`. Read that first.

> **UNSIGNED-STATE WARNING (current, 2026-12-17):** No real Marock signing
> key exists, no Marock-signed GRUB or UKI has been built from a real
> kernel/initramfs, and no Marock certificate is enrolled on any machine.
> The current installer image (0.3.0-experimental) therefore has **no Secure Boot
> protection today**: with Secure Boot on, firmware/shim will reject
> Marock-signed binaries (nothing enrolled to verify them against); with
> Secure Boot off, anything boots and nothing is verified. Do not describe
> any current Marock image as "Secure Boot compatible" until every step in
> "Remaining steps" below is done and evidenced on the target Lenovo.

## Files

| File | Purpose |
|---|---|
| `build-uki.sh` | Assemble UKI (ukify, else objcopy fallback) + optional `sbsign`. `--check-deps`, `--dry-run`, `--uname`, `--force`. Refuses secrets in the kernel cmdline, cmdlines without the Secure initramfs contract (exactly one `marock.mode=secure`, non-zero `marock.system_uuid`, `marock.require_verity=1`, `marock.require_manifest=1`, no debug/rescue overrides), empty inputs, group/world-readable signing keys, key/cert mismatch, expired or not-yet-valid certs, and silent overwrite; signing without `openssl` is refused (its expiry/key-match checks must not silently vanish); post-sign `sbverify` must pass. |
| `verify-uki.sh` | Check UKI sections are present and non-empty + SHA-256, scan embedded `.cmdline` for secrets and the Secure contract (undumpable cmdline = failure, not a skip), verify signature with `sbverify` (else UNVERIFIED). `--expected-fingerprint` without `--cert` is refused. `--expected-fingerprint` pins the cert to the out-of-band value; `--require-signature` makes it a release gate. |
| `generate-mok-key.sh` | Offline-only RSA-3072 signing key/cert (`.key` 0600, `.pem`, `.cer`, public `.fingerprint.txt` card). Refuses overwrite (including dangling-symlink outputs), short validity (<365 d), DN-injecting CNs, and writing inside a git work tree (ancestor `.git` walk, works without git installed) or world-writable dir; verifies key/cert/.cer are one set, rolls back partial files on failure. |
| `make-stage0.sh` | Assemble the `--stage0-dir` ESP tree for the installer; fail-closed `sbverify` of GRUB+UKI against the Marock cert plus `verify-uki.sh` Secure-cmdline/section contract on the UKI (a signed-but-wrong-contract UKI is refused; `--allow-unsigned` does not excuse it), `--cer` fingerprint must match `--cert`, atomic staging+rename (no half-built tree), ships `marock-mok-fingerprint.txt`; `stage0-sha256.txt` hashes every shipped file except itself, fingerprint card and any `UNSIGNED-WARNING.txt` included (`--allow-unsigned` = test only). |
| `enroll-mok.sh` | On the target machine: `--import` / `--delete` (rollback) / `--status`. Fail-closed fingerprint proof (`--expected-fingerprint` from out-of-band, or paste at prompt; `--yes` does not skip it), expired/not-yet-valid cert refusal, Secure Boot state (Setup Mode and disabled both refuse queueing) + UEFI/root preflight, BitLocker warning, exact MokManager steps. `--status` reports `--test-key` as inconclusive alone and prints an explicit evidence verdict from the fingerprint in `--list-enrolled` (SHA1 or SHA-256 line); after queueing import/delete it re-reads `--list-new`/`--list-delete` and refuses to report success unless the fingerprint is evidenced there. Even evidenced enrollment leaves `protected` false until the signed chain is the real boot path. |
| `tests/run-tests.sh` | Throwaway-key test suite (69 checks): shellcheck, fingerprint gate, rollback dry-run, UKI sign/verify/tamper, Secure-cmdline contract refusals, stage0 mismatch refusal. Queues nothing, touches no EFI variables. |
| `cmdline.example` / `osrel.example` | Example UKI `.cmdline` template (no secrets, ever; replace the `REPLACE-WITH-LUKS2-SYSTEM-UUID` placeholder per install — as shipped it fails closed) / `.osrel`. |
| `esp-layout.txt` | Installed-USB ESP layout contract. |

## Evidence (workspace VM, Ubuntu 24.04, 2026-12-17)

Tools were absent, then installed from Ubuntu noble and verified:
`sbsigntool 0.9.4-3.1ubuntu7`, `mokutil 0.6.0-2build3`,
`systemd-ukify`/`systemd-boot-efi 255.4-1ubuntu8.19` (`ukify` 255,
stub at `/usr/lib/systemd/boot/efi/linuxx64.efi.stub`, itself unsigned),
`shim-signed 1.58+15.8-0ubuntu1`, `grub-efi-amd64-signed 1.202.5+2.12-1ubuntu7.3`.
`sbverify --list`: shim is signed by Microsoft Corporation UEFI CA 2011;
`mmx64.efi` and `grubx64.efi.signed` are signed by Canonical Ltd. Secure
Boot Signing (2022 v1) — i.e. the distro vendor cert, **not Marock**, and
that GRUB has no embedded Marock config/cryptodisk menu.

Proven with a **throwaway** key generated in `/tmp` (CN "Marock THROWAWAY
TEST ONLY - DO NOT ENROLL", 1-day validity, deleted after the test; never
in the repo) and a **dummy** kernel/initrd (text files — not bootable):

- `build-uki.sh --check-deps` → all present, exit 0.
- `--dry-run` → prints ukify/sbsign commands, writes nothing.
- Real build+sign → UKI with `.osrel/.cmdline/.linux/.initrd`;
  `verify-uki.sh --cert` → "Signature verification OK", exit 0.
- Tampered UKI (1 byte flipped) → verification FAILED, exit 1.
  Unsigned UKI → `sbverify` FAILED, exit 1.
- `sbsign` on a copy of the distro GRUB PE → verifies against the
  throwaway cert (adds a second signature; proves PE signing only,
  **not** a Marock stage-0 GRUB).
- `make-stage0.sh` with those inputs → complete ESP tree + hashes;
  with the unsigned UKI → refused, exit 1, nothing written.
- `enroll-mok.sh --dry-run` → fingerprint + plan. Real enrollment is
  impossible in this VM: `mokutil --sb-state/--import/--list-enrolled`
  all fail with "EFI variables are not supported on this system"
  (no EFI, no `/dev/kvm`). Enrollment can only happen on real hardware.
- ShellCheck 0.10.0 clean on all five scripts.

Bugs found by actually running it, fixed here: ukify 255 rejects
`--osrel=@file` (must be `--os-release=@file`); ukify uname autodetection
crashes on non-kernel inputs (added explicit `--uname`); `--dry-run`
previously printed "Signed UKI:" despite writing nothing.

## Fingerprint ceremony (how enrollment stays honest)

The `.cer` on the USB proves nothing by itself — whoever swapped the USB
could swap the cert. Trust comes from comparing its SHA-256 fingerprint
with a value obtained **out-of-band**:

1. At key generation, `generate-mok-key.sh` writes
   `marock-mok.fingerprint.txt`. Publish that fingerprint where an
   attacker with the USB cannot also rewrite it (signed release notes
   checked on a second device, printed card in the box, ...).
2. On the target: `enroll-mok.sh --cer marock-mok.cer
   --expected-fingerprint <published value>` — or omit the flag and
   paste the published value at the prompt. Colons/spaces/case are
   ignored; mismatch aborts and queues nothing. `--yes` never skips
   this; only `--allow-unverified-fingerprint` does, and only for a
   cert you generated yourself on that machine.
3. After MokManager enrollment, `enroll-mok.sh --cer marock-mok.cer
   --status --expected-fingerprint <published value>` shows Secure
   Boot state, enrolled/queued MOKs, and whether this cert is enrolled.

## BitLocker / Windows dual-boot warning

Enrolling or deleting a MOK, toggling Secure Boot, or updating firmware
changes the measured boot policy (PCR 7). On a Windows dual-boot machine
with BitLocker bound to the TPM, the next Windows boot can demand the
**48-digit BitLocker recovery key**. Before any MOK/Secure Boot change:
confirm the recovery key is retrievable (Microsoft account, printed
copy, AD/Entra escrow) or suspend BitLocker protection in Windows
(`manage-bde -protectors -disable C:` / Settings UI) and resume it after
the change settles. `enroll-mok.sh` prints this warning before queueing;
it cannot check BitLocker state from Linux. The Lenovo target currently
has Kali internally, so this bites only if Windows/BitLocker is (re)added
— but any future buyer dual-booting Windows hits it on day one.

## Rollback (undoing enrollment / a compromised key)

- Queued but not yet rebooted: `mokutil --revoke-import` (or
  `--revoke-delete`) cancels the pending request; `mokutil --list-new` /
  `--list-delete` show what is queued.
- Enrolled cert removal: `sudo ./enroll-mok.sh --cer marock-mok.cer
  --delete --expected-fingerprint <published value>`, reboot, MokManager
  **Delete MOK -> Continue -> Yes -> one-time password -> Reboot**, then
  verify with `--status`. Afterwards Marock-signed binaries are rejected
  with Secure Boot on — that is the intended effect. Re-importing (with
  fingerprint proof again) undoes it.
- Compromised/lost signing key: `--delete` the old cert on every machine,
  generate a new key offline, re-sign GRUB/UKI, publish the new
  fingerprint out-of-band, re-enroll. There is no silent fix and no
  revocation list shim consults for MOK beyond deletion (dbx is a
  firmware-level mechanism Marock does not control).
- MokManager never appears: shim/`mmx64.efi` missing, mismatched vendor
  package, or firmware booted a different entry. Diagnose with
  `--status`; do not disable Secure Boot as a shortcut. The queued
  request survives until completed or revoked.

## Tests

```sh
SHELLCHECK=/path/to/shellcheck-0.10 boot/uefi/tests/run-tests.sh
```

Throwaway RSA key in a temp dir (deleted on exit), dummy kernel/initrd,
distro shim as GRUB stand-in. Covers shellcheck 0.10 cleanliness,
fingerprint match/mismatch/malformed, rollback dry-run, no-TTy refusal,
UKI sign/verify/tamper, secret-cmdline refusal, key-permission refusal,
stage0 happy path + mismatched-`.cer` refusal + atomicity. It does not
(and in a VM cannot) prove real enrollment — that remains step 7 below
on the Lenovo.

## Typical release flow (offline signing machine)

```sh
./generate-mok-key.sh --out-prefix /secure/marock-mok   # once, offline
./build-uki.sh --check-deps
./build-uki.sh --kernel vmlinuz --initrd initramfs.img \
  --cmdline-file cmdline.txt --osrel-file os-release \
  --stub /usr/lib/systemd/boot/efi/linuxx64.efi.stub \
  --uname <kernel-version> --output marock-secure.efi \
  --sign-key /secure/marock-mok.key --sign-cert /secure/marock-mok.pem
./verify-uki.sh --uki marock-secure.efi --cert /secure/marock-mok.pem
# GRUB standalone (embedded config) is built/signed by boot/grub tooling, then:
./make-stage0.sh --out stage0 \
  --shim /usr/lib/shim/shimx64.efi.signed --mm /usr/lib/shim/mmx64.efi \
  --grub grubx64.efi --uki marock-secure.efi \
  --cert /secure/marock-mok.pem --cer /secure/marock-mok.cer
# installer: provision-installed-usb.sh --stage0-dir stage0 ...
```

## Remaining steps for Mario (exact, in order)

1. **Create the real key offline** (your decision/machine, never in repo
   or CI): `generate-mok-key.sh --out-prefix /secure/marock-mok`.
   Publish the printed SHA-256 fingerprint out-of-band (e.g. release
   notes you verify from a second device). Back up the `.key` offline;
   losing it means re-enrolling a new cert everywhere, leaking it means
   anyone can sign boot code your machines will trust.
2. **Pick and pin the shim source** (decision needed): Ubuntu shim
   (Canonical vendor cert, tested above) vs Debian shim (matches the
   Tails base). `mmx64.efi` must come from the same package as shim.
   Either way shim only gets you to MOK verification — Marock GRUB/UKI
   still need step 5.
3. **Build the real signed binaries** (needs other owners' pieces):
   real Tails kernel + Marock initramfs into `build-uki.sh`; GRUB
   standalone with embedded config + cryptodisk from `boot/grub`
   (`grub-mkstandalone` is available; that build does not exist yet),
   signed with the same key; then `make-stage0.sh` and installer
   `--stage0-dir` wiring into the installer image. Reconcile first whether
   the UKI lives on the ESP (this layout) or inside the LUKS2 BOOT
   partition (installer design) — both are currently documented and
   they are not the same boot chain.
4. **On the Lenovo**: enable Secure Boot in firmware setup (leave
   Microsoft UEFI CA in `db`; do not clear keys / enter Setup Mode).
   Boot a trusted Linux with Secure Boot on and confirm
   `mokutil --sb-state` → "SecureBoot enabled".
5. **Enroll the MOK** (first boot of the installed USB or from trusted
   Linux): first the BitLocker check above if Windows dual-boots.
   Then `sudo ./enroll-mok.sh --cer marock-mok.cer
   --expected-fingerprint <step 1 published fingerprint>` — the script
   aborts on mismatch and queues nothing. Set a **one-time**
   password (not the boot/LUKS passphrase), reboot, and in MokManager
   (blue screen): **Enroll MOK → Continue → Yes → one-time password →
   Reboot**. If MokManager never appears, shim/`mmx64.efi` is missing or
   skipped — diagnose; do not disable Secure Boot as a shortcut.
6. **Verify before trusting**: `mokutil --list-enrolled` (Marock cert,
   fingerprint matches), `mokutil --sb-state` (enabled),
   `sbverify --cert marock-mok.pem` on `grubx64.efi` and
   `marock-secure.efi` → "Signature verification OK".
7. **First real proof**: boot Marock Secure Mode from the firmware boot
   menu with Secure Boot still enabled and reach the boot/LUKS password
   prompt. Record it (photo/log) in the hardware test report. Only
   after this may anyone claim Secure Boot works on that machine.
8. Revocation if ever needed: `enroll-mok.sh --delete` with fingerprint
   proof (see Rollback above), re-sign everything with a new key,
   publish the new fingerprint, re-enroll. There is no silent fix for a
   compromised signing key.
