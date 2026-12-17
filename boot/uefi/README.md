# boot/uefi — UEFI / Secure Boot tooling

Design and trust boundaries: `docs/boot-security.md`. Read that first.

> **UNSIGNED-STATE WARNING (current, 2026-12-17):** No real Marock signing
> key exists, no Marock-signed GRUB or UKI has been built from a real
> kernel/initramfs, and no Marock certificate is enrolled on any machine.
> The v0.2.0-experimental installer image therefore has **no Secure Boot
> protection today**: with Secure Boot on, firmware/shim will reject
> Marock-signed binaries (nothing enrolled to verify them against); with
> Secure Boot off, anything boots and nothing is verified. Do not describe
> any current Marock image as "Secure Boot compatible" until every step in
> "Remaining steps" below is done and evidenced on the target Lenovo.

## Files

| File | Purpose |
|---|---|
| `build-uki.sh` | Assemble UKI (ukify, else objcopy fallback) + optional `sbsign`. `--check-deps`, `--dry-run`, `--uname`. Refuses secrets in the kernel cmdline. |
| `verify-uki.sh` | Check UKI sections + SHA-256; verify signature with `sbverify`, else report UNVERIFIED. |
| `generate-mok-key.sh` | Offline-only RSA-3072 signing key/cert (`.key` 0600, `.pem`, `.cer` for mokutil). Refuses overwrite. |
| `make-stage0.sh` | Assemble the `--stage0-dir` ESP tree for the installer; fail-closed `sbverify` of GRUB+UKI against the Marock cert (`--allow-unsigned` = test only, writes `UNSIGNED-WARNING.txt`). |
| `enroll-mok.sh` | On the target machine: print cert fingerprint, check Secure Boot state, queue `mokutil --import`, print exact MokManager steps. |
| `cmdline.example` / `osrel.example` | Example UKI `.cmdline` (no secrets, ever) / `.osrel`. |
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
   `--stage0-dir` wiring into the v0.2.0 image. Reconcile first whether
   the UKI lives on the ESP (this layout) or inside the LUKS2 BOOT
   partition (installer design) — both are currently documented and
   they are not the same boot chain.
4. **On the Lenovo**: enable Secure Boot in firmware setup (leave
   Microsoft UEFI CA in `db`; do not clear keys / enter Setup Mode).
   Boot a trusted Linux with Secure Boot on and confirm
   `mokutil --sb-state` → "SecureBoot enabled".
5. **Enroll the MOK** (first boot of the installed USB or from trusted
   Linux): compare `openssl x509 -inform DER -in marock-mok.cer
   -fingerprint -sha256 -noout` with step 1's published fingerprint —
   mismatch means stop. Then `sudo ./enroll-mok.sh --cer marock-mok.cer`
   (or `sudo mokutil --import marock-mok.cer`), set a **one-time**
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
8. Revocation if ever needed: `mokutil --delete marock-mok.cer` (same
   MokManager dance), re-sign everything with a new key, re-enroll.
   There is no silent fix for a compromised signing key.
