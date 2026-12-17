# boot/uefi — UEFI / Secure Boot tooling (Agent 05)

Design and trust boundaries: `docs/boot-security.md`. Read that first;
in particular, **no Secure Boot claim exists until a Marock key is enrolled
on the target machine** (MOK or firmware db) and binaries verify there.

| File | Purpose |
|---|---|
| `build-uki.sh` | Assemble UKI (ukify, else objcopy fallback) + optional `sbsign`. `--check-deps`, `--dry-run`. Refuses secrets in the kernel cmdline. |
| `verify-uki.sh` | Check UKI sections + SHA-256; verify signature with `sbverify` if available, else report UNVERIFIED. |
| `generate-mok-key.sh` | Offline-only RSA-3072 signing key/cert (`.key` 0600, `.pem`, `.cer` for mokutil). Refuses overwrite. |
| `cmdline.example` | Example Secure Mode kernel command line (no secrets, ever). |
| `osrel.example` | Example `.osrel` section content. |
| `esp-layout.txt` | Installed-USB ESP layout contract. |

Host requirements to produce a signed UKI (not present on the phase 1–3
workspace VM): `ukify` (systemd) or `objcopy` + `linuxx64.efi.stub`,
`sbsign`/`sbverify` (sbsigntool), `mokutil`, a Microsoft-signed `shimx64.efi`
+ `mmx64.efi`, and GRUB standalone tooling (Agent 06).

Typical release flow (offline signing machine):

```sh
./generate-mok-key.sh --out-prefix /secure/marock-mok   # once, offline
./build-uki.sh --check-deps
./build-uki.sh --kernel vmlinuz --initrd initramfs.img \
  --cmdline-file cmdline.txt --osrel-file os-release \
  --stub linuxx64.efi.stub --output marock-secure.efi \
  --sign-key /secure/marock-mok.key --sign-cert /secure/marock-mok.pem
./verify-uki.sh --uki marock-secure.efi --cert /secure/marock-mok.pem
```
