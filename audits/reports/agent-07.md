# Agent 07 — Initramfs Engineer report

## Files changed (only `initramfs/` + this report)
- `initramfs/lib/marock-common.sh` — core early-boot logic (POSIX sh/dash)
- `initramfs/scripts/marock` — initramfs-tools boot script (`boot=marock`)
- `initramfs/scripts/init-top/marock-lockdown` — `panic()` lockdown (defense in depth)
- `initramfs/hooks/marock` — build hook (tools/modules/config/pinned key)
- `initramfs/install.sh` — `--destdir DIR [--dry-run]` installer
- `initramfs/etc/marock/initramfs.conf.example`, `initramfs/manifest.example`
- `initramfs/tests/run-tests.sh` — mock unit tests + real Ed25519 round-trip
- `initramfs/README.md` — integration contract and failure table

## Implementation details
- Secure Mode is a second initramfs-tools boot script; Normal Mode keeps
  upstream `boot=live`/live-boot untouched. `boot=marock` without
  `marock.secure=1` fails closed.
- Discovery: pinned UUID (in initramfs/UKI config) > GPT
  `PARTLABEL=MAROCK_SYSTEM` > cmdline `marock.uuid` (must match pinned, so a
  tampered cmdline cannot redirect the passphrase prompt to a foreign LUKS
  header) > exactly one `crypto_LUKS` device; ambiguity fails closed.
  Waits up to `DISCOVERY_TIMEOUT` for USB enumeration.
- Unlock: `cryptsetup open --type luks2 --tries 3 --timeout 120`; cryptsetup
  reads the passphrase from the tty itself — it never enters a shell
  variable, cmdline, file or log. Secrets or `break=` on the cmdline abort.
- Decrypted ext4 mounted `ro,nosuid,nodev,noexec` at live-boot's
  `/lib/live/mount/medium`. Manifest Ed25519 signature verified with the
  pinned public key (`openssl pkeyutl -verify -rawin`) **before** parsing;
  manifest/config parsed with strict allowlists, never sourced; path
  traversal, root-hash format and file sizes validated.
- dm-verity: read-only loop devices + `veritysetup open --hash=sha256
  --panic-on-corruption` with root hash only from the signed manifest.
  Squashfs mounted read-only at live-boot's
  `/lib/live/mount/rootfs/filesystem.squashfs`; tmpfs upper/work (RAM only)
  + overlayfs on `/root`. Non-secret state in `/run/marock/state`.
- Fail-safe: every failure does reverse-order cleanup (umount, verity/losetup
  detach, LUKS close), sync, power off, spin. `mountroot()` never returns
  failure in production, so initramfs-tools `panic()`/rescue shell is never
  reached; no fallback to live-boot. Production boot script force-resets all
  test-only overrides (cmdline params become init environment variables).
- Build hook copies cryptsetup/veritysetup/openssl/blkid/losetup + modules
  (dm-crypt, dm-verity, squashfs, overlay, loop, ext4, AES/XTS, SHA-256) and
  **fails the build without the pinned release public key** unless
  `MAROCK_ALLOW_UNPINNED_BUILD=1` (runtime still refuses Secure Mode).
- Deviation from baseline style rule: boot scripts use POSIX `set -eu`
  semantics via explicit error handling instead of `set -euo pipefail`,
  because the Debian/Tails initramfs shell is dash (no `pipefail`).
  `install.sh`/tests (bash) use `set -euo pipefail` / `set -uo pipefail`.

## Tests executed (real output)
```
$ shellcheck -s sh lib/marock-common.sh scripts/marock \
    scripts/init-top/marock-lockdown hooks/marock
$ shellcheck -s bash install.sh tests/run-tests.sh
SHELLCHECK-CLEAN
$ ./initramfs/tests/run-tests.sh
PASS: happy path exits 0
PASS: happy path order unlock->verify->verity->overlay
PASS: state file written
PASS: verity panic-on-corruption default
PASS: no passphrase in any command
PASS: bad signature exits 6
PASS: bad signature: verity never opened
PASS: bad signature: LUKS closed in cleanup
PASS: unlock failure exits 4
PASS: unlock failure: nothing mounted
PASS: ambiguous LUKS exits 3
PASS: ambiguous: no unlock attempted
PASS: cmdline secret exits 2
PASS: cmdline secret: cryptsetup never run
PASS: cmdline secret never logged
PASS: break= rejected regardless of order
PASS: manifest path traversal exits 6
PASS: uuid mismatch exits 3
PASS: uuid mismatch: no unlock
PASS: verity failure exits 7
PASS: verity failure: loop detached
PASS: verity failure: LUKS closed
PASS: verity failure: overlay never mounted
PASS: real Ed25519 manifest verifies
PASS: tampered manifest rejected by real openssl
PASS: install --dry-run lists boot script
PASS: install produces executable hook/scripts + lib
---
passed=27 failed=0
```
Mocks record every privileged command; one case uses real openssl-generated
Ed25519 keys and a real detached signature, then a tampered manifest.

## Known limitations
- Not yet boot-tested in QEMU/OVMF or on the Lenovo L340; no real
  initramfs-tools image was generated here (needs Agents 04/09/25/27 and a
  provisioned LUKS2+verity fixture). Plymouth/tty UX unproven.
- `panic()` override in init-top is defense in depth; whether it survives
  depends on the shipped initramfs-tools version's script sourcing.
- Passphrase-only unlock (no TPM2/FIDO2 token yet); no Plymouth/on-screen
  keyboard. Forgotten passphrase = reinstall system partition, by design.
- Persistence partition is intentionally not unlocked here (Agent 14).

## Remaining risks
- Shell-lockdown guarantees require Secure Boot + signed UKI + enrolled MOK;
  without them an attacker can edit cmdline/initramfs or boot other media.
- Installer must pin `PINNED_UUID` and rebuild initramfs/UKI per device, and
  protect the release signing key; a generic unpinned image relies on
  PARTLABEL/single-LUKS discovery (still signature+verity protected, but the
  passphrase prompt could be presented by a foreign LUKS header).
- live-config/Tails userspace assumptions under the overlay topology need
  validation in a real boot; mount-path shims mitigate but do not prove it.
