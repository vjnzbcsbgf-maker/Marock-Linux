# Authenticated boot design (Agent 08 — Cryptographic Boot Engineer)

Status: design + working manifest tooling, tested with a disposable key.
Not yet wired into the initramfs (Agent 07) or a real release (Agent 29).
Binds to `docs/BASELINE.md`: Tails 7.19 base, installed-USB layout for
Marock Secure Mode, no Secure Boot claim without an enrolled MOK key.

## 0. Encryption ≠ integrity (read this first)

| Property | Mechanism | Protects against | Does NOT protect against |
|---|---|---|---|
| Confidentiality at rest | LUKS2 / dm-crypt, Argon2id passphrase (Agent 10) | Reading the system/persistence without the passphrase | Undetected modification: plain dm-crypt is malleable, ciphertext can be altered and decrypts to altered plaintext |
| Integrity / authenticity | Ed25519-signed manifest + dm-verity root hash (this doc) | Forged or modified system image, rollback to old vulnerable releases | Reading: manifest and hashes are public by design |
| Boot-chain authenticity | Secure Boot + signed UKI + enrolled Marock MOK (Agent 05/06) | Replaced kernel/initramfs/bootloader | Anything after the kernel starts; compromised firmware |

All three are required in Secure Mode; none substitutes for another. In
particular, "the partition is LUKS-encrypted" never implies "the system
inside is the one Marock released" — only the signed manifest + verity
establish that.

## 1. The signed manifest

One canonical-JSON document per release, signed over its exact bytes:

```json
{"components":{"initramfs_sha256":"…","kernel_sha256":"…","squashfs_sha256":"…","squashfs_size":…},
 "created_utc":"…","kernel_version":"6.12.121","key_id":"marock-release-2026",
 "marock_version":"0.1.0","product":"marock-linux","schema_version":1,
 "security_version":1,"tails_base":"7.19",
 "verity":{"data_block_size":4096,"data_blocks":…,"hash_algorithm":"sha256",
           "hash_block_size":4096,"root_hash":"<64 hex>"}}
```

- `security_version` is a monotonic integer, bumped on every release that
  fixes a security issue (and never reused or decreased). It, not the
  marketing version, drives anti-rollback.
- `verity.root_hash` is the dm-verity root hash of the squashfs data device
  (`veritysetup format system.squashfs system.verity`); the salt and hash
  tree live in the verity device inside the LUKS2 system partition.
- Component hashes let the installer/initramfs cross-check files before
  verity is even opened, and bind kernel/initramfs versions to the release.
- Canonical form (sorted keys, compact separators, trailing LF) makes the
  signed bytes reproducible from the same inputs: `make-manifest.py`.

### Signature format

- **Preferred: minisign** (Ed25519). Tiny auditable verifier, trusted
  comments covered by the signature — we bind the manifest SHA-256 into the
  trusted comment. Suitable for the initramfs.
- **Fallback: OpenSSL raw Ed25519** detached signature (64 bytes,
  `pkeyutl -sign -rawin`). Same primitive, no extra dependency where
  OpenSSL/libcrypto already exists. `sign-manifest.sh`/`verify-manifest.sh`
  auto-detect; verification is fail-closed either way.
- Honesty note: this workspace has no `minisign` binary, so the tested path
  here is OpenSSL. The minisign path is implemented but **untested** until
  run on a host that has it (see report).

## 2. Verification flow in Secure Mode

```
UEFI Secure Boot (enrolled Marock MOK)
  └─ signed UKI: kernel + initramfs (pinned release public key inside)
       1. Read manifest + signature from ESP (plaintext is fine: unforgeable)
       2. verify-manifest.sh: signature → schema → anti-rollback floor
          └─ FAIL ⇒ stop, show error, do NOT ask for the passphrase
       3. Prompt passphrase, unlock LUKS2 system partition (Agent 07/10)
       4. Re-read manifest copy inside LUKS2; must byte-match the ESP copy
       5. veritysetup open squashfs verity <root_hash from manifest>
          (kernel checks every block on read; corruption ⇒ I/O error,
           configured verity mode: panic/restart, never ignore)
       6. Mount squashfs read-only, tmpfs overlay (Agent 11/12)
```

Why verify *before* the passphrase prompt: an attacker who can swap the ESP
manifest gets stopped before the user types a secret into a possibly fake
environment, and a tampered USB is detected without unlocking anything.
Why two manifest copies: the ESP copy is available pre-unlock; the LUKS copy
proves the encrypted volume contains the same release the ESP advertised.
Neither copy needs encryption — integrity comes from the signature.

Normal Mode keeps upstream Tails behavior and does not consult this
manifest; its trust boundary is upstream's (documented by Agent 02/06).

## 3. Anti-rollback

- The initramfs pins a minimum `security_version` at build time
  (`--min-security-version`). A manifest below it is refused even if validly
  signed — this blocks downgrading to a known-vulnerable signed release.
- `--floor-file` additionally remembers the highest version ever accepted
  and refuses anything lower. **Limitation:** a floor file on the ESP is
  attacker-writable, so this layer only stops accidental/naive rollback.
  Real enforcement needs storage the attacker cannot reset: a TPM 2.0 NV
  monotonic counter (preferred where present) or a UEFI authenticated
  variable. Until one is wired in, anti-rollback strength = pinned minimum
  in the signed UKI, and we say so.
- Key compromise is the hard case: a stolen release key can sign a high
  `security_version` malicious manifest. Mitigations are procedural
  (offline key, §4) plus key rotation with a new pinned key in a new UKI.

## 4. Key management

- Release signing key: Ed25519, generated and kept **offline**, never in
  this repo, never on the build VM. `sign-manifest.sh` refuses keys inside
  the repo tree or with group/world-readable permissions.
- Public key is pinned in the initramfs (inside the signed UKI), identified
  by `key_id` in the manifest. Rotation: ship a UKI pinning old+new keys,
  sign one release with both, then drop the old key in the next UKI.
- No real key exists yet. Creating one is a release-process decision for
  Mario/Agent 29, not something to improvise in a workspace.

## 5. Failure and recovery

- Signature/schema/rollback failure ⇒ boot stops with a plain-language
  error; no fallback to "boot anyway", no passphrase prompt.
- Verity corruption at runtime ⇒ kernel I/O error (panic/restart policy);
  the fix is reinstalling the system partition from a verified ISO, never
  disabling verity.
- Lost passphrase ⇒ system partition is unrecoverable by design; reinstall.
  Persistence has its own passphrase (Agent 14) and its own recovery story.

## 6. Explicit non-claims

- No protection against compromised firmware, malicious hardware, DMA
  attacks on a running unlocked system, or an attacker who observes the
  passphrase. (Hardware surface: Agent 23; threat model: Agent 24.)
- The manifest authenticates the *system image*, not user data or
  persistence contents.
- Remastered-ISO prototype builds break upstream Secure Boot signatures;
  without an enrolled Marock MOK, step "UEFI Secure Boot" above does not
  hold and the pinned key is only as trustworthy as the unsigned initramfs.
