# LUKS2 parameters — BOOT / SYSTEM / persistence (agent 51/80)

Audit + hardening of every LUKS2 parameter Marock mints, and of the
SYSTEM keyfile entropy path. Companion to `docs/encryption.md`
(system-partition design) — this document is the cross-volume
parameter contract that provisioning code and tests enforce
(`tests/apps/test_luks_params.py`).

## The crack that was closed: calibrated KDFs have no floor

Before this pass, production slots were minted with
`cryptsetup --iter-time 2000` (PBKDF2) and `--iter-time 3000`
(Argon2id, `--pbkdf-memory` as a *ceiling*). `--iter-time` makes
cryptsetup benchmark the **provisioning** CPU and pick parameters to
hit a time target:

- A slow, cold, or thermally throttled provisioning CPU mints a
  **weak slot** (few PBKDF2 iterations; Argon2id memory calibrated
  *down* — measured earlier in this workspace: 381 MiB actual vs the
  512 MiB ceiling). Nothing warned, and the weak parameters are
  permanent until the slot is re-keyed.
- The same image provisioned on two machines had different security.
  That is not a product parameter; it is an accident of where the
  wizard happened to run.

Fix: **deterministic floors everywhere in production paths.**
Fixed iteration counts, exact Argon2id memory. A slower machine now
takes longer to unlock; it can never mint a weaker slot.

## Parameter contract (production)

All volumes: LUKS2, `aes-xts-plain64`, 512-bit key (2× AES-256),
`--hash sha512`, explicit `--sector-size` (cryptsetup's default
changed across versions — 512 in old releases, 4096 in 2.7 — so
relying on it made the format version-dependent).

| Volume / slot | KDF | Parameters | Sector |
|---|---|---|---|
| BOOT slot 0 (boot passphrase, GRUB) | PBKDF2-HMAC-SHA512 | **2,000,000 iterations** fixed | 512 |
| BOOT slot 1 (same passphrase, initramfs) | Argon2id | 512 MiB, t=4, p=4 | 512 |
| BOOT recovery slot (optional) | PBKDF2-HMAC-SHA512 | 2,000,000 iterations fixed | 512 |
| SYSTEM slot 0 (random keyfile) | Argon2id | 512 MiB, t=4, p=4 | 4096 |
| SYSTEM recovery slot (optional) | Argon2id | 512 MiB, t=4, p=4 | 4096 |
| Persistence (own passphrase) | Argon2id | 512 MiB, t=4, p=4 | 4096 |
| GRUB menu lock (`password_pbkdf2`) | PBKDF2-HMAC-SHA512 | 600,000 iterations, 64 B salt | — |

Where enforced: first-boot wizard
(`build/installer/initramfs-overlay/usr/bin/marock-wizard`),
`build/installer/provision-installed-usb.sh`, GUI recovery-slot
creation (`apps/.../marock/encryption.py`), GUI persistence creation
(`apps/.../marock/persistence.py`), and
`persistence/marock-persistence-provision.sh` (previously
`--iter-time 5000` with **no memory/parallelism caps at all** —
cryptsetup defaults, 1 GiB ceiling, could exceed initramfs RAM at
unlock). The only remaining `--iter-time` in production trees is the
explicitly fenced `--allow-test-params` branch of
provision-installed-usb.sh, which is forbidden on real devices.

### Why these numbers

- **PBKDF2 2,000,000 / SHA-512.** GRUB cryptodisk cannot do
  Argon2id, so BOOT's first prompt is PBKDF2 — this is BOOT's
  effective KDF (see honest limits). OWASP's floor for
  PBKDF2-HMAC-SHA512 is 210,000; 2M is ~9.5× that. Measured in this
  workspace VM: `cryptsetup benchmark` = 1,030,035 iter/s, so 2M ≈
  2 s of cryptsetup derivation on target-class CPU — the same cost
  the old calibration aimed for, now guaranteed as a floor instead
  of an average. GRUB's own PBKDF2 may be slower than cryptsetup's;
  the Lenovo/QEMU Secure-boot retest must record the real prompt
  delay (expected seconds, not minutes; if it ever exceeded ~30 s,
  lower the floor deliberately, never silently).
- **Argon2id 512 MiB, t=4, p=4.** t=4 is cryptsetup's enforced
  minimum time cost (verified: `--pbkdf-force-iterations 3` is
  rejected). With fixed t, memory is exact (verified by luksDump:
  `Memory: 524288, Time cost: 4, Threads: 4`). Unlock cost measured
  ≈3 s CPU in this VM. 512 MiB is ~27× the OWASP Argon2id memory
  floor (19 MiB) and leaves headroom on a 4 GiB machine in
  initramfs; p=4 matches the target Ryzen 7 3700U's core count.
- **Sector 512 on BOOT, 4096 elsewhere.** BOOT must be opened by
  GRUB cryptodisk: 512 is the most conservative, universally
  supported choice. SYSTEM/persistence are opened by kernel
  dm-crypt, where 4096 matches flash geometry and dm-crypt's
  efficient path.
- **Menu lock 600k** stays: it only guards GRUB menu editing after
  BOOT is already unlocked; the LUKS slot is the real gate.

## Keyfile entropy

The SYSTEM keyfile is 64 random bytes = 512 bits of entropy, stored
only inside encrypted BOOT, loaded by GRUB as an extra initrd cpio,
never on the kernel cmdline, shredded after unlock.

Verified experimentally (cryptsetup 2.7.0, this VM):

- A binary keyfile containing newline bytes (incl. a trailing one)
  is consumed **exactly**: truncated and newline-stripped variants
  do **not** open the volume. No entropy is lost to line parsing.
- `--keyfile-size 64` is now passed at format/add-key/open so a
  truncated or appended keyfile fails closed instead of silently
  deriving from different bytes.

Entropy-readiness crack, closed: the wizard runs in early-boot
initramfs and generated the keyfile (and, via cryptsetup, every
volume key and salt) from `/dev/urandom`, which **never blocks** —
on a machine whose kernel CRNG is not yet initialized, that can mean
predictable key material. The wizard and provisioner now read one
byte from `/dev/random` first, which blocks until the CRNG is
initialized on modern kernels, and verify the keyfile is exactly
64 bytes before formatting anything.

Note: with a 512-bit random keyfile, SYSTEM slot 0's Argon2id cost
adds no brute-force resistance (the keyfile is the secret; whoever
opens BOOT reads it). It is kept at full strength anyway for
uniformity and so the slot stays strong if the keyfile mechanism is
ever replaced by a passphrase. The ~3 s / 512 MiB unlock cost in
initramfs is the price; a future optimization could lower *this
slot only*, with the reasoning recorded — not done silently here.

## Audit trail

After formatting, the wizard appends the public KDF parameters of
BOOT and SYSTEM (`luksDump` filtered to label/PBKDF/iterations/time/
memory/threads/sector — no salts, no secrets) to
`marock-wizard.log`, so a provisioning run carries evidence that the
floors above are what actually landed on disk. PERSIST is not in
that log; check it with the same read-only command. Anyone can
re-check any stick read-only:

```sh
cryptsetup luksDump /dev/sdXN | grep -E 'Label:|PBKDF:|Iterations:|Time cost:|Memory:|Threads:|sector:'
```

## Honest limits

- **BOOT's effective KDF is PBKDF2**, because the same passphrase
  also has a PBKDF2 slot for GRUB. The Argon2id BOOT slot does not
  raise BOOT's offline-attack cost while that PBKDF2 slot exists;
  an attacker attacks the weakest slot that accepts the passphrase.
  This is inherent to GRUB cryptodisk, mitigated by the 2M floor +
  strong-passphrase enforcement, and must not be marketed as
  "Argon2id-encrypted boot".
- **Passphrase entropy still dominates.** 2M PBKDF2 iterations add
  ~21 bits of work factor; a weak passphrase falls anyway. The
  wizard's ≥14-char / denylist / class-or-phrase gate is part of
  this contract, not decoration.
- **AES-XTS is confidentiality only** (malleable, no integrity).
  Integrity is dm-verity + signed manifest's job, now enforced
  fail-closed in the Secure path in code (see `grietas.md` G-02):
  the wizard builds the verity tree and signs manifest v2 with a
  **per-install** Ed25519 key kept only inside encrypted BOOT, and
  `marock-secure-unlock` verifies signature + full tree before
  exposing the squashfs. That authenticates SYSTEM against someone
  who writes it without unlocking BOOT; it does **not** prove
  official Marock origin — whoever holds the boot passphrase can
  extract the key and re-sign, and no offline release key exists
  yet (G-03). Anti-rollback with an authenticated floor is still
  pending, and physical Lenovo evidence is still missing, so this
  is not a "stable" or externally-audited claim. `--integrity`
  (dm-integrity) was rejected for BOOT (GRUB cannot open it) and
  not adopted for SYSTEM (initramfs module + space overhead;
  verity is the designed layer).
- **Existing sticks keep their old calibrated parameters** until
  re-provisioned or re-keyed slot by slot (`luksChangeKey` with the
  new floors; GUI rotation preserves each slot's existing KDF by
  design, so it does not silently upgrade — or downgrade — them).
- **Remanence on a reused stick (G-32).** `luksFormat` alone does
  not encrypt unwritten sectors, so the wizard now overwrites each
  whole BOOT/SYSTEM/PERSIST partition with zeros before formatting
  (identity-checked, `fsync` + cache flush, direct readback of
  start/middle/end, post-check that no LUKS/fs signature remains;
  regression test with a pattern seeded in the interior of a
  64 MiB partition passes locally). This is a **logical**
  overwrite: flash wear-leveling can retain old cells no host
  write reaches, so it is not a physical secure-erase guarantee
  for a previously used stick — for sensitive prior data use a
  new stick or the vendor's secure-erase, and do not market the
  wipe as forensic erasure. Space **outside** those partitions
  (unassigned space on a large stick, e.g. ~50 GiB on a 64 GiB
  Kingston) is not touched and may retain recoverable old data;
  the wizard summary says so before `CREATE`. QEMU pattern test
  and real wipe timing on the Kingston/Lenovo are still pending.
  Two paths do **not** get this wipe and must not inherit its
  claim: persistence created later from the GUI
  (`persistence.py:create()` appends in free space, then
  `luksFormat` + `mkfs.ext4` only — prior plaintext in unwritten
  sectors of that extent can survive raw; the standalone
  `persistence/marock-persistence-provision.sh` does overwrite
  whole-partition), and GUI persistence erase
  (`cryptsetup erase`, header crypto-erase only — ciphertext
  remains and a pre-erase header backup + passphrase resurrects
  it). See `docs/encryption.md` remanence section.
- **Header backups resurrect old passphrases.** A LUKS header
  backup plus any passphrase valid when it was taken opens the
  volume; take a fresh backup after every slot change and treat
  old backups as live credentials (see `docs/encryption.md`).
- **Retest required before release:** QEMU wizard e2e + physical
  Lenovo Secure boot with the new fixed parameters, recording GRUB
  prompt delay and initramfs SYSTEM unlock time. Parameters were
  verified against cryptsetup 2.7.0 in this VM; the Tails initrd
  cryptsetup must accept `--pbkdf-force-iterations` for Argon2id
  (standard since cryptsetup 2.1; confirm in the e2e run).
- `encryption/luks2/provision-system-partition.sh` (Agent 10 tool,
  not the installer path) still calibrates with `--iter-time` and
  warns below a 256 MiB actual-memory floor; aligning it to the
  fixed floors is a follow-up for its owner, since its CLI exposes
  `--iter-time-ms` overrides other tests use.
