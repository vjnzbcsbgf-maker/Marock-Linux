# Marock Linux release signing key

**Status: no real release key exists yet, and no release is signed.**
Nothing in this directory is a key. Do not generate the release key on
a build machine, in CI, or in an agent session — only Mario, offline,
following `docs/product/release-signing-ceremony.md` step by step
(air-gapped generation, encrypted backups, rotation, revocation).

## Scheme (decided, one key for everything)

- **Ed25519 raw signatures via OpenSSL** (64-byte detached `.sig`
  files) — the same scheme `updates.py` verifies in-image. The earlier
  GPG (`.asc`) and minisign proposals are superseded; there is no GPG
  release key and `MAROCK_GPG_KEY_ID` no longer exists.
- The key signs `SHA256SUMS`, `release-metadata.json`, and the update
  manifest envelope (`update-manifest.json`). `SHA256SUMS` must contain
  a line for every published binary — ISO **and** installer `.img` —
  before signing — for a split artifact that means every
  `.part-NN` line plus the reassembled whole; the
  metadata/verify tooling describes the ISO only,
  so an `.img` without a sums line stays unauthenticated even in a
  signed release (see `releases/README.md` step 2). Signing tool:
  `scripts/release/sign-release.sh`; user verification:
  `scripts/release/verify-release.sh` (signatures required by default,
  public key pinned by fingerprint).
- `key_id` format: `marock-release-<year>`. Fingerprint: SHA-256 of
  the DER public key (64 hex) — the trust anchor users confirm
  out-of-band.
- The public key will live here as `marock-release-<year>.pub` and be
  pinned in the image as `/etc/marock/release-key.pub` +
  `/etc/marock/release-key.id`. The private key never enters git, CI,
  or any workspace; it exists only on Mario's offline encrypted
  backups.
- Rotation ≈ every 2 years; revocation = public notice + new ceremony
  + new image pin (raw Ed25519 has no CRL). Full procedure in the
  ceremony doc. Retired/revoked public keys stay in this directory so
  historical releases remain verifiable, with their status recorded
  below.

## Key record

| Field | Value |
|---|---|
| Key ID | _none yet_ |
| Fingerprint (SHA-256 of DER pubkey) | _none yet_ |
| Public key file | _—_ |
| Created | _—_ |
| Status | _no key; all releases unsigned_ |
| Rotation due | _— (set at ceremony, ≈ +2 years)_ |
| Backups | _— (record count + generic location only, never passphrases)_ |

When the ceremony is done, fill this table, publish the fingerprint
in at least two independent places (this repo + project site/README),
and only then may a release call itself signed.
