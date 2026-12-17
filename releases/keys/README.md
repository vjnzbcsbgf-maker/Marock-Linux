# Marock Linux release signing key

**Status: no real release key exists yet.** Nothing in this directory is a
key, and no release may claim to be signed until this file records a real
public key and fingerprint. Do not generate the release key on a build
machine or in an agent session.

## Procedure when the project is ready (release manager, offline)

1. On an offline machine, generate an Ed25519 signing key dedicated to
   Marock releases (not a personal key), with a strong passphrase and an
   expiry date (suggested: 2 years, renewed deliberately).
2. Export the **public** key as `marock-release-key.asc` into this directory.
   The private key never enters git, CI, or this workspace.
3. Record here: key ID, full fingerprint, creation/expiry dates, and the
   revocation-certificate location (offline).
4. Publish the fingerprint in at least two independent places (this repo and
   the GitHub Release notes) so users can cross-check.
5. Sign releases with `scripts/release/sign-release.sh`
   (`MAROCK_GPG_KEY_ID=<keyid>`), which produces detached armored signatures
   `SHA256SUMS.asc` and `release-metadata.json.asc`.

## Key record

| Field | Value |
|---|---|
| Key ID | _none yet_ |
| Fingerprint | _none yet_ |
| Created / expires | _—_ |
| Public key file | _—_ |
