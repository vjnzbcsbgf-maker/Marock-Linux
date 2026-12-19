# Red-team validation tests (Agent 25)

Defensive, authorized tests against Marock's own artifacts only. Nothing
here attacks third parties, modifies the host, or uses real secrets.

| File | Runs where | Purpose |
|---|---|---|
| `redteam.py` | build VM / CI | RT-01..RT-13 fixture harness: tampered manifest, wrong LUKS2 passphrase, corrupted/truncated squashfs, dm-verity corruption, rollback, ESP plant, wrong signing key, manifest + LUKS-header recovery, netns isolation + nft fixture syntax |
| `net_bypass_guest.sh` | inside booted Marock guest only, as root | direct TCP/UDP-DNS/IPv6 egress must be blocked; optional Tor SOCKS check. Dry-run by default. Probes drop to uid 65534 (not Tor-redirected); as amnesia, TCP/DNS success is inconclusive (exit 3), not a bypass and not a pass |
| `qemu_boot_recovery.sh` | build VM / CI | boot ISO under OVMF, capture serial log, assert marker; recovery-boot checks. `--dry-run` supported |

## Run

```sh
python3 tests/red-team/redteam.py            # full fixture suite
python3 tests/red-team/redteam.py --dry-run  # list cases
bash tests/red-team/net_bypass_guest.sh      # dry-run plan (exit 2)
bash tests/red-team/qemu_boot_recovery.sh --dry-run
bash tests/red-team/qemu_boot_recovery.sh --iso <marock.iso> --timeout 180
python3 -m unittest discover -s tests/red-team   # harness regressions
```

Requirements: python3, openssl, cryptsetup, veritysetup, mksquashfs, nft,
unshare; qemu-system-x86_64 + OVMF for the boot script. The manifest cases
call Agent 09's `tests/boot-integrity/verify_manifest.py` as the reference
verifier; if it is absent those cases fail loudly instead of passing.

Honesty notes: fixture LUKS parameters use reduced Argon2id iter-time for
speed (test-only). RT-09 intentionally documents that LUKS alone does not
detect payload tampering. RT-13 does not prove the guest firewall — only
`net_bypass_guest.sh` inside a real guest (plus Agent 17/18 tests) can.
Cases that cannot run in an environment (missing tool, netlink/unshare
denied) are reported as SKIP and never counted as passed; RT-13
syntax-checks the real `firewall/nftables/marock.nft` template when
netlink permits. `qemu_boot_recovery.sh` without `--expect` passes
only if the guest is still running at timeout (rc 124).
See `audits/red-team.md` for the full plan and `audits/reports/agent-25.md`
for executed results.
