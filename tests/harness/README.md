# Marock Linux test harness (Agent 27)

One entry point, no dependencies beyond `python3`, `shellcheck`,
`qemu-system-x86_64` and OVMF:

```sh
python3 tests/harness/marock_test.py all                  # shellcheck + dry-runs
python3 tests/harness/marock_test.py all --iso marock.iso --timeout 180 \
    --require-display --keep-artifacts /tmp/marock-boot   # + UEFI boot test
python3 tests/harness/marock_test.py shellcheck --severity info
python3 tests/harness/marock_test.py dry-run
python3 tests/harness/marock_test.py qemu-boot --iso marock.iso \
    --expect 'MAROCK_BOOT_OK' --fail-on 'kernel panic|Kernel panic'
python3 tests/harness/marock_test.py --json report.json all   # machine-readable
python3 tests/harness/marock_test.py --strict all   # SKIP counts as failure
```

Exit codes: `0` pass, `1` fail (or skip under `--strict`), `2` usage /
environment error (missing tool or ISO).

## What each test actually proves

- **shellcheck** — every `*.sh`/`*.bash` file and every extensionless file
  with a shell shebang (initramfs hooks included), severity ≥ warning by
  default. Findings are reported with repo-relative paths in JSON.
- **dry-run** — executes `bash script --dry-run` *only* for scripts that
  literally declare `--dry-run`, or with the exact argv the script owner
  recorded in `dry-run-manifest.json` (`{tmp}`/`{repo}` placeholders).
  cwd and `HOME` are a fresh temp dir, stdin is closed, 30 s timeout.
  This proves the script exits 0 in dry-run mode; it cannot prove the
  script honours dry-run internally. Scripts needing arguments are
  skipped *with the reason in the report* until their owner adds argv —
  the harness never guesses arguments for destructive-capable scripts.
  Manifest entries are strict: unknown keys, empty `argv`, or `argv`
  plus `skip` fail the whole dry-run closed (nothing executes) rather
  than degrading to a bare/guessed invocation. A timeout kills the
  script's whole process group. `qemu-boot` rejects non-positive
  `--timeout`/`--memory` and invalid `--expect`/`--fail-on` regexes
  before booting (a past deadline must never read as a boot pass).
- **qemu-boot** — boots the ISO as a CD-ROM under OVMF (UEFI pflash,
  writable VARS copy), `-nic none` (no network, ever), TCG when `/dev/kvm`
  is absent, KVM when available. Captures serial output and a framebuffer
  screenshot (QEMU monitor `screendump`, analysed for blankness) shortly
  before the timeout, then quits the guest cleanly via the monitor.
  PASS requires: guest still running at timeout (an early clean
  poweroff without a matched `--expect` marker FAILS: clean shutdown
  and fail-closed Secure poweroff are indistinguishable), `--expect`
  regex present and
  `--fail-on` regex absent in serial+QEMU output (when given), and a
  non-blank framebuffer (only with `--require-display`). Without
  `--expect`/`--require-display`, PASS means only "the guest kept running
  for the full window" — weak evidence, and the report says so.
  `--secure-boot` selects the OVMF Secure Boot firmware variant; it does
  not enroll Marock keys, so a remastered ISO is expected to be rejected
  there until a MOK is enrolled (see `docs/BASELINE.md`).

## Self-tests

```sh
cd tests/harness && python3 -m unittest -v test_harness
```

Covers shellcheck pass/fail/skip, dry-run selection + manifest argv/skip,
missing-ISO error, a real QEMU/OVMF boot of a dummy non-bootable ISO
(firmware no-boot screen, screenshot non-blank), `--expect` failure
detection, CLI JSON output and `--strict`. The dummy-ISO test proves the
harness plumbing, **not** that any Marock ISO boots.

## Known limitations

- No `/dev/kvm` on the build VM: TCG boots are slow; use generous
  `--timeout` (≥180 s for a Tails-class ISO) and do not read timing into it.
- Graphical bootloaders write nothing to serial; use `--require-display`
  and inspect the kept screenshot, or add a serial console entry to the
  boot menu for `--expect` markers.
- Dry-run execution trusts scripts to honour `--dry-run`. Review new
  scripts before adding them to the manifest. A malformed
  `dry-run-manifest.json` fails closed (nothing runs), and scripts
  under `.cache/`, `build/out/`, `fixtures/` or `samples/` are never
  dry-run candidates.
- Encrypted-volume, persistence and network-policy behaviour are not
  covered here; they belong to the owning agents' tests under `tests/`
  (boot-integrity, tor-leaks, red-team, hardware) and should be wired
  into `all` once they expose a stable entry point.
