# Agent 27 — Automated Testing Engineer: report (2026-12-16)

## Files changed (only owned paths)
- `tests/harness/marock_test.py` — the harness (Python 3, stdlib only).
- `tests/harness/test_harness.py` — 8 self-tests (unittest).
- `tests/harness/dry-run-manifest.json` — per-script dry-run contract.
- `tests/harness/README.md` — usage, what each test proves, limitations.
- `audits/reports/agent-27.md` — this report.

No git commit/push, no apt. Tools used as found: QEMU 8.2.2, OVMF
(`/usr/share/OVMF/OVMF_CODE_4M.fd` + `OVMF_VARS_4M.fd`, secboot variant
present), ShellCheck 0.9.0, Python 3.12.3. No `/dev/kvm` on this VM.

## Implementation details
Subcommands `shellcheck | dry-run | qemu-boot | all`, `--json PATH`
machine-readable report, `--strict` (SKIP = failure), exit codes
0 pass / 1 fail / 2 usage-or-environment error.

- **shellcheck**: discovers `*.sh`/`*.bash` plus extensionless files with a
  shell shebang (initramfs hooks included), severity ≥ warning by default,
  findings with repo-relative paths in JSON.
- **dry-run**: runs `bash script --dry-run` only for scripts that literally
  declare `--dry-run`, or with the exact argv recorded in
  `dry-run-manifest.json` (`{tmp}`/`{repo}` placeholders). cwd/`HOME` = fresh
  temp dir, stdin closed, 30 s timeout, minimal env. Scripts needing
  arguments are skipped with the reason in the report until their owner adds
  argv; the harness never guesses arguments for destructive-capable scripts.
- **qemu-boot**: ISO as CD-ROM, OVMF via pflash (read-only CODE, writable
  VARS copy), `-nic none` (no network ever), TCG here / KVM when available,
  `--secure-boot` selects the OVMF secboot firmware (no key enrollment).
  Captures serial log + QEMU output, takes a framebuffer `screendump` via
  the QEMU monitor shortly before timeout and analyses it for blankness
  (PPM parse: size, sampled unique colours, non-black fraction), then quits
  the guest cleanly via the monitor. PASS requires: no early QEMU error
  exit, `--expect` regex present / `--fail-on` regex absent (when given),
  non-blank framebuffer (only with `--require-display`). Without those
  flags PASS means only "guest kept running the full window" — stated in
  the output and README as weak evidence.

## Tests executed and real results

Self-tests (`cd tests/harness && python3 -m unittest -v test_harness`):
**8/8 OK in ~33 s** — shellcheck clean/dirty/empty-repo, dry-run selection
(undeclared script never executed), manifest argv + skip, missing-ISO
error, real QEMU/OVMF boot of a dummy ISO, `--expect` failure detection,
CLI JSON + `--strict`. (First run: 6/7 — the "dirty" fixture was only
info-level SC2086, below the warning threshold; fixture fixed to SC2164,
and a QEMU stdout ResourceWarning fixed. Reported here, not hidden.)

Harness against the live repo (other agents' work landing in parallel):
```
$ python3 tests/harness/marock_test.py all
[FAIL ] shellcheck: 41 script(s), 1 finding(s) at severity>=warning
[PASS ] dry-run: 10 dry-run(s), 0 failed, 31 skipped
EXIT=1
```
- The 1 shellcheck finding is real and belongs to Agent 07:
  `initramfs/lib/marock-common.sh:1` SC2148 (error) — no shebang/shell
  directive in a sourced library. Fix: add `# shellcheck shell=sh`.
  I did not edit another agent's file.
- First dry-run pass (before the manifest) ran 23 scripts: 10 pass,
  13 fail — of which 12 were "required arguments missing" (not bugs) and
  one was `scripts/memory/check-memory.sh` reporting `3 fail, 4 warn` on
  this build VM (a host check, not a dry-run; Agent 13 should confirm
  whether those 3 fails are expected off-Tails). Those 13 are now
  classified in `dry-run-manifest.json` with reasons, visible in JSON.
- 10 dry-runs pass today, incl. `build/scripts/{fetch-verify,inspect-iso,
  remaster,verify-reproducible}.sh`, `boot/grub/generate-grub-cfg.sh`,
  `initramfs/tests/run-tests.sh`, `kernel/lsm/tests/test-lsm-enforcement.sh`,
  `rootfs/overlay/test-overlay-simulation.sh`,
  `tests/red-team/qemu_boot_recovery.sh`.

QEMU boot plumbing proof (dummy 1 MiB zero ISO — proves the harness, NOT
that any Marock ISO boots; no Marock ISO existed yet):
```
$ python3 tests/harness/marock_test.py qemu-boot --iso /tmp/dummy.iso \
    --timeout 20 --memory 1024 --require-display \
    --keep-artifacts /tmp/marock-boot-artifacts
[PASS ] qemu-boot: guest still running at 20s timeout; framebuffer non-blank
accel=tcg, ran 20.54s, screenshot 1280x800, 4 sampled colours,
non-black fraction 0.0071; serial log shows OVMF BdsDxe "Not Found" for
the dummy DVD-ROM then the UEFI Interactive Shell — serial capture works.
```

## Known limitations
- No Marock ISO existed during this run: qemu-boot is proven against a
  dummy ISO and firmware screen only. First real ISO must be run with
  `--timeout 180+ --require-display` (TCG is slow) and ideally a serial
  `--expect` marker from the boot menu.
- Graphical GRUB writes nothing to serial; without a serial console entry,
  boot evidence is screenshot + liveness only.
- Dry-run trusts scripts to honour `--dry-run`; it proves exit-0, not
  absence of side effects. Review new scripts before manifesting them.
- `--secure-boot` does not enroll a Marock MOK; a remastered ISO should be
  *rejected* there until enrollment exists (per BASELINE.md) — that
  rejection is itself a testable expectation once an ISO exists.
- Encrypted-volume, persistence and network-policy tests live with their
  owning agents (`tests/boot-integrity`, `tests/tor-leaks`,
  `tests/red-team`, `tests/hardware`); wire them into `all` once they
  expose a stable entry point. Not simulated here.

## Remaining risks
- 31/41 scripts currently skip dry-run (18 undeclared + 13 manifest skips):
  coverage depends on owners adding argv to the manifest. `--strict` in CI
  would force the issue once the chief decides the repo is ready for it.
- A script that ignores `--dry-run` would execute for real in a temp
  cwd/HOME with the invoking user's privileges. Mitigations in place
  (declaration requirement, manifest review, timeout, closed stdin) reduce
  but do not eliminate this; running the harness in a throwaway VM/user
  for untrusted changes is recommended.
- TCG-only boot tests cannot validate Lenovo IdeaPad L340-15API hardware,
  Secure Boot enrollment, or LUKS2 unlock timing (Argon2id under TCG will
  be far slower than hardware — do not tune parameters from these runs).
