# Agent 13 — Memory Security Engineer: report

## Files changed
- `privacy/memory.md` (new) — RAM exposure inventory, swap/zram policy,
  hibernation/suspend/core-dump policy, Tails shutdown-erasure mechanism,
  cold-boot limits, verification plan, requirements for other agents.
- `scripts/memory/check-memory.sh` (new, executable) — read-only live checker.
- `scripts/memory/README.md` (new).
- `audits/reports/agent-13.md` (this report).
No other paths touched. No git commit/push, no apt.

## Implementation details
- Policy: no persistent swap ever (FAIL in checker); zram the only
  permitted swap (≤50 % RAM, no `backing_dev`, off by default);
  ephemeral dm-crypt swap rejected for v1 with rationale.
- Hibernation forbidden (RAM image incl. LUKS keys to disk; resume path
  bypasses authenticated boot): no `resume=`, `systemd-hibernate`
  masked, `AllowHibernation=no`. Suspend-to-RAM allowed but documented
  as "still on". Core dumps must be discarded.
- Shutdown erasure = preserve upstream Tails mechanism: `init_on_free=1`
  zero-on-free throughout the session + orderly shutdown freeing
  processes/tmpfs/caches (verified against tails.net kernel-hardening
  design page, 2026-12-16). Historical `sdmem` wipe explicitly not
  claimed. Secure Mode shutdown ordering specified (close LUKS devices
  before final free sweep; wipe passphrase buffers after unlock).
- Cold-boot limits stated honestly: remanence seconds–minutes (longer
  cooled), wipe only on orderly shutdown, GPU/shared-RAM and
  firmware-reserved residue, no SME claim on Ryzen 7 3700U without
  hardware evidence.
- Checker: bash, `set -euo pipefail`, `--strict`/`--dry-run`/`--help`,
  PASS/WARN/FAIL lines, exit 0/1/2. Checks swap type + zram backing
  device, cmdline `init_on_free=1` and `resume=`, `/sys/power/state`,
  hibernate unit state, `core_pattern`, `suid_dumpable`,
  `kexec_load_disabled`, ASLR, `kptr_restrict`, `dmesg_restrict`,
  tmpfs/overlay presence.

## Tests executed
1. `shellcheck scripts/memory/check-memory.sh` → clean (`SHELLCHECK_OK`).
2. `./scripts/memory/check-memory.sh` on this workspace VM → exit 1 with
   3 FAIL / 4 WARN, correctly detecting that the VM is **not** a Marock
   session: persistent swap `/dev/loop0`, no `init_on_free=1`,
   `core_pattern=core`; warnings for unreadable `/sys/power/state`,
   hibernate unit `static`, `kexec_load_disabled=0`, `kptr_restrict=1`.
   Passes: no `resume=`, `suid_dumpable=0`, ASLR=2, `dmesg_restrict=1`,
   tmpfs/overlay present.
3. `--help` → usage printed, exit 0.

## Test results
Checker behaves as specified on a non-compliant host (real output above,
summarized). A compliant-host run and the QEMU pattern-erasure test
(128 MiB known pattern → orderly shutdown → guest RAM dump → grep,
mirroring upstream cucumber scenarios) cannot run here: no `/dev/kvm`
in this VM and no Marock image yet. Exact procedure documented in
`privacy/memory.md` §6.

## Known limitations
- Checker is heuristic: cannot verify dm-crypt swap encryption, LUKS key
  wiping, or passphrase-buffer hygiene from userspace; `core_pattern`
  pipe handlers only WARN (needs coredump config inspection).
- Erasure guarantee is upstream's, not yet re-verified on a Marock build.
- zram compression may preserve recognizable plaintext patterns in RAM;
  documented, default off.

## Remaining risks
- Cold boot / seizure while running or suspended: unmitigated by design;
  user guidance required (Agent 28).
- Secure Mode adds LUKS volume keys to RAM — highest-value target;
  shutdown ordering must be implemented by Agents 06/07/10 and audited.
- If overlay/tmpfs sizing (Agent 12) is too small, memory pressure will
  create pressure to enable swap — policy must hold.
- SME availability on target Lenovo unknown until Agent 26 checks.
