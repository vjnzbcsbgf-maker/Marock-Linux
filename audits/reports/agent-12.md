# Agent 12 — OverlayFS Engineer: report

## Files changed (only owned paths)
- `rootfs/overlay/README.md` — design: stack, size policy, full-overlay
  behaviour, session cleanup, Tails/live-boot compatibility.
- `rootfs/overlay/marock-overlay.sh` — `plan|mount|teardown|check`,
  `--dry-run`, dangerous-path guards, shellcheck-clean.
- `rootfs/overlay/marock-overlay.conf` — policy defaults for integration.
- `rootfs/overlay/test-overlay-simulation.sh` — simulation test.
- `audits/reports/agent-12.md` — this report.
No git commit/push, no apt, no other paths touched.

## Implementation details
- Secure Mode: OverlayFS over read-only verified squashfs; `upperdir`+
  `workdir` on one fresh tmpfs (`mode=0700,nosuid,nodev`, deliberately not
  `noexec`), `metacopy=off,index=off`. Normal Mode: upstream untouched.
- Size policy: 40% of MemTotal, floor 512 MiB (256 MiB if RAM < 2 GiB),
  cap 4096 MiB, non-configurable hard cap 50% of RAM, `nr_inodes=262144`.
- Volatile/persistent separation: upper is **never** persistent and never
  the persistence volume; live-boot `persistence` parameter must never be
  passed. Persistence = allowlisted bind-mounts applied after the overlay
  (Agent 14). System dirs always volatile. No swap backing.
- Full overlay: writes fail `ENOSPC`, no spill to disk/swap, no auto-grow;
  `check` warns at 70%/90% (exit 1/2) for timer+notification integration;
  manual remount-grow only, ≤50% hard cap; recovery = reboot (clean upper).
- Cleanup: unmount persistence binds, then merged, then upper tmpfs;
  next boot always starts from an empty upper.
- live-boot compatibility: preferred Option A = let live-boot build the
  union, Marock initramfs presents the LUKS2-unlocked, verity-checked
  squashfs and passes `union=overlay overlay-size=<planned>m`
  (live-boot(7): default upper tmpfs is 50% of RAM). Option B = script
  mounts overlay itself; contingency only, since bypassing live-boot risks
  losing live-config behaviour.

## Tests executed (real output)
`shellcheck marock-overlay.sh test-overlay-simulation.sh` → clean.
`./test-overlay-simulation.sh` (real tmpfs+OverlayFS in `unshare -rm`
namespace over temp dirs) → **ALL TESTS PASSED**, exit 0:
```
PASS: 8GiB plan (3276) / 16GiB plan (4096) / 1GiB plan (409)
PASS: percent>50 clamped (4096)
PASS: missing lower rejected / teardown / refused
lower_conf=base-config  merged_conf=session-change  whiteout=deleted
fill=enospc  check_exit=2  persist_after=keep-me
next_session_conf=base-config  next_session_volatile=gone
PASS: lower untouched, merged sees change, delete=whiteout, fill upper,
check critical exit, persistence survives, next session clean,
volatile file gone, lower pristine on disk
```
Host `plan`: MemTotal 8189820 KiB → overlay 3199 MiB.

## Known limitations
- Not boot-tested: no ISO/QEMU run here; simulation is namespace-level,
  lower is a plain directory, not squashfs+dm-verity over LUKS2.
- Whether Tails 7.19's live-boot fork honours `overlay-size=` is unverified
  (documented in upstream live-boot(7)); Agent 02/07 must confirm in the
  Tails tree. Fallback (early remount-resize) is documented, not wired.
- `check` notification/timer and `/tmp` tmpfs policy are specified, not
  integrated (Agents 03/07). Persistence allowlist is Agent 14's.
- RAM remanence after teardown is not addressed here (Agent 13; keep
  upstream Tails memory wipe).

## Remaining risks
- Accidental `persistence`/`swap=true`/`toram` boot params would break
  amnesia/memory budget — bootloader (Agent 06) must pin Secure-Mode params.
- Overlay-full `ENOSPC` can crash apps and lose unsaved work; mitigated by
  warnings + user docs (Agent 28), not eliminated.
- If Option A fails and Option B is used, live-config regressions are the
  main risk; requires full boot test on QEMU + Lenovo (Agents 26/27).
