# Volatile OverlayFS design — Agent 12

Secure Mode only. **Normal Mode is untouched upstream Tails** (its own
live-boot union, its own defaults).

## Stack (Secure Mode)

```
merged /            OverlayFS: lowerdir=<verified squashfs, ro>
                               upperdir=/run/marock/overlay/upper (tmpfs)
                               workdir =/run/marock/overlay/work  (same tmpfs)
  └─ bind mounts    allowlisted persistence dirs ONLY (Agent 14), applied
                    after the overlay, e.g. ~/Persistent
lower               squashfs on dm-verity over LUKS2 (Agents 10/11), ro
```

Rules that are not negotiable:

- **Upper is always fresh tmpfs, never disk.** Never the persistence volume,
  never reused across sessions. Making the upper persistent (Debian
  live-boot's `persistence` mode) would persist *system* changes — malware,
  config tampering — and destroy amnesia and the verified-root guarantee.
  Therefore Marock must **never pass live-boot's `persistence` parameter**.
- **Persistence ≠ upper.** Only allowlisted user-data directories are
  bind-mounted over the merged tree after the overlay is up (Agent 14 owns
  the list). `/etc`, `/usr`, `/var/lib` (except explicit allowlist entries),
  credentials stores etc. are always volatile.
- **No swap backing, ever** (Tails already disables swap; tmpfs pages must
  never reach disk). Coordinate with Agent 13.
- `upperdir` and `workdir` on the **same** tmpfs (kernel requirement),
  mounted `mode=0700,nosuid,nodev`. Deliberately **not** `noexec`: copied-up
  system binaries/scripts must stay executable through the merged mount.
  Overlay options `metacopy=off,index=off` (fresh upper each boot; less
  xattr surface). `volatile` overlay option rejected: pointless on tmpfs.

## Size policy (`marock-overlay.conf`, `marock-overlay.sh plan`)

| Rule | Value | Why |
|---|---|---|
| Default | 40% of MemTotal | upstream live-boot default is 50%; leave headroom |
| Floor | 512 MiB (256 MiB if RAM < 2 GiB) | session must function on small machines |
| Cap | 4096 MiB | tmpfs must not starve Tor Browser/apps on big-RAM machines |
| Hard cap | 50% of RAM, not configurable | a config typo must not OOM the system |
| Inodes | `nr_inodes=262144` | bound inode-exhaustion DoS |

Examples (verified by test): 8 GiB → 3276 MiB; 16 GiB → 4096 MiB (cap);
1 GiB → 409 MiB. Total volatile budget: overlay + separate `/tmp` tmpfs
(recommend `size=25%,cap 2 GiB,nosuid,nodev,noexec`, integration Agents
03/07 — note some apps exec helpers from `/tmp`; test before enforcing
`noexec`) + systemd `/run` should stay ≲ 60% of RAM. Downloads belong in
persistence, not in the overlay; document this for users (Agent 28).

## When the overlay fills up

- Writes/copy-ups fail with `ENOSPC`. Apps may crash or lose unsaved work.
  The lower (verified system) is **not** corrupted; nothing spills to disk
  or swap — that is the point, and it is also the failure mode.
- **No automatic growth** beyond policy (memory-pressure/DoS). Manual,
  explicit growth only: `mount -o remount,size=<new> /run/marock/overlay`,
  never above the 50% hard cap; shrinking below current use fails.
- Early warning: `marock-overlay.sh check` exits 0/1/2 at <70% / ≥70% /
  ≥90% used, for a systemd timer + desktop notification (integration
  Agents 03/07; not wired yet). Message tells the user: save to encrypted
  persistence, delete files, or reboot into a clean session.
- Recovery is reboot: fresh empty upper. There is no "repair" of a full
  volatile overlay, by design.

## Session cleanup

1. Unmount persistence bind-mounts first (flush to LUKS2 volume, Agent 14).
2. `marock-overlay.sh teardown` unmounts merged, then the upper tmpfs;
   contents vanish with the mount. Overwriting tmpfs files before unmount
   adds nothing (pages are freed, not erased) — RAM remanence / cold-boot
   and Tails' memory-wipe-on-shutdown are Agent 13's domain; Secure Mode
   must keep that upstream mechanism.
3. Next boot always creates a brand-new empty upper. A session can never
   inherit files, whiteouts or config from a previous one (test-verified).

## Compatibility with Tails / live-boot

Upstream facts (Debian live-boot(7); Tails ships a fork — Agent 02 must
confirm each item against the Tails 7.19 tree before integration):

- live-boot activates with `boot=live`, union defaults to `overlay`
  (`union=overlay`), upper is tmpfs by default, sized by `overlay-size=`
  (suffix `%`/`k`/`m`/`g`; default 50% of RAM); older `ramdisk-size=`
  also exists.
- **Preferred Secure-Mode integration (Option A): let live-boot build the
  union.** Marock's initramfs (Agent 07) unlocks LUKS2, verifies dm-verity
  (Agents 08/11), then presents the verified squashfs to live-boot as the
  live media and passes `union=overlay overlay-size=<planned>m` from
  `marock-overlay.sh plan`. This preserves upstream live-config behaviour
  (user creation, Tor setup, amnesia) instead of reimplementing it.
  - Risk to verify: if Tails' live-boot fork ignores `overlay-size=`,
    fall back to a post-union `mount -o remount,size=…` on the overlay
    tmpfs **before** the user session starts (shrinking only works while
    usage is below the target — do it early or not at all).
  - Never pass `persistence`, `swap=true` or `toram` in Secure Mode
    (`toram` would also copy the system image into RAM and change the
    memory budget entirely).
- **Option B (this directory's `mount` subcommand): Marock mounts the
  overlay itself** before `switch_root`. Only if Option A proves
  impossible: bypassing live-boot means reimplementing/replicating its
  live-config contract, a large regression risk. The script exists for
  that contingency and as the executable specification/test vehicle.
- Tails' own Persistent Storage is **not** live-boot persistence; it is
  bind-mounted selected directories — the same pattern adopted here.
  Marock persistence stays a separate LUKS2 volume (BASELINE.md), so
  Normal and Secure persistence must not be silently shared.

## Files

- `marock-overlay.sh` — `plan|mount|teardown|check`, `--dry-run` for
  destructive ops, path guards, `set -eu`, shellcheck-clean.
- `marock-overlay.conf` — policy defaults for initramfs/systemd integration.
- `test-overlay-simulation.sh` — plan-policy checks + real tmpfs/OverlayFS
  simulation in a user+mount namespace (`unshare -rm`) over temp dirs:
  lower pristine, whiteouts, persistence bind surviving teardown, ENOSPC
  on fill, `check` critical exit, clean next session.
