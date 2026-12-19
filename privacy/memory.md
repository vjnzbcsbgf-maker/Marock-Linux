# Memory security — Marock Linux

Owner: Agent 13 (Memory Security Engineer). Status: phase 1–3 design +
live-system checker. Applies to both boot profiles; Secure Mode adds the
LUKS2/dm-verity keys to what is resident in RAM (see `docs/BASELINE.md`).

## 1. What lives in RAM (exposure inventory)

RAM is the session. Anything below is recoverable by an attacker who gets
physical access while the machine runs, or shortly after power loss
(cold boot, §5), unless the shutdown wipe (§4) completed.

| Resident secret / data | Where | Notes |
|---|---|---|
| LUKS2 volume keys (system + persistence) | kernel keyring / dm-crypt | Secure Mode only. The single most valuable target: one key unlocks the whole partition offline. |
| dm-verity root hash, manifest key material | kernel / initramfs residue | Integrity data, not secret, but tampering targets. |
| Tor circuit keys, guard state, DNS cache | tor process heap | Live circuits + entry-guard identity. |
| Browser session: cookies, history in memory, decrypted pages, form data | Tor Browser heap | Fingerprinting is Agent 19; memory residue is ours. |
| Passphrases typed at boot / unlock | initramfs + PAM buffers | Must be wiped after use (`explicit_bzero`-equivalent); never in cmdline, env, or logs (baseline rule). |
| tmpfs overlay (whole writable root) | page cache / tmpfs | Every file written in the session, incl. "deleted" ones until pages are freed and zeroed. |
| Page cache of persistence / USB media | kernel cache | Plaintext of encrypted volumes after decryption. |
| Clipboard, screenshots, thumbnails, recent-files | desktop processes | Often forgotten; covered only by process death + `init_on_free`. |
| Kernel slab / heap residue of freed objects | kernel | Mitigated by `init_on_free=1` (§4), not eliminated for still-allocated objects. |

Consequences: (a) no design may claim RAM is "clean" during a session;
(b) the goal is *no spill to persistent media* (§2–3) and *erasure on
orderly shutdown* (§4); (c) suspend-to-RAM keeps all of the above alive
indefinitely — it is a locked screen, not a shutdown.

## 2. Swap: off by default, ephemeral-encrypted only

**Policy: no swap on any persistent device. Ever.** A swap partition/file
on the host disk or the Marock USB would write plaintext session pages —
including LUKS keys and browser memory — outside the encrypted boundary
and survive shutdown, silently breaking the amnesic model.

- Normal Mode: preserve upstream Tails behavior (no host swap activation;
  live-boot must not run `swapon` on discovered swap — `resume=` and
  auto-swap activation must be absent from the cmdline and initramfs).
- Secure Mode: same, plus the checker (§6) must report FAIL if any
  non-zram swap is active.
- `vm.swappiness` is irrelevant with no swap; do not present lowering it
  as a security control.

### zram (only acceptable swap)

If memory pressure on low-RAM hardware (IdeaPad L340-15API variants ship
with as little as 4–8 GiB) makes swap necessary, the only permitted form
is **zram**: compressed swap that never leaves RAM.

- Still RAM-resident: zram does not reduce cold-boot exposure; it only
  avoids persistent spill. Compressed pages may actually *preserve*
  recognizable plaintext patterns longer.
- If enabled: size ≤ 50 % of RAM, `zstd` or `lz4`, no backing device
  (`backing_dev` must be empty — a zram writeback device reintroduces
  persistent plaintext spill and is forbidden).
- Default remains **off**; enabling zram is a documented user trade-off,
  not a silent default.

### Ephemeral encrypted swap (rejected for v1)

dm-crypt swap with a random per-boot key (Debian `cryptswap` style) is
acceptable in principle but rejected for v1: it needs a writable
partition, adds initramfs complexity, interacts with hibernation (§3),
and zram covers the same need without touching disk. Revisit only with
evidence zram is insufficient on target hardware.

## 3. Hibernation and suspend

- **Hibernation (suspend-to-disk): forbidden.** It writes a full RAM
  image — LUKS keys included — to disk. Even encrypted, it converts a
  minutes-long cold-boot window into a permanent offline target and
  needs a resume path that bypasses the normal authenticated boot.
  Required state: `disk` absent or unused in `/sys/power/state`
  handling, no `resume=`/`resume_offset=` on the cmdline,
  `systemd-hibernate.service` masked, `AllowHibernation=no` in
  `sleep.conf`, lid-close action = shutdown or suspend (never hibernate).
- **Suspend-to-RAM: allowed but documented as unsafe for seizure.**
  RAM stays powered and keys stay live; the lock screen is the only
  barrier and DMA attacks (Agent 23) apply. For high-risk transport:
  shut down. This must be stated in user docs, not buried.
- **Core dumps: disabled.** A core file is a RAM image on disk.
  `kernel.core_pattern` must discard (`|/bin/false` or equivalent) or
  systemd-coredump must be configured `Storage=none`; `ulimit -c 0` for
  the session; `fs.suid_dumpable=0`.

## 4. Memory erasure on shutdown (Tails mechanism, preserved)

Modern Tails does **not** rely on the historical `sdmem`-in-initramfs
wipe. Current upstream design (tails.net, *kernel hardening* / *memory
erasure* design pages, checked 2026-12-16):

1. `init_on_free=1` on the kernel cmdline: freed pages and heap objects
   are zero-filled (with poisoning for some freed memory) **throughout
   the session**, not only at shutdown. Killing a process, unmounting
   tmpfs, or dropping caches therefore erases its memory.
2. Orderly shutdown/reboot frees processes, unmounts tmpfs/overlay and
   drops caches, so by poweroff most RAM has passed through the
   zero-on-free path. Upstream's automated tests verify pattern erasure
   for killed processes, tmpfs unmount, overlay branch and disk caches
   on shutdown.
3. `kernel.kexec_load_disabled=1` prevents replacing the kernel at
   runtime (also blocks a kexec-based wipe — accepted trade-off).

Marock requirements:

- Preserve `init_on_free=1` (and upstream `slab_nomerge`,
  `slub_debug=FZ`, `page_alloc.shuffle=1`) in **both** profiles; the
  checker verifies the cmdline. Removing it to gain performance is a
  release-blocking regression.
- Secure Mode shutdown order: close persistence LUKS → close system
  LUKS (dm-crypt key wipe on device removal) → unmount overlay/tmpfs →
  `drop_caches` → poweroff. Keys must be destroyed *before* the final
  free sweep, and the LUKS passphrase buffer wiped right after unlock.
- Emergency shutdown (USB removal / panic button, if implemented) must
  still attempt the same sequence; a hard power cut gets **no** wipe —
  say so plainly.
- Do not reintroduce an `sdmem` userspace wipe as a claimed guarantee:
  it cannot wipe kernel-resident keys or its own pages, and upstream
  moved away from it. If ever added, it is defense-in-depth only.

Performance note: `init_on_free=1` costs a few percent on
allocation-heavy workloads; acceptable and already paid upstream.

## 5. Cold-boot attacks: real limits

- DRAM retains data seconds-to-minutes after power loss at room
  temperature; cooling (canned air, freezing) extends this to much
  longer. Remanence is physics, not a bug Marock can patch.
- The §4 wipe only helps on **orderly** shutdown. It does nothing
  against: seizure while running, suspend-to-RAM seizure, hard power
  cut followed by immediate cold boot, DMA/FireWire/Thunderbolt reads
  (Agent 23), firmware/SMM implants, or a compromised bootloader that
  captures the passphrase.
- Even after orderly shutdown, erasure is "most memory", not all:
  firmware-reserved regions, GPU memory (Vega 10 shares system RAM on
  the target — framebuffer contents are in the same DIMMs), and pages
  never freed before poweroff may retain residue.
- Memory encryption (AMD SME/SEV) would raise the bar but is not
  reliably available/enabled on Ryzen 7 3700U consumer firmware; do not
  claim it. Check `/proc/cpuinfo` flags (`sme`) on target hardware and
  document the result (Agent 26) before any claim.
- Honest user guidance: shut down fully before transport/seizure risk;
  wait before leaving the machine unattended after shutdown; treat
  suspend as "still on".

## 6. Verification

`scripts/memory/check-memory.sh` — read-only live checker (no root
required; some checks degrade to WARN without it). Verifies: active swap
devices and type, zram presence/backing device, hibernation exposure
(`/sys/power/state`, `resume=` cmdline, masked unit if systemd present),
core-dump configuration, `init_on_free` and related cmdline flags,
`kexec_load_disabled`, ASLR (`randomize_va_space=2`), `kptr_restrict`,
`dmesg_restrict`, tmpfs/overlay mounts. Exit 0 = pass, 1 = FAIL present,
2 = warnings only (with `--strict`, warnings also exit 1).

Exact test that would prove erasure (not runnable in this VM — no
`/dev/kvm`, and the VM's own swap makes it a non-Tails environment):
boot the Marock ISO in QEMU on a KVM host, allocate a known 128 MiB
pattern, shut down orderly, dump guest RAM, grep for the pattern —
mirroring upstream's cucumber memory-erasure scenarios. Repeat for
Secure Mode with persistence unlocked, and a hard-power-cut control
(pattern *expected* to survive; documents the limit).

## 7. Requirements handed to other agents

- Agent 06/07 (bootloader/initramfs): keep `init_on_free=1`; no
  `resume=`; wipe passphrase buffers; shutdown ordering in §4.
- Agent 20 (kernel): confirm `CONFIG_INIT_ON_FREE_DEFAULT_ON` or cmdline
  equivalent, `CONFIG_PAGE_POISONING` status, zram built-in/module.
- Agent 12 (overlay): tmpfs overlay sized so memory pressure does not
  force swap; no disk-backed upperdir in either profile.
- Agent 26 (compatibility): report SME flag, RAM size, suspend behavior
  on the IdeaPad L340-15API.
- Agent 28 (docs): user-facing shutdown/suspend guidance from §3/§5.

## Sources

- Tails design: kernel hardening (`init_on_free=1`, `kexec_load_disabled`)
  — https://www2.tails.net/contribute/design/kernel_hardening/
- Tails cold-boot / memory-erasure design and automated erasure test
  scenarios (nightly cucumber reports), checked 2026-12-16.
- Baseline: `docs/BASELINE.md` (Tails 7.19.1, kernel 6.12.121).
