# Agent 02 — Tails Upstream Researcher — Report

## Files changed
- `docs/upstream-tails.md` (new) — verified upstream baseline.
- `audits/reports/agent-02.md` (this report).
- Nothing else edited. No git commit/push, no apt, no upstream code executed.

## Implementation details
Researched only official sources (tails.net, gitlab.tails.net) and documented:
7.19 release + pinned tag/commit, boot loaders and paths, SquashFS/live-boot
rootfs, LUKS2 persistence (`tps`), upstream security assumptions/non-goals,
advisory status, and a modification-points table for the other agents.

## Tests executed and results (real output)
1. `git ls-remote --tags https://gitlab.tails.net/tails/tails.git` (filtered):
   ```
   0ccb6dcd06c511878dabcded422adc2c2937b6a9  refs/tags/7.19
   72cffdbe304008c03d9bafb4224b57b6200c7568  refs/tags/7.19^{}
   752411410de34b2db1146673c43fd69c60c3309c  refs/tags/7.18^{}
   ```
2. `git ls-remote --heads …`: `stable` =
   `3967b1530e4622615334a8a28d301a262e2608b3` (= remote HEAD, already past
   7.19), `master` = `819dbf842d2a6af89e0aa4c86c2ba5beaf86c7e8`, plus `devel`.
3. Blob-less no-checkout clone of tag 7.19 (read-only inspection, nothing
   executed): HEAD `72cffdbe…`, "Mark Tails 7.19 as released.",
   2026-12-08; top-level tree contains `auto/ config/ vagrant/ Rakefile
   wiki/ features/ …` as expected.
4. Official web checks: tails.net news lists 7.19 (2026-12-08, Tor Browser
   16.0.4, Tor 0.4.9.18, kernel 6.12.121); security/fixed index's newest entry
   is "Known security vulnerabilities in Tails 7.18" (2026-12-06), fixed by
   7.19; no 7.19 advisory published as of 2026-12-16.

## Known limitations
- ISO internals (SquashFS/initrd contents) not inspected; design pages may lag
  code — re-confirm paths against pinned commit `72cffdbe…` when writing the
  source overlay.
- Advisory absence for 7.19 is not proof of safety; upstream ships security
  fixes roughly every two weeks.

## Remaining risks
- Pinning `stable` instead of the 7.19 tag would silently change the base.
- Upstream system partition is unencrypted FAT32 with no boot-time integrity
  check; Marock Secure Mode must add LUKS2 + dm-verity + signed manifest and
  re-test everything — upstream guarantees do not transfer.
- Remastering breaks Secure Boot signatures without an enrolled Marock MOK,
  and upstream IUK auto-upgrades will not fit a remastered image.
