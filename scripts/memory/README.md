# scripts/memory

- `check-memory.sh` — read-only live-system memory-security checker
  (swap/zram, hibernation, core dumps, `init_on_free`, hardening sysctls).
  Usage: `./check-memory.sh [--strict] [--dry-run]`
  Exit: 0 pass / 1 fail / 2 warnings only. Design rationale:
  `../../privacy/memory.md`.
