# Anti-Chupón — transparent anti-data-drain layer

> **Design/model document** (Tails 7.19 baseline; current base 7.19.1).
> Present-tense statements describe the intended model; implementation
> is experimental and not yet leak-/hardware-tested end to end. Current
> state: `README.md` honest limits.

*Agent 16. Binds to `docs/BASELINE.md`: Tails' Tor enforcement is preserved
untouched; Anti-Chupón only accounts, detects and alerts on top of it.*

## What "Anti-Chupón" means here (and what it does not)

"Chupón" (data-sucker) tools in the wild often promise free mobile data by
abusing carrier zero-rating, DNS tunneling or billing loopholes. **Marock
does none of that.** No free data, no carrier-billing circumvention, no
defeating telecommunications access controls — ever. Anti-Chupón is the
legitimate inverse: a transparent layer that shows the user exactly which
bytes left the machine, through which interface and process, flags traffic
nobody asked for (background "data drain"), and makes blocked traffic
visible instead of silent.

## Architecture

```
 /proc/net/dev ──────────────┐  per-interface rx/tx bytes+packets
 nft -j list counters ───────┤  named counters (incl. ac_blocked_*)
 conntrack -L ───────────────┤  per-flow bytes (orig+reply), dst, dport
 ss -tunap ──────────────────┘  socket -> process attribution
                │
        anti_chupon.py  (stdlib-only Python, no network I/O, no telemetry)
                │
   JSON report + indicator file /run/marock/anti-chupon/status.json
   state: [OK] | [ALERT] | [BLOCKED]   exit: 0 | 2 | 2
```

Components in `firewall/anti-chupon/`:

| File | Role |
|---|---|
| `anti_chupon.py` | Parser + detector + indicator (see `--help`) |
| `anti-chupon-counters.nft` | Accounting-only nftables table (policy accept, priority −10, drops nothing) — safe to load |
| `anti-chupon-enforce.nft` | **Optional, not loaded by default**: default-deny additions (cleartext DNS/DoT from non-Tor UID, IPv6 egress) with `ac_blocked_*` counters. Requires live `TOR_UID` substitution and Agent 17/18 review on a real Tails boot |
| `config.example.json` | Thresholds / allowlists |
| `samples/`, `tests/` | Documentation-range sample data (TEST-NET) + 12 unit tests |

## Detection rules

- `CLEARTEXT_DNS` (critical): egress to port 53/853 not owned by Tor.
- `NON_TOR_EGRESS` (critical): any non-local flow not owned by the Tor
  process. Local/LAN destinations (incl. Tor SOCKS on 127.0.0.1:9050) are
  ignored.
- `IPV6_EGRESS` (warning): IPv6 egress outside Tor (Tails model is Tor).
- `BACKGROUND_DRAIN` (warning): unknown/unattributed process moved ≥
  threshold (default 1 MB) in the window.
- `BLOCKED_TRAFFIC` (warning): an `ac_blocked_*` counter grew since the
  previous snapshot (`--state`) — the user sees *that* something was
  blocked, how many packets/bytes, never silently.

Indicator precedence: critical alert → `[ALERT]`; else blocked-only →
`[BLOCKED]`; else `[OK]`. A desktop widget should poll `status.json`.

## Privacy of the accounting itself

Destination IPs are SHA-256-hashed (12 hex chars) by default;
`--show-destinations` is a local-debugging opt-out. Reports live in tmpfs
(`/run/...`) in the live session and are never transmitted. Accounting
must not become a browsing-history log: keep retention session-only.

## Honest limitations

- **Per-process bytes are best-effort**: conntrack has no PID; attribution
  joins flows to `ss` sockets at snapshot time. Short-lived flows between
  snapshots land in `unknown` (which is itself a detection signal). Exact
  per-UID accounting needs nftables `meta skuid` counters per known UID or
  eBPF — future work, not claimed here.
- Counters table priority −10 counts packets Tails later drops; that is
  intentional (attempted drain is visible), so `ac_out_*` ≠ bytes that
  actually left the wire. Interface counters are the wire truth.
- `anti-chupon-enforce.nft` is **unvalidated on Tails**: a wrong Tor UID
  would break Tor. It must be syntax-checked (`nft -c`) and boot-tested on
  the Lenovo target before any default enablement. In this workspace VM,
  `nft -c` fails with `Unable to initialize Netlink socket: Operation not
  permitted`, so even syntax validation is pending a privileged host.
- DNS-over-HTTPS to port 443 is indistinguishable from HTTPS at this layer;
  Tor enforcement (Agent 17/18) is the control, Anti-Chupón only reports.
- No protection against compromised firmware/hardware or a malicious
  network observing Tor usage itself (traffic analysis) — out of scope.
