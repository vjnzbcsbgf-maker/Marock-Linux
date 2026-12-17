# firewall/anti-chupon

Transparent anti-data-drain accounting/alerting. Design: `docs/anti-chupon.md`.
No carrier-billing circumvention, no free-data claims, no Tor bypass.

```sh
# Demo with bundled sample data (expect [ALERT], exit 2):
./anti_chupon.py --proc-net-dev samples/proc_net_dev.txt \
  --nft-json samples/nft_counters.json \
  --conntrack samples/conntrack.txt --ss samples/ss.txt \
  --status-out /tmp/anti-chupon/status.json

# On Marock/Tails (root, counters table loaded):
nft -f anti-chupon-counters.nft
nft -j list counters table inet marock_anti_chupon > /run/ac-nft.json
conntrack -L > /run/ac-ct.txt; ss -tunap > /run/ac-ss.txt
./anti_chupon.py --nft-json /run/ac-nft.json --conntrack /run/ac-ct.txt \
  --ss /run/ac-ss.txt --state /run/marock/anti-chupon/state.json \
  --status-out /run/marock/anti-chupon/status.json

# Tests:
python3 -m unittest discover -s tests -v
```

`anti-chupon-enforce.nft` is optional and NOT loaded by default; read its
header (live `TOR_UID` substitution + Tor/firewall review required).

## Session history, thresholds, GUI data

With `--state`, each run folds a sample into a bounded session history
(`history_limit`, default 288): session tx/rx and blocked totals, window
rates + peaks, alert totals by kind, and the last 60 samples for a GUI
sparkline. State is written atomically at 0600 under `/run` (RAM), holds
counters/rates/alert kinds only -- never destinations -- and dies with
the session. Counter resets (table reload, interface bounce) are
detected and counted from zero instead of producing negative deltas or
silence. `--reset-state` starts a new session; corrupt state restarts
cleanly with a stderr note instead of crashing the accounting.

Threshold alerts (config, 0 = off; see `config.example.json`):
`session_tx/rx_bytes_threshold`, `process_bytes_threshold`,
`rate_bytes_per_sec_threshold`, `blocked_bytes_threshold`, plus the
original background/blocked-packet thresholds. Unknown config keys are
rejected so a typo cannot silently disable an alert. Repeated alerts
aggregate with a `count`. Cleartext-protocol ports (21/23/80/110/143)
flag content readability on top of the non-Tor egress critical.

`status.json` (and stdout) carry GUI-ready `summary` (totals, per-category
counters, blocked totals, severity counts, top processes with tx/rx),
`thresholds` (used/limit/pct/exceeded) and `history`. Destination hashes
are HMAC-SHA256 with a per-session salt from the state file -- an
unsalted IPv4 hash is reversible by enumeration. None of this changes
any rule or makes traffic unmetered: Anti-Chupón makes drain visible,
it never evades carrier billing.
