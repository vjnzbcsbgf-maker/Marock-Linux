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
