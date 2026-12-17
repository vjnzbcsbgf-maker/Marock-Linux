#!/usr/bin/env python3
"""Marock Anti-Chupon: transparent anti-data-drain accounting and alerting.

Reads interface counters (/proc/net/dev), nftables named counters
(`nft -j list counters`), conntrack flows (`conntrack -L -o extended` or
/proc/net/nf_conntrack text) and socket->process mapping (`ss -tunap`).
It NEVER changes firewall rules, never bypasses Tor, and provides no
carrier-billing circumvention. Enforcement stays with Tails' Tor firewall;
this layer accounts, detects unexpected/background traffic, and publishes a
clear OK / ALERT / BLOCKED indicator.

Privacy: destination addresses are hashed by default (--show-destinations
to opt out, for local debugging only). No telemetry, no network I/O.
Exit codes: 0 = OK, 2 = alerts present, 1 = usage/parse error.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

DEFAULT_CONFIG = {
    # Processes allowed to talk to the network directly (Tor itself).
    "tor_processes": ["tor"],
    # Processes expected to only use Tor SOCKS; direct egress from them alerts.
    "known_processes": ["tor", "firefox", "thunderbird", "NetworkManager",
                        "wpa_supplicant", "dhclient", "systemd-resolved"],
    "dns_ports": [53, 853],
    "background_bytes_threshold": 1_000_000,   # per window, unknown process
    "blocked_packets_threshold": 1,            # any blocked packet is shown
    "local_networks": ["127.0.0.0/8", "::1/128", "169.254.0.0/16",
                       "fe80::/10", "10.0.0.0/8", "172.16.0.0/12",
                       "192.168.0.0/16"],
}


@dataclass
class InterfaceCounters:
    name: str
    rx_bytes: int
    rx_packets: int
    tx_bytes: int
    tx_packets: int


@dataclass
class Flow:
    proto: str
    dst: str
    dport: int | None
    bytes_total: int
    process: str | None = None


@dataclass
class Alert:
    kind: str
    severity: str  # info | warning | critical
    detail: str
    process: str | None = None
    dst_hash: str | None = None
    bytes_total: int = 0


@dataclass
class Report:
    state: str  # OK | ALERT | BLOCKED
    indicator: str
    interfaces: list = field(default_factory=list)
    nft_counters: dict = field(default_factory=dict)
    per_process_bytes: dict = field(default_factory=dict)
    alerts: list = field(default_factory=list)


def hash_dst(dst: str) -> str:
    return hashlib.sha256(dst.encode()).hexdigest()[:12]


def parse_proc_net_dev(text: str) -> list[InterfaceCounters]:
    out = []
    for line in text.splitlines():
        if ":" not in line:
            continue
        name, _, rest = line.partition(":")
        nums = rest.split()
        if len(nums) < 16 or not nums[0].isdigit():
            continue
        out.append(InterfaceCounters(name.strip(), int(nums[0]), int(nums[1]),
                                     int(nums[8]), int(nums[9])))
    return out


def parse_nft_json(obj: dict) -> dict[str, dict]:
    """Extract named counters from `nft -j list counters` output."""
    counters: dict[str, dict] = {}
    for entry in obj.get("nftables", []):
        c = entry.get("counter")
        if isinstance(c, dict) and "name" in c:
            counters[c["name"]] = {"packets": int(c.get("packets", 0)),
                                   "bytes": int(c.get("bytes", 0))}
    return counters


_CT_KV = re.compile(r"(\w+)=(\S+)")


def parse_conntrack(text: str) -> list[Flow]:
    """Parse `conntrack -L` / nf_conntrack lines (original+reply bytes)."""
    flows = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        proto = next((p for p in parts if p in ("tcp", "udp", "icmp", "icmpv6")), None)
        if proto is None:
            continue
        kv = _CT_KV.findall(line)
        dsts = [v for k, v in kv if k == "dst"]
        dports = [v for k, v in kv if k == "dport"]
        byte_vals = [int(v) for k, v in kv if k == "bytes" and v.isdigit()]
        if not dsts:
            continue
        flows.append(Flow(proto=proto, dst=dsts[0],
                          dport=int(dports[0]) if dports and dports[0].isdigit() else None,
                          bytes_total=sum(byte_vals)))
    return flows


_SS_PROC = re.compile(r'users:\(\("([^"]+)"')


def parse_ss(text: str) -> dict[str, str]:
    """Map peer 'ip:port' (and '[ipv6]:port') -> process name from `ss -tunap`."""
    mapping: dict[str, str] = {}
    for line in text.splitlines():
        m = _SS_PROC.search(line)
        if not m:
            continue
        cols = line.split()
        if len(cols) >= 6:
            mapping[cols[5]] = m.group(1)  # Peer Address:Port column
    return mapping


def attribute_flows(flows: list[Flow], ss_map: dict[str, str]) -> list[Flow]:
    for f in flows:
        if f.dport is None:
            continue
        for key in (f"{f.dst}:{f.dport}", f"[{f.dst}]:{f.dport}"):
            if key in ss_map:
                f.process = ss_map[key]
                break
    return flows


def _is_local(dst: str, networks: list[str]) -> bool:
    try:
        ip = ipaddress.ip_address(dst)
    except ValueError:
        return False
    return any(ip in ipaddress.ip_network(n, strict=False) for n in networks)


def evaluate(flows, nft_counters, config, prev_counters=None,
             show_destinations=False) -> tuple[list[Alert], dict]:
    alerts: list[Alert] = []
    per_process: dict[str, int] = {}
    for f in flows:
        per_process[f.process or "unknown"] = \
            per_process.get(f.process or "unknown", 0) + f.bytes_total
        if _is_local(f.dst, config["local_networks"]):
            continue
        dst_ref = f.dst if show_destinations else None
        dh = None if show_destinations else hash_dst(f.dst)
        is_tor = f.process in config["tor_processes"]
        try:
            is_v6 = ipaddress.ip_address(f.dst).version == 6
        except ValueError:
            is_v6 = ":" in f.dst
        if f.dport in config["dns_ports"] and not is_tor:
            alerts.append(Alert("CLEARTEXT_DNS", "critical",
                                f"DNS port {f.dport} egress outside Tor"
                                + (f" to {dst_ref}" if dst_ref else ""),
                                f.process, dh, f.bytes_total))
        elif not is_tor:
            alerts.append(Alert("NON_TOR_EGRESS", "critical",
                                f"{f.proto} egress not owned by Tor"
                                + (f" to {dst_ref}:{f.dport}" if dst_ref else ""),
                                f.process, dh, f.bytes_total))
        if is_v6 and not is_tor:
            alerts.append(Alert("IPV6_EGRESS", "warning",
                                "IPv6 egress outside Tor (Tails model is IPv4/Tor)",
                                f.process, dh, f.bytes_total))
        if f.process is None or f.process not in config["known_processes"]:
            if f.bytes_total >= config["background_bytes_threshold"]:
                alerts.append(Alert("BACKGROUND_DRAIN", "warning",
                                    f"unknown process moved {f.bytes_total} B in window",
                                    f.process, dh, f.bytes_total))
    # Blocked-traffic counters: any ac_blocked_* counter growing means the
    # default-deny layer stopped something -> surface it, do not hide it.
    for name, cur in sorted(nft_counters.items()):
        if not name.startswith("ac_blocked"):
            continue
        prev = (prev_counters or {}).get(name, {"packets": 0, "bytes": 0})
        d_pkts = cur["packets"] - prev["packets"]
        d_bytes = cur["bytes"] - prev["bytes"]
        if d_pkts >= config["blocked_packets_threshold"]:
            alerts.append(Alert("BLOCKED_TRAFFIC", "warning",
                                f"{name}: {d_pkts} packets / {d_bytes} B blocked "
                                "by default-deny policy in window",
                                None, None, max(d_bytes, 0)))
    return alerts, per_process


def build_report(interfaces, nft_counters, flows, config, prev_counters=None,
                 show_destinations=False) -> Report:
    alerts, per_process = evaluate(flows, nft_counters, config, prev_counters,
                                   show_destinations)
    blocked = any(a.kind == "BLOCKED_TRAFFIC" for a in alerts)
    critical = any(a.severity == "critical" for a in alerts)
    state = "BLOCKED" if blocked and not critical else ("ALERT" if alerts else "OK")
    indicator = {
        "OK": "[OK] Anti-Chupon: no unexpected traffic; all egress via Tor.",
        "ALERT": "[ALERT] Anti-Chupon: unexpected traffic detected - see alerts.",
        "BLOCKED": "[BLOCKED] Anti-Chupon: default-deny policy blocked traffic "
                   "in this window - see alerts.",
    }[state]
    return Report(state, indicator, [asdict(i) for i in interfaces],
                  nft_counters, per_process, [asdict(a) for a in alerts])


def _read(path: str | None) -> str:
    return Path(path).read_text() if path else ""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--proc-net-dev", default="/proc/net/dev")
    ap.add_argument("--nft-json", help="file with `nft -j list counters` output")
    ap.add_argument("--conntrack", help="file with `conntrack -L` output")
    ap.add_argument("--ss", help="file with `ss -tunap` output")
    ap.add_argument("--config", help="JSON config overriding defaults")
    ap.add_argument("--state", help="state file for counter deltas (read+write)")
    ap.add_argument("--status-out", help="write indicator JSON here (e.g. /run/marock/anti-chupon/status.json)")
    ap.add_argument("--show-destinations", action="store_true",
                    help="do not hash destination IPs (local debugging only)")
    args = ap.parse_args(argv)

    config = dict(DEFAULT_CONFIG)
    if args.config:
        config.update(json.loads(Path(args.config).read_text()))
    try:
        interfaces = parse_proc_net_dev(_read(args.proc_net_dev))
        counters = parse_nft_json(json.loads(_read(args.nft_json))) if args.nft_json else {}
        flows = attribute_flows(parse_conntrack(_read(args.conntrack)),
                                parse_ss(_read(args.ss)))
    except (OSError, ValueError) as exc:
        print(f"anti-chupon: input error: {exc}", file=sys.stderr)
        return 1

    prev = None
    if args.state and Path(args.state).exists():
        prev = json.loads(Path(args.state).read_text()).get("nft_counters")
    report = build_report(interfaces, counters, flows, config, prev,
                          args.show_destinations)
    payload = asdict(report)
    print(report.indicator)
    print(json.dumps(payload, indent=2, sort_keys=True))
    if args.status_out:
        out = Path(args.status_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"state": report.state,
                                   "indicator": report.indicator,
                                   "alerts": report.alerts}, indent=2))
    if args.state:
        Path(args.state).write_text(json.dumps({"nft_counters": counters}))
    return 2 if report.alerts else 0


if __name__ == "__main__":
    raise SystemExit(main())
