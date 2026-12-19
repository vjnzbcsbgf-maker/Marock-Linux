#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Marock Anti-Chupon: transparent anti-data-drain accounting and alerting.

Reads interface counters (/proc/net/dev), nftables named counters
(`nft -j list counters`), conntrack flows (`conntrack -L -o extended` or
/proc/net/nf_conntrack text) and socket->process mapping (`ss -tunap`).
It NEVER changes firewall rules, never bypasses Tor, and provides no
carrier-billing circumvention: it cannot make traffic free, unmetered or
invisible to an ISP, and it never tries. Enforcement stays with Tails'
Tor firewall; this layer accounts, detects unexpected/background traffic,
tracks the session (totals, rates, bounded history), checks volume/rate
thresholds, and publishes a clear OK / ALERT / BLOCKED indicator plus a
GUI-ready JSON summary.

Privacy: destination addresses are HMAC-hashed with a per-session salt
kept only in the 0600 state file (--show-destinations to opt out, for
local debugging only). History stores counters/rates/alert kinds only --
never destinations, never payloads. No telemetry, no network I/O.
State lives in RAM-backed paths on Marock (/run/...), so the session
history dies with the session, as amnesia requires.
Exit codes: 0 = OK, 2 = alerts present, 1 = usage/parse error.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

DEFAULT_CONFIG = {
    # Processes allowed to talk to the network directly (Tor itself).
    "tor_processes": ["tor"],
    # Processes expected to only use Tor SOCKS; direct egress from them alerts.
    "known_processes": ["tor", "firefox", "thunderbird", "NetworkManager",
                        "wpa_supplicant", "dhclient", "systemd-resolved"],
    "dns_ports": [53, 853],
    # Cleartext application protocols: direct egress is already critical;
    # these additionally flag that content itself would be readable.
    "cleartext_ports": [21, 23, 80, 110, 143],
    "background_bytes_threshold": 1_000_000,   # per window, unknown process
    "blocked_packets_threshold": 1,            # any blocked packet is shown
    # Volume/rate thresholds. 0 disables. Session totals accumulate in the
    # state file across runs; without --state only the current snapshot's
    # interface counters are compared (labelled as such in the report).
    "session_tx_bytes_threshold": 0,
    "session_rx_bytes_threshold": 0,
    "process_bytes_threshold": 0,              # any single process, window
    "rate_bytes_per_sec_threshold": 0,         # tx+rx between samples
    "blocked_bytes_threshold": 0,              # blocked bytes in window
    "history_limit": 288,                      # samples kept (e.g. 24h @5min)
    "local_networks": ["127.0.0.0/8", "::1/128", "169.254.0.0/16",
                       "fe80::/10", "10.0.0.0/8", "172.16.0.0/12",
                       "192.168.0.0/16", "100.64.0.0/10"],
}

_INT_KEYS = ("background_bytes_threshold", "blocked_packets_threshold",
             "session_tx_bytes_threshold", "session_rx_bytes_threshold",
             "process_bytes_threshold", "rate_bytes_per_sec_threshold",
             "blocked_bytes_threshold", "history_limit")
_LIST_KEYS = ("tor_processes", "known_processes", "local_networks")
_PORT_KEYS = ("dns_ports", "cleartext_ports")


def validate_config(config: dict) -> dict:
    """Reject typos and nonsense instead of silently mis-alerting."""
    unknown = set(config) - set(DEFAULT_CONFIG)
    if unknown:
        raise ValueError(f"unknown config keys: {sorted(unknown)}")
    cfg = dict(DEFAULT_CONFIG)
    cfg.update(config)
    for key in _INT_KEYS:
        value = cfg[key]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"{key} must be a non-negative integer")
    if cfg["history_limit"] < 1:
        raise ValueError("history_limit must be >= 1")
    for key in _LIST_KEYS:
        if not isinstance(cfg[key], list) or not all(
                isinstance(v, str) and v for v in cfg[key]):
            raise ValueError(f"{key} must be a list of non-empty strings")
    for net in cfg["local_networks"]:
        ipaddress.ip_network(net, strict=False)  # raises ValueError
    for key in _PORT_KEYS:
        if not isinstance(cfg[key], list) or not all(
                isinstance(p, int) and not isinstance(p, bool)
                and 1 <= p <= 65535 for p in cfg[key]):
            raise ValueError(f"{key} must be a list of ports 1-65535")
    return cfg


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
    sport: int | None = None  # original-direction source port (attribution)
    bytes_tx: int = 0   # original direction (approx. upload)
    bytes_rx: int = 0   # reply direction (approx. download)


@dataclass
class Alert:
    kind: str
    severity: str  # info | warning | critical
    detail: str
    process: str | None = None
    dst_hash: str | None = None
    bytes_total: int = 0
    count: int = 1  # aggregated occurrences (same kind/process/dst)


@dataclass
class Report:
    state: str  # OK | ALERT | BLOCKED
    indicator: str
    interfaces: list = field(default_factory=list)
    nft_counters: dict = field(default_factory=dict)
    per_process_bytes: dict = field(default_factory=dict)
    alerts: list = field(default_factory=list)
    # GUI-ready extras (additive; older consumers ignore them).
    generated_at: float = 0.0
    summary: dict = field(default_factory=dict)
    thresholds: list = field(default_factory=list)
    history: dict = field(default_factory=dict)


def hash_dst(dst: str, salt: bytes = b"") -> str:
    """HMAC-SHA256 of a destination. The per-session salt matters: an
    unsalted hash of an IPv4 address is reversible by enumerating 2^32."""
    return hmac.new(salt, dst.encode(), hashlib.sha256).hexdigest()[:16]


def parse_proc_net_dev(text: str) -> list[InterfaceCounters]:
    out = []
    for line in text.splitlines():
        if ":" not in line:
            continue
        name, _, rest = line.partition(":")
        nums = rest.split()
        if len(nums) < 16 or not all(nums[i].isdigit()
                                     for i in (0, 1, 8, 9)):
            continue
        out.append(InterfaceCounters(name.strip(), int(nums[0]), int(nums[1]),
                                     int(nums[8]), int(nums[9])))
    return out


def _counter_value(value) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return value


def parse_nft_json(obj: dict) -> dict[str, dict]:
    """Extract named counters from `nft -j list counters` output."""
    counters: dict[str, dict] = {}
    if not isinstance(obj, dict):
        return counters
    entries = obj.get("nftables", [])
    if not isinstance(entries, list):
        return counters
    for entry in entries:
        c = entry.get("counter") if isinstance(entry, dict) else None
        if isinstance(c, dict) and isinstance(c.get("name"), str):
            counters[c["name"]] = {
                "packets": _counter_value(c.get("packets", 0)),
                "bytes": _counter_value(c.get("bytes", 0))}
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
        sports = [v for k, v in kv if k == "sport"]
        byte_vals = [int(v) for k, v in kv if k == "bytes" and v.isdigit()]
        if not dsts:
            continue
        tx = byte_vals[0] if byte_vals else 0
        rx = byte_vals[1] if len(byte_vals) > 1 else 0
        flows.append(Flow(proto=proto, dst=dsts[0],
                          dport=int(dports[0]) if dports and dports[0].isdigit() else None,
                          bytes_total=sum(byte_vals), bytes_tx=tx, bytes_rx=rx,
                          sport=int(sports[0]) if sports and sports[0].isdigit() else None))
    return flows


_SS_PROC = re.compile(r'users:\(\("([^"]+)"')


def parse_ss(text: str) -> dict[str, str]:
    """Map sockets to process names from `ss -tunap`.

    Keys: "sport->peer" for every socket (exact attribution), plus a
    bare "peer" key only when exactly one process owns that peer.
    The old peer-only map let the last socket win: a firefox flow and
    a tor flow to the same relay IP:443 collapsed to whichever ss
    listed last, so direct egress could be attributed to Tor and
    silently pass as OK.
    """
    mapping: dict[str, str] = {}
    peer_owners: dict[str, set] = {}
    for line in text.splitlines():
        m = _SS_PROC.search(line)
        if not m:
            continue
        cols = line.split()
        if len(cols) < 6:
            continue
        local, peer, proc = cols[4], cols[5], m.group(1)
        local_port = local.rsplit(":", 1)[-1]
        if local_port.isdigit():
            mapping[f"{local_port}->{peer}"] = proc
        peer_owners.setdefault(peer, set()).add(proc)
    for peer, owners in peer_owners.items():
        if len(owners) == 1:
            mapping[peer] = next(iter(owners))
    return mapping


def attribute_flows(flows: list[Flow], ss_map: dict[str, str]) -> list[Flow]:
    for f in flows:
        if f.dport is None:
            continue
        peers = (f"{f.dst}:{f.dport}", f"[{f.dst}]:{f.dport}")
        keys = []
        if f.sport is not None:
            keys += [f"{f.sport}->{peer}" for peer in peers]
        keys += list(peers)  # bare peer only present when unambiguous
        for key in keys:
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


def _delta(current: int, previous: int) -> tuple[int, bool]:
    """Counter delta; a decrease means the table/interface was reset, so
    everything since the reset counts (never a negative, never silence)."""
    if current >= previous:
        return current - previous, False
    return current, True


def _is_blocked_counter(name: str) -> bool:
    """Both shipped namings count as blocked-traffic counters:
    ac_blocked_* (anti-chupon-enforce.nft) and ac_*_blocked
    (firewall/nftables/marock.nft: ac_dns_blocked, ac_lan_blocked,
    ...). Matching only the first silently ignored every blocked
    packet the main Secure table counted -- no BLOCKED state, no
    session blocked totals."""
    return name.startswith("ac_blocked") or (
        name.startswith("ac_") and name.endswith("_blocked"))

def _aggregate(alerts: list[Alert]) -> list[Alert]:
    """Merge repeats (same kind/process/destination) for a readable GUI."""
    merged: dict[tuple, Alert] = {}
    for a in alerts:
        key = (a.kind, a.process, a.dst_hash)
        if key in merged:
            merged[key].count += a.count
            merged[key].bytes_total += a.bytes_total
        else:
            merged[key] = Alert(a.kind, a.severity, a.detail, a.process,
                                a.dst_hash, a.bytes_total, a.count)
    rank = {"critical": 0, "warning": 1, "info": 2}
    return sorted(merged.values(),
                  key=lambda a: (rank.get(a.severity, 3), -a.bytes_total))


def _is_loopback(dst: str) -> bool:
    try:
        return ipaddress.ip_address(dst).is_loopback
    except ValueError:
        return False


def evaluate(flows, nft_counters, config, prev_counters=None,
             show_destinations=False, salt: bytes = b"") -> tuple[list[Alert], dict]:
    if not salt and not show_destinations:
        # Never hash destinations unsalted: an unsalted IPv4 hash is
        # reversible by enumeration. Ephemeral per-call salt keeps
        # hashes uncorrelatable rather than reversible.
        salt = secrets.token_bytes(16)
    alerts: list[Alert] = []
    per_process: dict[str, int] = {}
    for f in flows:
        per_process[f.process or "unknown"] = \
            per_process.get(f.process or "unknown", 0) + f.bytes_total
        # Local traffic is ignored EXCEPT cleartext DNS to a
        # non-loopback resolver: a query to the LAN router or the
        # carrier CGNAT resolver leaks exactly what Tor DNS exists
        # to hide, and the old blanket local-skip made it invisible.
        # Loopback (Tor DNSPort/SOCKS) stays exempt.
        is_dns = f.dport in config["dns_ports"]
        if _is_local(f.dst, config["local_networks"]) and not (
                is_dns and not _is_loopback(f.dst)):
            continue
        dst_ref = f.dst if show_destinations else None
        dh = None if show_destinations else hash_dst(f.dst, salt)
        is_tor = f.process in config["tor_processes"]
        try:
            is_v6 = ipaddress.ip_address(f.dst).version == 6
        except ValueError:
            is_v6 = ":" in f.dst
        if is_dns and (not is_tor or _is_local(f.dst, config["local_networks"])):
            alerts.append(Alert("CLEARTEXT_DNS", "critical",
                                f"DNS port {f.dport} egress outside Tor"
                                + (f" to {dst_ref}" if dst_ref else ""),
                                f.process, dh, f.bytes_total))
        elif not is_tor:
            alerts.append(Alert("NON_TOR_EGRESS", "critical",
                                f"{f.proto} egress not owned by Tor"
                                + (f" to {dst_ref}:{f.dport}" if dst_ref else ""),
                                f.process, dh, f.bytes_total))
            if f.dport in config.get("cleartext_ports", []):
                alerts.append(Alert(
                    "CLEARTEXT_PROTOCOL", "warning",
                    f"port {f.dport} is a cleartext protocol; content "
                    "would be readable on the wire",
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
    limit = config.get("process_bytes_threshold", 0)
    if limit:
        for proc, total in sorted(per_process.items()):
            if total >= limit:
                alerts.append(Alert(
                    "PROCESS_DRAIN", "warning",
                    f"{proc} moved {total} B in window "
                    f"(threshold {limit} B)", proc, None, total))
    # Blocked-traffic counters: any blocked counter growing means the
    # default-deny layer stopped something -> surface it, do not hide it.
    blocked_bytes_window = 0
    for name, cur in sorted(nft_counters.items()):
        if not _is_blocked_counter(name):
            continue
        prev = (prev_counters or {}).get(name, {"packets": 0, "bytes": 0})
        d_pkts, reset = _delta(cur["packets"], prev.get("packets", 0))
        d_bytes, _ = _delta(cur["bytes"], prev.get("bytes", 0))
        blocked_bytes_window += d_bytes
        if d_pkts >= config["blocked_packets_threshold"] and d_pkts > 0:
            alerts.append(Alert(
                "BLOCKED_TRAFFIC", "warning",
                f"{name}: {d_pkts} packets / {d_bytes} B blocked "
                "by default-deny policy in window"
                + (" (counter reset detected)" if reset else ""),
                None, None, d_bytes))
    blimit = config.get("blocked_bytes_threshold", 0)
    if blimit and blocked_bytes_window >= blimit:
        alerts.append(Alert(
            "BLOCKED_VOLUME", "warning",
            f"{blocked_bytes_window} B blocked in window "
            f"(threshold {blimit} B); something is trying hard to leave",
            None, None, blocked_bytes_window))
    return _aggregate(alerts), per_process


# --------------------------------------------------------------------------
# Session state / history
# --------------------------------------------------------------------------

STATE_VERSION = 2


def new_state(now: float) -> dict:
    return {"version": STATE_VERSION, "salt": secrets.token_hex(16),
            "session_started_at": now, "last_sample_at": None,
            "nft_counters": {}, "interfaces": {},
            "session_tx_bytes": 0, "session_rx_bytes": 0,
            "session_blocked_packets": 0, "session_blocked_bytes": 0,
            "peak_tx_rate": 0.0, "peak_rx_rate": 0.0,
            "alert_totals": {}, "samples": []}


def _counter_map(value) -> dict:
    """Sanitize a {name: {packets, bytes}} map from untrusted state."""
    out = {}
    if isinstance(value, dict):
        for name, cur in value.items():
            if isinstance(name, str) and isinstance(cur, dict):
                out[name] = {"packets": _counter_value(cur.get("packets", 0)),
                             "bytes": _counter_value(cur.get("bytes", 0))}
    return out


def _sanitize_state(state: dict, data: dict) -> dict:
    """Copy only well-typed fields from a v2 state file.

    Valid JSON with wrong types (hand-edited, torn write, foreign
    file) used to crash build_report/update_session with TypeError /
    AttributeError, killing the accounting this module promises
    never dies on a bad file. Each field falls back to its fresh
    default independently so good history survives a bad field.
    """
    def num(key, kinds=(int, float)):
        v = data.get(key)
        return v if isinstance(v, kinds) and not isinstance(v, bool) \
            and v >= 0 else state[key]

    salt = data.get("salt")
    if isinstance(salt, str):
        try:
            if len(bytes.fromhex(salt)) >= 8:
                state["salt"] = salt
        except ValueError:
            pass
    state["session_started_at"] = num("session_started_at")
    last = data.get("last_sample_at")
    state["last_sample_at"] = last if isinstance(last, (int, float)) \
        and not isinstance(last, bool) else None
    state["nft_counters"] = _counter_map(data.get("nft_counters"))
    ifaces = data.get("interfaces")
    state["interfaces"] = {
        name: {"tx_bytes": _counter_value(v.get("tx_bytes", 0)),
               "rx_bytes": _counter_value(v.get("rx_bytes", 0))}
        for name, v in ifaces.items()
        if isinstance(name, str) and isinstance(v, dict)
    } if isinstance(ifaces, dict) else {}
    for key in ("session_tx_bytes", "session_rx_bytes",
                "session_blocked_packets", "session_blocked_bytes"):
        state[key] = int(num(key, (int,)))
    for key in ("peak_tx_rate", "peak_rx_rate"):
        state[key] = float(num(key))
    totals = data.get("alert_totals")
    state["alert_totals"] = {
        k: v for k, v in totals.items()
        if isinstance(k, str) and isinstance(v, int)
        and not isinstance(v, bool) and v >= 0
    } if isinstance(totals, dict) else {}
    samples = data.get("samples")
    state["samples"] = [
        s for s in samples
        if isinstance(s, dict) and isinstance(s.get("alerts"), dict)
    ] if isinstance(samples, list) else []
    return state


def load_state(path: Path, now: float) -> tuple[dict, str | None]:
    """Read state; corrupt/foreign state starts fresh with a note instead
    of crashing the accounting (alerts must never die on a bad file)."""
    if not path.exists():
        return new_state(now), None
    try:
        data = json.loads(path.read_text())
        if not isinstance(data, dict):
            raise ValueError("state is not an object")
    except (OSError, ValueError) as exc:
        return new_state(now), f"state unreadable ({exc}); session restarted"
    state = new_state(now)
    if data.get("version") == STATE_VERSION:
        return _sanitize_state(state, data), None
    # v1 state: only nft_counters; keep them so blocked deltas stay honest.
    if isinstance(data.get("nft_counters"), dict):
        state["nft_counters"] = _counter_map(data["nft_counters"])
        return state, "state upgraded from v1"
    return state, "unknown state format; session restarted"


def _atomic_write(path: Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # mkstemp: O_EXCL random name in the target directory. The old
    # predictable "<name>.tmp" opened with O_TRUNC followed a
    # pre-planted symlink, so a uid-1000 process that could write
    # the status/state directory could redirect a root-run write
    # onto an arbitrary file.
    import tempfile
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent),
                                    prefix=path.name + ".", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def update_session(state: dict, interfaces, nft_counters, alerts,
                   report_state: str, now: float, history_limit: int) -> dict:
    """Fold one sample into the session; returns the GUI history view."""
    prev_ifaces = state.get("interfaces") or {}
    first = state.get("last_sample_at") is None
    window = 0.0 if first else max(now - state["last_sample_at"], 0.0)
    d_tx = d_rx = 0
    resets = []
    current_ifaces = {}
    for iface in interfaces:
        if iface.name == "lo":
            continue
        current_ifaces[iface.name] = {"tx_bytes": iface.tx_bytes,
                                      "rx_bytes": iface.rx_bytes}
        prev = prev_ifaces.get(iface.name)
        if prev is None:
            continue  # new interface: baseline only, no invented traffic
        dx, reset_x = _delta(iface.tx_bytes, prev.get("tx_bytes", 0))
        dr, reset_r = _delta(iface.rx_bytes, prev.get("rx_bytes", 0))
        d_tx += dx
        d_rx += dr
        if reset_x or reset_r:
            resets.append(iface.name)
    if not first:
        state["session_tx_bytes"] += d_tx
        state["session_rx_bytes"] += d_rx
    tx_rate = d_tx / window if window > 0 else 0.0
    rx_rate = d_rx / window if window > 0 else 0.0
    state["peak_tx_rate"] = max(state.get("peak_tx_rate", 0.0), tx_rate)
    state["peak_rx_rate"] = max(state.get("peak_rx_rate", 0.0), rx_rate)

    d_blocked_pkts = d_blocked_bytes = 0
    prev_counters = state.get("nft_counters") or {}
    for name, cur in nft_counters.items():
        if not _is_blocked_counter(name):
            continue
        prev = prev_counters.get(name, {"packets": 0, "bytes": 0})
        dp, _ = _delta(cur["packets"], prev.get("packets", 0))
        db, _ = _delta(cur["bytes"], prev.get("bytes", 0))
        d_blocked_pkts += dp
        d_blocked_bytes += db
    state["session_blocked_packets"] += d_blocked_pkts
    state["session_blocked_bytes"] += d_blocked_bytes

    kinds: dict[str, int] = {}
    for a in alerts:
        kinds[a["kind"]] = kinds.get(a["kind"], 0) + a.get("count", 1)
        state["alert_totals"][a["kind"]] = \
            state["alert_totals"].get(a["kind"], 0) + a.get("count", 1)
    state["samples"].append({
        "ts": now, "state": report_state, "window_s": round(window, 3),
        "tx_bytes": d_tx, "rx_bytes": d_rx,
        "tx_rate": round(tx_rate, 1), "rx_rate": round(rx_rate, 1),
        "blocked_packets": d_blocked_pkts, "blocked_bytes": d_blocked_bytes,
        "alerts": kinds})
    state["samples"] = state["samples"][-history_limit:]
    state["interfaces"] = current_ifaces
    state["nft_counters"] = nft_counters
    state["last_sample_at"] = now
    return {
        "session_started_at": state["session_started_at"],
        "duration_s": round(now - state["session_started_at"], 1),
        "window_s": round(window, 3),
        "session_tx_bytes": state["session_tx_bytes"],
        "session_rx_bytes": state["session_rx_bytes"],
        "session_blocked_packets": state["session_blocked_packets"],
        "session_blocked_bytes": state["session_blocked_bytes"],
        "window_tx_bytes": d_tx, "window_rx_bytes": d_rx,
        "tx_rate": round(tx_rate, 1), "rx_rate": round(rx_rate, 1),
        "peak_tx_rate": round(state["peak_tx_rate"], 1),
        "peak_rx_rate": round(state["peak_rx_rate"], 1),
        "counter_resets": resets,
        "alert_totals": dict(state["alert_totals"]),
        "samples": state["samples"][-60:],  # GUI sparkline, bounded
        "samples_total": len(state["samples"]),
    }


_CATEGORY_COUNTERS = {
    "dns": "ac_out_dns", "ipv6": "ac_out_ipv6", "icmp": "ac_out_icmp",
    "lan": "ac_out_lan", "loopback": "ac_out_loopback",
    "amnesia_uid": "ac_out_amnesia", "root_uid": "ac_out_root",
    "other_uid": "ac_out_other_uid", "out_total": "ac_out_total",
    "in_total": "ac_in_total",
}


def _summary(interfaces, nft_counters, flows, alerts) -> dict:
    ext = [i for i in interfaces if i.name != "lo"]
    categories = {}
    for label, counter in _CATEGORY_COUNTERS.items():
        if counter in nft_counters:
            categories[label] = dict(nft_counters[counter])
    blocked = {n: dict(c) for n, c in sorted(nft_counters.items())
               if _is_blocked_counter(n)}
    per_proc: dict[str, dict] = {}
    for f in flows:
        row = per_proc.setdefault(f.process or "unknown",
                                  {"process": f.process or "unknown",
                                   "tx_bytes": 0, "rx_bytes": 0,
                                   "bytes_total": 0, "flows": 0})
        row["tx_bytes"] += f.bytes_tx
        row["rx_bytes"] += f.bytes_rx
        row["bytes_total"] += f.bytes_total
        row["flows"] += 1
    severity = {"critical": 0, "warning": 0, "info": 0}
    for a in alerts:
        severity[a["severity"]] = severity.get(a["severity"], 0) + a.get("count", 1)
    return {
        "tx_bytes": sum(i.tx_bytes for i in ext),
        "rx_bytes": sum(i.rx_bytes for i in ext),
        "categories": categories,
        "blocked_counters": blocked,
        "blocked_packets": sum(c["packets"] for c in blocked.values()),
        "blocked_bytes": sum(c["bytes"] for c in blocked.values()),
        "alert_counts": severity,
        "top_processes": sorted(per_proc.values(),
                                key=lambda r: -r["bytes_total"])[:10],
    }


def _threshold_status(config, history, summary) -> list:
    rows = []

    def add(name, used, limit, unit="bytes"):
        if not limit:
            return
        rows.append({"name": name, "used": used, "limit": limit,
                     "unit": unit,
                     "pct": round(100.0 * used / limit, 1) if limit else 0.0,
                     "exceeded": used >= limit})

    # Session totals when history exists; snapshot totals otherwise.
    tx = history.get("session_tx_bytes", summary["tx_bytes"]) if history \
        else summary["tx_bytes"]
    rx = history.get("session_rx_bytes", summary["rx_bytes"]) if history \
        else summary["rx_bytes"]
    add("session_tx", tx, config.get("session_tx_bytes_threshold", 0))
    add("session_rx", rx, config.get("session_rx_bytes_threshold", 0))
    if history:
        add("rate", round(history["tx_rate"] + history["rx_rate"], 1),
            config.get("rate_bytes_per_sec_threshold", 0), "bytes_per_sec")
    top = summary["top_processes"][0]["bytes_total"] \
        if summary["top_processes"] else 0
    add("process", top, config.get("process_bytes_threshold", 0))
    add("blocked_window",
        history.get("samples", [{}])[-1].get("blocked_bytes", 0)
        if history and history.get("samples") else summary["blocked_bytes"],
        config.get("blocked_bytes_threshold", 0))
    return rows


def build_report(interfaces, nft_counters, flows, config, prev_counters=None,
                 show_destinations=False, salt: bytes = b"",
                 session: dict | None = None, now: float | None = None) -> Report:
    """session: mutable state dict from load_state(); when given, the sample
    is folded into it (caller persists it) and history/threshold alerts
    (session volume, rate) are evaluated."""
    now = time.time() if now is None else now
    alerts, per_process = evaluate(flows, nft_counters, config, prev_counters,
                                   show_destinations, salt)
    summary = _summary(interfaces, nft_counters, flows,
                       [asdict(a) for a in alerts])
    history: dict = {}
    if session is not None:
        # Provisional fold to learn session totals/rates for threshold
        # alerts; alert kinds are recorded after thresholds are known, so
        # fold with the base alerts first, then amend totals if needed.
        history = update_session(session, interfaces, nft_counters,
                                 [asdict(a) for a in alerts], "OK", now,
                                 config.get("history_limit", 288))
        extra = []
        for name, used, limit in (
                ("SESSION_TX_DRAIN", history["session_tx_bytes"],
                 config.get("session_tx_bytes_threshold", 0)),
                ("SESSION_RX_DRAIN", history["session_rx_bytes"],
                 config.get("session_rx_bytes_threshold", 0))):
            if limit and used >= limit:
                extra.append(Alert(name, "warning",
                                   f"session moved {used} B "
                                   f"(threshold {limit} B)", None, None, used))
        rate_limit = config.get("rate_bytes_per_sec_threshold", 0)
        rate = history["tx_rate"] + history["rx_rate"]
        if rate_limit and rate >= rate_limit:
            extra.append(Alert("RATE_SPIKE", "warning",
                               f"{rate:.0f} B/s in window "
                               f"(threshold {rate_limit} B/s)",
                               None, None, int(rate)))
        if extra:
            alerts = _aggregate(alerts + extra)
            for a in extra:
                session["alert_totals"][a.kind] = \
                    session["alert_totals"].get(a.kind, 0) + 1
                last = session["samples"][-1]
                last["alerts"][a.kind] = last["alerts"].get(a.kind, 0) + 1
            history["alert_totals"] = dict(session["alert_totals"])
            summary = _summary(interfaces, nft_counters, flows,
                               [asdict(a) for a in alerts])
    blocked = any(a.kind == "BLOCKED_TRAFFIC" for a in alerts)
    critical = any(a.severity == "critical" for a in alerts)
    state = "BLOCKED" if blocked and not critical else ("ALERT" if alerts else "OK")
    indicator = {
        "OK": "[OK] Anti-Chupon: no unexpected traffic; all egress via Tor.",
        "ALERT": "[ALERT] Anti-Chupon: unexpected traffic detected - see alerts.",
        "BLOCKED": "[BLOCKED] Anti-Chupon: default-deny policy blocked traffic "
                   "in this window - see alerts.",
    }[state]
    if session is not None and session["samples"]:
        session["samples"][-1]["state"] = state
        history["samples"] = session["samples"][-60:]
    thresholds = _threshold_status(config, history, summary)
    return Report(state, indicator, [asdict(i) for i in interfaces],
                  nft_counters, per_process, [asdict(a) for a in alerts],
                  generated_at=now, summary=summary, thresholds=thresholds,
                  history=history)


def _read(path: str | None) -> str:
    return Path(path).read_text() if path else ""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--proc-net-dev", default="/proc/net/dev")
    ap.add_argument("--nft-json", help="file with `nft -j list counters` output")
    ap.add_argument("--conntrack", help="file with `conntrack -L` output")
    ap.add_argument("--ss", help="file with `ss -tunap` output")
    ap.add_argument("--config", help="JSON config overriding defaults")
    ap.add_argument("--state", help="state file for counter deltas + session history (read+write, 0600)")
    ap.add_argument("--reset-state", action="store_true",
                    help="discard any existing state and start a new session")
    ap.add_argument("--status-out", help="write indicator JSON here (e.g. /run/marock/anti-chupon/status.json)")
    ap.add_argument("--show-destinations", action="store_true",
                    help="do not hash destination IPs (local debugging only)")
    ap.add_argument("--now", type=float, help=argparse.SUPPRESS)  # tests
    args = ap.parse_args(argv)
    now = args.now if args.now is not None else time.time()

    try:
        config = validate_config(
            json.loads(Path(args.config).read_text()) if args.config else {})
        interfaces = parse_proc_net_dev(_read(args.proc_net_dev))
        counters = parse_nft_json(json.loads(_read(args.nft_json))) if args.nft_json else {}
        flows = attribute_flows(parse_conntrack(_read(args.conntrack)),
                                parse_ss(_read(args.ss)))
    except (OSError, ValueError, TypeError) as exc:
        print(f"anti-chupon: input error: {exc}", file=sys.stderr)
        return 1

    session = None
    prev = None
    salt = secrets.token_bytes(16)  # ephemeral unless persisted in state
    if args.state:
        state_path = Path(args.state)
        if args.reset_state:
            session, note = new_state(now), "session reset by request"
        else:
            session, note = load_state(state_path, now)
        if note:
            print(f"anti-chupon: {note}", file=sys.stderr)
        prev = session.get("nft_counters") or None
        try:
            salt = bytes.fromhex(session["salt"])
        except (ValueError, TypeError, KeyError):
            session["salt"] = secrets.token_hex(16)
            salt = bytes.fromhex(session["salt"])
    report = build_report(interfaces, counters, flows, config, prev,
                          args.show_destinations, salt=salt,
                          session=session, now=now)
    payload = asdict(report)
    print(report.indicator)
    print(json.dumps(payload, indent=2, sort_keys=True))
    try:
        if args.status_out:
            _atomic_write(Path(args.status_out), json.dumps({
                "state": report.state, "indicator": report.indicator,
                "generated_at": report.generated_at,
                "alerts": report.alerts, "summary": report.summary,
                "thresholds": report.thresholds,
                "history": report.history}, indent=2, sort_keys=True),
                # With --show-destinations the alerts carry raw
                # destination IPs; a world-readable status file would
                # publish them to every local uid.
                mode=0o600 if args.show_destinations else 0o644)
        if args.state:
            _atomic_write(Path(args.state),
                          json.dumps(session, sort_keys=True), mode=0o600)
    except OSError as exc:
        print(f"anti-chupon: cannot write state/status: {exc}",
              file=sys.stderr)
        return 1
    return 2 if report.alerts else 0


if __name__ == "__main__":
    raise SystemExit(main())
