# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Marock Anti-Stingray: enterprise rogue-network defense for a laptop.

HONEST SCOPE. A Lenovo laptop without an SDR or a cellular modem
CANNOT directly detect a cellular IMSI catcher ("Stingray"): it has no
radio that speaks GSM/LTE/NR and cannot see the fake base station.
Anyone claiming otherwise on this hardware is simulating. What
enterprise protection CAN do here, and what this module implements:

  1. Kill the cellular/WWAN attack surface (driver blacklist in
     /etc/modprobe.d/marock-cellular.conf, rfkill block, ModemManager
     masked) so no modem can be silently registered to a fake tower.
  2. Wi-Fi evil-twin / rogue-AP detection and blocking: same SSID on
     multiple BSSIDs with inconsistent security, open clones of
     secured networks, weak crypto (WEP/TKIP), hidden-SSID clones,
     channel anomalies, sudden signal jumps.
  3. Rogue infrastructure detection on the joined network: default
     gateway MAC changes (ARP spoofing), unexpected DHCP server
     changes, LAN DNS offered while Marock policy is Tor-only DNS
     (secure/lockdown firewall modes).
  4. BSSID pinning + strict join policy: pin an SSID to the BSSID and
     security profile first seen/approved; the guard alerts (and can
     auto-disconnect) when the joined AP does not match the pin.
  5. Alerting + auto-disconnect on high-severity anomaly
     (marock-stingray-guard).

All subprocess calls are list-form (no shell). Runner is injectable
for tests: runner(cmd) -> (returncode, stdout, stderr). Every public
function returns a dict; no side effects on import. Stdlib only.
"""

import ipaddress
import json
import os
import re
import stat
import subprocess
import tempfile
import time

PINS_PATH = "/etc/marock/wifi-pins.json"
PINS_PERSISTENCE_PATH = "/live/persistence/marock/marock/wifi-pins.json"
CONF_PATH = "/etc/marock/stingray.conf"
STATE_PATH = "/run/marock/stingray-state.json"
ALERTS_PATH = "/run/marock/alerts.json"
FIREWALL_MODE_PATH = "/etc/marock/firewall.mode"
CELLULAR_CONF = "/etc/modprobe.d/marock-cellular.conf"
PROC_NET_ARP = "/proc/net/arp"
RESOLV_CONF = "/etc/resolv.conf"
PROC_MODULES = "/proc/modules"
PROC_CMDLINE = "/proc/cmdline"

# USB + PCIe (MHI) modem drivers. cdc_ncm also drives some USB
# Ethernet/tethering dongles: killing it is deliberate (see conf).
CELLULAR_MODULES = ("qmi_wwan", "cdc_mbim", "cdc_ncm", "cdc_wdm",
                    "option", "usb_wwan", "qcserial",
                    "mhi_wwan_mbim", "mhi_wwan_ctrl", "rmnet")

DEFAULT_CONF = {"enabled": True, "autodisconnect": True}

SEVERITIES = ("info", "low", "medium", "high", "critical")

_MAX_APS = 512
_MAX_FINDINGS = 256
_MAX_JSON_BYTES = 1024 * 1024
_BSSID_RE = re.compile(r"[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}")
_DEVICE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}")


def _sanitize_text(value, limit=256):
    """Strip C0/C1/DEL controls (incl. ESC: terminal/log injection via
    attacker-chosen SSIDs and USB descriptors) and cap length."""
    text = "".join(ch if (ord(ch) >= 0x20 and not 0x7f <= ord(ch) <= 0x9f)
                   else " " for ch in str(value))
    return text[:limit]


def _sanitize_ssid(value):
    # Applied at every boundary (scan, current connection, pin input)
    # so comparisons stay consistent for odd-but-legit SSIDs.
    return _sanitize_text(value, 64).strip()


def _valid_bssid(value):
    return isinstance(value, str) and bool(_BSSID_RE.fullmatch(value))


def _valid_ip(value):
    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False


def _clamp_int(value, lo, hi, default=0):
    try:
        return max(lo, min(hi, int(value)))
    except (TypeError, ValueError):
        return default


def _default_runner(cmd, input_bytes=None):
    try:
        proc = subprocess.run(
            cmd, input=input_bytes, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=30, check=False)
        return (proc.returncode,
                proc.stdout.decode("utf-8", "replace"),
                proc.stderr.decode("utf-8", "replace"))
    except (OSError, subprocess.TimeoutExpired) as exc:
        return (127, "", str(exc))


def _finding(ftype, severity, ssid, bssid, detail_es):
    return {"type": ftype, "severity": severity,
            "ssid": _sanitize_ssid(ssid or ""),
            "bssid": (bssid or "").upper()
            if _valid_bssid(bssid or "") else "",
            "detail_es": _sanitize_text(detail_es, 512)}


def _norm_security(sec):
    """Normalize an nmcli/iw SECURITY string to a comparable token set."""
    s = (sec or "").strip().upper()
    if s in ("", "--", "NONE", "OPEN"):
        return "OPEN"
    tokens = []
    for tok in ("WPA3", "WPA2", "WPA1", "WEP", "TKIP", "CCMP",
                "SAE", "EAP", "802.1X"):
        if tok in s and tok not in tokens:
            tokens.append(tok)
    if "WPA" in s and not any(t.startswith("WPA") for t in tokens):
        tokens.insert(0, "WPA")
    # Never echo an unrecognized raw security string back into
    # findings/logs/GUI: it is AP-controlled text.
    return " ".join(tokens) if tokens else "UNKNOWN"


def _security_rank(sec_norm):
    if sec_norm == "OPEN":
        return 0
    # WEP token alongside WPA (mixed/transition or parser noise) must
    # not drag a WPA2/WPA3 AP down to WEP rank.
    if "WPA3" in sec_norm or "SAE" in sec_norm:
        return 4
    if "WPA2" in sec_norm:
        return 3
    if "WPA" in sec_norm:
        return 2
    if "WEP" in sec_norm:
        return 1
    return 2


def _pin_bssids(pin):
    """All BSSIDs a pin covers (mesh/multi-AP aware, back-compatible
    with legacy single-"bssid" pins)."""
    out = []
    if isinstance(pin, dict):
        raw = pin.get("bssids")
        for b in (raw[:128] if isinstance(raw, list) else []):
            if _valid_bssid(b) and b.upper() not in out:
                out.append(b.upper())
        if _valid_bssid(pin.get("bssid")) and \
                pin["bssid"].upper() not in out:
            out.insert(0, pin["bssid"].upper())
    return out


# ---------------------------------------------------------------- scan

def _split_nmcli_terse(line):
    """Split nmcli -t output honoring backslash-escaped colons."""
    fields, cur, i = [], "", 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line):
            cur += line[i + 1]
            i += 2
        elif ch == ":":
            fields.append(cur)
            cur = ""
            i += 1
        else:
            cur += ch
            i += 1
    fields.append(cur)
    return fields


def parse_nmcli_scan(text):
    aps = []
    for line in str(text).splitlines()[:4096]:
        if len(aps) >= _MAX_APS:
            break
        if not line.strip():
            continue
        f = _split_nmcli_terse(line)
        if len(f) < 5:
            continue
        ssid, bssid, signal, security, chan = f[:5]
        if not _valid_bssid(bssid):
            continue
        ssid = _sanitize_ssid(ssid)
        aps.append({"ssid": ssid, "bssid": bssid.upper(),
                    "signal": _clamp_int(signal, 0, 100),
                    "security": _norm_security(security),
                    "channel": _clamp_int(chan, 0, 233),
                    "hidden": ssid == ""})
    return aps


def _freq_to_channel(freq_mhz):
    if 2412 <= freq_mhz <= 2472:
        return (freq_mhz - 2407) // 5
    if freq_mhz == 2484:
        return 14
    if 5000 <= freq_mhz <= 5900:
        return (freq_mhz - 5000) // 5
    if 5955 <= freq_mhz <= 7115:
        return (freq_mhz - 5950) // 5
    return 0


def parse_iw_scan(text):
    """Parse `iw dev <if> scan` output (fallback when nmcli absent)."""
    aps = []
    cur = None
    for raw in str(text).splitlines()[:20000]:
        line = raw.strip()
        m = re.match(r"BSS ([0-9a-fA-F:]{17})", line)
        if m:
            if cur:
                aps.append(cur)
            cur = {"ssid": "", "bssid": m.group(1).upper(), "signal": 0,
                   "security": "OPEN", "channel": 0, "hidden": True,
                   "_sec": [], "_privacy": False}
            continue
        if cur is None:
            continue
        if line.startswith("SSID:"):
            cur["ssid"] = _sanitize_ssid(line[5:])
            cur["hidden"] = cur["ssid"] == ""
        elif line.startswith("signal:"):
            m = re.search(r"(-?\d+(?:\.\d+)?)\s*dBm", line)
            if m:
                dbm = float(m.group(1))
                cur["signal"] = max(0, min(100, int(2 * (dbm + 100))))
        elif line.startswith("freq:"):
            m = re.search(r"(\d+)", line)
            if m:
                cur["channel"] = _freq_to_channel(int(m.group(1)))
        elif line.startswith("RSN:") or "WPA:" in line:
            cur["_sec"].append("WPA2" if line.startswith("RSN") else "WPA")
        elif "SAE" in line:
            cur["_sec"].append("WPA3 SAE")
        elif line.startswith("capability:") and "Privacy" in line:
            # "Privacy" capability is set on ANY encrypted AP (WPA
            # included); it only implies WEP when no RSN/WPA element
            # is present. Treating it as WEP flagged every WPA AP.
            cur["_privacy"] = True
    if cur:
        aps.append(cur)
    aps = aps[:_MAX_APS]
    for ap in aps:
        if ap["_sec"]:
            ap["security"] = _norm_security(" ".join(ap["_sec"]))
        elif ap.pop("_privacy", False):
            ap["security"] = "WEP"
        ap.pop("_privacy", None)
        del ap["_sec"]
    return aps


def scan(runner=None, rescan=True):
    """Scan visible APs. Returns {ok, aps, source, errors}.

    rescan=False reads NetworkManager's cache: the 30 s guard loop
    must not force a radio rescan every cycle (battery, roaming
    disruption, MAC-randomization churn); it rescans periodically.
    """
    runner = runner or _default_runner
    errors = []
    rc, out, err = runner(
        ["nmcli", "-t", "-f", "SSID,BSSID,SIGNAL,SECURITY,CHAN",
         "dev", "wifi", "list", "--rescan",
         "yes" if rescan else "no"])
    if rc == 0 and out.strip():
        return {"ok": True, "aps": parse_nmcli_scan(out),
                "source": "nmcli", "errors": errors}
    errors.append("nmcli scan falló: %s"
                  % _sanitize_text(err.strip() or rc, 200))
    rc, out, err = runner(["iw", "dev"])
    # Interface names go back into argv: allowlist shape only, so a
    # crafted name cannot become an iw option.
    ifaces = [i for i in re.findall(r"Interface\s+(\S+)", out or "")
              if _DEVICE_RE.fullmatch(i)][:16]
    for iface in ifaces:
        rc, out, err = runner(["iw", "dev", iface, "scan"])
        if rc == 0 and "BSS " in out:
            return {"ok": True, "aps": parse_iw_scan(out),
                    "source": "iw", "errors": errors}
        errors.append("iw scan %s falló: %s"
                      % (iface, _sanitize_text(err.strip() or rc, 200)))
    return {"ok": False, "aps": [], "source": None, "errors": errors}


# ------------------------------------------------------------- analyze

def analyze(aps, pinned=None):
    """Heuristic rogue-AP analysis. pinned: {ssid: {bssid, security}}.

    Returns findings list sorted by severity (critical first)."""
    pinned = pinned if isinstance(pinned, dict) else {}
    findings = []
    # Normalize untrusted AP dicts once; drop malformed entries instead
    # of crashing the guard loop or echoing raw attacker text.
    clean = []
    for ap in list(aps or [])[:_MAX_APS]:
        if not isinstance(ap, dict) or not _valid_bssid(ap.get("bssid")):
            continue
        clean.append({
            "ssid": _sanitize_ssid(ap.get("ssid") or ""),
            "bssid": ap["bssid"].upper(),
            "signal": _clamp_int(ap.get("signal"), 0, 100),
            "security": _norm_security(ap.get("security")),
            "channel": _clamp_int(ap.get("channel"), 0, 233),
            "hidden": bool(ap.get("hidden")) or not ap.get("ssid"),
        })
    # Dedupe repeated rows for one BSSID (nmcli merged scans) keeping
    # the strongest; remember channel conflicts before deduping.
    channel_conflicts = {}
    deduped = {}
    for ap in clean:
        prev = deduped.get(ap["bssid"])
        if prev is not None and prev["channel"] and ap["channel"] \
                and prev["channel"] != ap["channel"]:
            channel_conflicts[ap["bssid"]] = (
                prev["channel"], ap["channel"], ap["ssid"])
        if prev is None or ap["signal"] > prev["signal"]:
            deduped[ap["bssid"]] = ap
    aps = list(deduped.values())
    by_ssid = {}
    for ap in aps:
        if ap.get("ssid"):
            by_ssid.setdefault(ap["ssid"], []).append(ap)

    for ssid, group in by_ssid.items():
        bssids = {a["bssid"] for a in group}
        secs = {a["security"] for a in group}
        ranks = {_security_rank(s) for s in secs}
        if len(bssids) > 1 and len(ranks) > 1:
            worst = min(group, key=lambda a: _security_rank(a["security"]))
            best = max(group, key=lambda a: _security_rank(a["security"]))
            gap = _security_rank(best["security"]) - \
                _security_rank(worst["security"])
            pinned_ssid = ssid in pinned
            if gap == 1 and _security_rank(worst["security"]) >= 2:
                # WPA2/WPA3 transition mode and band-steered mesh
                # (2.4 GHz WPA2 + 5 GHz WPA3, same SSID) are normal
                # enterprise/home deployments, not an evil twin.
                findings.append(_finding(
                    "security_transition", "info", ssid, worst["bssid"],
                    "«%s» mezcla %s y %s entre sus APs: típico de "
                    "modo transición WPA2/WPA3 o mesh, no necesariamente "
                    "una red falsa." % (ssid, worst["security"],
                                        best["security"])))
            else:
                # Open/WEP clone of a secured SSID. Critical only for
                # a pinned (trusted) SSID; unpinned dual open+secured
                # SSIDs exist legitimately (guest portals), so high.
                sev = "critical" if (worst["security"] == "OPEN"
                                     and pinned_ssid) else "high"
                findings.append(_finding(
                    "evil_twin", sev, ssid, worst["bssid"],
                    "«%s» aparece en %d BSSID con seguridad inconsistente "
                    "(%s en %s frente a %s en %s): patrón clásico de "
                    "evil twin / red falsa." % (
                        ssid, len(bssids), worst["security"],
                        worst["bssid"], best["security"],
                        best["bssid"])))
        elif len(bssids) > 1:
            signals = sorted(a["signal"] for a in group)
            if signals and signals[-1] - signals[0] >= 55:
                strong = max(group, key=lambda a: a["signal"])
                ouis = {a["bssid"][:8] for a in group}
                # A near mesh node is legitimately far stronger than a
                # far one. Only escalate when the strong AP is also a
                # different vendor (OUI) from the rest of the group.
                foreign = len(ouis) > 1 and sum(
                    1 for a in group
                    if a["bssid"][:8] == strong["bssid"][:8]) == 1
                findings.append(_finding(
                    "signal_jump", "medium" if foreign else "low",
                    ssid, strong["bssid"],
                    "«%s» tiene un BSSID con señal anómalamente más "
                    "fuerte (%d%%) que el resto%s." % (
                        ssid, strong["signal"],
                        " y de otro fabricante: posible AP falso cercano"
                        if foreign else
                        ": normal si es un nodo mesh cercano")))
        pin = pinned.get(ssid)
        pin_bssids = _pin_bssids(pin)
        if pin_bssids:
            pin_rank = _security_rank(_norm_security(
                pin.get("security")))
            for ap in group:
                if ap["bssid"] not in pin_bssids:
                    # Unknown BSSID for a pinned SSID: high only if
                    # its security is weaker than pinned. Same-or-
                    # stronger security is commonly a new/replaced
                    # mesh node: medium, re-pin to bless it.
                    weaker = _security_rank(ap["security"]) < pin_rank
                    findings.append(_finding(
                        "bssid_not_pinned",
                        "high" if weaker else "medium",
                        ssid, ap["bssid"],
                        "«%s» se anuncia desde %s, no está en los "
                        "BSSID fijados (%s)%s." % (
                            ssid, ap["bssid"], ", ".join(pin_bssids),
                            ": seguridad más débil que la fijada, no te "
                            "unas" if weaker else
                            ": puede ser un nodo mesh nuevo; vuelve a "
                            "fijar la red si es tuyo")))
                elif _security_rank(ap["security"]) < pin_rank:
                    findings.append(_finding(
                        "security_changed", "critical", ssid, ap["bssid"],
                        "El AP fijado de «%s» bajó su seguridad de %s "
                        "a %s: posible suplantación." % (
                            ssid, pin.get("security"), ap["security"])))

    hidden = [a for a in aps if a.get("hidden")]
    known_oui_chan = {}
    for ssid, group in by_ssid.items():
        for a in group:
            if a["channel"]:
                known_oui_chan.setdefault(
                    (a["channel"], a["bssid"][:8]), ssid)
    for ap in aps:
        sec = ap["security"]
        if sec == "OPEN" and ap.get("ssid"):
            known = ap["ssid"] in pinned
            findings.append(_finding(
                "open_network", "high" if known else "low",
                ap["ssid"], ap["bssid"],
                "Red abierta sin cifrado «%s» (%s)%s." % (
                    ap["ssid"], ap["bssid"],
                    " con nombre de una red fijada: probable clon"
                    if known else "")))
        if _security_rank(sec) == 1 or \
                ("TKIP" in sec and "CCMP" not in sec):
            findings.append(_finding(
                "weak_crypto", "medium", ap.get("ssid"), ap["bssid"],
                "Cifrado débil (%s) en «%s»: WEP/TKIP se rompen en "
                "minutos." % (sec, ap.get("ssid") or "(oculta)")))
        elif "TKIP" in sec:
            findings.append(_finding(
                "weak_crypto", "low", ap.get("ssid"), ap["bssid"],
                "«%s» aún anuncia TKIP junto a CCMP (%s): compatibilidad "
                "heredada, conviene desactivar TKIP en el AP."
                % (ap.get("ssid") or "(oculta)", sec)))
    for h in hidden:
        # Hidden same-OUI/same-channel APs are usually mesh backhaul
        # or a hidden guest SSID on the same router: low, and only
        # worth surfacing for pinned SSIDs or when the hidden AP is
        # much stronger than the known one.
        ssid = known_oui_chan.get((h["channel"], h["bssid"][:8]))
        if ssid and (ssid in pinned or h["signal"] >= 85):
            findings.append(_finding(
                "hidden_ssid_clone", "low", ssid, h["bssid"],
                "AP oculto %s en el mismo canal y fabricante que "
                "«%s»: suele ser backhaul mesh o SSID invitado oculto; "
                "vigílalo si no reconoces el equipo."
                % (h["bssid"], ssid)))
    # Same BSSID on two channels in one scan: usually a DFS channel
    # switch or merged scan rows, rarely spoofing. Low.
    for bssid, (ch1, ch2, ssid) in channel_conflicts.items():
        findings.append(_finding(
            "channel_anomaly", "low", ssid, bssid,
            "El BSSID %s aparece en dos canales (%d y %d) en un "
            "escaneo: suele ser cambio DFS o filas fusionadas."
            % (bssid, ch1, ch2)))

    order = {s: i for i, s in enumerate(reversed(SEVERITIES))}
    findings.sort(key=lambda f: order.get(f["severity"], 99))
    # Attacker APs must not be able to flood alerts/logs/GUI unbounded.
    return findings[:_MAX_FINDINGS]


# ---------------------------------------------------------------- pins

def _read_json(path, default):
    """Capped, regular-file-only JSON read. Corrupt/huge/deeply-nested
    content yields default instead of crashing or OOMing the daemon."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return default
            chunks, total = [], 0
            while total <= _MAX_JSON_BYTES:
                chunk = os.read(fd, min(65536,
                                        _MAX_JSON_BYTES + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if total > _MAX_JSON_BYTES:
                return default
        finally:
            os.close(fd)
        return json.loads(b"".join(chunks).decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        return default


def _write_json_0600(path, data):
    """Atomic 0600 write via mkstemp (O_EXCL, unpredictable name).

    The old predictable path+'.tmp' followed symlinks (root truncating
    the target) and was briefly world-readable before chmod, and kept
    a pre-existing tmp file's permissions.
    """
    parent = os.path.dirname(path) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=parent, prefix=".marock-")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=1,
                      sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def list_pins(pins_path=PINS_PATH):
    """Validated pins only: a corrupt/hostile pin file must not crash
    analyze()/guard_check() or inject text via bssid/security fields."""
    pins = _read_json(pins_path, {})
    if not isinstance(pins, dict):
        return {}
    clean = {}
    for ssid, pin in list(pins.items())[:256]:
        if not isinstance(ssid, str) or not isinstance(pin, dict):
            continue
        ssid = _sanitize_ssid(ssid)
        if not ssid or not _valid_bssid(pin.get("bssid")):
            continue
        clean[ssid] = {
            "bssid": pin["bssid"].upper(),
            "bssids": _pin_bssids(pin)[:64],
            "security": _norm_security(pin.get("security")),
            "channel": _clamp_int(pin.get("channel"), 0, 233),
            "pinned_at": _clamp_int(pin.get("pinned_at"), 0, 2 ** 40),
        }
    return clean


def pin_ssid(ssid, aps=None, runner=None, pins_path=PINS_PATH,
             persistence_path=PINS_PERSISTENCE_PATH):
    """Pin ssid to its currently strongest AP BSSID+security."""
    if not isinstance(ssid, str):
        return {"ok": False, "error": "SSID inválido"}
    ssid = _sanitize_ssid(ssid)
    if not ssid or len(ssid) > 64:
        return {"ok": False, "error": "SSID inválido"}
    if aps is None:
        res = scan(runner=runner)
        if not res["ok"]:
            return {"ok": False, "error": "escaneo falló",
                    "errors": res["errors"]}
        aps = res["aps"]
    candidates = [a for a in (aps or [])
                  if isinstance(a, dict)
                  and _sanitize_ssid(a.get("ssid") or "") == ssid
                  and _valid_bssid(a.get("bssid"))]
    if not candidates:
        return {"ok": False,
                "error": "«%s» no se ve en el escaneo actual" % ssid}
    # Prefer the strongest security present, then signal: pinning by
    # signal alone can bless an open evil twin sitting next to you.
    best_rank = max(_security_rank(_norm_security(a.get("security")))
                    for a in candidates)
    trusted = [a for a in candidates
               if _security_rank(_norm_security(a.get("security")))
               == best_rank]
    best = max(trusted,
               key=lambda a: _clamp_int(a.get("signal"), 0, 100))
    pins = list_pins(pins_path)
    # Mesh/multi-AP: pin every BSSID announcing this SSID at the best
    # security, so roaming between your own nodes is not an alert.
    pins[ssid] = {"bssid": best["bssid"].upper(),
                  "bssids": sorted({a["bssid"].upper()
                                    for a in trusted})[:64],
                  "security": _norm_security(best.get("security")),
                  "channel": _clamp_int(best.get("channel"), 0, 233),
                  "pinned_at": int(time.time())}
    # Pinning the strongest AP while a twin is present can pin the
    # attacker: surface that instead of silently blessing it.
    warning = None
    if len({a["bssid"].upper() for a in candidates}) > 1 and \
            len({_norm_security(a.get("security"))
                 for a in candidates}) > 1:
        warning = ("«%s» se anuncia desde varios BSSID con seguridad "
                   "distinta (posible evil twin): se fijaron los de "
                   "mayor seguridad, verifica que sean tus AP" % ssid)
    _write_json_0600(pins_path, pins)
    copied = False
    if os.path.isdir(os.path.dirname(persistence_path)):
        try:
            _write_json_0600(persistence_path, pins)
            copied = True
        except OSError:
            pass
    return {"ok": True, "pin": pins[ssid], "ssid": ssid,
            "persistence_copy": copied, "warning": warning}


def unpin_ssid(ssid, pins_path=PINS_PATH,
               persistence_path=PINS_PERSISTENCE_PATH):
    if not isinstance(ssid, str):
        return {"ok": False, "error": "SSID inválido"}
    ssid = _sanitize_ssid(ssid)
    pins = list_pins(pins_path)
    existed = pins.pop(ssid, None) is not None
    _write_json_0600(pins_path, pins)
    if os.path.isdir(os.path.dirname(persistence_path)):
        try:
            _write_json_0600(persistence_path, pins)
        except OSError:
            pass
    return {"ok": True, "existed": existed, "ssid": ssid}


# ---------------------------------------------------------- connection

def parse_arp_table(text):
    """{ip: mac} from /proc/net/arp content."""
    table = {}
    for line in str(text).splitlines()[1:4096]:
        parts = line.split()
        if (len(parts) >= 4 and _valid_ip(parts[0])
                and _valid_bssid(parts[3])):
            if parts[3] != "00:00:00:00:00:00":
                table[parts[0]] = parts[3].upper()
    return table


def parse_resolv_conf(text):
    return [ns for ns in re.findall(r"^\s*nameserver\s+(\S+)",
                                    str(text)[:65536], re.M)
            if _valid_ip(ns)][:16]


def parse_dhcp_options(text):
    """Parse nmcli DHCP4.OPTION lines -> {key: value}."""
    opts = {}
    for line in str(text).splitlines()[:256]:
        m = re.search(r"dhcp4_option_(\w+)\s*=\s*(.+)$", line) or \
            re.search(r"(\w+)\s*=\s*(.+)$", line.strip())
        if m:
            opts[m.group(1)] = _sanitize_text(m.group(2).strip(), 128)
    return opts


def current_connection(runner=None):
    """Joined Wi-Fi connection details or None fields. Never raises."""
    runner = runner or _default_runner
    conn = {"device": None, "ssid": None, "bssid": None, "security": None,
            "gateway": None, "gateway_mac": None, "dns": [],
            "dhcp_server": None, "signal": None}
    rc, out, _ = runner(["nmcli", "-t", "-f",
                         "DEVICE,TYPE,STATE,CONNECTION", "dev", "status"])
    if rc != 0:
        return conn
    for line in out.splitlines():
        f = _split_nmcli_terse(line)
        if len(f) >= 4 and f[1] == "wifi" and f[2] == "connected":
            if not _DEVICE_RE.fullmatch(f[0]):
                return conn
            conn["device"] = f[0]
            conn_name = _sanitize_text(f[3], 128)
            break
    else:
        return conn
    rc, out, _ = runner(["nmcli", "-t", "-f",
                         "IN-USE,SSID,BSSID,SIGNAL,SECURITY",
                         "dev", "wifi", "list"])
    if rc == 0:
        for line in out.splitlines():
            f = _split_nmcli_terse(line)
            if len(f) >= 5 and f[0] == "*":
                conn["ssid"] = _sanitize_ssid(f[1])
                conn["bssid"] = f[2].upper() \
                    if _valid_bssid(f[2]) else None
                conn["security"] = _norm_security(f[4])
                conn["signal"] = _clamp_int(f[3], 0, 100)
                break
    # A connection named like an option (attacker SSID) must not be
    # parsed as an nmcli flag: skip the lookup for such names rather
    # than guessing nmcli's "--" support.
    if conn_name.startswith("-"):
        return conn
    rc, out, _ = runner(["nmcli", "-t", "-f",
                         "IP4.GATEWAY,IP4.DNS,DHCP4.OPTION",
                         "connection", "show", conn_name])
    if rc == 0:
        for line in out.splitlines():
            if line.startswith("IP4.GATEWAY:"):
                val = line.split(":", 1)[1].strip()
                conn["gateway"] = val if _valid_ip(val) else None
            elif line.startswith("IP4.DNS"):
                val = line.split(":", 1)[1].strip() if ":" in line else ""
                if _valid_ip(val) and len(conn["dns"]) < 16:
                    conn["dns"].append(val)
            elif "dhcp_server_identifier" in line:
                m = re.search(r"=\s*(\S+)", line)
                if m and _valid_ip(m.group(1)):
                    conn["dhcp_server"] = m.group(1)
    return conn


def _tor_only_dns_expected(firewall_mode_path=FIREWALL_MODE_PATH,
                           proc_cmdline=PROC_CMDLINE):
    mode = ""
    try:
        with open(firewall_mode_path, encoding="utf-8") as fh:
            mode = fh.read().strip()
    except OSError:
        pass
    if mode in ("secure", "lockdown"):
        return True
    try:
        with open(proc_cmdline, encoding="utf-8") as fh:
            return "marock.mode=secure" in fh.read()
    except OSError:
        return False


def guard_check(runner=None, pins_path=PINS_PATH, state_path=STATE_PATH,
                arp_path=PROC_NET_ARP, resolv_path=RESOLV_CONF,
                firewall_mode_path=FIREWALL_MODE_PATH,
                proc_cmdline=PROC_CMDLINE, aps=None, rescan=False):
    """Full rogue-network check of the joined connection + surroundings."""
    runner = runner or _default_runner
    findings = []
    conn = current_connection(runner=runner)
    pins = list_pins(pins_path)
    if aps is None:
        res = scan(runner=runner, rescan=rescan)
        aps = res["aps"] if res["ok"] else []
        if not res["ok"]:
            findings.append(_finding(
                "scan_failed", "info", conn.get("ssid"), conn.get("bssid"),
                "No se pudo escanear el entorno Wi-Fi: %s"
                % _sanitize_text("; ".join(res["errors"]), 200)))
    findings.extend(analyze(aps, pinned=pins))

    if conn.get("ssid"):
        pin = pins.get(conn["ssid"])
        pin_bssids = _pin_bssids(pin)
        if pin_bssids and conn.get("bssid") and \
                conn["bssid"] not in pin_bssids:
            weaker = _security_rank(conn.get("security") or "") < \
                _security_rank(_norm_security(pin.get("security")))
            if weaker:
                findings.append(_finding(
                    "connected_evil_twin", "critical", conn["ssid"],
                    conn["bssid"],
                    "ESTÁS CONECTADO a «%s» en %s con seguridad más "
                    "débil que la fijada y BSSID no fijado (%s): "
                    "probable evil twin. Desconectando es lo seguro."
                    % (conn["ssid"], conn["bssid"],
                       ", ".join(pin_bssids))))
            else:
                # Same/stronger security, unknown BSSID: new mesh
                # node or replaced AP is the common case. Warn,
                # do not auto-disconnect a working trusted-sec link.
                findings.append(_finding(
                    "connected_unpinned_bssid", "medium", conn["ssid"],
                    conn["bssid"],
                    "Conectado a «%s» en %s, BSSID no fijado pero con "
                    "seguridad igual o mejor que la fijada: si es un "
                    "nodo mesh nuevo, vuelve a fijar la red."
                    % (conn["ssid"], conn["bssid"])))
        # Gateway MAC / DHCP server first-seen tracking (ARP/DHCP rogue).
        arp = {}
        try:
            with open(arp_path, encoding="utf-8", errors="replace") as fh:
                arp = parse_arp_table(fh.read())
        except OSError:
            pass
        if conn.get("gateway"):
            conn["gateway_mac"] = arp.get(conn["gateway"])
        state = _read_json(state_path, {})
        if not isinstance(state, dict):
            state = {}
        # Bound state growth and never trust stored MAC/IP text.
        if len(state) > 128:
            state = dict(list(state.items())[-128:])
        key = "%s|%s" % (conn["ssid"], conn.get("bssid") or "")
        prev = state.get(key, {})
        if not isinstance(prev, dict):
            prev = {}
        if not _valid_bssid(prev.get("gateway_mac") or ""):
            prev.pop("gateway_mac", None)
        if not _valid_ip(prev.get("dhcp_server") or ""):
            prev.pop("dhcp_server", None)
        # Gateway-MAC / DHCP changes need TWO consecutive sightings
        # before escalating: a single sample is commonly a router
        # reboot, mesh failover, virtual-MAC change or stale ARP.
        # The baseline is NOT overwritten by an unconfirmed candidate
        # (the old code did, so confirmation could never happen and
        # a one-off spoof became the new trusted baseline).
        # Whitelist state keys: never carry arbitrary stored content
        # forward into the next state file.
        new_state = {k: prev[k] for k in (
            "gateway_mac", "dhcp_server",
            "gateway_mac_candidate", "gateway_mac_candidate_count",
            "dhcp_server_candidate", "dhcp_server_candidate_count")
            if k in prev}
        for field, ftype, label in (
                ("gateway_mac", "gateway_mac_changed",
                 "La MAC del gateway"),
                ("dhcp_server", "rogue_dhcp",
                 "El servidor DHCP")):
            cur = conn.get(field)
            base = prev.get(field)
            cand_key = field + "_candidate"
            count_key = field + "_candidate_count"
            if not cur:
                continue
            if not base:
                new_state[field] = cur
                new_state.pop(cand_key, None)
                new_state.pop(count_key, None)
            elif cur == base:
                new_state.pop(cand_key, None)
                new_state.pop(count_key, None)
            else:
                count = _clamp_int(prev.get(count_key), 0, 99) + 1 \
                    if prev.get(cand_key) == cur else 1
                if count >= 2:
                    findings.append(_finding(
                        ftype,
                        "critical" if field == "gateway_mac" else "high",
                        conn["ssid"], conn.get("bssid"),
                        "%s cambió de %s a %s en la misma red "
                        "(confirmado en dos comprobaciones): patrón de "
                        "%s." % (label, base, cur,
                                 "ARP spoofing / gateway falso"
                                 if field == "gateway_mac"
                                 else "servidor DHCP falso")))
                    new_state[field] = cur
                    new_state.pop(cand_key, None)
                    new_state.pop(count_key, None)
                else:
                    findings.append(_finding(
                        ftype + "_unconfirmed", "medium", conn["ssid"],
                        conn.get("bssid"),
                        "%s parece haber cambiado de %s a %s; puede "
                        "ser reinicio/failover del router. Se "
                        "confirmará en la siguiente comprobación "
                        "antes de desconectar." % (label, base, cur)))
                    new_state[cand_key] = cur
                    new_state[count_key] = count
        new_state["gateway"] = conn.get("gateway")
        new_state["seen_at"] = int(time.time())
        state[key] = new_state
        # Prune stale networks so state stays bounded and a returning
        # SSID does not inherit a months-old baseline.
        cutoff = int(time.time()) - 30 * 86400
        state = {k: v for k, v in state.items()
                 if not isinstance(v, dict)
                 or _clamp_int(v.get("seen_at"), 0, 2 ** 40) >= cutoff
                 or k == key}
        try:
            _write_json_0600(state_path, state)
        except OSError:
            pass
        # LAN DNS while policy is Tor-only DNS.
        dns = list(conn.get("dns") or [])
        if not dns:
            try:
                with open(resolv_path, encoding="utf-8",
                          errors="replace") as fh:
                    dns = parse_resolv_conf(fh.read())
            except OSError:
                pass
        conn["dns"] = dns
        lan_dns = [d for d in dns if _valid_ip(d)
                   and not d.startswith("127.") and d != "::1"]
        if lan_dns and _tor_only_dns_expected(firewall_mode_path,
                                              proc_cmdline):
            # Every home/enterprise LAN offers LAN DNS; that alone
            # is expected, not rogue. The firewall already drops it.
            # Informational only, so secure mode is not permanently
            # in high-alert (which trained users to ignore alerts).
            findings.append(_finding(
                "lan_dns", "info", conn["ssid"], conn.get("bssid"),
                "La red ofrece DNS de LAN (%s); la política Marock es "
                "DNS solo vía Tor y el cortafuegos lo bloquea. Es lo "
                "normal en una LAN, no una señal de red falsa."
                % ", ".join(lan_dns)))
    order = {s: i for i, s in enumerate(reversed(SEVERITIES))}
    findings.sort(key=lambda f: order.get(f["severity"], 99))
    findings = findings[:_MAX_FINDINGS]
    worst = findings[0]["severity"] if findings else "info"
    return {"ok": worst not in ("high", "critical"),
            "worst_severity": worst, "findings": findings,
            "connection": conn, "pins": pins}


# ------------------------------------------------------------- cellular

def _loaded_modules(proc_modules=PROC_MODULES):
    try:
        with open(proc_modules, encoding="utf-8", errors="replace") as fh:
            return {line.split()[0] for line in list(fh)[:4096]
                    if line.strip()}
    except OSError:
        return set()


def cellular_status(runner=None, cellular_conf=CELLULAR_CONF,
                    proc_modules=PROC_MODULES):
    runner = runner or _default_runner
    loaded = [m for m in CELLULAR_MODULES
              if m in _loaded_modules(proc_modules)]
    rc, out, _ = runner(["rfkill", "list", "wwan"])
    wwan_blocked = "Soft blocked: yes" in (out or "") or \
        "Hard blocked: yes" in (out or "")
    rc2, out2, _ = runner(["mmcli", "-L"])
    modems = []
    if rc2 == 0:
        modems = re.findall(r"/Modem/\d+", out2 or "")
    rc3, out3, _ = runner(["lsusb"])
    # lsusb text includes attacker-controlled USB descriptors.
    usb_modems = [_sanitize_text(ln.strip(), 128)
                  for ln in (out3 or "").splitlines()[:256]
                  if re.search(r"modem|wwan|qmi|mbim|huawei|zte|"
                               r"sierra|quectel|telit", ln, re.I)][:32]
    return {"ok": True, "blacklist_present": os.path.exists(cellular_conf),
            "loaded_cellular_modules": loaded,
            "wwan_rfkill_blocked": wwan_blocked,
            "modemmanager_modems": modems,
            "usb_modem_like": usb_modems,
            "attack_surface_open": bool(loaded or modems or usb_modems)
            and not wwan_blocked}


def cellular_kill(runner=None, proc_modules=PROC_MODULES):
    """rfkill-block WWAN, mask ModemManager, unload cellular drivers."""
    runner = runner or _default_runner
    actions, errors = [], []
    for cmd, label, benign in (
            (["rfkill", "block", "wwan"], "rfkill block wwan",
             ("no such device", "no wwan", "cannot find")),
            (["systemctl", "mask", "--now", "ModemManager.service"],
             "ModemManager enmascarado",
             ("not found", "no such file", "does not exist"))):
        rc, _, err = runner(cmd)
        if rc == 0:
            actions.append(label)
        elif any(b in (err or "").lower() for b in benign):
            # No WWAN radio / no ModemManager installed: the surface
            # is already absent, not a kill failure.
            actions.append(label + " (sin dispositivo/servicio)")
        else:
            errors.append("%s: %s" % (label, _sanitize_text(
                err.strip() or rc, 200)))
    loaded = _loaded_modules(proc_modules)
    for mod in CELLULAR_MODULES:
        if mod in loaded:
            rc, _, err = runner(["modprobe", "-r", mod])
            if rc == 0:
                actions.append("módulo %s descargado" % mod)
            else:
                errors.append("modprobe -r %s: %s" % (mod, _sanitize_text(
                    err.strip() or rc, 200)))
    return {"ok": not errors, "actions": actions, "errors": errors}


# --------------------------------------------------------------- config

def guard_config(conf_path=CONF_PATH):
    conf = dict(DEFAULT_CONF)
    stored = _read_json(conf_path, {})
    if isinstance(stored, dict):
        for k in DEFAULT_CONF:
            if isinstance(stored.get(k), bool):
                conf[k] = stored[k]
    return conf


def guard_set(enabled=None, autodisconnect=None, conf_path=CONF_PATH):
    # Strict bools: bool("false") is True, so truthiness coercion here
    # would silently enable the guard/autodisconnect.
    for value in (enabled, autodisconnect):
        if value is not None and not isinstance(value, bool):
            return {"ok": False,
                    "error": "enabled/autodisconnect deben ser booleanos"}
    conf = guard_config(conf_path)
    if enabled is not None:
        conf["enabled"] = enabled
    if autodisconnect is not None:
        conf["autodisconnect"] = autodisconnect
    _write_json_0600(conf_path, conf)
    return {"ok": True, "config": conf}


def disconnect_wifi(runner=None, device=None):
    runner = runner or _default_runner
    if not device:
        device = current_connection(runner=runner).get("device")
    if not device:
        return {"ok": False, "error": "sin dispositivo Wi-Fi conectado"}
    if not isinstance(device, str) or not _DEVICE_RE.fullmatch(device):
        return {"ok": False, "error": "dispositivo Wi-Fi inválido"}
    # device is allowlist-validated above (never starts with "-").
    rc, _, err = runner(["nmcli", "dev", "disconnect", device])
    return {"ok": rc == 0, "device": device,
            "error": None if rc == 0 else
            _sanitize_text(err.strip() or str(rc), 200)}


def status(runner=None):
    """Aggregate for GUI/daemon: guard config, connection, cellular, pins."""
    runner = runner or _default_runner
    return {"ok": True, "config": guard_config(),
            "connection": current_connection(runner=runner),
            "cellular": cellular_status(runner=runner),
            "pins": list_pins(),
            "alerts": (lambda a: a if isinstance(a, (list, dict))
                       else [])(_read_json(ALERTS_PATH, []))}


# ------------------------------------------------------- daemon actions

def handle(action, params=None, runner=None):
    """Dispatcher for marock-agentd wiring. Returns {ok, data|error}."""
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return {"ok": False, "error": "parámetros inválidos"}
    try:
        if action == "stingray_scan":
            res = scan(runner=runner)
            res["findings"] = analyze(res["aps"], pinned=list_pins())
            return {"ok": res["ok"], "data": res}
        if action == "stingray_status":
            return {"ok": True, "data": status(runner=runner)}
        if action == "stingray_guard_check":
            return {"ok": True, "data": guard_check(runner=runner)}
        if action == "stingray_pin":
            res = pin_ssid(params.get("ssid", ""), runner=runner)
            return {"ok": res["ok"], "data": res,
                    "error": res.get("error")}
        if action == "stingray_unpin":
            res = unpin_ssid(params.get("ssid", ""))
            return {"ok": True, "data": res}
        if action == "stingray_guard_set":
            res = guard_set(params.get("enabled"),
                            params.get("autodisconnect"))
            return {"ok": res["ok"], "data": res,
                    "error": res.get("error")}
        if action == "cellular_status":
            return {"ok": True,
                    "data": cellular_status(runner=runner)}
        if action == "cellular_kill":
            res = cellular_kill(runner=runner)
            return {"ok": res["ok"], "data": res}
        return {"ok": False, "error": "acción desconocida: %s" % action}
    except Exception as exc:  # daemon must never die on our behalf
        return {"ok": False,
                "error": _sanitize_text("stingray: %s" % exc, 512)}
