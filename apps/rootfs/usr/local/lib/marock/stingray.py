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

import json
import os
import re
import subprocess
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

CELLULAR_MODULES = ("qmi_wwan", "cdc_mbim", "cdc_ncm", "option",
                    "usb_wwan", "qcserial")

DEFAULT_CONF = {"enabled": True, "autodisconnect": True}

SEVERITIES = ("info", "low", "medium", "high", "critical")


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
    return {"type": ftype, "severity": severity, "ssid": ssid or "",
            "bssid": (bssid or "").upper(), "detail_es": detail_es}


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
    return " ".join(tokens) if tokens else s


def _security_rank(sec_norm):
    if sec_norm == "OPEN":
        return 0
    if "WEP" in sec_norm:
        return 1
    if "WPA3" in sec_norm or "SAE" in sec_norm:
        return 4
    if "WPA2" in sec_norm:
        return 3
    if "WPA" in sec_norm:
        return 2
    return 2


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
    for line in text.splitlines():
        if not line.strip():
            continue
        f = _split_nmcli_terse(line)
        if len(f) < 5:
            continue
        ssid, bssid, signal, security, chan = f[:5]
        try:
            signal_i = int(signal)
        except ValueError:
            signal_i = 0
        try:
            chan_i = int(chan)
        except ValueError:
            chan_i = 0
        aps.append({"ssid": ssid, "bssid": bssid.upper(),
                    "signal": signal_i,
                    "security": _norm_security(security),
                    "channel": chan_i, "hidden": ssid == ""})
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
    for raw in text.splitlines():
        line = raw.strip()
        m = re.match(r"BSS ([0-9a-fA-F:]{17})", line)
        if m:
            if cur:
                aps.append(cur)
            cur = {"ssid": "", "bssid": m.group(1).upper(), "signal": 0,
                   "security": "OPEN", "channel": 0, "hidden": True,
                   "_sec": []}
            continue
        if cur is None:
            continue
        if line.startswith("SSID:"):
            cur["ssid"] = line[5:].strip()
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
        elif "WEP" in line or "Privacy" in line and "capability" in line:
            cur["_sec"].append("WEP")
    if cur:
        aps.append(cur)
    for ap in aps:
        if ap["_sec"]:
            ap["security"] = _norm_security(" ".join(ap["_sec"]))
        del ap["_sec"]
    return aps


def scan(runner=None):
    """Scan visible APs. Returns {ok, aps, source, errors}."""
    runner = runner or _default_runner
    errors = []
    rc, out, err = runner(
        ["nmcli", "-t", "-f", "SSID,BSSID,SIGNAL,SECURITY,CHAN",
         "dev", "wifi", "list", "--rescan", "yes"])
    if rc == 0 and out.strip():
        return {"ok": True, "aps": parse_nmcli_scan(out),
                "source": "nmcli", "errors": errors}
    errors.append("nmcli scan falló: %s" % (err.strip() or rc))
    rc, out, err = runner(["iw", "dev"])
    ifaces = re.findall(r"Interface\s+(\S+)", out or "")
    for iface in ifaces:
        rc, out, err = runner(["iw", "dev", iface, "scan"])
        if rc == 0 and "BSS " in out:
            return {"ok": True, "aps": parse_iw_scan(out),
                    "source": "iw", "errors": errors}
        errors.append("iw scan %s falló: %s" % (iface, err.strip() or rc))
    return {"ok": False, "aps": [], "source": None, "errors": errors}


# ------------------------------------------------------------- analyze

def analyze(aps, pinned=None):
    """Heuristic rogue-AP analysis. pinned: {ssid: {bssid, security}}.

    Returns findings list sorted by severity (critical first)."""
    pinned = pinned or {}
    findings = []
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
            sev = "critical" if worst["security"] == "OPEN" else "high"
            findings.append(_finding(
                "evil_twin", sev, ssid, worst["bssid"],
                "«%s» aparece en %d BSSID con seguridad inconsistente "
                "(%s en %s frente a %s en %s): patrón clásico de "
                "evil twin / red falsa." % (
                    ssid, len(bssids), worst["security"], worst["bssid"],
                    best["security"], best["bssid"])))
        elif len(bssids) > 1:
            signals = sorted(a["signal"] for a in group)
            if signals and signals[-1] - signals[0] >= 55:
                strong = max(group, key=lambda a: a["signal"])
                findings.append(_finding(
                    "signal_jump", "medium", ssid, strong["bssid"],
                    "«%s» tiene un BSSID con señal anómalamente más "
                    "fuerte (%d%%) que el resto: posible AP falso "
                    "cercano." % (ssid, strong["signal"])))
        pin = pinned.get(ssid)
        if pin:
            for ap in group:
                if ap["bssid"] != pin.get("bssid", "").upper():
                    findings.append(_finding(
                        "bssid_not_pinned", "high", ssid, ap["bssid"],
                        "«%s» se anuncia desde %s, pero el BSSID fijado "
                        "es %s: no te unas a este AP." % (
                            ssid, ap["bssid"], pin.get("bssid"))))
                elif _norm_security(pin.get("security")) != ap["security"]:
                    findings.append(_finding(
                        "security_changed", "critical", ssid, ap["bssid"],
                        "El AP fijado de «%s» cambió su seguridad de %s "
                        "a %s: posible suplantación." % (
                            ssid, pin.get("security"), ap["security"])))

    hidden = [a for a in aps if a.get("hidden")]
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
        if "WEP" in sec or "TKIP" in sec:
            findings.append(_finding(
                "weak_crypto", "medium", ap.get("ssid"), ap["bssid"],
                "Cifrado débil (%s) en «%s»: WEP/TKIP se rompen en "
                "minutos." % (sec, ap.get("ssid") or "(oculta)")))
    for h in hidden:
        # A hidden AP sharing the OUI/channel of a known SSID clone.
        for ssid, group in by_ssid.items():
            if any(a["channel"] == h["channel"] and a["channel"]
                   and a["bssid"][:8] == h["bssid"][:8] for a in group):
                findings.append(_finding(
                    "hidden_ssid_clone", "medium", ssid, h["bssid"],
                    "AP oculto %s en el mismo canal y fabricante que "
                    "«%s»: posible clon sigiloso." % (h["bssid"], ssid)))
                break
    # Channel anomaly: same BSSID seen on two channels in one scan.
    seen = {}
    for ap in aps:
        prev = seen.setdefault(ap["bssid"], ap["channel"])
        if prev and ap["channel"] and prev != ap["channel"]:
            findings.append(_finding(
                "channel_anomaly", "medium", ap.get("ssid"), ap["bssid"],
                "El BSSID %s aparece en dos canales (%d y %d) a la "
                "vez: comportamiento anómalo." % (
                    ap["bssid"], prev, ap["channel"])))

    order = {s: i for i, s in enumerate(reversed(SEVERITIES))}
    findings.sort(key=lambda f: order.get(f["severity"], 99))
    return findings


# ---------------------------------------------------------------- pins

def _read_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def _write_json_0600(path, data):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=1, sort_keys=True)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def list_pins(pins_path=PINS_PATH):
    pins = _read_json(pins_path, {})
    return pins if isinstance(pins, dict) else {}


def pin_ssid(ssid, aps=None, runner=None, pins_path=PINS_PATH,
             persistence_path=PINS_PERSISTENCE_PATH):
    """Pin ssid to its currently strongest AP BSSID+security."""
    if not ssid or len(ssid) > 64:
        return {"ok": False, "error": "SSID inválido"}
    if aps is None:
        res = scan(runner=runner)
        if not res["ok"]:
            return {"ok": False, "error": "escaneo falló",
                    "errors": res["errors"]}
        aps = res["aps"]
    candidates = [a for a in aps if a.get("ssid") == ssid]
    if not candidates:
        return {"ok": False,
                "error": "«%s» no se ve en el escaneo actual" % ssid}
    best = max(candidates, key=lambda a: a["signal"])
    pins = list_pins(pins_path)
    pins[ssid] = {"bssid": best["bssid"], "security": best["security"],
                  "channel": best["channel"], "pinned_at": int(time.time())}
    _write_json_0600(pins_path, pins)
    copied = False
    if os.path.isdir(os.path.dirname(persistence_path)):
        try:
            _write_json_0600(persistence_path, pins)
            copied = True
        except OSError:
            pass
    return {"ok": True, "pin": pins[ssid], "ssid": ssid,
            "persistence_copy": copied}


def unpin_ssid(ssid, pins_path=PINS_PATH,
               persistence_path=PINS_PERSISTENCE_PATH):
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
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 4 and re.match(r"[0-9a-fA-F:]{17}$", parts[3]):
            if parts[3] != "00:00:00:00:00:00":
                table[parts[0]] = parts[3].upper()
    return table


def parse_resolv_conf(text):
    return re.findall(r"^\s*nameserver\s+(\S+)", text, re.M)


def parse_dhcp_options(text):
    """Parse nmcli DHCP4.OPTION lines -> {key: value}."""
    opts = {}
    for line in text.splitlines():
        m = re.search(r"dhcp4_option_(\w+)\s*=\s*(.+)$", line) or \
            re.search(r"(\w+)\s*=\s*(.+)$", line.strip())
        if m:
            opts[m.group(1)] = m.group(2).strip()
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
            conn["device"] = f[0]
            conn_name = f[3]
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
                conn["ssid"] = f[1]
                conn["bssid"] = f[2].upper()
                conn["security"] = _norm_security(f[4])
                try:
                    conn["signal"] = int(f[3])
                except ValueError:
                    pass
                break
    rc, out, _ = runner(["nmcli", "-t", "-f",
                         "IP4.GATEWAY,IP4.DNS,DHCP4.OPTION",
                         "connection", "show", conn_name])
    if rc == 0:
        for line in out.splitlines():
            if line.startswith("IP4.GATEWAY:"):
                conn["gateway"] = line.split(":", 1)[1].strip() or None
            elif line.startswith("IP4.DNS"):
                val = line.split(":", 1)[1].strip() if ":" in line else ""
                if val:
                    conn["dns"].append(val)
            elif "dhcp_server_identifier" in line:
                m = re.search(r"=\s*(\S+)", line)
                if m:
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
                proc_cmdline=PROC_CMDLINE, aps=None):
    """Full rogue-network check of the joined connection + surroundings."""
    runner = runner or _default_runner
    findings = []
    conn = current_connection(runner=runner)
    pins = list_pins(pins_path)
    if aps is None:
        res = scan(runner=runner)
        aps = res["aps"] if res["ok"] else []
        if not res["ok"]:
            findings.append(_finding(
                "scan_failed", "info", conn.get("ssid"), conn.get("bssid"),
                "No se pudo escanear el entorno Wi-Fi: %s"
                % "; ".join(res["errors"])))
    findings.extend(analyze(aps, pinned=pins))

    if conn.get("ssid"):
        pin = pins.get(conn["ssid"])
        if pin and conn.get("bssid") and \
                conn["bssid"] != pin.get("bssid", "").upper():
            findings.append(_finding(
                "connected_evil_twin", "critical", conn["ssid"],
                conn["bssid"],
                "ESTÁS CONECTADO a «%s» en %s, pero el BSSID fijado es "
                "%s: probable evil twin. Desconectando es lo seguro."
                % (conn["ssid"], conn["bssid"], pin.get("bssid"))))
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
        key = "%s|%s" % (conn["ssid"], conn.get("bssid") or "")
        prev = state.get(key, {})
        if prev.get("gateway_mac") and conn.get("gateway_mac") and \
                prev["gateway_mac"] != conn["gateway_mac"]:
            findings.append(_finding(
                "gateway_mac_changed", "critical", conn["ssid"],
                conn.get("bssid"),
                "La MAC del gateway cambió de %s a %s en la misma red: "
                "patrón de ARP spoofing / gateway falso."
                % (prev["gateway_mac"], conn["gateway_mac"])))
        if prev.get("dhcp_server") and conn.get("dhcp_server") and \
                prev["dhcp_server"] != conn["dhcp_server"]:
            findings.append(_finding(
                "rogue_dhcp", "high", conn["ssid"], conn.get("bssid"),
                "El servidor DHCP cambió de %s a %s: posible servidor "
                "DHCP falso." % (prev["dhcp_server"],
                                  conn["dhcp_server"])))
        state[key] = {"gateway_mac": conn.get("gateway_mac"),
                      "dhcp_server": conn.get("dhcp_server"),
                      "gateway": conn.get("gateway"),
                      "seen_at": int(time.time())}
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
        lan_dns = [d for d in dns
                   if not d.startswith("127.") and d != "::1"]
        if lan_dns and _tor_only_dns_expected(firewall_mode_path,
                                              proc_cmdline):
            findings.append(_finding(
                "lan_dns", "high", conn["ssid"], conn.get("bssid"),
                "La red ofrece DNS de LAN (%s) pero la política Marock "
                "es DNS solo vía Tor: el cortafuegos lo bloquea; un "
                "DNS falso es señal de red rogue."
                % ", ".join(lan_dns)))
    order = {s: i for i, s in enumerate(reversed(SEVERITIES))}
    findings.sort(key=lambda f: order.get(f["severity"], 99))
    worst = findings[0]["severity"] if findings else "info"
    return {"ok": worst not in ("high", "critical"),
            "worst_severity": worst, "findings": findings,
            "connection": conn, "pins": pins}


# ------------------------------------------------------------- cellular

def _loaded_modules(proc_modules=PROC_MODULES):
    try:
        with open(proc_modules, encoding="utf-8", errors="replace") as fh:
            return {line.split()[0] for line in fh if line.strip()}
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
    usb_modems = [ln.strip() for ln in (out3 or "").splitlines()
                  if re.search(r"modem|wwan|qmi|mbim|huawei|zte|"
                               r"sierra|quectel|telit", ln, re.I)]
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
    for cmd, label in (
            (["rfkill", "block", "wwan"], "rfkill block wwan"),
            (["systemctl", "mask", "--now", "ModemManager.service"],
             "ModemManager enmascarado")):
        rc, _, err = runner(cmd)
        if rc == 0:
            actions.append(label)
        else:
            errors.append("%s: %s" % (label, err.strip() or rc))
    loaded = _loaded_modules(proc_modules)
    for mod in CELLULAR_MODULES:
        if mod in loaded:
            rc, _, err = runner(["modprobe", "-r", mod])
            if rc == 0:
                actions.append("módulo %s descargado" % mod)
            else:
                errors.append("modprobe -r %s: %s" % (mod, err.strip()))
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
    conf = guard_config(conf_path)
    if enabled is not None:
        conf["enabled"] = bool(enabled)
    if autodisconnect is not None:
        conf["autodisconnect"] = bool(autodisconnect)
    _write_json_0600(conf_path, conf)
    return {"ok": True, "config": conf}


def disconnect_wifi(runner=None, device=None):
    runner = runner or _default_runner
    if not device:
        device = current_connection(runner=runner).get("device")
    if not device:
        return {"ok": False, "error": "sin dispositivo Wi-Fi conectado"}
    rc, _, err = runner(["nmcli", "dev", "disconnect", device])
    return {"ok": rc == 0, "device": device,
            "error": None if rc == 0 else (err.strip() or str(rc))}


def status(runner=None):
    """Aggregate for GUI/daemon: guard config, connection, cellular, pins."""
    runner = runner or _default_runner
    return {"ok": True, "config": guard_config(),
            "connection": current_connection(runner=runner),
            "cellular": cellular_status(runner=runner),
            "pins": list_pins(),
            "alerts": _read_json(ALERTS_PATH, [])}


# ------------------------------------------------------- daemon actions

def handle(action, params=None, runner=None):
    """Dispatcher for marock-agentd wiring. Returns {ok, data|error}."""
    params = params or {}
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
            res = pin_ssid(str(params.get("ssid", "")), runner=runner)
            return {"ok": res["ok"], "data": res,
                    "error": res.get("error")}
        if action == "stingray_unpin":
            res = unpin_ssid(str(params.get("ssid", "")))
            return {"ok": True, "data": res}
        if action == "stingray_guard_set":
            res = guard_set(params.get("enabled"),
                            params.get("autodisconnect"))
            return {"ok": True, "data": res}
        if action == "cellular_status":
            return {"ok": True,
                    "data": cellular_status(runner=runner)}
        if action == "cellular_kill":
            res = cellular_kill(runner=runner)
            return {"ok": res["ok"], "data": res}
        return {"ok": False, "error": "acción desconocida: %s" % action}
    except Exception as exc:  # daemon must never die on our behalf
        return {"ok": False, "error": "stingray: %s" % exc}
