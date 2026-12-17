"""Marock Tor control backend (root side, via marock-agentd tor_* actions).

Talks to Tor's control port (127.0.0.1:9051, cookie auth) and parses the
cached microdescriptor consensus + Tor geoip file for relay data. No shell,
stdlib only, no side effects on import. Every public function returns
{"ok": True, "data": {...}} or {"ok": False, "error": "..."} so the daemon
can pass results through. Relay data is NEVER fabricated: if the consensus
is absent (Tor has not bootstrapped), relays() returns a clear error.

SECURITY HONESTY (also shown in the GUI):
  * Manually pinning entry/exit countries REDUCES your anonymity set and
    can fingerprint you: few users share your exact node preferences.
    Tor's automatic guard selection is the safe default; Marock ships
    with NO node pinning and clear_node_prefs() restores that default.
  * SIGNAL NEWNYM ("new identity") builds fresh circuits but does NOT
    change your entry guard; guards rotate on Tor's own schedule
    (months) by design, to resist guard-discovery attacks.
  * Rotating circuits too often can HARM anonymity (more chances to
    pick a hostile exit, more linkable timing). Rotation is opt-in,
    default off; intervals under ~10 minutes are discouraged in the UI.
  * Country data comes from Tor's bundled geoip file and is approximate;
    a relay's registered country is not proof of its physical location.

Daemon actions (handle() dispatch): tor_status, tor_circuits, tor_relays,
tor_new_identity, tor_set_rotation, tor_set_exit_country,
tor_set_entry_country, tor_exclude_country, tor_clear_node_prefs,
tor_restart, tor_set_exit_relay, tor_set_entry_relay, tor_random_relay,
tor_location, tor_isp_status, tor_set_bridges.

EXTRA HONESTY for relay pinning / random relays / ISP protection:
  * Pinning ONE specific relay (by fingerprint) is the MOST
    fingerprintable choice available: almost nobody else uses exactly
    that relay as exit/entry, so an observer correlating circuits can
    single you out. It exists because Mario asked for manual selection;
    the safe default remains Tor automatic selection and
    clear_node_prefs() ("Volver a automático") restores it in one click.
  * Random relay rotation chosen by Marock is NOT how Tor picks relays
    (Tor weights by bandwidth and pins guards for months). Forcing
    random exits/entries more often than Tor would also reduces
    anonymity. Opt-in only, never default.
  * "Ubicación Tor" = country of the current exit relay per Tor geoip,
    approximate; it is where traffic appears to come from, not a GPS
    location and not proof of the relay's physical location.
  * Bridges (obfs4/snowflake/meek) hide from the ISP that you use Tor;
    they do not make Tor use undetectable in all cases and a hostile
    ISP can still block/throttle. VPN-over-Tor is deliberately NOT
    offered: it usually harms anonymity (single point of correlation).
"""

import base64
import bisect
import os
import re
import secrets
import socket
import subprocess

CONTROL_HOST = "127.0.0.1"
CONTROL_PORT = 9051
COOKIE_PATHS = ("/run/tor/control.authcookie",
                "/var/lib/tor/control_auth_cookie")
CONSENSUS_PATHS = ("/var/lib/tor/cached-microdesc-consensus",
                   "/var/lib/tor/cached-consensus")
GEOIP_PATHS = ("/usr/share/tor/geoip", "/var/lib/tor/geoip")
ROTATION_CONF = "/etc/marock/tor-rotation.conf"
ROTATE_TIMER = "marock-tor-rotate.timer"

# Country centroids (lat, lon) for the GUI globe. Approximate by design.
COUNTRY_CENTROIDS = {
    "US": (39.8, -98.6), "CA": (56.1, -106.3), "MX": (23.6, -102.6),
    "BR": (-14.2, -51.9), "AR": (-38.4, -63.6), "CL": (-35.7, -71.5),
    "CO": (4.6, -74.1), "PE": (-9.2, -75.0), "GB": (54.0, -2.5),
    "IE": (53.2, -8.2), "FR": (46.6, 2.5), "DE": (51.1, 10.4),
    "NL": (52.2, 5.3), "BE": (50.6, 4.6), "LU": (49.8, 6.1),
    "CH": (46.8, 8.2), "AT": (47.6, 14.1), "ES": (40.2, -3.6),
    "PT": (39.6, -8.0), "IT": (42.8, 12.8), "SE": (62.0, 15.0),
    "NO": (64.5, 11.5), "FI": (63.2, 25.9), "DK": (56.3, 9.5),
    "IS": (65.0, -18.7), "PL": (51.9, 19.4), "CZ": (49.8, 15.5),
    "SK": (48.7, 19.7), "HU": (47.2, 19.5), "RO": (45.9, 25.0),
    "BG": (42.8, 25.5), "GR": (39.1, 21.8), "HR": (45.3, 16.4),
    "SI": (46.2, 15.0), "EE": (58.7, 25.0), "LV": (56.9, 24.6),
    "LT": (56.0, 23.9), "UA": (48.4, 31.2), "RU": (60.0, 90.0),
    "TR": (39.0, 35.2), "IL": (31.0, 34.9), "AE": (24.2, 54.3),
    "IN": (21.1, 78.0), "SG": (1.35, 103.8), "HK": (22.3, 114.2),
    "JP": (36.2, 138.3), "KR": (36.5, 127.9), "TW": (23.7, 121.0),
    "AU": (-25.3, 133.8), "NZ": (-41.8, 172.8), "ZA": (-29.0, 24.7),
    "NG": (9.1, 8.7), "KE": (0.5, 37.9), "EG": (26.8, 30.8),
    "MA": (31.8, -6.0), "MD": (47.4, 28.4), "RS": (44.0, 20.8),
    "BA": (43.9, 17.7), "AL": (41.2, 20.2), "ME": (42.7, 19.4),
    "MK": (41.6, 21.7), "CY": (35.1, 33.4), "MT": (35.9, 14.4),
    "PA": (8.5, -80.8), "CR": (9.7, -84.0), "UY": (-32.5, -55.8),
    "PY": (-23.4, -58.4), "EC": (-1.8, -78.2), "VE": (7.1, -66.2),
    "ID": (-2.2, 118.0), "MY": (4.2, 102.0), "TH": (15.9, 101.0),
    "VN": (14.1, 108.3), "PH": (12.9, 121.8), "KZ": (48.0, 67.0),
    "GE": (42.3, 43.7), "AM": (40.1, 44.9), "AZ": (40.1, 47.6),
    "SC": (-4.7, 55.5), "MU": (-20.2, 57.5), "PR": (18.2, -66.5),
}

_CC_RE = re.compile(r"^[A-Za-z]{2}$")
_FP_RE = re.compile(r"^[0-9A-Fa-f]{40}$")

WARNING_PIN_RELAY = (
    "fijar UN relay concreto es la opción MÁS identificable: casi nadie "
    "más usa exactamente ese relay, y eso puede señalarte. Lo seguro es "
    "la selección automática de Tor; usa «Volver a automático» para "
    "restaurarla")
WARNING_RANDOM_RELAY = (
    "forzar relays aleatorios no es como Tor elige (pondera por ancho "
    "de banda y fija guards por meses); rotar así también reduce el "
    "anonimato frente al default automático")
BRIDGE_MODES = ("off", "obfs4", "snowflake", "meek")
# torrc "Bridge <transport> ..." tokens accepted per GUI mode.
_BRIDGE_TOKENS = {"obfs4": ("obfs4",), "snowflake": ("snowflake",),
                  "meek": ("meek_lite", "meek")}
TORRC_PATHS = ("/etc/tor/torrc",)


class TorError(Exception):
    pass


def _ok(data):
    return {"ok": True, "data": data}


def _err(message):
    return {"ok": False, "error": str(message)[:512]}


def _default_runner(cmd):
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=30,
                              check=False)
        return (proc.returncode, proc.stdout.decode("utf-8", "replace"),
                proc.stderr.decode("utf-8", "replace"))
    except (OSError, subprocess.TimeoutExpired) as exc:
        return (127, "", str(exc))


# ---------------------------------------------------------------------------
# Tor control-port client
# ---------------------------------------------------------------------------

class TorControl:
    """Minimal control-protocol client. socket_factory is injectable."""

    def __init__(self, host=CONTROL_HOST, port=CONTROL_PORT,
                 cookie_paths=COOKIE_PATHS, timeout=10.0,
                 socket_factory=None):
        self.host = host
        self.port = port
        self.cookie_paths = cookie_paths
        self.timeout = timeout
        self._factory = socket_factory or (
            lambda: socket.create_connection((host, port), timeout=timeout))
        self._sock = None
        self._buf = b""

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def connect(self):
        try:
            self._sock = self._factory()
        except OSError as exc:
            raise TorError(
                f"no se pudo conectar al puerto de control de Tor "
                f"({self.host}:{self.port}): {exc}. ¿Tor está corriendo?") \
                from None
        cookie = None
        for path in self.cookie_paths:
            try:
                with open(path, "rb") as fh:
                    cookie = fh.read()
                break
            except OSError:
                continue
        if cookie:
            code, lines, _ = self._command(
                "AUTHENTICATE " + cookie.hex().upper())
        else:
            code, lines, _ = self._command("AUTHENTICATE")
        if code != 250:
            raise TorError(f"autenticación de control rechazada: {lines}")
        return self

    def close(self):
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def _readline(self):
        while b"\r\n" not in self._buf:
            chunk = self._sock.recv(65536)
            if not chunk:
                raise TorError("Tor cerró la conexión de control")
            self._buf += chunk
        line, self._buf = self._buf.split(b"\r\n", 1)
        return line.decode("utf-8", "replace")

    def _command(self, command):
        """Send one command; return (code, [lines], {key: data-block})."""
        self._sock.sendall((command + "\r\n").encode("utf-8"))
        lines, data = [], {}
        while True:
            line = self._readline()
            if len(line) < 4 or not line[:3].isdigit():
                raise TorError(f"respuesta de control inesperada: {line!r}")
            code, sep, rest = int(line[:3]), line[3], line[4:]
            if sep == "+":  # multiline data block: key= ... lines ... .
                key = rest.split("=", 1)[0]
                block = []
                while True:
                    entry = self._readline()
                    if entry == ".":
                        break
                    block.append(entry)
                data[key] = block
                lines.append(rest)
                continue
            lines.append(rest)
            if sep == " ":
                return code, lines, data
            if sep != "-":
                raise TorError(f"respuesta de control inesperada: {line!r}")

    def getinfo(self, key):
        code, lines, data = self._command(f"GETINFO {key}")
        if code != 250:
            raise TorError(f"GETINFO {key} falló: {lines}")
        if key in data:
            return data[key]
        for line in lines:
            if line.startswith(key + "="):
                return line[len(key) + 1:]
        return lines[0] if lines else ""

    def getconf(self, key):
        code, lines, _ = self._command(f"GETCONF {key}")
        if code != 250:
            raise TorError(f"GETCONF {key} falló: {lines}")
        for line in lines:
            if line.startswith(key + "="):
                return line[len(key) + 1:] or None
            if line == key:
                return None
        return None

    def setconf(self, **pairs):
        args = " ".join(f"{k}={v}" for k, v in pairs.items())
        code, lines, _ = self._command(f"SETCONF {args}")
        if code != 250:
            raise TorError(f"SETCONF falló: {lines}")

    def resetconf(self, *keys):
        code, lines, _ = self._command("RESETCONF " + " ".join(keys))
        if code != 250:
            raise TorError(f"RESETCONF falló: {lines}")

    def signal(self, name):
        code, lines, _ = self._command(f"SIGNAL {name}")
        if code != 250:
            raise TorError(f"SIGNAL {name} falló: {lines}")


def _control(control_factory=None):
    if control_factory is not None:
        return control_factory()
    return TorControl()


# ---------------------------------------------------------------------------
# GeoIP + consensus parsing (pure functions, unit-tested with fixtures)
# ---------------------------------------------------------------------------

def load_geoip(path):
    """Parse Tor geoip file -> (starts, [(end, cc), ...]) sorted by start."""
    starts, ranges = [], []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(",")
            if len(parts) != 3:
                continue
            try:
                start, end = int(parts[0]), int(parts[1])
            except ValueError:
                continue
            starts.append(start)
            ranges.append((end, parts[2].strip().upper()))
    return starts, ranges


def geoip_country(geoip, ip):
    """Country code for an IPv4 string, or None. Binary search."""
    if geoip is None:
        return None
    starts, ranges = geoip
    try:
        octets = [int(part) for part in ip.split(".")]
    except ValueError:
        return None
    if len(octets) != 4 or any(not 0 <= o <= 255 for o in octets):
        return None
    value = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) \
        | octets[3]
    idx = bisect.bisect_right(starts, value) - 1
    if idx < 0:
        return None
    end, cc = ranges[idx]
    return cc if value <= end else None


def _fingerprint_from_identity(identity_b64):
    padded = identity_b64 + "=" * (-len(identity_b64) % 4)
    try:
        return base64.b64decode(padded).hex().upper()
    except (ValueError, base64.binascii.Error):
        return None


def parse_consensus(text):
    """Parse microdesc consensus text -> list of relay dicts (no country)."""
    relays, current = [], None
    for line in text.splitlines():
        if line.startswith("r "):
            fields = line.split()
            # r nickname identity digest date time ip orport dirport
            if len(fields) < 9:
                current = None
                continue
            current = {
                "name": fields[1],
                "fingerprint": _fingerprint_from_identity(fields[2]),
                "ip": fields[6],
                "flags": [],
                "bandwidth": 0,
            }
            relays.append(current)
        elif current is not None and line.startswith("s "):
            current["flags"] = line[2:].split()
        elif current is not None and line.startswith("w "):
            for token in line[2:].split():
                if token.startswith("Bandwidth="):
                    try:
                        current["bandwidth"] = int(token.split("=", 1)[1])
                    except ValueError:
                        pass
    return [r for r in relays if r["fingerprint"]]


def parse_circuits(lines):
    """Parse GETINFO circuit-status lines -> circuit dicts."""
    circuits = []
    for line in lines:
        fields = line.split()
        if len(fields) < 2 or not fields[0].isdigit():
            continue
        circuit = {"id": fields[0], "status": fields[1], "path": [],
                   "purpose": None}
        for field in fields[2:]:
            if field.startswith("$"):
                for hop in field.split(","):
                    hop = hop.strip()
                    if not hop.startswith("$"):
                        continue
                    fingerprint, _, nickname = hop[1:].partition("~")
                    circuit["path"].append({
                        "fingerprint": fingerprint.upper(),
                        "name": nickname or None,
                    })
            elif field.startswith("PURPOSE="):
                circuit["purpose"] = field.split("=", 1)[1]
        circuits.append(circuit)
    return circuits


def _load_geoip_default(geoip_paths=GEOIP_PATHS):
    for path in geoip_paths:
        try:
            return load_geoip(path)
        except OSError:
            continue
    return None


def _read_consensus(consensus_paths=CONSENSUS_PATHS):
    for path in consensus_paths:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read(), path
        except OSError:
            continue
    return None, None


def _relay_index(consensus_paths=CONSENSUS_PATHS, geoip_paths=GEOIP_PATHS):
    """fingerprint -> relay dict with country; ({}, error) if no consensus."""
    text, path = _read_consensus(consensus_paths)
    if text is None:
        return {}, ("no hay consenso de Tor en disco todavía "
                    "(Tor no ha terminado de arrancar); "
                    "no se inventan relays")
    geoip = _load_geoip_default(geoip_paths)
    index = {}
    for relay in parse_consensus(text):
        relay["country"] = geoip_country(geoip, relay["ip"])
        centroid = COUNTRY_CENTROIDS.get(relay["country"] or "")
        relay["lat"] = centroid[0] if centroid else None
        relay["lon"] = centroid[1] if centroid else None
        index[relay["fingerprint"]] = relay
    return index, None


# ---------------------------------------------------------------------------
# Rotation config
# ---------------------------------------------------------------------------

def read_rotation(conf_path=ROTATION_CONF):
    try:
        with open(conf_path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line.startswith("ROTATION_MINUTES="):
                    return max(0, min(1440, int(line.split("=", 1)[1])))
    except (OSError, ValueError):
        pass
    return 0


def _write_rotation(minutes, conf_path=ROTATION_CONF):
    directory = os.path.dirname(conf_path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    tmp = conf_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write("# Marock Tor circuit rotation; 0 = disabled (default).\n")
        fh.write(f"ROTATION_MINUTES={minutes}\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, conf_path)


# ---------------------------------------------------------------------------
# Public API (daemon actions)
# ---------------------------------------------------------------------------

def status(control_factory=None, consensus_paths=CONSENSUS_PATHS,
           geoip_paths=GEOIP_PATHS, rotation_conf=ROTATION_CONF):
    try:
        with _control(control_factory) as ctl:
            version = ctl.getinfo("version")
            bootstrap_raw = ctl.getinfo("status/bootstrap-phase")
            circuit_lines = ctl.getinfo("circuit-status")
            prefs = {key: ctl.getconf(key) for key in
                     ("ExitNodes", "EntryNodes", "ExcludeNodes",
                      "StrictNodes", "MaxCircuitDirtiness")}
    except TorError as exc:
        return _err(exc)
    if isinstance(circuit_lines, str):
        circuit_lines = [circuit_lines] if circuit_lines else []
    circuits_list = parse_circuits(circuit_lines)
    index, _ = _relay_index(consensus_paths, geoip_paths)
    guard_countries, exit_countries = [], []
    for circuit in circuits_list:
        if circuit["status"] != "BUILT" or not circuit["path"]:
            continue
        guard = index.get(circuit["path"][0]["fingerprint"], {})
        exit_relay = index.get(circuit["path"][-1]["fingerprint"], {})
        if guard.get("country"):
            guard_countries.append(guard["country"])
        if exit_relay.get("country"):
            exit_countries.append(exit_relay["country"])
    progress = None
    match = re.search(r"PROGRESS=(\d+)", str(bootstrap_raw))
    if match:
        progress = int(match.group(1))
    return _ok({
        "running": True,
        "version": version,
        "bootstrap_percent": progress,
        "bootstrap": str(bootstrap_raw),
        "circuit_count": len(circuits_list),
        "built_circuits": sum(1 for c in circuits_list
                              if c["status"] == "BUILT"),
        "guard_countries": sorted(set(guard_countries)),
        "exit_countries": sorted(set(exit_countries)),
        "rotation_minutes": read_rotation(rotation_conf),
        "node_prefs": prefs,
        "consensus_relays": len(index),
    })


def circuits(control_factory=None, consensus_paths=CONSENSUS_PATHS,
             geoip_paths=GEOIP_PATHS):
    try:
        with _control(control_factory) as ctl:
            lines = ctl.getinfo("circuit-status")
    except TorError as exc:
        return _err(exc)
    if isinstance(lines, str):
        lines = [lines] if lines else []
    index, _ = _relay_index(consensus_paths, geoip_paths)
    result = []
    for circuit in parse_circuits(lines):
        for hop in circuit["path"]:
            relay = index.get(hop["fingerprint"], {})
            hop["country"] = relay.get("country")
            hop["lat"] = relay.get("lat")
            hop["lon"] = relay.get("lon")
            hop["flags"] = relay.get("flags", [])
            if not hop["name"]:
                hop["name"] = relay.get("name")
        result.append(circuit)
    return _ok({"circuits": result})


def relays(limit=300, country=None, consensus_paths=CONSENSUS_PATHS,
           geoip_paths=GEOIP_PATHS):
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        return _err("limit debe ser un entero")
    limit = max(1, min(2000, limit))
    if country is not None:
        if not isinstance(country, str) or not _CC_RE.match(country):
            return _err("country debe ser un código ISO de 2 letras")
        country = country.upper()
    index, error = _relay_index(consensus_paths, geoip_paths)
    if error:
        return _err(error)
    pool = list(index.values())
    if country:
        pool = [r for r in pool if r["country"] == country]
    pool.sort(key=lambda r: r["bandwidth"], reverse=True)
    by_country = {}
    for relay in index.values():
        if relay["country"]:
            by_country[relay["country"]] = \
                by_country.get(relay["country"], 0) + 1
    return _ok({
        "relays": pool[:limit],
        "total": len(index),
        "returned": min(limit, len(pool)),
        "countries": dict(sorted(by_country.items(),
                                 key=lambda kv: -kv[1])),
        "centroids": {cc: COUNTRY_CENTROIDS[cc] for cc in by_country
                      if cc in COUNTRY_CENTROIDS},
    })


def new_identity(control_factory=None):
    """SIGNAL NEWNYM. Note: does not change the entry guard (by design)."""
    try:
        with _control(control_factory) as ctl:
            ctl.signal("NEWNYM")
    except TorError as exc:
        return _err(exc)
    return _ok({"new_identity": True,
                "note": "circuitos nuevos; el guard de entrada no cambia "
                        "(diseño de Tor contra ataques de descubrimiento)"})


def set_rotation(minutes, control_factory=None, runner=None,
                 rotation_conf=ROTATION_CONF):
    if isinstance(minutes, bool) or not isinstance(minutes, int):
        return _err("minutes debe ser un entero 0..1440")
    if not 0 <= minutes <= 1440:
        return _err("minutes debe ser 0..1440 (0 = desactivado)")
    runner = runner or _default_runner
    try:
        _write_rotation(minutes, rotation_conf)
    except OSError as exc:
        return _err(f"no se pudo escribir {rotation_conf}: {exc}")
    warnings = []
    try:
        with _control(control_factory) as ctl:
            if minutes:
                ctl.setconf(MaxCircuitDirtiness=str(minutes * 60))
            else:
                ctl.resetconf("MaxCircuitDirtiness")
    except TorError as exc:
        warnings.append(str(exc))
    action = "enable" if minutes else "disable"
    rc, _, stderr = runner(["systemctl", action, "--now", ROTATE_TIMER])
    if rc != 0:
        warnings.append(f"systemctl {action} {ROTATE_TIMER}: "
                        f"{stderr.strip()[:200]}")
    return _ok({"rotation_minutes": minutes, "warnings": warnings,
                "note": "rotar muy seguido puede dañar el anonimato; "
                        "lo automático de Tor es lo seguro por defecto"})


def _valid_cc(cc):
    return isinstance(cc, str) and bool(_CC_RE.match(cc))


def _set_country_pref(key, cc, control_factory):
    if cc is None:
        try:
            with _control(control_factory) as ctl:
                ctl.resetconf(key)
        except TorError as exc:
            return _err(exc)
        return _ok({key: None})
    if not _valid_cc(cc):
        return _err("código de país inválido (2 letras ISO)")
    cc = cc.lower()
    try:
        with _control(control_factory) as ctl:
            ctl.setconf(**{key: "{" + cc + "}", "StrictNodes": "1"})
    except TorError as exc:
        return _err(exc)
    return _ok({key: "{" + cc + "}", "StrictNodes": "1",
                "warning": "fijar países reduce tu conjunto de anonimato "
                           "y puede identificarte; lo automático es "
                           "lo seguro"})


def set_exit_country(cc=None, control_factory=None):
    return _set_country_pref("ExitNodes", cc, control_factory)


def set_entry_country(cc=None, control_factory=None):
    return _set_country_pref("EntryNodes", cc, control_factory)


def exclude_country(cc, control_factory=None):
    if not _valid_cc(cc):
        return _err("código de país inválido (2 letras ISO)")
    cc = cc.lower()
    try:
        with _control(control_factory) as ctl:
            current = ctl.getconf("ExcludeNodes") or ""
            entries = [e.strip() for e in current.split(",") if e.strip()]
            token = "{" + cc + "}"
            if token not in entries:
                entries.append(token)
            ctl.setconf(ExcludeNodes=",".join(entries), StrictNodes="1")
    except TorError as exc:
        return _err(exc)
    return _ok({"ExcludeNodes": ",".join(entries),
                "warning": "excluir países reduce tu conjunto de "
                           "anonimato; úsalo solo con motivo claro"})


def clear_node_prefs(control_factory=None):
    try:
        with _control(control_factory) as ctl:
            ctl.resetconf("ExitNodes", "EntryNodes", "ExcludeNodes",
                          "StrictNodes")
    except TorError as exc:
        return _err(exc)
    return _ok({"cleared": True,
                "note": "selección de nodos automática restaurada "
                        "(el default seguro de Tor)"})


def restart(runner=None):
    runner = runner or _default_runner
    for unit in ("tor@default", "tor"):
        rc, _, _ = runner(["systemctl", "restart", unit])
        if rc == 0:
            return _ok({"restarted": unit})
    return _err("no se pudo reiniciar Tor (tor@default ni tor)")


# ---------------------------------------------------------------------------
# Manual / random relay selection, live location, ISP protection
# ---------------------------------------------------------------------------

def _valid_fingerprint(fingerprint):
    return isinstance(fingerprint, str) and bool(_FP_RE.match(fingerprint))


def _set_relay_pref(key, fingerprint, control_factory,
                    consensus_paths, geoip_paths):
    if not _valid_fingerprint(fingerprint):
        return _err("fingerprint inválido (40 caracteres hexadecimales)")
    fingerprint = fingerprint.upper()
    index, consensus_error = _relay_index(consensus_paths, geoip_paths)
    relay = index.get(fingerprint)
    if not consensus_error and relay is None:
        return _err("ese relay no está en el consenso actual de Tor; "
                    "actualiza la lista y elige uno disponible")
    try:
        with _control(control_factory) as ctl:
            ctl.setconf(**{key: "$" + fingerprint, "StrictNodes": "1"})
    except TorError as exc:
        return _err(exc)
    return _ok({key: "$" + fingerprint, "StrictNodes": "1",
                "relay": relay, "warning": WARNING_PIN_RELAY})


def set_exit_relay(fingerprint, control_factory=None,
                   consensus_paths=CONSENSUS_PATHS,
                   geoip_paths=GEOIP_PATHS):
    """Pin ONE exit relay by fingerprint. Most fingerprintable choice;
    see module docstring. clear_node_prefs() restores automatic."""
    return _set_relay_pref("ExitNodes", fingerprint, control_factory,
                           consensus_paths, geoip_paths)


def set_entry_relay(fingerprint, control_factory=None,
                    consensus_paths=CONSENSUS_PATHS,
                    geoip_paths=GEOIP_PATHS):
    """Pin ONE entry/guard relay by fingerprint. Overrides Tor guard
    pinning; see module docstring."""
    return _set_relay_pref("EntryNodes", fingerprint, control_factory,
                           consensus_paths, geoip_paths)


def _eligible_relays(index, role, top=300):
    """Consensus relays usable for role, best bandwidth first, top set."""
    pool = []
    for relay in index.values():
        flags = set(relay.get("flags", []))
        if not {"Running", "Valid", "Fast"} <= flags:
            continue
        if role == "exit" and ("Exit" not in flags
                               or "BadExit" in flags):
            continue
        if role == "entry" and "Guard" not in flags:
            continue
        pool.append(relay)
    pool.sort(key=lambda r: r["bandwidth"], reverse=True)
    return pool[:top]


def random_relay(role="exit", control_factory=None,
                 consensus_paths=CONSENSUS_PATHS,
                 geoip_paths=GEOIP_PATHS, chooser=None):
    """Pick a cryptographically random relay (secrets.choice) from the
    top-bandwidth eligible consensus set and pin it for role
    exit|entry|both. Opt-in; reduces anonymity vs Tor defaults."""
    if role not in ("exit", "entry", "both"):
        return _err("role debe ser exit, entry o both")
    index, error = _relay_index(consensus_paths, geoip_paths)
    if error:
        return _err(error)
    chooser = chooser or secrets.choice
    chosen = {}
    prefs = {}
    if role in ("exit", "both"):
        pool = _eligible_relays(index, "exit")
        if not pool:
            return _err("no hay relays de salida elegibles en el consenso")
        chosen["exit"] = chooser(pool)
        prefs["ExitNodes"] = "$" + chosen["exit"]["fingerprint"]
    if role in ("entry", "both"):
        pool = _eligible_relays(index, "entry")
        if role == "both":
            pool = [r for r in pool
                    if r["fingerprint"] != chosen["exit"]["fingerprint"]]
        if not pool:
            return _err("no hay relays guard elegibles en el consenso")
        chosen["entry"] = chooser(pool)
        prefs["EntryNodes"] = "$" + chosen["entry"]["fingerprint"]
    prefs["StrictNodes"] = "1"
    try:
        with _control(control_factory) as ctl:
            ctl.setconf(**prefs)
    except TorError as exc:
        return _err(exc)
    return _ok({"role": role, "chosen": chosen, "prefs": prefs,
                "warning": WARNING_RANDOM_RELAY})


def location(control_factory=None, consensus_paths=CONSENSUS_PATHS,
             geoip_paths=GEOIP_PATHS):
    """Live 'ubicación Tor': exit (and guard) relay of a built general
    circuit, enriched with geoip country. Approximate by design."""
    result = circuits(control_factory=control_factory,
                      consensus_paths=consensus_paths,
                      geoip_paths=geoip_paths)
    if not result["ok"]:
        return result
    built = [c for c in result["data"]["circuits"]
             if c["status"] == "BUILT" and c["path"]]
    general = [c for c in built if c.get("purpose") in (None, "GENERAL")]
    pool = general or built
    if not pool:
        return _err("aún no hay un circuito Tor construido; "
                    "espera al bootstrap")
    circuit = pool[0]
    guard, exit_relay = circuit["path"][0], circuit["path"][-1]
    return _ok({
        "circuit_id": circuit["id"],
        "exit": exit_relay,
        "guard": guard,
        "exit_country": exit_relay.get("country"),
        "guard_country": guard.get("country"),
        "note": "ubicación aproximada según geoip de Tor: es el país "
                "del relay de salida, no tu ubicación real",
    })


def _torrc_bridge_lines(torrc_paths=TORRC_PATHS):
    """Bridge lines already present in torrc files: {mode: [lines]}.
    Never invents bridge addresses; only reads what Tails/Greeter wrote."""
    found = {mode: [] for mode in _BRIDGE_TOKENS}
    paths = list(torrc_paths)
    for base in list(paths):
        directory = os.path.join(os.path.dirname(base), "torrc.d")
        try:
            paths += [os.path.join(directory, name)
                      for name in sorted(os.listdir(directory))
                      if name.endswith(".conf")]
        except OSError:
            pass
    for path in paths:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        for line in lines:
            stripped = line.strip()
            if not stripped.lower().startswith("bridge "):
                continue
            value = stripped[7:].strip()
            token = value.split()[0].lower() if value.split() else ""
            for mode, tokens in _BRIDGE_TOKENS.items():
                if token in tokens and re.fullmatch(
                        r"[A-Za-z0-9 .:=/@+_-]+", value):
                    found[mode].append(value)
    return found


def isp_status(control_factory=None, torrc_paths=TORRC_PATHS):
    """ISP-protection state: bridges in use, transport, bootstrap, and
    which bridge modes are already configured in torrc (if any)."""
    try:
        with _control(control_factory) as ctl:
            use_bridges = ctl.getconf("UseBridges")
            transport_plugin = ctl.getconf("ClientTransportPlugin")
            bootstrap_raw = ctl.getinfo("status/bootstrap-phase")
    except TorError as exc:
        return _err(exc)
    configured = _torrc_bridge_lines(torrc_paths)
    progress = None
    match = re.search(r"PROGRESS=(\d+)", str(bootstrap_raw))
    if match:
        progress = int(match.group(1))
    transports = []
    if transport_plugin:
        transports = [t for t in re.split(r"[\s,]+", transport_plugin)
                      if t in ("obfs4", "snowflake", "meek_lite", "meek",
                               "webtunnel")]
    return _ok({
        "bridges_in_use": str(use_bridges).strip() in ("1", "true", "yes"),
        "use_bridges_raw": use_bridges,
        "transports": transports,
        "bootstrap_percent": progress,
        "configured_bridge_modes": [m for m, lines in configured.items()
                                    if lines],
        "note": "sin bridges tu ISP ve que usas Tor (no qué haces); "
                "con bridges el tráfico Tor se disfraza, sin garantía "
                "absoluta. VPN-sobre-Tor no se ofrece: suele dañar el "
                "anonimato",
    })


def set_bridges(mode, control_factory=None, torrc_paths=TORRC_PATHS):
    """Toggle bridges. Only activates transports whose Bridge lines are
    ALREADY in torrc (configured via Tails Welcome Screen); never
    invents bridge addresses."""
    if mode not in BRIDGE_MODES:
        return _err("mode debe ser off, obfs4, snowflake o meek")
    if mode == "off":
        try:
            with _control(control_factory) as ctl:
                ctl.setconf(UseBridges="0")
        except TorError as exc:
            return _err(exc)
        return _ok({"bridges": "off",
                    "note": "tu ISP puede ver que usas Tor"})
    lines = _torrc_bridge_lines(torrc_paths).get(mode, [])
    if not lines:
        return _err(
            f"no hay bridges {mode} configurados en torrc; configúralos "
            "primero en la pantalla de bienvenida de Tails/Marock "
            "(Welcome Screen > conexión Tor > bridges). Marock no "
            "inventa direcciones de bridges")
    try:
        with _control(control_factory) as ctl:
            # Bridge is multi-valued: one SETCONF per line, quoted.
            for line in lines:
                ctl.setconf(Bridge='"' + line + '"')
            ctl.setconf(UseBridges="1")
    except TorError as exc:
        return _err(exc)
    return _ok({"bridges": mode, "bridge_lines": len(lines),
                "note": "bridges activados; el ISP ve tráfico "
                        "disfrazado, sin garantía absoluta"})



def handle(action, params=None):
    """Daemon dispatch: tor_* actions -> functions above."""
    params = params or {}
    table = {
        "tor_status": lambda: status(),
        "tor_circuits": lambda: circuits(),
        "tor_relays": lambda: relays(limit=params.get("limit", 300),
                                     country=params.get("country")),
        "tor_new_identity": lambda: new_identity(),
        "tor_set_rotation": lambda: set_rotation(params.get("minutes")),
        "tor_set_exit_country": lambda: set_exit_country(
            params.get("country")),
        "tor_set_entry_country": lambda: set_entry_country(
            params.get("country")),
        "tor_exclude_country": lambda: exclude_country(
            params.get("country")),
        "tor_clear_node_prefs": lambda: clear_node_prefs(),
        "tor_restart": lambda: restart(),
        "tor_set_exit_relay": lambda: set_exit_relay(
            params.get("fingerprint")),
        "tor_set_entry_relay": lambda: set_entry_relay(
            params.get("fingerprint")),
        "tor_random_relay": lambda: random_relay(
            role=params.get("role", "exit")),
        "tor_location": lambda: location(),
        "tor_isp_status": lambda: isp_status(),
        "tor_set_bridges": lambda: set_bridges(params.get("mode")),
    }
    fn = table.get(action)
    if fn is None:
        return _err(f"acción Tor desconocida: {action}")
    return fn()
