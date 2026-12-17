# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Unified guard alerts: one alerts.json, one notify-send path, no spam.

Before this module each guard improvised: the Anti-Stingray guard
wrote /run/marock/alerts.json as {"at", "findings"} (0600) and sent
its own notify-send; the Killswitch guard wrote the SAME file as a
bare list (0644) and sent no desktop notification at all. Each one
clobbered the other's alerts, and the stingray auto-disconnect
notice repeated every guard cycle.

Now both guards go through here:

* record_alert()/set_findings() merge into one schema
  {"at", "alerts": [...], "findings": [...]} written atomically
  (mkstemp O_EXCL + os.replace, 0600: findings carry SSIDs/BSSIDs).
  Recording an alert never erases findings and vice versa. Legacy
  shapes (bare list, findings-only dict) are read and migrated.
* send() is the only notify-send caller. Anti-spam, shared across
  guard processes via a flock-ed state file in /run/marock:
    - per-key cooldown (default 600 s): the same alert key cannot
      re-notify inside the window; repeats are counted and the next
      delivered notice says how many were suppressed;
    - global cap: at most GLOBAL_MAX delivered notices per
      GLOBAL_WINDOW across ALL guards, so a flapping network cannot
      flood the desktop even with distinct keys;
    - a failed delivery (no desktop session yet, notify-send error)
      does NOT start the cooldown: the next guard cycle retries, so
      an alert raised before login is not silently swallowed.
* Title and body are control-char cleaned and HTML-escaped:
  notification daemons render Pango markup and bodies embed
  attacker-controlled SSIDs. "--" stops option parsing.
* Local only: notify-send to the amnesia session bus, nothing
  leaves the machine. Fail-soft: every error returns a result dict,
  never raises into a guard loop.
"""
import fcntl
import html
import json
import os
import subprocess
import tempfile
import time

ALERTS_PATH = "/run/marock/alerts.json"
STATE_PATH = "/run/marock/notify-state.json"
BUS_PATH = "/run/user/1000/bus"
RUNTIME_DIR = "/run/user/1000"
DESKTOP_USER = "amnesia"

DEFAULT_COOLDOWN = 600       # same key: at most one notice / 10 min
GLOBAL_WINDOW = 600          # across all guards...
GLOBAL_MAX = 8               # ...at most 8 delivered notices / 10 min
MAX_ALERTS = 50              # alerts.json history kept
MAX_FINDINGS = 64
URGENCIES = ("low", "normal", "critical")
SEVERITIES = ("info", "low", "medium", "high", "critical")


def clean(text, limit=512):
    """Strip control chars (ESC etc.) and cap length."""
    return "".join(ch if (ord(ch) >= 0x20
                          and not 0x7f <= ord(ch) <= 0x9f) else " "
                   for ch in str(text))[:limit]


def _atomic_write_json(path, data, mode=0o600):
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    # mkstemp (O_EXCL): a predictable .tmp would follow a planted
    # symlink and root would truncate its target.
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".marock-")
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _read_json(path, default):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


# ------------------------------------------------------------ alerts.json

def _load_alerts(path):
    """Read alerts.json in any historical shape; return unified dict."""
    stored = _read_json(path, {})
    if isinstance(stored, list):          # legacy killswitch format
        return {"at": 0, "alerts": [a for a in stored
                                    if isinstance(a, dict)],
                "findings": []}
    if isinstance(stored, dict):
        alerts = stored.get("alerts")
        findings = stored.get("findings")
        return {"at": stored.get("at", 0),
                "alerts": [a for a in alerts if isinstance(a, dict)]
                if isinstance(alerts, list) else [],
                "findings": findings if isinstance(findings, list)
                else []}
    return {"at": 0, "alerts": [], "findings": []}


def record_alert(source, title, message, severity="high", key=None,
                 alerts_path=ALERTS_PATH, now=None):
    """Append one alert, preserving findings and other sources."""
    now = int(time.time() if now is None else now)
    data = _load_alerts(alerts_path)
    data["alerts"].append({
        "ts": now,
        "source": clean(source, 32),
        "severity": severity if severity in SEVERITIES else "high",
        "key": clean(key, 128) if key else None,
        "title": clean(title, 128),
        "message": clean(message, 512),
    })
    data["alerts"] = data["alerts"][-MAX_ALERTS:]
    data["at"] = now
    try:
        _atomic_write_json(alerts_path, data)
        return {"ok": True, "alerts": len(data["alerts"])}
    except OSError as exc:
        return {"ok": False, "error": str(exc)}


def set_findings(findings, alerts_path=ALERTS_PATH, now=None):
    """Replace the stingray findings, preserving recorded alerts."""
    now = int(time.time() if now is None else now)
    data = _load_alerts(alerts_path)
    data["findings"] = list(findings)[:MAX_FINDINGS]
    data["at"] = now
    try:
        _atomic_write_json(alerts_path, data)
        return {"ok": True, "findings": len(data["findings"])}
    except OSError as exc:
        return {"ok": False, "error": str(exc)}


# ------------------------------------------------------------ anti-spam

def _decision(state, key, now, cooldown):
    """Pure: (allowed, reason) given persisted state."""
    entry = state.get("keys", {}).get(key) or {}
    last = entry.get("last_sent")
    if last is not None and now - last < cooldown:
        return False, "cooldown"
    recent = [t for t in state.get("sent", [])
              if now - t < GLOBAL_WINDOW]
    if len(recent) >= GLOBAL_MAX:
        return False, "global_cap"
    return True, None


def _default_runner(argv):
    proc = subprocess.run(argv, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, timeout=10,
                          check=False)
    return proc.returncode


def send(title, body, key, urgency="critical",
         cooldown=DEFAULT_COOLDOWN, runner=None, now=None,
         state_path=STATE_PATH, bus_path=BUS_PATH):
    """Deliver one desktop notice unless anti-spam suppresses it.

    Returns {"sent": bool, "suppressed": reason|None,
    "suppressed_count": int}. Never raises.
    """
    now = float(time.time() if now is None else now)
    key = clean(key, 128) or "marock"
    if urgency not in URGENCIES:
        urgency = "critical"
    cooldown = max(0, int(cooldown))
    runner = runner or _default_runner

    # Decide + bookkeep under flock so the two guard processes share
    # one budget; deliver outside the lock (notify-send may block).
    suppressed_count = 0
    try:
        os.makedirs(os.path.dirname(state_path) or ".", exist_ok=True)
        lock_fd = os.open(state_path + ".lock",
                          os.O_CREAT | os.O_RDWR, 0o600)
    except OSError:
        lock_fd = None
    try:
        if lock_fd is not None:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
        state = _read_json(state_path, {})
        if not isinstance(state, dict):
            state = {}
        state.setdefault("keys", {})
        state.setdefault("sent", [])
        allowed, reason = _decision(state, key, now, cooldown)
        entry = state["keys"].setdefault(key, {})
        if not allowed:
            entry["suppressed"] = int(entry.get("suppressed", 0)) + 1
            _save_state(state_path, state, now)
            return {"sent": False, "suppressed": reason,
                    "suppressed_count": entry["suppressed"]}
        suppressed_count = int(entry.get("suppressed", 0))
    finally:
        if lock_fd is not None:
            os.close(lock_fd)  # releases the flock
            lock_fd = None

    if not os.path.exists(bus_path):
        # No desktop session yet: do not start the cooldown, the
        # next guard cycle retries once the user logs in.
        return {"sent": False, "suppressed": "no_session",
                "suppressed_count": suppressed_count}
    text = clean(body)
    if suppressed_count:
        text += " (+%d aviso(s) repetido(s) omitido(s))" \
            % suppressed_count
    argv = ["runuser", "-u", DESKTOP_USER, "--", "env",
            "DBUS_SESSION_BUS_ADDRESS=unix:path=%s" % bus_path,
            "XDG_RUNTIME_DIR=%s" % RUNTIME_DIR,
            # "--": body is attacker-influenced; html.escape both
            # fields: daemons render Pango markup in title and body.
            "notify-send", "-a", "Marock", "-i", "security-high",
            "-u", urgency, "--",
            html.escape(clean(title, 128)), html.escape(text)]
    try:
        rc = runner(argv)
    except (OSError, subprocess.TimeoutExpired):
        rc = 1
    if rc != 0:
        return {"sent": False, "suppressed": "delivery_failed",
                "suppressed_count": suppressed_count}

    # Delivered: only now does the cooldown / global budget start.
    try:
        if lock_fd is None:
            lock_fd = os.open(state_path + ".lock",
                              os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        state = _read_json(state_path, {})
        if not isinstance(state, dict):
            state = {}
        state.setdefault("keys", {})
        state.setdefault("sent", [])
        entry = state["keys"].setdefault(key, {})
        entry["last_sent"] = now
        entry["suppressed"] = 0
        state["sent"] = [t for t in state["sent"]
                         if now - t < GLOBAL_WINDOW] + [now]
        _save_state(state_path, state, now)
    except OSError:
        pass
    finally:
        if lock_fd is not None:
            os.close(lock_fd)
    return {"sent": True, "suppressed": None,
            "suppressed_count": suppressed_count}


def _save_state(state_path, state, now):
    # Prune dead keys so the state file cannot grow unbounded.
    keys = state.get("keys", {})
    state["keys"] = {
        k: v for k, v in keys.items()
        if isinstance(v, dict)
        and (v.get("suppressed")
             or now - float(v.get("last_sent", 0)) < GLOBAL_WINDOW)}
    state["sent"] = [t for t in state.get("sent", [])
                     if now - t < GLOBAL_WINDOW]
    try:
        _atomic_write_json(state_path, state)
    except OSError:
        pass


def alert(source, title, body, key, severity="high",
           urgency="critical", cooldown=DEFAULT_COOLDOWN,
           runner=None, now=None, alerts_path=ALERTS_PATH,
           state_path=STATE_PATH, bus_path=BUS_PATH):
    """Record in alerts.json AND notify the desktop (anti-spam)."""
    recorded = record_alert(source, title, body, severity=severity,
                            key=key, alerts_path=alerts_path, now=now)
    delivered = send(title, body, key=key, urgency=urgency,
                     cooldown=cooldown, runner=runner, now=now,
                     state_path=state_path, bus_path=bus_path)
    return {"recorded": recorded, "notification": delivered}
