# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Marock Killswitch: optional network kill switch (root-side backend).

OPTIONAL and OFF by default (Mario's requirement). When armed, the
guard (marock-killswitch-guard) watches Tor health; if Tor dies or
its bootstrap collapses, the killswitch cuts ALL network egress at
nftables level (table inet marock_killswitch, priority -300, drop
except loopback) plus rfkill (wlan/wwan/bluetooth) and NetworkManager
networking off, so nothing can leak in clear while Tor is down.

Honest limits:
  * The killswitch cuts the network; it does NOT wipe data, lock the
    session, or power off. That is the Duress PIN.
  * While triggered you have NO connectivity (by design) until you
    press Restore in the GUI. Restore is always manual.
  * It never triggers during the first 120 s after boot (Tor needs
    time to bootstrap) and requires Tor unhealthy for >30 s.
  * Panic is fail-closed: if nft fails, rfkill/nmcli still run.

All subprocess calls are list-form (no shell). Runner injectable for
tests: runner(cmd) -> (returncode, stdout, stderr). Dict returns,
no side effects on import. Stdlib only.

Encrypted log across shutdown (Mario): state changes and clean
shutdown are written to an encrypted log (ChaCha20 + HMAC-SHA256
encrypt-then-MAC, PBKDF2-HMAC-SHA256 600k; openssl enc has no AEAD
so the stream cipher is pure-Python RFC 8439, test-vector checked).
Stored in unlocked persistence when available, else session-only
/etc/marock with a clear warning. Next boot the app unlocks it with
the log passphrase, sees how long the killswitch was armed, how
much time passed since shutdown, and whether the last shutdown was
clean; if it was armed and shutdown was NOT clean (crash/power
cut), it auto-activates (panic) on unlock until manual restore.
Clock caveat: before Tor/NTP the system clock may be wrong, so
elapsed time is approximate. The derived key lives in daemon memory
plus /run/marock (tmpfs, 0600, root) so the shutdown unit can write
the final clean entry; it never touches disk in clear.
"""

import base64
import functools
import hashlib
import hmac
import json
import os
import secrets
import stat
import struct
import subprocess
import sys
import threading
import time

CONF_PATH = "/etc/marock/killswitch.conf"
PERSISTENCE_CONF_PATH = "/live/persistence/marock/marock/killswitch.conf"
TRIGGERED_PATH = "/run/marock/killswitch.triggered"
ALERTS_PATH = "/run/marock/alerts.json"
NFT_PATH = "/etc/nftables/marock-killswitch.nft"
PROC_UPTIME = "/proc/uptime"

BOOT_GRACE_SECONDS = 120
TOR_DOWN_GRACE_SECONDS = 30

DEFAULT_CONF = {
    "enabled": False,               # OPTIONAL: off unless Mario arms it
    "trigger_on_tor_down": True,
    "autodisconnect_wifi": True,    # nmcli networking off on panic
}


def _default_runner(cmd):
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=30)
        return (proc.returncode,
                proc.stdout.decode("utf-8", "replace"),
                proc.stderr.decode("utf-8", "replace"))
    except (OSError, subprocess.TimeoutExpired) as exc:
        return (127, "", str(exc))


def _atomic_write_bytes(path, payload, mode=0o600):
    directory = os.path.dirname(path)
    if directory:
        if os.path.islink(directory):
            raise OSError("directory is a symlink: %s" % directory)
        os.makedirs(directory, exist_ok=True)
    tmp = "%s.tmp.%d.%s" % (path, os.getpid(), secrets.token_hex(8))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | getattr(os, "O_NOFOLLOW", 0), mode)
    try:
        # fchmod BEFORE writing: umask must never leave a window
        # where key material / state is group/world-readable.
        os.fchmod(fd, mode)
        while payload:
            payload = payload[os.write(fd, payload):]
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.replace(tmp, path)
    except OSError:
        if fd is not None:
            os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:
        dir_fd = os.open(directory or ".", os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


def _atomic_write_json(path, data, mode=0o600):
    payload = (json.dumps(data, indent=2, sort_keys=True)
               + "\n").encode("utf-8")
    _atomic_write_bytes(path, payload, mode)


def _read_json_file(path, max_bytes=262144, private=False):
    """Read JSON without following symlinks.

    State files in /run/marock and the persistence mirror live in
    directories a less-privileged process may influence; a planted
    symlink, a world-writable file, or a multi-MB blob must never
    be trusted (or exhaust memory) in the root daemon/guard.
    private=True additionally requires owner root/euid and 0600.
    """
    try:
        fd = os.open(path, os.O_RDONLY
                     | getattr(os, "O_NOFOLLOW", 0))
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) \
                    or info.st_size > max_bytes:
                return None
            if info.st_mode & 0o022:
                return None
            if private:
                if info.st_uid not in (0, os.geteuid()) \
                        or info.st_mode & 0o077:
                    return None
            elif info.st_uid not in (0, os.geteuid(), 1000):
                return None
            with os.fdopen(fd, "r", encoding="utf-8") as fh:
                fd = None
                return json.load(fh)
        finally:
            if fd is not None:
                os.close(fd)
    except (OSError, ValueError):
        return None


def load_conf(conf_path=CONF_PATH):
    conf = dict(DEFAULT_CONF)
    for path in (conf_path, PERSISTENCE_CONF_PATH):
        stored = _read_json_file(path, max_bytes=65536)
        if isinstance(stored, dict):
            for key in DEFAULT_CONF:
                if isinstance(stored.get(key), bool):
                    conf[key] = stored[key]
            break
    return conf


def save_conf(conf, conf_path=CONF_PATH):
    # Only a real True counts: bool("false") must never arm/disarm.
    clean = {key: conf.get(key, DEFAULT_CONF[key]) is True
             for key in DEFAULT_CONF}
    _atomic_write_json(conf_path, clean)
    # Mirror to encrypted persistence only if already unlocked.
    persist_dir = os.path.dirname(PERSISTENCE_CONF_PATH)
    if os.path.isdir(persist_dir):
        try:
            _atomic_write_json(PERSISTENCE_CONF_PATH, clean)
        except OSError:
            pass
    return clean


def _triggered_info(triggered_path=TRIGGERED_PATH):
    # Strictly private: a spoofed triggered file (symlink,
    # world-readable/writable, foreign owner) must not convince
    # the guard/panic that the network is already cut.
    info = _read_json_file(triggered_path, max_bytes=65536,
                           private=True)
    return info if isinstance(info, dict) else None


# Public alias for the guard script.
triggered_info = _triggered_info


def tor_health(runner=None):
    """{running: bool, bootstrap: int|None} — never raises."""
    runner = runner or _default_runner
    rc, out, _ = runner(["pgrep", "-x", "tor"])
    running = rc == 0 and bool(out.strip())
    bootstrap = None
    if running:
        try:
            lib = "/usr/local/lib/marock"
            if lib not in sys.path:
                sys.path.insert(0, lib)
            import torctl  # noqa: PLC0415 - optional sibling module
            data = torctl.status()
            if isinstance(data, dict):
                inner = data.get("data") or data
                bootstrap = inner.get("bootstrap_percent")
        except Exception:
            bootstrap = None
    if isinstance(bootstrap, bool) \
            or not isinstance(bootstrap, (int, float)) \
            or not (0 <= bootstrap <= 100):
        bootstrap = None
    return {"running": running, "bootstrap": bootstrap}


def uptime_seconds(proc_uptime=PROC_UPTIME):
    try:
        with open(proc_uptime, encoding="utf-8") as fh:
            return float(fh.read().split()[0])
    except (OSError, ValueError, IndexError):
        return None


def status(runner=None, conf_path=CONF_PATH,
           triggered_path=TRIGGERED_PATH):
    conf = load_conf(conf_path)
    triggered = _triggered_info(triggered_path)
    health = tor_health(runner)
    return {
        "ok": True,
        "enabled": conf["enabled"],
        "trigger_on_tor_down": conf["trigger_on_tor_down"],
        "autodisconnect_wifi": conf["autodisconnect_wifi"],
        "triggered": triggered is not None,
        "since": (triggered or {}).get("since"),
        "reason": (triggered or {}).get("reason"),
        "tor_running": health["running"],
        "bootstrap": health["bootstrap"],
    }


def set_enabled(enabled, conf_path=CONF_PATH):
    if not isinstance(enabled, bool):
        raise ValueError("enabled debe ser booleano")
    conf = load_conf(conf_path)
    conf["enabled"] = enabled
    save_conf(conf, conf_path)
    _record_event_safe("armed" if enabled else "disarmed")
    result = {"ok": True, "enabled": enabled}
    if not enabled and _triggered_info() is not None:
        # Disarming never auto-restores: network stays cut until the
        # explicit manual Restore (accidental-click safety).
        result["warning"] = ("killswitch desactivado pero la red "
                             "sigue cortada hasta Restaurar manual")
        result["triggered"] = True
    return result


def panic(reason="manual", runner=None, conf_path=CONF_PATH,
          triggered_path=TRIGGERED_PATH, nft_path=NFT_PATH):
    """Cut all network NOW. Fail-closed: every layer attempted."""
    runner = runner or _default_runner
    existing = _triggered_info(triggered_path)
    if existing is not None and not existing.get("errors"):
        # Already fully triggered: do not recount/rewrite state.
        return {"ok": True, "triggered": True, "already": True,
                "since": existing.get("since"),
                "actions": existing.get("actions") or [],
                "errors": []}
    conf = load_conf(conf_path)
    actions, errors = [], []
    prior = {}
    rc, out, _e = runner(["rfkill", "list", "wlan"])
    prior["wlan_blocked"] = "Soft blocked: yes" in out
    rc, out, _e = runner(["nmcli", "networking"])
    prior["nm_networking"] = out.strip() or None

    def run(cmd, label):
        rc, _out, err = runner(cmd)
        if rc == 0:
            actions.append(label)
        else:
            errors.append("%s: %s" % (label, err.strip() or rc))

    run(["nft", "-f", nft_path], "nftables drop-all cargado")
    for radio in ("wlan", "wwan", "bluetooth"):
        run(["rfkill", "block", radio], "rfkill block %s" % radio)
    if conf["autodisconnect_wifi"]:
        run(["nmcli", "networking", "off"], "NetworkManager networking off")

    info = {"since": int(time.time()), "reason": str(reason)[:200],
            "actions": actions, "errors": errors, "prior": prior,
            "ok": not errors}
    try:
        _atomic_write_json(triggered_path, info)
    except OSError as exc:
        errors.append("estado triggered: %s" % exc)
    _record_event_safe("panic" if reason == "manual" else "triggered",
                       reason)
    return {"ok": not errors, "triggered": True, "actions": actions,
            "errors": errors, "since": info["since"]}


NETWORK_KILLED_PATH = "/run/marock/network-killed"


def restore(runner=None, triggered_path=TRIGGERED_PATH,
            network_killed_path=NETWORK_KILLED_PATH):
    """Manual restore: remove drop table, Wi-Fi back on.

    Bluetooth/WWAN stay blocked (Marock privacy defaults); only wlan
    is unblocked. Explicit call only — never automatic. Prior
    rfkill/NM state captured at panic is respected, as is the
    independent privacy network-kill: restoring the killswitch
    must not silently re-enable a network the user cut elsewhere.
    """
    runner = runner or _default_runner
    info = _triggered_info(triggered_path)
    if info is None:
        # No triggered state. After a reboot the tmpfs state is
        # gone but rfkill/NM-off persist; allow restore only if
        # our nft table actually exists, else never undo someone
        # else's network kill / rfkill state.
        rc, _out, _err = runner(
            ["nft", "list", "table", "inet", "marock_killswitch"])
        if rc != 0:
            return {"ok": False, "triggered": False,
                    "errors": ["killswitch no está activado; nada "
                               "que restaurar"]}
        info = {}
    prior = info.get("prior") or {}
    actions, errors = [], []

    def run(cmd, label):
        rc, _out, err = runner(cmd)
        if rc == 0:
            actions.append(label)
        else:
            errors.append("%s: %s" % (label, err.strip() or rc))

    rc, _out, err = runner(
        ["nft", "delete", "table", "inet", "marock_killswitch"])
    if rc == 0:
        actions.append("tabla nftables eliminada")
    else:
        # Delete failing is only OK if the table is really gone;
        # claiming "restored" while the drop table lives is a lie
        # in the dangerous direction.
        rc2, _o, _e = runner(
            ["nft", "list", "table", "inet", "marock_killswitch"])
        if rc2 != 0:
            actions.append("tabla nftables ya ausente")
        else:
            errors.append("tabla nftables sigue presente: %s"
                          % (err.strip() or rc))
    try:
        privacy_killed = stat.S_ISREG(
            os.lstat(network_killed_path).st_mode)
    except OSError:
        privacy_killed = False
    if privacy_killed:
        actions.append("network-kill de privacidad activo; "
                       "wlan/NM se respetan")
    else:
        if prior.get("wlan_blocked"):
            actions.append("wlan ya estaba bloqueada antes; "
                           "se respeta")
        else:
            run(["rfkill", "unblock", "wlan"],
                "rfkill unblock wlan")
        if prior.get("nm_networking") == "disabled":
            actions.append("NetworkManager ya estaba off; "
                           "se respeta")
        else:
            run(["nmcli", "networking", "on"],
                "NetworkManager networking on")
    if errors:
        # Keep the triggered state: status stays honest and the
        # user can retry Restore instead of the guard fighting a
        # half-restored network.
        _record_event_safe("restore_failed", "; ".join(errors))
        return {"ok": False, "triggered": True,
                "actions": actions, "errors": errors}
    try:
        os.unlink(triggered_path)
    except OSError:
        pass
    _record_event_safe("restored")
    return {"ok": True, "triggered": False, "actions": actions,
            "errors": errors}


def test(runner=None, nft_path=NFT_PATH):
    """Dry check: Tor health + nft rules syntax (no state change)."""
    runner = runner or _default_runner
    health = tor_health(runner)
    rc, _out, err = runner(["nft", "-c", "-f", nft_path])
    return {"ok": rc == 0, "tor_running": health["running"],
            "bootstrap": health["bootstrap"],
            "nft_syntax_ok": rc == 0,
            "nft_error": None if rc == 0 else (err.strip() or str(rc))}


def should_trigger(conf, health, uptime_s, tor_down_since, now):
    """Pure guard decision. Returns (trigger: bool, new_down_since).

    Never during first BOOT_GRACE_SECONDS; Tor must be unhealthy
    (absent, or bootstrap known and <100) for TOR_DOWN_GRACE_SECONDS.
    Unknown bootstrap with Tor running counts as healthy (control
    port may lag; process presence is the hard signal).
    """
    if not conf.get("enabled") or not conf.get("trigger_on_tor_down"):
        return (False, None)
    if uptime_s is None or uptime_s < BOOT_GRACE_SECONDS:
        # Unknown uptime: assume we may still be in boot grace.
        return (False, None)
    unhealthy = (not health.get("running")) or (
        health.get("bootstrap") is not None
        and health["bootstrap"] < 100)
    if not unhealthy:
        return (False, None)
    if tor_down_since is None:
        return (False, now)
    if now - tor_down_since >= TOR_DOWN_GRACE_SECONDS:
        return (True, tor_down_since)
    return (False, tor_down_since)


def write_alert(message, alerts_path=ALERTS_PATH):
    # Size-capped, symlink-safe read: a planted multi-MB alerts
    # file must not exhaust the guard's memory.
    stored = _read_json_file(alerts_path, max_bytes=262144)
    alerts = stored if isinstance(stored, list) else []
    alerts.append({"ts": int(time.time()), "source": "killswitch",
                   "message": str(message)[:300]})
    try:
        _atomic_write_json(alerts_path, alerts[-50:], mode=0o644)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Encrypted log across shutdown
# ---------------------------------------------------------------------------

LOG_PATH = "/live/persistence/marock/marock/killswitch.log.enc"
SESSION_LOG_PATH = "/etc/marock/killswitch.log.enc"
LOG_KEY_PATH = "/run/marock/killswitch-log.key"
LOG_PBKDF2_ITERS = 600000
LOG_MIN_PASSPHRASE = 12
_MAX_EVENTS = 500

_log_key = None       # (enc_key, mac_key) in daemon memory only
_log_cache = None     # decrypted log dict while unlocked
_log_path_used = None
_log_iters = LOG_PBKDF2_ITERS
_boot_decision_cache = None
# Serialize setup/unlock/record/shutdown: parallel PBKDF2 attempts
# are a CPU DoS against the daemon, and interleaved record_event
# writes can lose the session_clean marker.
_log_lock = threading.RLock()
_MAX_LOG_BYTES = 4 * 1024 * 1024
_MAX_PASSPHRASE = 1024


def _serialized(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        with _log_lock:
            return fn(*args, **kwargs)
    return wrapper


def _safe_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _chacha20_block(key, counter, nonce):
    consts = b"expand 32-byte k"
    state = list(struct.unpack("<4I", consts)
                 + struct.unpack("<8I", key)
                 + (counter,) + struct.unpack("<3I", nonce))
    work = state[:]

    def qr(a, b, c, d):
        work[a] = (work[a] + work[b]) & 0xFFFFFFFF
        work[d] ^= work[a]
        work[d] = ((work[d] << 16) | (work[d] >> 16)) & 0xFFFFFFFF
        work[c] = (work[c] + work[d]) & 0xFFFFFFFF
        work[b] ^= work[c]
        work[b] = ((work[b] << 12) | (work[b] >> 20)) & 0xFFFFFFFF
        work[a] = (work[a] + work[b]) & 0xFFFFFFFF
        work[d] ^= work[a]
        work[d] = ((work[d] << 8) | (work[d] >> 24)) & 0xFFFFFFFF
        work[c] = (work[c] + work[d]) & 0xFFFFFFFF
        work[b] ^= work[c]
        work[b] = ((work[b] << 7) | (work[b] >> 25)) & 0xFFFFFFFF

    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return struct.pack("<16I", *[((work[i] + state[i]) & 0xFFFFFFFF)
                                 for i in range(16)])


def _chacha20_xor(key, nonce, data):
    out = bytearray()
    counter = 1
    for off in range(0, len(data), 64):
        block = _chacha20_block(key, counter, nonce)
        chunk = data[off:off + 64]
        out.extend(b ^ block[i] for i, b in enumerate(chunk))
        counter += 1
    return bytes(out)


def _derive_keys(passphrase, salt, iters=LOG_PBKDF2_ITERS):
    if not isinstance(passphrase, str) or not passphrase \
            or len(passphrase) > _MAX_PASSPHRASE:
        raise ValueError("contraseña del log inválida")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) != 16:
        raise ValueError("salt del log inválido")
    if isinstance(iters, bool) or not isinstance(iters, int) \
            or not (LOG_PBKDF2_ITERS <= iters <= 5_000_000):
        raise ValueError("iteraciones PBKDF2 fuera de rango")
    # Domain separation: independent enc/mac keys via labelled HMAC
    # over the PBKDF2 output, never raw halves used directly.
    material = hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), salt, iters, dklen=32)
    enc = hmac.new(material, b"marock-ks-log-enc-v1",
                   hashlib.sha256).digest()
    mac = hmac.new(material, b"marock-ks-log-mac-v1",
                   hashlib.sha256).digest()
    return enc, mac


def _envelope_mac(mac_key, iters, salt, nonce, ct):
    # MAC covers the header too: tampering v/kdf/iters/cipher must
    # fail verification, not silently change decryption parameters.
    header = ("v=1;kdf=pbkdf2-sha256;iters=%d;"
              "cipher=chacha20+hmac-sha256-etm;" % iters).encode()
    return hmac.new(mac_key, header + salt + nonce + ct,
                    hashlib.sha256).digest()


def encrypt_log(data, passphrase=None, keys=None, salt=None,
                iters=LOG_PBKDF2_ITERS):
    """JSON dict -> envelope dict {v,salt,nonce,ct,mac} base64.

    Fresh random 96-bit nonce per write under the same derived
    key: nonce reuse would need a ~2^48-write birthday collision.
    """
    if not isinstance(data, dict):
        raise ValueError("log debe ser un dict")
    if keys is None:
        salt = salt or secrets.token_bytes(16)
        keys = _derive_keys(passphrase, salt, iters)
    else:
        if len(keys) != 2 or len(keys[0]) != 32 \
                or len(keys[1]) != 32:
            raise ValueError("claves del log inválidas")
        if not salt or len(salt) != 16:
            raise ValueError("salt del log inválido")
    nonce = secrets.token_bytes(12)
    plain = json.dumps(data, sort_keys=True).encode("utf-8")
    if len(plain) > _MAX_LOG_BYTES:
        raise ValueError("log demasiado grande")
    ct = _chacha20_xor(keys[0], nonce, plain)
    mac = _envelope_mac(keys[1], iters, salt, nonce, ct)
    b64 = lambda b: base64.b64encode(b).decode("ascii")  # noqa: E731
    return {"v": 1, "kdf": "pbkdf2-sha256", "iters": iters,
            "cipher": "chacha20+hmac-sha256-etm",
            "salt": b64(salt), "nonce": b64(nonce),
            "ct": b64(ct), "mac": b64(mac)}


def decrypt_log(envelope, passphrase=None, keys=None):
    """Envelope -> JSON dict. Raises ValueError on tamper/bad pass."""
    try:
        if not isinstance(envelope, dict) \
                or envelope.get("v") != 1 or \
                envelope.get("kdf") != "pbkdf2-sha256" or \
                envelope.get("cipher") != "chacha20+hmac-sha256-etm":
            raise ValueError("versión/KDF/cifrado no soportado")
        iters = envelope.get("iters", LOG_PBKDF2_ITERS)
        if isinstance(iters, bool) or not isinstance(iters, int) \
                or not (LOG_PBKDF2_ITERS <= iters <= 5_000_000):
            raise ValueError("iteraciones PBKDF2 fuera de rango")
        salt = base64.b64decode(envelope["salt"], validate=True)
        nonce = base64.b64decode(envelope["nonce"], validate=True)
        ct = base64.b64decode(envelope["ct"], validate=True)
        mac = base64.b64decode(envelope["mac"], validate=True)
        if len(salt) != 16 or len(nonce) != 12 or len(mac) != 32 \
                or len(ct) > _MAX_LOG_BYTES:
            raise ValueError("longitudes de salt/nonce/MAC inválidas")
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("log cifrado corrupto: %s" % exc)
    if keys is None:
        keys = _derive_keys(passphrase, salt, iters)
    expected = _envelope_mac(keys[1], iters, salt, nonce, ct)
    if not hmac.compare_digest(expected, mac):
        raise ValueError("contraseña incorrecta o log manipulado "
                         "(MAC no coincide)")
    plain = _chacha20_xor(keys[0], nonce, ct)
    try:
        data = json.loads(plain.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("log descifrado inválido: %s" % exc)
    if not isinstance(data, dict):
        raise ValueError("log descifrado inválido")
    return data, keys, salt


def _empty_log(now):
    return {"events": [], "armed_since": None,
            "total_armed_seconds": 0, "trigger_count": 0,
            "last_shutdown": None, "boot_count": 0,
            "state": {"enabled": False, "triggered": False},
            "created": now}


def _resolve_log_path(log_path=None):
    if log_path:
        return log_path, log_path.startswith("/live/persistence/")
    if os.path.isdir(os.path.dirname(LOG_PATH)):
        return LOG_PATH, True
    return SESSION_LOG_PATH, False


def _store_key_file(keys, salt, key_path=LOG_KEY_PATH):
    # Atomic O_EXCL tmp + fchmod before write: the previous
    # predictable "<key>.tmp" with O_TRUNC followed symlinks, so a
    # planted link in /run/marock turned this into a root write of
    # key material to an attacker-chosen path.
    try:
        payload = json.dumps({
            "enc": base64.b64encode(keys[0]).decode("ascii"),
            "mac": base64.b64encode(keys[1]).decode("ascii"),
            "salt": base64.b64encode(salt).decode("ascii")})
        _atomic_write_bytes(key_path, payload.encode("utf-8"), 0o600)
    except OSError:
        pass


def _load_key_file(key_path=LOG_KEY_PATH):
    # Strictly private: a planted key file with attacker-known
    # keys plus a matching forged log would spoof the boot
    # decision (fake clean/armed) at shutdown-write time.
    data = _read_json_file(key_path, max_bytes=65536, private=True)
    if not isinstance(data, dict):
        return None, None
    try:
        keys = (base64.b64decode(data["enc"], validate=True),
                base64.b64decode(data["mac"], validate=True))
        salt = base64.b64decode(data["salt"], validate=True)
    except Exception:
        return None, None
    if len(keys[0]) != 32 or len(keys[1]) != 32 or len(salt) != 16:
        return None, None
    return keys, salt


def _write_log(now=None):
    """Encrypt+write cached log. clean flag lives in the log itself:
    every state-change write sets session_clean=False; only the
    shutdown write sets it True, so crash/power-cut is detectable."""
    if _log_key is None or _log_cache is None:
        return False
    path = _log_path_used or _resolve_log_path()[0]
    envelope = encrypt_log(_log_cache, keys=_log_key,
                           salt=_log_salt, iters=_log_iters)
    _atomic_write_json(path, envelope)
    return True


_log_salt = b""


def _accumulate_armed(log, now):
    if log.get("armed_since"):
        log["total_armed_seconds"] = _safe_int(
            log.get("total_armed_seconds")) + max(
            0, now - _safe_int(log["armed_since"]))
        log["armed_since"] = now


@_serialized
def record_event(event, detail=None, now=None):
    """Append event + persist encrypted (clean=False pending)."""
    global _log_cache
    if _log_key is None:
        return {"ok": False, "error": "log bloqueado: desbloquéalo "
                                      "con tu contraseña del log"}
    now = int(now or time.time())
    if _log_cache is None:
        _log_cache = _empty_log(now)
    log = _log_cache
    conf = load_conf()
    triggered = _triggered_info() is not None
    if event == "armed" and not log.get("armed_since"):
        log["armed_since"] = now
    if event == "disarmed":
        _accumulate_armed(log, now)
        log["armed_since"] = None
    if event in ("triggered", "panic"):
        log["trigger_count"] = _safe_int(log.get("trigger_count")) + 1
    prev = log.get("state") or {}
    log["state"] = {
        "enabled": bool(conf["enabled"]) or event == "armed" or
        (bool(prev.get("enabled")) and event != "disarmed"),
        "triggered": triggered or
        event in ("triggered", "panic") or
        (bool(prev.get("triggered")) and event != "restored")}
    if event == "restored":
        log["state"]["triggered"] = False
    log["session_clean"] = False
    log["events"] = (log.get("events") or [])[-_MAX_EVENTS:] + [
        {"ts": now, "event": str(event)[:40],
         "detail": str(detail)[:200] if detail else None}]
    _write_log(now)
    return {"ok": True, "event": event, "ts": now}


def _record_event_safe(event, detail=None):
    try:
        if _log_key is not None:
            record_event(event, detail)
    except Exception:
        pass  # logging must never block panic/arm/restore


@_serialized
def log_setup(passphrase, log_path=None, key_path=LOG_KEY_PATH,
              now=None):
    """Set log passphrase; create or re-key-verify existing log."""
    global _log_key, _log_cache, _log_path_used, _log_salt
    global _log_iters, _boot_decision_cache
    if not isinstance(passphrase, str) or \
            len(passphrase) < LOG_MIN_PASSPHRASE \
            or len(passphrase) > _MAX_PASSPHRASE:
        raise ValueError("la contraseña del log debe tener "
                         "%d..%d caracteres"
                         % (LOG_MIN_PASSPHRASE, _MAX_PASSPHRASE))
    now = int(now or time.time())
    path, persistent = _resolve_log_path(log_path)
    if os.path.lexists(path):
        # ANY existing file must decrypt before setup proceeds:
        # truncating the log to "{}" or garbage must not let a
        # fresh setup silently erase the armed/unclean history
        # the boot decision depends on.
        existing = _read_json_file(path, max_bytes=_MAX_LOG_BYTES)
        if not isinstance(existing, dict) or not existing:
            raise ValueError(
                "log cifrado existente corrupto/vacío; no se "
                "sobrescribe (bórralo manualmente como root si "
                "es intencional)")
        data, keys, salt = decrypt_log(existing, passphrase)
        _log_cache = data
        _log_iters = existing.get("iters", LOG_PBKDF2_ITERS)
    else:
        salt = secrets.token_bytes(16)
        keys = _derive_keys(passphrase, salt)
        _log_cache = _empty_log(now)
        _log_iters = LOG_PBKDF2_ITERS
    _log_key, _log_salt, _log_path_used = keys, salt, path
    # This session's decision is "no auto-activate": setup (or a
    # later unlock in the same process) must never panic based on
    # markers this very session wrote.
    _boot_decision_cache = dict(
        boot_decision(_log_cache, now), should_auto_activate=False)
    _store_key_file(keys, salt, key_path)
    record_event("log_setup", now=now)
    result = {"ok": True, "path": path, "persistent": persistent,
              "unlocked": True}
    if not persistent:
        result["warning"] = ("persistencia no desbloqueada: el log "
                             "vive solo en esta sesión y NO "
                             "sobrevivirá al apagado")
    return result


def boot_decision(log, now=None):
    """Pure: should the killswitch auto-activate this boot?"""
    now = int(now or time.time())
    last = log.get("last_shutdown") or {}
    clean = bool(last.get("clean")) and bool(log.get("session_clean"))
    was_armed = bool((log.get("state") or {}).get("enabled")) or \
        bool((log.get("state") or {}).get("triggered"))
    elapsed = None
    if last.get("time"):
        elapsed = max(0, now - _safe_int(last["time"]))
    # A prior session exists if anything was ever recorded. The
    # old rule required last_shutdown, so arming in the very first
    # session and then losing power never auto-activated.
    had_prior = bool(last or log.get("armed_since")
                     or _safe_int(log.get("boot_count"))
                     or log.get("events"))
    return {
        "elapsed_seconds": elapsed,
        "was_armed": was_armed,
        "clean_shutdown": clean,
        "had_prior_session": had_prior,
        "should_auto_activate": bool(was_armed and not clean
                                     and had_prior),
        "total_armed_seconds": _safe_int(
            log.get("total_armed_seconds")),
        "trigger_count": _safe_int(log.get("trigger_count")),
        "boot_count": _safe_int(log.get("boot_count")),
        "clock_caveat": ("hora del sistema puede ser incorrecta "
                         "antes de Tor/NTP; tiempo transcurrido "
                         "aproximado"),
    }


@_serialized
def log_unlock(passphrase, log_path=None, key_path=LOG_KEY_PATH,
               now=None):
    """Decrypt log, compute boot decision, mark new session."""
    global _log_key, _log_cache, _log_path_used, _log_salt
    global _boot_decision_cache, _log_iters
    if not isinstance(passphrase, str) or not passphrase \
            or len(passphrase) > _MAX_PASSPHRASE:
        raise ValueError("contraseña del log inválida")
    if _log_key is not None:
        # Already unlocked in this process (setup or unlock): the
        # log now carries this session's pending (unclean) marker,
        # so recomputing would false-auto-activate. The passphrase
        # is STILL verified against the on-disk envelope first:
        # "already unlocked" must not become a no-password oracle
        # for events/decision to any uid-1000 caller.
        path, _persistent = _resolve_log_path(log_path)
        if not os.path.lexists(path):
            raise ValueError("log cifrado no encontrado")
        envelope = _read_json_file(path, max_bytes=_MAX_LOG_BYTES)
        if not isinstance(envelope, dict):
            raise ValueError("log cifrado corrupto")
        decrypt_log(envelope, passphrase)  # raises on wrong passphrase
        decision = _boot_decision_cache or dict(
            boot_decision(_log_cache or {}, now),
            should_auto_activate=False)
        return {"ok": True, "unlocked": True, "already": True,
                "decision": decision,
                "events": ((_log_cache or {}).get("events")
                           or [])[-50:]}
    now = int(now or time.time())
    path, persistent = _resolve_log_path(log_path)
    if not os.path.lexists(path):
        return {"ok": False, "error": "no hay log cifrado todavía; "
                                      "configúralo primero",
                "path": path, "persistent": persistent}
    envelope = _read_json_file(path, max_bytes=_MAX_LOG_BYTES)
    if not isinstance(envelope, dict):
        raise ValueError("log cifrado corrupto")
    data, keys, salt = decrypt_log(envelope, passphrase)
    decision = boot_decision(data, now)
    # Arming while the log was locked never reached the log state;
    # the persisted conf is the other witness. Merge it so an
    # armed+unclean boot still auto-activates.
    if load_conf()["enabled"] and not decision["was_armed"]:
        decision["was_armed"] = True
        decision["should_auto_activate"] = bool(
            not decision["clean_shutdown"]
            and decision["had_prior_session"])
    _boot_decision_cache = decision
    _log_key, _log_salt, _log_path_used = keys, salt, path
    _log_iters = envelope.get("iters", LOG_PBKDF2_ITERS)
    _log_cache = data
    _store_key_file(keys, salt, key_path)
    data["boot_count"] = _safe_int(data.get("boot_count")) + 1
    record_event("boot", "auto_activate=%s"
                 % decision["should_auto_activate"], now=now)
    return {"ok": True, "path": path, "persistent": persistent,
            "unlocked": True, "decision": decision,
            "events": (data.get("events") or [])[-50:]}


def log_status(log_path=None):
    path, persistent = _resolve_log_path(log_path)
    # Status is unauthenticated: configured/unlocked only. Events
    # and the boot-decision summary require log_unlock with the
    # passphrase, even when the key is already in daemon memory.
    result = {"ok": True, "configured": os.path.exists(path),
              "path": path, "persistent": persistent,
              "unlocked": _log_key is not None}
    if not persistent:
        result["warning"] = ("sin persistencia desbloqueada el log "
                             "no sobrevive al apagado")
    return result


@_serialized
def shutdown_write(now=None, log_path=None, key_path=LOG_KEY_PATH):
    """Called by marock-killswitch-log.service ExecStop (and daemon
    SIGTERM): final clean=true entry. Uses key from memory or the
    tmpfs key file. No key -> nothing written (log stays pending,
    which next boot reads as unclean — fail-safe direction)."""
    global _log_key, _log_cache, _log_path_used, _log_salt
    global _log_iters
    now = int(now or time.time())
    path, _persistent = _resolve_log_path(log_path)
    if _log_key is None or _log_cache is None:
        if _log_key is not None:
            keys, salt = _log_key, _log_salt
        else:
            keys, salt = _load_key_file(key_path)
        if keys is None or not os.path.lexists(path):
            return {"ok": False, "error": "sin clave del log en "
                                          "memoria/tmpfs"}
        envelope = _read_json_file(path, max_bytes=_MAX_LOG_BYTES)
        if not isinstance(envelope, dict):
            return {"ok": False, "error": "log cifrado corrupto"}
        _log_cache, _log_key, _log_salt = decrypt_log(
            envelope, keys=keys)
        _log_iters = envelope.get("iters", LOG_PBKDF2_ITERS)
        _log_path_used = path
    log = _log_cache
    _accumulate_armed(log, now)
    if (log.get("state") or {}).get("enabled"):
        log["armed_since"] = now  # armed time resumes next boot
    log["last_shutdown"] = {"time": now, "clean": True}
    log["session_clean"] = True
    log["events"] = (log.get("events") or [])[-_MAX_EVENTS:] + [
        {"ts": now, "event": "shutdown", "detail": "clean"}]
    _write_log(now)
    return {"ok": True, "clean": True, "ts": now}


def apply_boot_decision(runner=None, now=None,
                        triggered_path=TRIGGERED_PATH):
    global _boot_decision_cache
    """If unlocked log says auto-activate, panic NOW (manual
    restore afterwards). Returns decision + panic result."""
    if _log_cache is None:
        return {"ok": False, "error": "log bloqueado"}
    # ONLY the decision computed at unlock: after unlock (or
    # setup+arm in this same session) the log carries this
    # session's pending marker, so recomputing here would panic
    # on a healthy boot.
    decision = _boot_decision_cache
    if decision is None:
        return {"ok": False, "activated": False,
                "error": "sin decisión de arranque: desbloquea "
                         "el log primero"}
    if not decision["should_auto_activate"]:
        return {"ok": True, "decision": decision,
                "activated": False}
    _boot_decision_cache = dict(decision,
                                should_auto_activate=False)
    result = panic(reason="auto-activación: apagado anterior no "
                          "limpio con killswitch armado",
                   runner=runner, triggered_path=triggered_path)
    return {"ok": result["ok"], "decision": decision,
            "activated": True, "panic": result}


def handle(action, params=None):
    """Daemon dispatcher for killswitch_log_* (parent wires it)."""
    params = params or {}
    try:
        if action == "killswitch_log_setup":
            return {"ok": True, "data": log_setup(
                params.get("passphrase"))}
        if action == "killswitch_log_unlock":
            data = log_unlock(params.get("passphrase"))
            return {"ok": bool(data.get("ok")), "data": data,
                    "error": data.get("error")}
        if action == "killswitch_log_status":
            return {"ok": True, "data": log_status()}
        if action == "killswitch_apply_boot_decision":
            data = apply_boot_decision()
            return {"ok": bool(data.get("ok")), "data": data,
                    "error": data.get("error")}
        return {"ok": False,
                "error": "acción killswitch desconocida: %s" % action}
    except (ValueError, OSError, TypeError) as exc:
        return {"ok": False, "error": str(exc)}
