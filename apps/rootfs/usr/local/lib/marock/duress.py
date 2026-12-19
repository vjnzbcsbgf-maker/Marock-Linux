# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Marock duress PIN: app-level panic action.

Entering the duress PIN in the Marock app (or via marock-agentd) runs, in
order: rfkill block all radios, lock all sessions, wipe the clipboard
(best effort), optionally crypto-erase the persistence LUKS header (ONLY
if that was explicitly enabled at setup time), then power off.

HONEST LIMITS:
- This is an APP-level duress, not a boot-level one. It does nothing at
  the GRUB/LUKS passphrase prompt and cannot help if the machine is
  already off or seized before you can trigger it.
- It is not a substitute for a strong boot passphrase, and triggering it
  is visible (the machine powers off). It protects data at rest after
  the fact; it does not create plausible deniability.
- A forgotten duress PIN is unrecoverable by design: only a salted
  PBKDF2-HMAC-SHA256 hash (600k iterations) is stored, never the PIN.
- Crypto-erase destroys the persistence LUKS header: that data is gone
  permanently, including for you. It is off unless enabled at setup.
- The config lives in /etc/marock/duress.json (mode 0600). In a live
  amnesic session /etc is tmpfs, so copies are also written to
  unlocked persistence when present: Marock persistence first
  (/live/persistence/marock/marock), then stock Tails persistence
  (/live/persistence/TailsData_unlocked); loading prefers the same
  order. Without persistence the PIN must be set again each session.
  A copy is only made if the persistence directory already exists
  (and is not a symlink); this module never creates or unlocks it.

Rate limiting: 5 failed attempts lock triggering for 15 minutes; the
counter is persisted in the config file. Verification is constant-time.
No side effects on import. Stdlib only.
"""

import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import subprocess
import threading
import time
from contextlib import contextmanager

DEFAULT_CONFIG = "/etc/marock/duress.json"
# Stock Tails persistence (legacy copy location).
PERSISTENCE_DIR = "/live/persistence/TailsData_unlocked"
# Marock persistence: mountpoint /live/persistence/marock, own
# subtree marock/ (same dir profiles/updates/killswitch use).
# Copied to / written before, and loaded before, the stock copy.
MAROCK_PERSISTENCE_DIR = "/live/persistence/marock/marock"
PERSISTENCE_NAME = "marock-duress.json"
DEFAULT_MOUNTINFO = "/proc/self/mountinfo"
MAROCK_MOUNTPOINT = "/live/persistence/marock"
HOME_PERSISTENT = "/home/amnesia/Persistent"
MAPPER_NAME = "marock-persistence"
MAPPER_PATH = "/dev/mapper/" + MAPPER_NAME
ITERATIONS = 600_000
MAX_FAILS = 5
LOCKOUT_SECONDS = 900
# Canonical minimum PIN length: the single source of truth.
# marock-agentd (v_pin/PIN_RE) and marock-control (pin_error) must
# mirror this floor (>= 6) for setup, current_pin and trigger alike;
# a lower floor there only lets a 4-5 char PIN reach this module and
# be rejected here. Never lower this below 6.
MIN_PIN_LEN = 6
MAX_PIN_LEN = 256
_MAX_ITERATIONS = 5_000_000
_DEVICE_RE = re.compile(r"^/dev/[A-Za-z0-9._/-]+\Z")
_thread_lock = threading.RLock()
# In-memory floor for the fail counter: if persisting the counter
# fails (or a stale persistence copy is loaded), guessing must not
# reset within this daemon's lifetime.
_fail_floor = {}
_WEAK_PINS = {"123456", "654321", "1234567", "12345678", "111111",
              "000000", "123123", "112233", "121212", "password",
              "marock", "qwerty", "abc123", "letmein", "duress"}
# LUKS label set at provisioning (see build/installer); partition name
# MAROCK-PERSIST. Erase only ever targets this label.
PERSISTENCE_LUKS_LABEL = "marock-persistence"


def _default_runner(cmd, input_bytes=None):
    try:
        proc = subprocess.run(
            cmd, input=input_bytes, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=60, check=False)
        return (proc.returncode,
                proc.stdout.decode("utf-8", "replace"),
                proc.stderr.decode("utf-8", "replace"))
    except (OSError, subprocess.TimeoutExpired) as exc:
        return (127, "", str(exc))


def _hash_pin(pin, salt_hex, iterations=ITERATIONS):
    return hashlib.pbkdf2_hmac(
        "sha256", pin.encode("utf-8"), bytes.fromhex(salt_hex),
        iterations).hex()


def _fsync_dir(directory):
    try:
        fd = os.open(directory or ".", os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _write_config(path, cfg):
    parent = os.path.dirname(path)
    if parent:
        if os.path.islink(parent):
            raise OSError("config directory is a symlink: %s" % parent)
        os.makedirs(parent, exist_ok=True)
    tmp = "%s.tmp.%d.%s" % (path, os.getpid(), secrets.token_hex(8))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.fchmod(fd, 0o600)
        data = json.dumps(cfg, sort_keys=True).encode("utf-8")
        while data:
            data = data[os.write(fd, data):]
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.replace(tmp, path)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    # fsync so the lockout counter survives a power cut: pulling the
    # plug after 4 fails must not reset rate limiting on reboot.
    _fsync_dir(parent)


def _iterations_of(cfg):
    return min(max(_safe_int(cfg.get("iterations")), ITERATIONS),
               _MAX_ITERATIONS)


@contextmanager
def _config_lock(config_path):
    """Serialize setup/trigger across threads AND processes.

    Without this, N parallel trigger() calls each read
    fail_count=4, all guess, and each writes 5: the lockout never
    engages. flock on a O_NOFOLLOW lockfile next to the config.
    """
    with _thread_lock:
        parent = os.path.dirname(config_path)
        if parent:
            if os.path.islink(parent):
                raise OSError("config directory is a symlink")
            os.makedirs(parent, exist_ok=True)
        fd = os.open(config_path + ".lock",
                     os.O_RDWR | os.O_CREAT
                     | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


def _read_config(path):
    # O_NOFOLLOW + owner/mode checks: the persistence copy lives in
    # a user-writable directory, so a planted symlink or a
    # world-writable config must never be trusted by root.
    try:
        fd = os.open(path, os.O_RDONLY
                     | getattr(os, "O_NOFOLLOW", 0))
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
                return None
            if info.st_mode & 0o022:
                return None
            if info.st_uid not in (0, os.geteuid(), 1000):
                return None
            with os.fdopen(fd, "r", encoding="utf-8") as fh:
                fd = None
                cfg = json.load(fh)
        finally:
            if fd is not None:
                os.close(fd)
        return cfg if isinstance(cfg, dict) else None
    except (OSError, ValueError):
        return None


def _persistence_copy_path(persistence_dir):
    # Never through a symlinked directory: the copy is trusted by
    # root on load, so a planted link must not redirect the write
    # (or the read) outside real unlocked persistence.
    if persistence_dir and os.path.isdir(persistence_dir) \
            and not os.path.islink(persistence_dir):
        return os.path.join(persistence_dir, PERSISTENCE_NAME)
    return None


def _copy_paths(marock_persistence_dir, persistence_dir):
    """Existing persistence copy paths, Marock before stock."""
    paths = []
    for directory in (marock_persistence_dir, persistence_dir):
        path = _persistence_copy_path(directory)
        if path and path not in paths:
            paths.append(path)
    return paths


def _resolve_marock_dir(marock_persistence_dir):
    # None = default (resolved at call time); pass a nonexistent
    # path to disable the Marock copy explicitly.
    if marock_persistence_dir is None:
        return MAROCK_PERSISTENCE_DIR
    return marock_persistence_dir


def setup(pin, erase_persistence=False, config_path=DEFAULT_CONFIG,
          persistence_dir=PERSISTENCE_DIR, current_pin=None,
          clock=time.time, marock_persistence_dir=None):
    """Create the duress PIN; replacing it requires the current PIN.

    Without this, any process able to reach the daemon socket could
    silently replace the PIN, enable crypto-erase, and trigger it.
    """
    marock_persistence_dir = _resolve_marock_dir(marock_persistence_dir)
    try:
        with _config_lock(config_path):
            return _setup_locked(pin, erase_persistence, config_path,
                                 persistence_dir, current_pin, clock,
                                 marock_persistence_dir)
    except OSError as exc:
        return {"ok": False, "errors": ["cannot lock config: %s" % exc]}


def _setup_locked(pin, erase_persistence, config_path,
                  persistence_dir, current_pin, clock,
                  marock_persistence_dir):
    if not isinstance(pin, str) or len(pin) < MIN_PIN_LEN \
            or len(pin) > MAX_PIN_LEN or "\x00" in pin:
        return {"ok": False,
                "errors": ["PIN must be %d..%d characters"
                           % (MIN_PIN_LEN, MAX_PIN_LEN)]}
    if not isinstance(erase_persistence, bool):
        # bool("false") is True: a stringly-typed flag must never
        # silently enable crypto-erase.
        return {"ok": False,
                "errors": ["erase_persistence must be a boolean"]}
    if pin.lower() in _WEAK_PINS or len(set(pin)) == 1:
        return {"ok": False,
                "errors": ["PIN demasiado débil/predecible"]}
    existing = _load(config_path, persistence_dir,
                     marock_persistence_dir)
    if existing is not None:
        if clock() < _safe_float(existing.get("locked_until")):
            return {"ok": False, "locked": True,
                    "errors": ["duress bloqueado por intentos "
                               "fallidos; espera antes de cambiarlo"]}
        if not isinstance(current_pin, str) \
                or len(current_pin) < MIN_PIN_LEN \
                or len(current_pin) > MAX_PIN_LEN \
                or not hmac.compare_digest(
                    _hash_pin(current_pin, existing["salt"],
                              _iterations_of(existing)),
                    existing["hash"]):
            # Wrong current PIN counts toward the same lockout as a
            # wrong trigger PIN, else setup is a guessing oracle
            # that bypasses rate limiting.
            if isinstance(current_pin, str) and current_pin:
                existing["fail_count"] = \
                    _safe_int(existing.get("fail_count")) + 1
                if existing["fail_count"] >= MAX_FAILS:
                    level = _safe_int(existing.get("lockout_level"))
                    existing["locked_until"] = clock() + min(
                        LOCKOUT_SECONDS * (2 ** level), 4 * 3600)
                    existing["lockout_level"] = level + 1
                _persist(existing, config_path, persistence_dir,
                         marock_persistence_dir)
            return {"ok": False,
                    "errors": ["ya hay un Duress PIN: se requiere el "
                               "PIN actual (current_pin) para "
                               "cambiarlo"]}
    salt = secrets.token_hex(16)
    cfg = {
        "version": 1,
        "salt": salt,
        "hash": _hash_pin(pin, salt),
        "iterations": ITERATIONS,
        "erase_persistence": bool(erase_persistence),
        "fail_count": 0,
        "locked_until": 0,
    }
    actions, errors = [], []
    try:
        _write_config(config_path, cfg)
        _fail_floor.pop(config_path, None)
        actions.append("wrote %s (0600)" % config_path)
    except OSError as exc:
        return {"ok": False, "errors": ["cannot write config: %s" % exc]}
    # Marock persistence first, then stock: both copies when both
    # are unlocked, so the PIN survives whichever the user opens
    # next session.
    copy_paths = _copy_paths(marock_persistence_dir, persistence_dir)
    if copy_paths:
        for copy_path in copy_paths:
            try:
                _write_config(copy_path, cfg)
                actions.append("copied to persistence %s" % copy_path)
            except OSError as exc:
                errors.append("persistence copy failed: %s" % exc)
    else:
        actions.append("no unlocked persistence found; PIN is "
                       "session-only (amnesic /etc)")
    return {"ok": not errors, "actions": actions, "errors": errors,
            "erase_persistence": bool(erase_persistence)}


def _safe_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _safe_float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _valid_cfg(cfg):
    if not isinstance(cfg, dict):
        return False
    salt, digest = cfg.get("salt"), cfg.get("hash")
    hexdigits = set("0123456789abcdef")
    if not (isinstance(salt, str) and len(salt) == 32
            and set(salt.lower()) <= hexdigits):
        return False
    if not (isinstance(digest, str) and len(digest) == 64
            and set(digest.lower()) <= hexdigits):
        return False
    iters = cfg.get("iterations", ITERATIONS)
    if isinstance(iters, bool) or not isinstance(iters, int) \
            or not (1 <= iters <= _MAX_ITERATIONS):
        return False
    if "erase_persistence" in cfg and \
            not isinstance(cfg["erase_persistence"], bool):
        return False
    for key in ("fail_count", "lockout_level"):
        value = cfg.get(key, 0)
        if isinstance(value, bool) or not isinstance(value, int) \
                or not (0 <= value <= 1000000):
            return False
    locked = cfg.get("locked_until", 0)
    if isinstance(locked, bool) \
            or not isinstance(locked, (int, float)) \
            or locked != locked or locked == float("inf") \
            or locked < 0:
        return False
    return True


def _load(config_path, persistence_dir, marock_persistence_dir=None):
    cfg = _read_config(config_path)
    if not _valid_cfg(cfg):
        # Marock copy before stock, mirroring the write order.
        for copy_path in _copy_paths(
                _resolve_marock_dir(marock_persistence_dir),
                persistence_dir):
            cfg = _read_config(copy_path)
            if _valid_cfg(cfg):
                break
    if not _valid_cfg(cfg):
        return None
    floor = _fail_floor.get(config_path)
    if floor:
        cfg = dict(cfg)
        cfg["fail_count"] = max(_safe_int(cfg.get("fail_count")),
                                floor[0])
        cfg["locked_until"] = max(
            _safe_float(cfg.get("locked_until")), floor[1])
    return cfg


def status(config_path=DEFAULT_CONFIG, persistence_dir=PERSISTENCE_DIR,
           clock=time.time, marock_persistence_dir=None):
    cfg = _load(config_path, persistence_dir, marock_persistence_dir)
    if cfg is None:
        return {"configured": False, "min_pin_len": MIN_PIN_LEN}
    return {
        "configured": True,
        # Lets daemon/GUI enforce the same floor without hardcoding
        # their own (lower) minimum.
        "min_pin_len": MIN_PIN_LEN,
        "erase_persistence": bool(cfg.get("erase_persistence")),
        "fail_count": _safe_int(cfg.get("fail_count")),
        "locked": clock() < _safe_float(cfg.get("locked_until")),
    }


def _persist(cfg, config_path, persistence_dir,
             marock_persistence_dir=None):
    _fail_floor[config_path] = (
        _safe_int(cfg.get("fail_count")),
        _safe_float(cfg.get("locked_until")))
    paths = [config_path] + _copy_paths(
        _resolve_marock_dir(marock_persistence_dir), persistence_dir)
    for path in paths:
        try:
            _write_config(path, cfg)
        except OSError:
            pass


def _mountinfo(mountinfo_path):
    """[(root, mountpoint, source)] from /proc/self/mountinfo.

    Only mountinfo identifies the ~/Persistent bind mount: its
    root field is "/Persistent" (path inside the filesystem) and
    its source is the mapper device; /proc/mounts shows the same
    device for both mounts and cannot tell the bind apart.
    Raises OSError if unreadable (caller fails closed).
    """
    result = []
    with open(mountinfo_path, "r", encoding="utf-8") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) < 10 or "-" not in parts:
                continue
            sep = parts.index("-")
            if sep < 6 or len(parts) < sep + 3:
                continue
            def unescape(field):
                return re.sub(r"\\([0-7]{3})",
                              lambda m: chr(int(m.group(1), 8)),
                              field)
            result.append((unescape(parts[3]), unescape(parts[4]),
                           unescape(parts[sep + 2])))
    return result


def _erase_persistence(runner, actions, errors,
                       mountinfo_path=DEFAULT_MOUNTINFO):
    rc, out, _ = runner(["blkid", "-t",
                         "LABEL=%s" % PERSISTENCE_LUKS_LABEL,
                         "-o", "device"])
    devices = [ln.strip() for ln in out.splitlines() if ln.strip()]
    if rc != 0 or len(devices) != 1:
        errors.append("persistence device not uniquely found by label "
                      "%s; not erasing" % PERSISTENCE_LUKS_LABEL)
        return
    device = devices[0]
    if not _DEVICE_RE.match(device) \
            or device.startswith("/dev/mapper/"):
        errors.append("persistence device path %r not trusted; "
                      "not erasing" % device)
        return

    def verified():
        """(ok, partuuid): BOTH LUKS label and GPT name must match;
        either alone is trivially spoofable on a foreign disk. A
        missing/malformed PARTUUID never verifies: continuity
        cannot be proven from None == None."""
        rc, out, _ = runner(["blkid", "-o", "export", device])
        fields = dict(ln.split("=", 1) for ln in out.splitlines()
                      if "=" in ln)
        partuuid = fields.get("PARTUUID")
        ok = (rc == 0
              and fields.get("TYPE") == "crypto_LUKS"
              and fields.get("LABEL") == PERSISTENCE_LUKS_LABEL
              and fields.get("PARTLABEL") == "MAROCK-PERSIST"
              and isinstance(partuuid, str)
              and re.fullmatch(
                  r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                  r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", partuuid)
              is not None)
        return ok, partuuid

    ok, partuuid = verified()
    if not ok:
        errors.append("device %s is not the Marock persistence LUKS "
                      "volume; not erasing" % device)
        return
    # Unmount bind first, then the main mount, then close the
    # mapper -- CHECKED, in that order. Erasing the header while
    # plaintext is still mapped (the old unchecked umount of the
    # main mountpoint always failed busy while the ~/Persistent
    # bind existed) must never happen: any failure aborts erase.
    try:
        entries = _mountinfo(mountinfo_path)
    except OSError as exc:
        errors.append("cannot read %s (%s); not erasing"
                      % (mountinfo_path, exc))
        return

    def unmount_ours(mp, root):
        """Umount stacked mounts at mp while the topmost is ours
        (same mapper + same in-filesystem root). Returns False on
        a checked umount failure."""
        unmounted = False
        while True:
            stacked = [e for e in entries if e[1] == mp]
            if not stacked:
                return True, unmounted
            top_root, _, top_src = stacked[-1]
            if top_root != root or os.path.realpath(top_src) \
                    != os.path.realpath(MAPPER_PATH):
                return True, unmounted
            rc, _, err = runner(["umount", mp])
            if rc != 0:
                errors.append("umount %s failed: %s; not erasing"
                              % (mp, err.strip()))
                return False, unmounted
            actions.append("unmounted %s" % mp)
            entries.remove(stacked[-1])
            unmounted = True

    ok_bind, unmounted_bind = unmount_ours(HOME_PERSISTENT,
                                           "/Persistent")
    if not ok_bind:
        return
    ok_main, unmounted_main = unmount_ours(MAROCK_MOUNTPOINT, "/")
    if not ok_main:
        return
    if unmounted_bind or unmounted_main \
            or os.path.exists(MAPPER_PATH):
        rc, _, err = runner(["cryptsetup", "close", MAPPER_NAME])
        if rc != 0:
            errors.append("cryptsetup close %s failed: %s; "
                          "not erasing" % (MAPPER_NAME, err.strip()))
            return
        actions.append("closed mapper %s" % MAPPER_NAME)
    # Re-verify immediately before destroying, incl. PARTUUID
    # continuity, so a device swap since the first check aborts.
    ok, partuuid2 = verified()
    if not ok or not partuuid2 or partuuid2 != partuuid:
        errors.append("persistence device identity changed; "
                      "not erasing")
        return
    rc, _, err = runner(["cryptsetup", "erase", "--batch-mode", device])
    if rc == 0:
        actions.append("crypto-erased persistence LUKS header on %s"
                       % device)
    else:
        errors.append("cryptsetup erase failed: %s" % err.strip())


def trigger(pin, runner=None, config_path=DEFAULT_CONFIG,
            persistence_dir=PERSISTENCE_DIR, clock=time.time,
            marock_persistence_dir=None,
            mountinfo_path=DEFAULT_MOUNTINFO):
    """Verify PIN; on success run the duress sequence. Returns dict."""
    marock_persistence_dir = _resolve_marock_dir(marock_persistence_dir)
    try:
        with _config_lock(config_path):
            return _trigger_locked(pin, runner, config_path,
                                   persistence_dir, clock,
                                   marock_persistence_dir,
                                   mountinfo_path)
    except OSError as exc:
        return {"ok": False, "triggered": False,
                "errors": ["cannot lock config: %s" % exc]}


def _trigger_locked(pin, runner, config_path, persistence_dir, clock,
                    marock_persistence_dir, mountinfo_path):
    runner = runner or _default_runner
    # Same MIN_PIN_LEN floor as setup: a shorter PIN can never be the
    # configured one (setup refuses it), so reject before hashing and
    # without burning a lockout attempt.
    if not isinstance(pin, str) or len(pin) < MIN_PIN_LEN \
            or len(pin) > MAX_PIN_LEN:
        return {"ok": False, "triggered": False,
                "errors": ["PIN inválido"]}
    cfg = _load(config_path, persistence_dir,
                marock_persistence_dir)
    if cfg is None:
        return {"ok": False, "triggered": False,
                "errors": ["duress PIN not configured"]}
    now = clock()
    if now < _safe_float(cfg.get("locked_until")):
        return {"ok": False, "triggered": False, "locked": True,
                "errors": ["duress trigger locked out after failed "
                           "attempts"]}
    # Floor: a tampered config must not downgrade the KDF work factor.
    candidate = _hash_pin(pin, cfg["salt"], _iterations_of(cfg))
    if not hmac.compare_digest(candidate, cfg.get("hash", "")):
        cfg["fail_count"] = _safe_int(cfg.get("fail_count")) + 1
        if cfg["fail_count"] >= MAX_FAILS:
            # Escalating lockout: each new lockout doubles (cap 4 h).
            level = _safe_int(cfg.get("lockout_level"))
            cfg["locked_until"] = now + min(
                LOCKOUT_SECONDS * (2 ** level), 4 * 3600)
            cfg["lockout_level"] = level + 1
        _persist(cfg, config_path, persistence_dir,
                 marock_persistence_dir)
        return {"ok": False, "triggered": False,
                "fail_count": cfg["fail_count"],
                "locked": cfg["fail_count"] >= MAX_FAILS,
                "errors": ["wrong PIN"]}
    # Correct PIN: reset the fail counter, then run the sequence.
    # Poweroff last, always attempted.
    if _safe_int(cfg.get("fail_count")) or cfg.get("lockout_level"):
        cfg["fail_count"] = 0
        cfg["lockout_level"] = 0
        cfg["locked_until"] = 0
        _persist(cfg, config_path, persistence_dir,
                 marock_persistence_dir)
    actions, errors = [], []
    for cmd in (["rfkill", "block", "all"],
                ["loginctl", "lock-sessions"]):
        rc, _, err = runner(cmd)
        if rc == 0:
            actions.append("ran %s" % " ".join(cmd))
        else:
            errors.append("%s failed: %s" % (cmd[0], err.strip()))
    # Clipboard wipe, best effort (Wayland then X11 tool).
    wiped = False
    for cmd in (["wl-copy", "--clear"],
                ["xclip", "-selection", "clipboard"]):
        rc, _, _ = runner(cmd, input_bytes=b"")
        if rc == 0:
            wiped = True
            actions.append("clipboard wiped via %s" % cmd[0])
            break
    if not wiped:
        errors.append("clipboard wipe tools unavailable/failed")
    if cfg.get("erase_persistence"):
        _erase_persistence(runner, actions, errors,
                           mountinfo_path=mountinfo_path)
    rc, _, err = runner(["systemctl", "poweroff"])
    if rc == 0:
        actions.append("poweroff requested")
    else:
        errors.append("systemctl poweroff failed: %s" % err.strip())
        rc, _, err = runner(["poweroff", "-f"])
        if rc == 0:
            actions.append("forced poweroff requested")
        else:
            errors.append("poweroff -f failed: %s" % err.strip())
    return {"ok": not errors, "triggered": True,
            "actions": actions, "errors": errors}
