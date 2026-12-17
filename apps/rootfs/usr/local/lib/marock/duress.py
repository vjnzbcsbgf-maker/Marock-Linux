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
  amnesic session /etc is tmpfs, so a copy is also written to unlocked
  Tails persistence when present; without persistence the PIN must be
  set again each session. The copy is only made if the persistence
  directory already exists; this module never creates or unlocks it.

Rate limiting: 5 failed attempts lock triggering for 15 minutes; the
counter is persisted in the config file. Verification is constant-time.
No side effects on import. Stdlib only.
"""

import hashlib
import hmac
import json
import os
import secrets
import subprocess
import time

DEFAULT_CONFIG = "/etc/marock/duress.json"
PERSISTENCE_DIR = "/live/persistence/TailsData_unlocked"
PERSISTENCE_NAME = "marock-duress.json"
ITERATIONS = 600_000
MAX_FAILS = 5
LOCKOUT_SECONDS = 900
MIN_PIN_LEN = 6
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


def _write_config(path, cfg):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, json.dumps(cfg, sort_keys=True).encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def _read_config(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            cfg = json.load(fh)
        return cfg if isinstance(cfg, dict) else None
    except (OSError, ValueError):
        return None


def _persistence_copy_path(persistence_dir):
    if persistence_dir and os.path.isdir(persistence_dir):
        return os.path.join(persistence_dir, PERSISTENCE_NAME)
    return None


def setup(pin, erase_persistence=False, config_path=DEFAULT_CONFIG,
          persistence_dir=PERSISTENCE_DIR):
    """Create/replace the duress PIN. Returns result dict."""
    if not isinstance(pin, str) or len(pin) < MIN_PIN_LEN:
        return {"ok": False,
                "errors": ["PIN must be at least %d characters"
                           % MIN_PIN_LEN]}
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
        actions.append("wrote %s (0600)" % config_path)
    except OSError as exc:
        return {"ok": False, "errors": ["cannot write config: %s" % exc]}
    copy_path = _persistence_copy_path(persistence_dir)
    if copy_path:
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


def _load(config_path, persistence_dir):
    cfg = _read_config(config_path)
    if cfg is None:
        copy_path = _persistence_copy_path(persistence_dir)
        if copy_path:
            cfg = _read_config(copy_path)
    return cfg


def status(config_path=DEFAULT_CONFIG, persistence_dir=PERSISTENCE_DIR,
           clock=time.time):
    cfg = _load(config_path, persistence_dir)
    if cfg is None:
        return {"configured": False}
    return {
        "configured": True,
        "erase_persistence": bool(cfg.get("erase_persistence")),
        "fail_count": int(cfg.get("fail_count", 0)),
        "locked": clock() < float(cfg.get("locked_until", 0)),
    }


def _persist(cfg, config_path, persistence_dir):
    for path in (config_path, _persistence_copy_path(persistence_dir)):
        if path:
            try:
                _write_config(path, cfg)
            except OSError:
                pass


def _erase_persistence(runner, actions, errors):
    rc, out, _ = runner(["blkid", "-t",
                         "LABEL=%s" % PERSISTENCE_LUKS_LABEL,
                         "-o", "device"])
    devices = [ln.strip() for ln in out.splitlines() if ln.strip()]
    if rc != 0 or len(devices) != 1:
        errors.append("persistence device not uniquely found by label "
                      "%s; not erasing" % PERSISTENCE_LUKS_LABEL)
        return
    device = devices[0]
    # Re-verify identity before destroying anything.
    rc, out, _ = runner(["blkid", "-o", "export", device])
    fields = dict(ln.split("=", 1) for ln in out.splitlines() if "=" in ln)
    if fields.get("TYPE") != "crypto_LUKS" or \
            fields.get("LABEL") != PERSISTENCE_LUKS_LABEL:
        errors.append("device %s is not the Marock persistence LUKS "
                      "volume; not erasing" % device)
        return
    rc, _, err = runner(["cryptsetup", "erase", "--batch-mode", device])
    if rc == 0:
        actions.append("crypto-erased persistence LUKS header on %s"
                       % device)
    else:
        errors.append("cryptsetup erase failed: %s" % err.strip())


def trigger(pin, runner=None, config_path=DEFAULT_CONFIG,
            persistence_dir=PERSISTENCE_DIR, clock=time.time):
    """Verify PIN; on success run the duress sequence. Returns dict."""
    runner = runner or _default_runner
    cfg = _load(config_path, persistence_dir)
    if cfg is None:
        return {"ok": False, "triggered": False,
                "errors": ["duress PIN not configured"]}
    now = clock()
    if now < float(cfg.get("locked_until", 0)):
        return {"ok": False, "triggered": False, "locked": True,
                "errors": ["duress trigger locked out after failed "
                           "attempts"]}
    candidate = _hash_pin(pin, cfg["salt"],
                          int(cfg.get("iterations", ITERATIONS)))
    if not hmac.compare_digest(candidate, cfg.get("hash", "")):
        cfg["fail_count"] = int(cfg.get("fail_count", 0)) + 1
        if cfg["fail_count"] >= MAX_FAILS:
            cfg["locked_until"] = now + LOCKOUT_SECONDS
        _persist(cfg, config_path, persistence_dir)
        return {"ok": False, "triggered": False,
                "fail_count": cfg["fail_count"],
                "locked": cfg["fail_count"] >= MAX_FAILS,
                "errors": ["wrong PIN"]}
    # Correct PIN: run the sequence. Poweroff last, always attempted.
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
        _erase_persistence(runner, actions, errors)
    rc, _, err = runner(["systemctl", "poweroff"])
    if rc == 0:
        actions.append("poweroff requested")
    else:
        errors.append("systemctl poweroff failed: %s" % err.strip())
    return {"ok": not errors, "triggered": True,
            "actions": actions, "errors": errors}
