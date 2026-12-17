"""Marock encryption backend: status + boot password management.

NORMAL MODE SAFETY RULE: status() only reads block-device metadata
(lsblk). It never unlocks, mounts, or otherwise touches the encrypted
MAROCK-BOOT / MAROCK-SYSTEM / persistence partitions, so it is safe to
call in Normal Mode, where those partitions must stay untouched.

Password operations act ONLY on the LUKS volume whose label identifies
it as the Marock boot volume, re-verified with blkid immediately before
running cryptsetup; anything else is refused. Note on labels: the LUKS
header label written at provisioning is "marock-boot" (lowercase); the
filesystem inside is labelled MAROCK-BOOT, but that label is invisible
while the volume is locked, so device discovery matches the LUKS label
(and accepts MAROCK-BOOT if a future provisioner writes it there).

Passphrases are passed to cryptsetup via 0600 temp keyfiles, never in
argv (visible in /proc) and never logged. Keyfiles are overwritten
before unlinking. Stdlib only, no side effects on import.

HONEST LIMITS: changing the boot password changes one LUKS key slot;
any recovery slot added earlier still opens the volume. There is no
way to recover a forgotten boot password without a recovery slot.
"""

import json
import os
import subprocess
import tempfile

BOOT_LABELS = ("marock-boot", "MAROCK-BOOT")
SYSTEM_LABELS = ("marock-system", "MAROCK-SYSTEM")
PERSIST_LABELS = ("marock-persistence", "MAROCK-PERSIST")
MIN_PASSPHRASE_LEN = 14


def _default_runner(cmd, input_bytes=None):
    try:
        proc = subprocess.run(
            cmd, input=input_bytes, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=120, check=False)
        return (proc.returncode,
                proc.stdout.decode("utf-8", "replace"),
                proc.stderr.decode("utf-8", "replace"))
    except (OSError, subprocess.TimeoutExpired) as exc:
        return (127, "", str(exc))


def _flatten(devices):
    for dev in devices or []:
        yield dev
        for child in _flatten(dev.get("children")):
            yield child


def status(runner=None):
    """Report Marock encrypted partitions present. Read-only, no unlock."""
    runner = runner or _default_runner
    rc, out, err = runner(
        ["lsblk", "-J", "-o",
         "NAME,PATH,TYPE,FSTYPE,LABEL,PARTLABEL,MOUNTPOINTS"])
    if rc != 0:
        return {"ok": False, "errors": ["lsblk failed: %s" % err.strip()]}
    try:
        data = json.loads(out)
    except ValueError:
        return {"ok": False, "errors": ["lsblk output not JSON"]}
    found = {"boot": None, "system": None, "persistence": None}
    groups = (("boot", BOOT_LABELS), ("system", SYSTEM_LABELS),
              ("persistence", PERSIST_LABELS))
    for dev in _flatten(data.get("blockdevices")):
        labels = {dev.get("label"), dev.get("partlabel")}
        for name, wanted in groups:
            if labels & set(wanted):
                mountpoints = [m for m in (dev.get("mountpoints") or [])
                               if m]
                found[name] = {
                    "path": dev.get("path"),
                    "fstype": dev.get("fstype"),
                    "label": dev.get("label"),
                    "partlabel": dev.get("partlabel"),
                    "luks": dev.get("fstype") == "crypto_LUKS",
                    "mounted": bool(mountpoints),
                }
    return {"ok": True, "partitions": found,
            "note": "metadata only; nothing unlocked or mounted"}


def _find_boot_device(runner):
    """Return the single verified MAROCK-BOOT LUKS device, else None."""
    candidates = []
    for label in BOOT_LABELS:
        rc, out, _ = runner(["blkid", "-t", "LABEL=%s" % label,
                             "-o", "device"])
        if rc == 0:
            candidates += [ln.strip() for ln in out.splitlines()
                           if ln.strip()]
    candidates = sorted(set(candidates))
    if len(candidates) != 1:
        return None, ("expected exactly one MAROCK-BOOT LUKS device, "
                      "found %d" % len(candidates))
    device = candidates[0]
    rc, out, _ = runner(["blkid", "-o", "export", device])
    fields = dict(ln.split("=", 1) for ln in out.splitlines() if "=" in ln)
    if fields.get("TYPE") != "crypto_LUKS" or \
            fields.get("LABEL") not in BOOT_LABELS:
        return None, ("device %s is not the MAROCK-BOOT LUKS volume; "
                      "refusing" % device)
    return device, None


def _check_passphrase(passphrase):
    if not isinstance(passphrase, str) or \
            len(passphrase) < MIN_PASSPHRASE_LEN:
        return "passphrase must be at least %d characters" \
            % MIN_PASSPHRASE_LEN
    classes = sum([
        any(c.islower() for c in passphrase),
        any(c.isupper() for c in passphrase),
        any(c.isdigit() for c in passphrase),
        any(not c.isalnum() for c in passphrase),
    ])
    if classes < 3 and len(passphrase) < 20:
        return ("passphrase needs 3+ character classes, or 20+ "
                "characters")
    return None


def _keyfile(passphrase):
    fd, path = tempfile.mkstemp(prefix="marock-key-")
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, passphrase.encode("utf-8"))
    finally:
        os.close(fd)
    return path


def _shred(path):
    try:
        size = os.path.getsize(path)
        with open(path, "r+b") as fh:
            fh.write(b"\0" * size)
            fh.flush()
            os.fsync(fh.fileno())
    except OSError:
        pass
    try:
        os.unlink(path)
    except OSError:
        pass


def _run_cryptsetup(runner, args, passphrases):
    """args contains {old}/{new} placeholders for keyfile paths."""
    paths = {}
    try:
        for name, passphrase in passphrases.items():
            paths[name] = _keyfile(passphrase)
        cmd = [paths.get(a[1:-1], a) if a.startswith("{") else a
               for a in args]
        return runner(cmd)
    finally:
        for path in paths.values():
            _shred(path)


def change_boot_password(old, new, runner=None):
    runner = runner or _default_runner
    problem = _check_passphrase(new)
    if problem:
        return {"ok": False, "errors": [problem]}
    if old == new:
        return {"ok": False,
                "errors": ["new passphrase equals the old one"]}
    device, problem = _find_boot_device(runner)
    if problem:
        return {"ok": False, "errors": [problem]}
    rc, _, err = _run_cryptsetup(
        runner,
        ["cryptsetup", "luksChangeKey", "--key-file", "{old}",
         device, "{new}"],
        {"old": old, "new": new})
    if rc != 0:
        return {"ok": False,
                "errors": ["luksChangeKey failed (wrong old "
                           "passphrase?): %s" % err.strip()]}
    return {"ok": True, "device": device,
            "actions": ["boot password changed on %s" % device],
            "note": "existing recovery slots still open the volume"}


def add_recovery(current, recovery, runner=None):
    """Add a recovery passphrase slot to MAROCK-BOOT."""
    runner = runner or _default_runner
    problem = _check_passphrase(recovery)
    if problem:
        return {"ok": False, "errors": [problem]}
    if current == recovery:
        return {"ok": False,
                "errors": ["recovery passphrase equals current one"]}
    device, problem = _find_boot_device(runner)
    if problem:
        return {"ok": False, "errors": [problem]}
    rc, _, err = _run_cryptsetup(
        runner,
        ["cryptsetup", "luksAddKey", "--key-file", "{old}",
         device, "{new}"],
        {"old": current, "new": recovery})
    if rc != 0:
        return {"ok": False,
                "errors": ["luksAddKey failed (wrong current "
                           "passphrase, or no free slot): %s"
                           % err.strip()]}
    return {"ok": True, "device": device,
            "actions": ["recovery slot added on %s" % device],
            "note": "store the recovery passphrase offline; anyone "
                    "with it can open the boot volume"}
