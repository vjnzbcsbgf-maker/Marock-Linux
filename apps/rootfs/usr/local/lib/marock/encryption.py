# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Marock encryption backend: status + boot password management.

NORMAL MODE SAFETY RULE: status() only reads block-device metadata
(lsblk). It never unlocks, mounts, or otherwise touches the encrypted
MAROCK-BOOT / MAROCK-SYSTEM / persistence partitions, so it is safe to
call in Normal Mode, where those partitions must stay untouched.
boot_slots() likewise only reads the plaintext LUKS2 header metadata
(luksDump --dump-json-metadata) and returns a sanitized summary: slot
ids and KDF parameters, never salts, digests or key material.

Password operations act ONLY on the LUKS volume whose label identifies
it as the Marock boot volume, re-verified with blkid immediately before
running cryptsetup; anything else is refused. Note on labels: the LUKS
header label written at provisioning is "marock-boot" (lowercase); the
filesystem inside is labelled MAROCK-BOOT, but that label is invisible
while the volume is locked, so device discovery matches the LUKS label
(and accepts MAROCK-BOOT if a future provisioner writes it there). If
blkid also reports a PARTLABEL it must be MAROCK-BOOT: a foreign LUKS
volume that merely copied the label onto another partition is refused.

Passphrases are passed to cryptsetup via 0600 temp keyfiles (on tmpfs
when available), never in argv (visible in /proc) and never logged.
Keyfiles are overwritten before unlinking. Stdlib only, no side
effects on import.

SLOT ROTATION RULES (the cracks this module is built to close):
  * BOOT has (at least) two slots for the single boot passphrase:
    PBKDF2 for GRUB cryptodisk (GRUB cannot do Argon2id) and Argon2id
    for the initramfs. change_boot_password() rotates EVERY slot the
    old passphrase opens, preserving each slot's KDF exactly -- a
    plain luksChangeKey would convert one slot to Argon2id, break
    GRUB unlock, and leave the old passphrase valid on the other.
  * All KDF parameters are validated BEFORE any slot is touched, with
    strength floors, so a tampered/weakened header cannot make a
    rotation silently reproduce a trivial KDF, and an unknown KDF on
    slot N cannot strand slots 0..N-1 already changed.
  * If a slot change fails midway, already-changed slots are rolled
    back to the old passphrase; if rollback also fails the result
    says so explicitly and gives the retry that completes rotation.
  * cryptsetup exit code 2 is the only definitive "passphrase does
    not open this slot". Any other nonzero code (busy device, missing
    binary, timeout) is INCONCLUSIVE and aborts/fails the operation;
    it is never read as "old passphrase is dead".
  * The new passphrase must not already open any slot (that would
    merge the boot password with the recovery passphrase), and a
    recovery passphrase must not already open a slot (duplicate
    slots waste header space and confuse later rotations).
  * Recovery slots added here are PBKDF2 (GRUB-usable) on BOOT only.
    That is sufficient to boot: the random SYSTEM keyfile lives
    inside BOOT. It is NOT a SYSTEM recovery slot; if the BOOT header
    itself is destroyed, this recovery passphrase cannot open SYSTEM.

HONEST LIMITS: changing the boot password changes the slots that
passphrase opens; any recovery slot added earlier still opens the
volume. There is no way to recover a forgotten boot password without
a recovery slot. New passphrases are restricted to printable ASCII:
the GRUB/TTY prompt uses a US keyboard layout, and a passphrase with
accents, control characters or leading/trailing spaces could be
impossible to type at boot even though the GUI accepted it.
"""

import functools
import json
import os
import re
import subprocess
import tempfile
import threading

BOOT_LABELS = ("marock-boot", "MAROCK-BOOT")
BOOT_PARTLABEL = "MAROCK-BOOT"
SYSTEM_LABELS = ("marock-system", "MAROCK-SYSTEM")
PERSIST_LABELS = ("marock-persistence", "MAROCK-PERSIST")
MIN_PASSPHRASE_LEN = 14
MAX_NEW_PASSPHRASE_LEN = 256
MAX_EXISTING_PASSPHRASE_LEN = 1024
MAX_LUKS_SLOTS = 32
# KDF strength floors/caps for preserving an existing slot's KDF.
# Provisioning uses fixed floors: PBKDF2 2,000,000 iterations and
# Argon2id 512 MiB / parallel 4 / time cost 4 (docs/product/luks.md).
# Floors sit far below provisioning so legitimate slots always pass,
# and far above trivial so a weakened header is refused, not copied.
PBKDF2_MIN_ITERATIONS = 100000
PBKDF2_MAX_ITERATIONS = 20000000
PBKDF2_HASHES = ("sha256", "sha512")
ARGON_MIN_MEMORY_KIB = 65536          # 64 MiB
ARGON_MAX_MEMORY_KIB = 4194304        # 4 GiB (boot-time DoS cap)
ARGON_MIN_TIME = 4  # cryptsetup itself refuses forced time < 4
ARGON_MAX_TIME = 100
ARGON_MAX_CPUS = 64
# cryptsetup: 0 ok, 2 = bad passphrase / no permission. Everything
# else is an operational error, i.e. inconclusive.
_RC_BAD_PASSPHRASE = 2
_DEVICE_RE = re.compile(r"^/dev/[A-Za-z0-9._/-]+\Z")
# Serialize slot mutations: parallel change/add calls racing on
# the same header can split passphrases across slots.
_op_lock = threading.RLock()


def _serialized(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        with _op_lock:
            return fn(*args, **kwargs)
    return wrapper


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


def _short(text, limit=300):
    text = " ".join(str(text or "").split())
    return text[:limit]


def _flatten(devices, _depth=0):
    if _depth > 16 or not isinstance(devices, list):
        return
    for dev in devices:
        if not isinstance(dev, dict):
            continue
        yield dev
        yield from _flatten(dev.get("children"), _depth + 1)


def status(runner=None):
    """Report Marock encrypted partitions present. Read-only, no unlock.

    Duplicate matches (e.g. a cloned stick plugged in next to the
    real one) are reported in "duplicates"/"warnings" instead of the
    last device silently winning: password operations refuse to act
    in that state, and the GUI should say why.
    """
    runner = runner or _default_runner
    rc, out, err = runner(
        ["lsblk", "-J", "-o",
         "NAME,PATH,TYPE,FSTYPE,LABEL,PARTLABEL,MOUNTPOINTS"])
    if rc != 0:
        return {"ok": False,
                "errors": ["lsblk failed: %s" % _short(err)]}
    try:
        data = json.loads(out)
    except (ValueError, TypeError):
        return {"ok": False, "errors": ["lsblk output not JSON"]}
    if not isinstance(data, dict):
        return {"ok": False, "errors": ["lsblk output not an object"]}
    found = {"boot": None, "system": None, "persistence": None}
    duplicates = []
    groups = (("boot", BOOT_LABELS), ("system", SYSTEM_LABELS),
              ("persistence", PERSIST_LABELS))
    for dev in _flatten(data.get("blockdevices")):
        labels = {dev.get("label"), dev.get("partlabel")}
        for name, wanted in groups:
            if labels & set(wanted):
                mountpoints = dev.get("mountpoints") or []
                if isinstance(mountpoints, str):
                    mountpoints = [mountpoints]
                entry = {
                    "path": dev.get("path"),
                    "fstype": dev.get("fstype"),
                    "label": dev.get("label"),
                    "partlabel": dev.get("partlabel"),
                    "luks": dev.get("fstype") == "crypto_LUKS",
                    "mounted": bool([m for m in mountpoints if m]),
                }
                if found[name] is None:
                    found[name] = entry
                elif found[name]["path"] != entry["path"]:
                    duplicates.append({"partition": name,
                                       "path": entry["path"]})
    warnings = []
    for dup in duplicates:
        warnings.append(
            "more than one %s partition present (extra: %s); "
            "password operations will refuse until only one Marock "
            "USB is attached" % (dup["partition"], dup["path"]))
    return {"ok": True, "partitions": found,
            "duplicates": duplicates, "warnings": warnings,
            "note": "metadata only; nothing unlocked or mounted"}


def _verify_boot_device(runner, device, expect_partuuid=None):
    """None if `device` is still the MAROCK-BOOT LUKS volume.

    BOTH the LUKS label and the GPT PARTLABEL must match: either
    alone is trivially spoofable on a foreign disk (a LUKS label
    is one cryptsetup command; a partition name is one sfdisk
    command). PARTUUID continuity catches a device swap between
    discovery and the destructive cryptsetup call.
    """
    if not isinstance(device, str) or not _DEVICE_RE.match(device) \
            or device.startswith("/dev/mapper/"):
        return "implausible device path %r; refusing" % (device,)
    rc, out, _ = runner(["blkid", "-o", "export", device])
    if rc != 0:
        return ("could not re-verify %s with blkid; refusing"
                % device)
    fields = dict(ln.split("=", 1) for ln in out.splitlines()
                  if "=" in ln)
    if fields.get("TYPE") != "crypto_LUKS" or \
            fields.get("LABEL") not in BOOT_LABELS or \
            fields.get("PARTLABEL") != BOOT_PARTLABEL:
        return ("device %s is not the MAROCK-BOOT LUKS volume "
                "(TYPE=%r LABEL=%r partition label PARTLABEL=%r, "
                "expected %s); refusing"
                % (device, fields.get("TYPE"), fields.get("LABEL"),
                   fields.get("PARTLABEL"), BOOT_PARTLABEL))
    if expect_partuuid is not None \
            and fields.get("PARTUUID") != expect_partuuid:
        return ("device %s PARTUUID changed; device swapped since "
                "verification, refusing" % device)
    return None


def _find_boot_device_full(runner):
    """(device, partuuid, problem): single verified BOOT device."""
    candidates = []
    for label in BOOT_LABELS:
        rc, out, _ = runner(["blkid", "-t", "LABEL=%s" % label,
                             "-o", "device"])
        if rc == 0:
            candidates += [ln.strip() for ln in out.splitlines()
                           if ln.strip()]
    candidates = sorted(set(candidates))
    if len(candidates) != 1:
        return None, None, (
            "expected exactly one MAROCK-BOOT LUKS device, "
            "found %d" % len(candidates))
    device = candidates[0]
    problem = _verify_boot_device(runner, device)
    if problem:
        return None, None, problem
    rc, out, _ = runner(["blkid", "-o", "export", device])
    fields = dict(ln.split("=", 1) for ln in out.splitlines()
                  if "=" in ln)
    return device, fields.get("PARTUUID"), None


def _find_boot_device(runner):
    """Return the single verified MAROCK-BOOT LUKS device, else None."""
    device, _partuuid, problem = _find_boot_device_full(runner)
    return device, problem


_DENYLIST = ("password", "marock", "tails", "123456", "123456789",
             "abcdef", "qwerty", "asdfgh", "zxcvbn", "letmein",
             "admin", "welcome", "contrasena", "clave123")


def _check_passphrase(passphrase):
    """Policy for a NEW boot/recovery passphrase. None means OK."""
    if not isinstance(passphrase, str) or \
            len(passphrase) < MIN_PASSPHRASE_LEN:
        return "passphrase must be at least %d characters" \
            % MIN_PASSPHRASE_LEN
    if len(passphrase) > MAX_NEW_PASSPHRASE_LEN:
        return "passphrase must be at most %d characters" \
            % MAX_NEW_PASSPHRASE_LEN
    if passphrase != passphrase.strip():
        return ("passphrase must not start or end with a space "
                "(invisible at the boot prompt)")
    if any(not (0x20 <= ord(c) <= 0x7E) for c in passphrase):
        return ("passphrase must use printable ASCII only: the "
                "GRUB/TTY boot prompt has a US keyboard layout and "
                "accents or control characters may be untypeable "
                "there, locking you out")
    lowered = passphrase.lower()
    if any(word in lowered for word in _DENYLIST):
        return "passphrase contains a predictable word/sequence"
    if len(set(passphrase)) <= 2:
        return "passphrase is too repetitive"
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


def _check_existing(passphrase, what="current passphrase"):
    """Sanity for an EXISTING passphrase being presented. Existing
    passphrases may predate the ASCII policy, so only emptiness,
    absurd length, NUL and unencodable text are refused."""
    if not isinstance(passphrase, str) or not passphrase:
        return "%s is empty" % what
    if len(passphrase) > MAX_EXISTING_PASSPHRASE_LEN:
        return "%s is implausibly long" % what
    if "\x00" in passphrase:
        return "%s contains a NUL character" % what
    try:
        passphrase.encode("utf-8")
    except UnicodeEncodeError:
        return "%s is not valid text" % what
    return None


def _keyfile(passphrase):
    # Prefer tmpfs: a keyfile that never reaches a disk cannot be
    # recovered from one. Fall back to the default temp dir.
    fd = path = None
    for directory in ("/run/marock", "/dev/shm", None):
        if directory is not None and (
                not os.path.isdir(directory)
                # /dev/shm is a system symlink to /run/shm; a
                # symlinked /run/marock is not expected.
                or (directory == "/run/marock"
                    and os.path.islink(directory))
                or not os.access(directory, os.W_OK | os.X_OK)):
            continue
        try:
            fd, path = tempfile.mkstemp(prefix="marock-key-",
                                        dir=directory)
            break
        except OSError:
            continue
    if fd is None:
        raise OSError("cannot create a temporary keyfile")
    try:
        os.fchmod(fd, 0o600)
        data = passphrase.encode("utf-8")
        while data:
            data = data[os.write(fd, data):]
    except BaseException:
        os.close(fd)
        _shred(path)
        raise
    os.close(fd)
    return path


def _shred(path):
    try:
        fd = os.open(path, os.O_RDWR
                     | getattr(os, "O_NOFOLLOW", 0))
        try:
            size = os.fstat(fd).st_size
            os.write(fd, b"\0" * size)
            os.fsync(fd)
        finally:
            os.close(fd)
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
        cmd = []
        for arg in args:
            if arg.startswith("{") and arg.endswith("}"):
                name = arg[1:-1]
                if name not in paths:
                    raise ValueError("unknown keyfile placeholder %r"
                                     % arg)
                cmd.append(paths[name])
            else:
                cmd.append(arg)
        return runner(cmd)
    finally:
        for path in paths.values():
            _shred(path)


def _kdf_int(kdf, key):
    value = kdf.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _kdf_args(kdf):
    """cryptsetup args reproducing a slot's existing KDF exactly.

    Preserving the KDF type is load-bearing: BOOT slot 0 is PBKDF2
    because GRUB cryptodisk cannot do Argon2id. A plain
    luksChangeKey silently converts the changed slot to Argon2id
    (verified experimentally) and leaves the OTHER slot accepting
    the old passphrase.

    Returns None for unknown, malformed or below-floor KDFs: the
    caller must refuse BEFORE touching any slot rather than copy a
    weakened KDF into the rotated slot.
    """
    if not isinstance(kdf, dict):
        return None
    kdf_type = kdf.get("type")
    if kdf_type == "pbkdf2":
        iterations = _kdf_int(kdf, "iterations")
        hash_name = kdf.get("hash", "sha512")
        if iterations is None or \
                not (PBKDF2_MIN_ITERATIONS <= iterations
                     <= PBKDF2_MAX_ITERATIONS) or \
                hash_name not in PBKDF2_HASHES:
            return None
        return ["--pbkdf", "pbkdf2", "--hash", hash_name,
                "--pbkdf-force-iterations", str(iterations)]
    if kdf_type in ("argon2id", "argon2i"):
        memory = _kdf_int(kdf, "memory")
        cpus = _kdf_int(kdf, "cpus")
        time_cost = _kdf_int(kdf, "time")
        if memory is None or cpus is None or time_cost is None or \
                not (ARGON_MIN_MEMORY_KIB <= memory
                     <= ARGON_MAX_MEMORY_KIB) or \
                not (1 <= cpus <= ARGON_MAX_CPUS) or \
                not (ARGON_MIN_TIME <= time_cost <= ARGON_MAX_TIME):
            return None
        return ["--pbkdf", kdf_type,
                "--pbkdf-memory", str(memory),
                "--pbkdf-parallel", str(cpus),
                "--pbkdf-force-iterations", str(time_cost)]
    return None


def _dump_keyslots(runner, device):
    """({slot_id: slot_dict}, None) or (None, error). Header only."""
    rc, out, err = runner(["cryptsetup", "luksDump",
                           "--dump-json-metadata", device])
    if rc != 0:
        return None, "luksDump failed: %s" % _short(err)
    try:
        metadata = json.loads(out)
    except (ValueError, TypeError):
        return None, "luksDump metadata not JSON"
    if not isinstance(metadata, dict):
        return None, "luksDump metadata not an object"
    # A LUKS2 header always carries a keyslots object (possibly
    # empty). Missing/null means this is not the metadata we think
    # it is; never report that as "zero slots".
    keyslots = metadata.get("keyslots")
    if not isinstance(keyslots, dict):
        return None, "luksDump keyslots missing or not an object"
    slots = {}
    for slot, info in keyslots.items():
        # Canonical ASCII ids only ("0".."31"): rejects unicode
        # digits int() would choke on or silently accept, and
        # "01"-style aliases that would double-count slot 1.
        # The raw id is never echoed: header keys are attacker-
        # controlled strings and errors reach the GUI/logs.
        if not (isinstance(slot, str) and len(slot) <= 2
                and slot.isascii() and slot.isdigit()
                and str(int(slot)) == slot
                and int(slot) < MAX_LUKS_SLOTS):
            return None, "luksDump reported an implausible slot id"
        if not isinstance(info, dict):
            return None, "luksDump slot %s metadata malformed" % slot
        slots[slot] = info
    return slots, None


def _test_passphrase(runner, device, passphrase, slot=None):
    """True = opens, False = definitively does not, None = inconclusive
    (operational error; must never be treated as "does not open")."""
    args = ["cryptsetup", "open", "--test-passphrase"]
    if slot is not None:
        args += ["--key-slot", slot]
    args += ["--key-file", "{old}", device]
    rc, _, _ = _run_cryptsetup(runner, args, {"old": passphrase})
    if rc == 0:
        return True
    if rc == _RC_BAD_PASSPHRASE:
        return False
    return None


def _slots_opened_by(runner, device, passphrase, keyslots=None):
    """[(slot_id, kdf)] for slots this passphrase opens, or (None, err).

    Any inconclusive slot test aborts: rotating only the slots we
    managed to test could leave the old passphrase alive on a slot
    we failed to check.
    """
    if keyslots is None:
        keyslots, problem = _dump_keyslots(runner, device)
        if problem:
            return None, problem
    matched = []
    for slot in sorted(keyslots, key=int):
        opens = _test_passphrase(runner, device, passphrase, slot=slot)
        if opens is None:
            return None, ("could not test key slot %s (cryptsetup "
                          "operational error); refusing to guess "
                          "which slots this passphrase opens" % slot)
        if opens:
            matched.append((slot, keyslots[slot].get("kdf") or {}))
    return matched, None


_KDF_TYPES = ("pbkdf2", "argon2id", "argon2i")


def _bounded_kdf_int(kdf, key, maximum):
    """KDF parameter for display, or None if absent/implausible.

    Below-floor-but-sane values pass through (the GUI should show
    e.g. iterations=1000 next to kdf_ok=False); negative or absurd
    values from a tampered header become None instead of being
    echoed verbatim.
    """
    value = _kdf_int(kdf, key)
    if value is None or not (0 <= value <= maximum):
        return None
    return value


def boot_slots(runner=None):
    """Sanitized BOOT key-slot inventory for the GUI. Read-only.

    Normal-safe: discovery is blkid label matching (label +
    PARTLABEL, exactly one device) and the only cryptsetup call is
    `luksDump --dump-json-metadata`, which reads the plaintext
    LUKS2 header. Nothing is unlocked, mounted or tested against a
    passphrase, so the encrypted partitions stay untouched.

    Success: {"ok": True, "device": str, "slots": [entry, ...]
    sorted by slot id, "slots_used": int, "slots_free": int,
    "has_pbkdf2_slot": bool, "has_argon2id_slot": bool,
    "warnings": [str], "note": str}. Every entry has exactly the
    keys {"slot": str ("0".."31"), "kdf": "pbkdf2"|"argon2id"|
    "argon2i"|None, "kdf_ok": bool, "hash": "sha256"|"sha512"|None,
    "iterations": int|None, "memory_kib": int|None,
    "time": int|None, "cpus": int|None}; parameters that do not
    apply to the slot's KDF are None. kdf_ok means the KDF is known
    and at/above the rotation floors. Failure: {"ok": False,
    "errors": [str]}.

    Whitelist sanitization: header strings (KDF type/hash) are
    returned only if they match known values, so a tampered header
    cannot smuggle arbitrary strings into the GUI/logs, and salts,
    digests, offsets and key material are never read out at all.
    Structural warnings cover no PBKDF2 slot (GRUB cannot unlock),
    one slot (no recovery) and unknown/below-floor KDFs. Note the
    inventory cannot tell WHICH slot is a recovery slot; metadata
    alone does not say.
    """
    runner = runner or _default_runner
    device, problem = _find_boot_device(runner)
    if problem:
        return {"ok": False, "errors": [problem]}
    keyslots, problem = _dump_keyslots(runner, device)
    if problem:
        return {"ok": False, "errors": [problem]}
    slots = []
    for slot in sorted(keyslots, key=int):
        kdf = keyslots[slot].get("kdf")
        if not isinstance(kdf, dict):
            kdf = {}
        kdf_type = kdf.get("type")
        if kdf_type not in _KDF_TYPES:
            kdf_type = None
        entry = {"slot": slot, "kdf": kdf_type,
                 "kdf_ok": _kdf_args(kdf) is not None,
                 "hash": None, "iterations": None,
                 "memory_kib": None, "time": None, "cpus": None}
        if kdf_type == "pbkdf2":
            if kdf.get("hash") in PBKDF2_HASHES:
                entry["hash"] = kdf["hash"]
            entry["iterations"] = _bounded_kdf_int(
                kdf, "iterations", PBKDF2_MAX_ITERATIONS)
        elif kdf_type in ("argon2id", "argon2i"):
            entry["memory_kib"] = _bounded_kdf_int(
                kdf, "memory", ARGON_MAX_MEMORY_KIB)
            entry["time"] = _bounded_kdf_int(
                kdf, "time", ARGON_MAX_TIME)
            entry["cpus"] = _bounded_kdf_int(
                kdf, "cpus", ARGON_MAX_CPUS)
        slots.append(entry)
    warnings = []
    types = [s["kdf"] for s in slots]
    if not slots:
        warnings.append("BOOT volume has no key slots; it cannot be "
                        "unlocked by any passphrase")
    if slots and "pbkdf2" not in types:
        warnings.append("no PBKDF2 slot: GRUB cryptodisk cannot "
                        "unlock BOOT (GRUB has no Argon2id), so "
                        "Secure Mode would fail at the first prompt")
    if len(slots) == 1:
        warnings.append("only one key slot: no recovery passphrase; "
                        "a forgotten boot password is unrecoverable")
    if slots and "argon2id" not in types:
        warnings.append("no Argon2id slot on BOOT; unlock relies on "
                        "PBKDF2 only")
    for entry in slots:
        if not entry["kdf_ok"]:
            warnings.append(
                "slot %s has an unknown, malformed or below-floor "
                "KDF; rotation of that slot will be refused"
                % entry["slot"])
    return {"ok": True, "device": device, "slots": slots,
            "slots_used": len(slots),
            "slots_free": MAX_LUKS_SLOTS - len(slots),
            "has_pbkdf2_slot": "pbkdf2" in types,
            "has_argon2id_slot": "argon2id" in types,
            "warnings": warnings,
            "note": "header metadata only; nothing unlocked"}


def _change_one_slot(runner, device, slot, kdf_args, old, new):
    rc, _, err = _run_cryptsetup(
        runner,
        ["cryptsetup", "luksChangeKey", "--key-slot", slot]
        + kdf_args
        + ["--key-file", "{old}", device, "{new}"],
        {"old": old, "new": new})
    return rc, err


@_serialized
def change_boot_password(old, new, runner=None):
    """Change EVERY BOOT slot the old passphrase opens, preserving
    each slot's KDF (PBKDF2 for GRUB, Argon2id for initramfs), then
    verify the old passphrase definitively no longer opens the
    volume and the new one does."""
    runner = runner or _default_runner
    problem = _check_passphrase(new) or \
        _check_existing(old, "old passphrase")
    if problem:
        return {"ok": False, "errors": [problem]}
    if old == new:
        return {"ok": False,
                "errors": ["new passphrase equals the old one"]}
    device, partuuid, problem = _find_boot_device_full(runner)
    if problem:
        return {"ok": False, "errors": [problem]}
    keyslots, problem = _dump_keyslots(runner, device)
    if problem:
        return {"ok": False, "errors": [problem]}
    matched, problem = _slots_opened_by(runner, device, old, keyslots)
    if problem:
        return {"ok": False, "errors": [problem]}
    if not matched:
        return {"ok": False,
                "errors": ["old passphrase opens no BOOT key slot"]}
    # The new passphrase must not already open a slot: that slot is
    # (presumably) the recovery slot, and rotating onto it would
    # silently merge boot and recovery credentials into one.
    already, problem = _slots_opened_by(runner, device, new, keyslots)
    if problem:
        return {"ok": False, "errors": [problem]}
    if already:
        return {"ok": False, "errors": [
            "new passphrase already opens BOOT slot(s) %s (recovery?); "
            "choose a different new passphrase so boot and recovery "
            "stay separate"
            % ",".join(slot for slot, _ in already)]}
    # Preflight EVERY KDF before touching any slot.
    plan = []
    for slot, kdf in matched:
        kdf_args = _kdf_args(kdf)
        if kdf_args is None:
            return {"ok": False, "errors": [
                "slot %s has an unknown, malformed or below-floor "
                "KDF %r; refusing to change any slot"
                % (slot, kdf.get("type") if isinstance(kdf, dict)
                   else kdf)]}
        plan.append((slot, kdf_args))
    changed = []
    for slot, kdf_args in plan:
        # Re-verify identity immediately before each mutation.
        problem = _verify_boot_device(runner, device,
                                      expect_partuuid=partuuid)
        if problem:
            return {"ok": False, "slots_changed": changed,
                    "errors": [problem]}
        rc, err = _change_one_slot(runner, device, slot, kdf_args,
                                   old, new)
        if rc != 0:
            # Roll back already-changed slots so the volume is not
            # left split between old and new passphrases.
            rolled_back, rollback_failed = [], []
            for done_slot, done_args in plan:
                if done_slot not in changed:
                    continue
                rc_rb, _ = _change_one_slot(
                    runner, device, done_slot, done_args, new, old)
                (rolled_back if rc_rb == 0
                 else rollback_failed).append(done_slot)
            if rollback_failed:
                detail = (
                    "ROLLBACK FAILED for slot(s) %s: the volume is "
                    "split -- new passphrase opens slot(s) %s, old "
                    "passphrase still opens the rest. Retry this "
                    "same change (old -> new) to finish rotating "
                    "the remaining slots; do not discard either "
                    "passphrase until it succeeds"
                    % (",".join(rollback_failed),
                       ",".join(rollback_failed)))
            elif rolled_back:
                detail = ("rolled back slot(s) %s; the old "
                          "passphrase still opens the volume"
                          % ",".join(rolled_back))
            else:
                detail = "no slot had been changed yet"
            return {"ok": False,
                    "slots_changed": changed,
                    "rolled_back": rolled_back,
                    "rollback_failed": rollback_failed,
                    "errors": ["luksChangeKey slot %s failed: %s; %s"
                               % (slot, _short(err), detail)]}
        changed.append(slot)
    # Verify definitively: old dead (rc 2), new opens (rc 0).
    # An operational error here is inconclusive, not success.
    old_opens = _test_passphrase(runner, device, old)
    new_opens = _test_passphrase(runner, device, new)
    if old_opens is not False or new_opens is not True:
        return {"ok": False, "slots_changed": changed, "errors": [
            "post-change verification %s (old still opens: %s, new "
            "opens: %s); changed slots %s. Do not reboot into "
            "Secure Mode until this is resolved"
            % ("inconclusive" if None in (old_opens, new_opens)
               else "failed",
               old_opens, new_opens, ",".join(changed))]}
    warnings = []
    matched_types = [kdf.get("type") for _, kdf in matched
                     if isinstance(kdf, dict)]
    if "0" not in changed or "pbkdf2" not in matched_types \
            or "argon2id" not in matched_types:
        warnings.append(
            "the passphrase you presented opened only slot(s) %s, "
            "not the canonical PBKDF2+Argon2id boot pair; if that "
            "was the recovery passphrase, only the recovery slot "
            "was rotated and the main boot password is unchanged"
            % ",".join(changed))
    return {"ok": True, "device": device, "slots_changed": changed,
            "warnings": warnings,
            "actions": ["boot password changed on %s slots %s "
                        "(KDF preserved per slot)"
                        % (device, ",".join(changed))],
            "note": "existing recovery slots still open the volume"}


@_serialized
def add_recovery(current, recovery, runner=None):
    """Add a GRUB-usable (PBKDF2) recovery passphrase slot to BOOT.

    Refuses duplicates (recovery already opens a slot), verifies the
    current passphrase before writing, identifies the new slot, and
    verifies the recovery passphrase opens it afterwards -- killing
    the new slot again if verification fails, so a half-added
    unknown slot is never left behind.
    """
    runner = runner or _default_runner
    problem = _check_passphrase(recovery) or \
        _check_existing(current, "current passphrase")
    if problem:
        return {"ok": False, "errors": [problem]}
    if current == recovery:
        return {"ok": False,
                "errors": ["recovery passphrase equals current one"]}
    device, partuuid, problem = _find_boot_device_full(runner)
    if problem:
        return {"ok": False, "errors": [problem]}
    keyslots, problem = _dump_keyslots(runner, device)
    if problem:
        return {"ok": False, "errors": [problem]}
    if len(keyslots) >= MAX_LUKS_SLOTS:
        return {"ok": False, "errors": [
            "BOOT already uses all %d LUKS key slots; no room for "
            "a recovery slot" % MAX_LUKS_SLOTS]}
    current_slots, problem = _slots_opened_by(
        runner, device, current, keyslots)
    if problem:
        return {"ok": False, "errors": [problem]}
    if not current_slots:
        return {"ok": False, "errors": [
            "current passphrase opens no BOOT key slot; recovery "
            "slot not added"]}
    existing, problem = _slots_opened_by(
        runner, device, recovery, keyslots)
    if problem:
        return {"ok": False, "errors": [problem]}
    if existing:
        return {"ok": False, "errors": [
            "that recovery passphrase already opens BOOT slot(s) %s; "
            "not adding a duplicate slot"
            % ",".join(slot for slot, _ in existing)]}
    problem = _verify_boot_device(runner, device,
                                  expect_partuuid=partuuid)
    if problem:
        return {"ok": False, "errors": [problem]}
    # PBKDF2 slot: a BOOT recovery passphrase is useless if GRUB
    # cryptodisk cannot use it at the first prompt (no Argon2id).
    rc, _, err = _run_cryptsetup(
        runner,
        ["cryptsetup", "luksAddKey", "--pbkdf", "pbkdf2",
         # Fixed 2M iterations, not --iter-time calibration: a slow
         # machine must never mint a weak GRUB-usable slot.
         "--hash", "sha512", "--pbkdf-force-iterations", "2000000",
         "--key-file", "{old}", device, "{new}"],
        {"old": current, "new": recovery})
    if rc != 0:
        return {"ok": False,
                "errors": ["luksAddKey failed: %s" % _short(err)]}
    after, problem = _dump_keyslots(runner, device)
    new_slots = []
    if not problem:
        new_slots = sorted(set(after) - set(keyslots), key=int)
    new_slot = new_slots[0] if len(new_slots) == 1 else None
    opens = _test_passphrase(runner, device, recovery, slot=new_slot)
    if opens is not True:
        # Never leave an unverified slot behind: kill it with the
        # current passphrase (a remaining valid slot authorizes it).
        killed = None
        if new_slot is not None:
            rc_kill, _, _ = _run_cryptsetup(
                runner,
                ["cryptsetup", "luksKillSlot", "--key-file", "{old}",
                 device, new_slot],
                {"old": current})
            killed = rc_kill == 0
        return {"ok": False, "slot_added": new_slot,
                "rolled_back": killed,
                "errors": [
                    "recovery slot verification %s; %s"
                    % ("inconclusive" if opens is None else "failed",
                       "new slot %s was killed again" % new_slot
                       if killed else
                       "could not kill new slot %s automatically -- "
                       "treat the recovery passphrase as compromised "
                       "and rotate it" % new_slot)]}
    warnings = []
    if new_slot is None:
        warnings.append("recovery passphrase verified, but the new "
                        "slot id could not be identified from the "
                        "header dump")
    return {"ok": True, "device": device, "slot_added": new_slot,
            "slots_used": len(after) if not problem else None,
            "warnings": warnings,
            "actions": ["recovery slot %s added on %s (PBKDF2, "
                        "GRUB-usable)" % (new_slot, device)],
            "note": "store the recovery passphrase offline; anyone "
                    "with it can open the boot volume (and thereby "
                    "reach the SYSTEM keyfile inside it). It does "
                    "not open SYSTEM directly if the BOOT header "
                    "is destroyed"}
