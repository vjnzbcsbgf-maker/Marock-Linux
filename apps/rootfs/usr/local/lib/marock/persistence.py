#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Marock encrypted persistence backend (root, via marock-agentd).

Replaces the stock Tails "Persistent Storage" app backend: persistence
lives on its own LUKS2 partition (GPT PARTLABEL=MAROCK-PERSIST, LUKS
label marock-persistence — same naming the first-boot wizard uses),
with its OWN passphrase, separate from the boot key, off by default.

Safety model:
  * Normal Mode never auto-unlocks anything. Every unlock is an
    explicit user action with the persistence passphrase.
  * Every destructive operation re-verifies the target label
    (PARTLABEL=MAROCK-PERSIST or LUKS LABEL=marock-persistence)
    immediately before acting, and refuses anything else.
  * create() only appends a partition in free space on the disk that
    already carries MAROCK-ESP/MAROCKLIVE; existing partitions are
    never touched, and the partition table is backed up first.
  * Passphrases travel only via 0600 temp keyfiles (zeroed + unlinked
    after use), never in argv, never logged. No shell=True anywhere.

Honest limits:
  * Unlock happens after login from the GUI, not in the Greeter; stock
    Tails persistence feature presets (dotfiles, printers, etc.) are
    not replicated — Persistent/, dotfiles/ and marock/ folders only.
  * The wizard LUKS-formats persistence but does not mkfs the inner
    filesystem; unlock() initializes ext4 on first use if missing.
  * Stock Tails persistence (label TailsData) is reported as
    legacy_detected and never touched.
"""

import functools
import json
import math
import os
import pwd
import re
import stat
import subprocess
import tempfile
import threading
import time
from contextlib import contextmanager

PARTLABEL = "MAROCK-PERSIST"
LUKS_LABEL = "marock-persistence"
FS_LABEL = "MAROCK-PERSIST"          # ext4 label (<=16 chars)
MAPPER_NAME = "marock-persistence"
DEFAULT_MAPPER = "/dev/mapper/" + MAPPER_NAME
DEFAULT_MOUNTPOINT = "/live/persistence/marock"
DEFAULT_HOME = "/home/amnesia"
DEFAULT_BACKUP_DIR = "/etc/marock"
LEGACY_LABEL = "TailsData"
LINUX_FS_GUID = "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
MIN_PASSPHRASE = 14
# Argon2id parameters aligned with the first-boot wizard.
# Fixed time cost (cryptsetup minimum t=4): memory is exact and
# never calibrated down on a slow CPU. See docs/product/luks.md.
ARGON_ARGS = ["--pbkdf", "argon2id", "--pbkdf-memory", "524288",
              "--pbkdf-parallel", "4", "--pbkdf-force-iterations", "4"]
# Explicit cipher/key size: never rely on cryptsetup defaults, which
# vary by build/config (FIPS etc.). AES-XTS-512 = two AES-256 keys.
LUKS_ARGS = ["--type", "luks2", "--cipher", "aes-xts-plain64",
             "--key-size", "512", "--hash", "sha512",
             "--sector-size", "4096"]


_DEVICE_RE = re.compile(r"^/dev/[A-Za-z0-9._/-]+\Z")
_PKNAME_RE = re.compile(r"^[A-Za-z0-9._-]+\Z")
# Serialize destructive/unlock operations in the daemon: parallel
# create/erase/unlock calls racing on the same partition/mapper
# are how a verified device becomes a different one mid-operation.
_op_lock = threading.RLock()


def _serialized(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        with _op_lock:
            return fn(*args, **kwargs)
    return wrapper


# ---------------------------------------------------------------- runner
def _default_runner(argv, input_bytes=None):
    """Run argv (list form only); return (rc, stdout, stderr) as text."""
    try:
        proc = subprocess.run(argv, input=input_bytes,
                              stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=600)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return (127, "", str(exc))
    return (proc.returncode,
            proc.stdout.decode("utf-8", "replace"),
            proc.stderr.decode("utf-8", "replace"))


def _run(runner, argv, input_bytes=None, check=True):
    rc, out, err = runner(argv, input_bytes)
    if check and rc != 0:
        raise RuntimeError(
            "command failed (%s): %s" % (argv[0], err.strip()[:300]))
    return rc, out, err


def _keyfile_dir():
    # Prefer tmpfs /run/marock over /tmp, which may be disk-backed
    # on some installs (passphrase remanence despite zeroing).
    directory = "/run/marock"
    if os.path.isdir(directory) and not os.path.islink(directory) \
            and os.access(directory, os.W_OK | os.X_OK):
        return directory
    return None


@contextmanager
def _keyfile(passphrase):
    """0600 temp keyfile holding passphrase; zeroed and unlinked after."""
    fd, path = tempfile.mkstemp(prefix="marock-persist-",
                                dir=_keyfile_dir())
    try:
        os.fchmod(fd, 0o600)
        data = passphrase.encode("utf-8")
        while data:
            data = data[os.write(fd, data):]
        os.close(fd)
        yield path
    finally:
        try:
            fd = os.open(path, os.O_RDWR
                         | getattr(os, "O_NOFOLLOW", 0))
            try:
                size = os.fstat(fd).st_size
                os.write(fd, b"\0" * max(1, size))
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(path)
        except OSError:
            pass


# ---------------------------------------------------------------- devices
def _block_devices(runner):
    """Flat list of block devices from lsblk JSON."""
    _, out, _ = _run(runner, ["lsblk", "-b", "-J", "-o",
                              "NAME,PATH,PKNAME,TYPE,SIZE,FSTYPE,LABEL,"
                              "PARTLABEL,MOUNTPOINT"])
    devices = []

    def walk(nodes):
        for node in nodes or []:
            if not isinstance(node, dict):
                continue
            devices.append(node)
            walk(node.get("children"))

    try:
        data = json.loads(out)
    except ValueError:
        raise RuntimeError("lsblk output not JSON")
    if not isinstance(data, dict):
        raise RuntimeError("lsblk output not JSON")
    walk(data.get("blockdevices"))
    return devices


def _is_persist(dev):
    return (dev.get("partlabel") == PARTLABEL
            or dev.get("label") == LUKS_LABEL)


def _find_all_persist(runner):
    found = []
    for dev in _block_devices(runner):
        if _is_persist(dev):
            path = dev.get("path")
            if not isinstance(path, str) \
                    or not _DEVICE_RE.match(path) \
                    or path.startswith("/dev/mapper/") \
                    or dev.get("type") != "part":
                raise ValueError(
                    "refusing: persistence candidate %r is not a "
                    "plain partition device" % (path,))
            found.append(dev)
    return found


def _find_persist(runner):
    found = _find_all_persist(runner)
    if len(found) > 1:
        # A second disk carrying our labels (cloned stick, planted
        # USB) must never let erase/format/change pick by lsblk
        # enumeration order.
        raise ValueError(
            "multiple Marock persistence partitions found (%s); "
            "refusing to guess" % ", ".join(
                d["path"] for d in found))
    return found[0] if found else None


def _verify_persist_device(runner, device, require_luks=True,
                           expect_partuuid=None):
    """Re-check identity on `device` right before acting.

    BOTH the GPT PARTLABEL and (for an existing volume) the LUKS
    LABEL+TYPE must match: either label alone is trivially
    spoofable on a foreign disk. PARTUUID continuity catches a
    device swap between the first check and cryptsetup.
    """
    if not isinstance(device, str) or not _DEVICE_RE.match(device) \
            or device.startswith("/dev/mapper/"):
        raise ValueError("refusing: untrusted device path %r"
                         % (device,))
    rc, out, _ = _run(runner, ["blkid", "-o", "export", device],
                      check=False)
    fields = dict(ln.split("=", 1) for ln in out.splitlines()
                  if "=" in ln)
    if fields.get("PARTLABEL") != PARTLABEL:
        raise ValueError(
            "refusing: %s PARTLABEL=%r is not %r"
            % (device, fields.get("PARTLABEL"), PARTLABEL))
    if require_luks:
        if fields.get("LABEL") != LUKS_LABEL \
                or fields.get("TYPE") != "crypto_LUKS":
            raise ValueError(
                "refusing: %s is not the Marock persistence LUKS "
                "volume (LABEL=%r TYPE=%r)"
                % (device, fields.get("LABEL"), fields.get("TYPE")))
    else:
        # Pre-format (new/erased partition): any foreign
        # filesystem signature means this is not blank space we
        # just created; never luksFormat over it.
        if fields.get("LABEL") not in (None, "", LUKS_LABEL) \
                or fields.get("TYPE") not in (None, "",
                                              "crypto_LUKS"):
            raise ValueError(
                "refusing: %s already carries LABEL=%r TYPE=%r; "
                "not formatting over it"
                % (device, fields.get("LABEL"), fields.get("TYPE")))
    if not fields.get("PARTUUID"):
        # A GPT partition always has a PARTUUID; its absence means
        # blkid could not identify the device, so continuity with
        # any earlier check is unprovable (None == None must never
        # count as "same device").
        raise ValueError(
            "refusing: %s has no PARTUUID; identity unprovable"
            % device)
    if expect_partuuid is not None \
            and fields.get("PARTUUID") != expect_partuuid:
        raise ValueError(
            "refusing: %s PARTUUID changed (%r != %r); device "
            "swapped since verification"
            % (device, fields.get("PARTUUID"), expect_partuuid))
    return fields


def _mapper_device(runner, mapper=DEFAULT_MAPPER):
    """Backing device of the open mapper, or None if not open.

    Raises if a mapper with our name exists but its backing device
    cannot be determined: never trust a same-named mapper blindly.
    """
    if not os.path.exists(mapper):
        return None
    rc, out, _ = _run(runner, ["cryptsetup", "status", MAPPER_NAME],
                      check=False)
    if rc == 0:
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("device:"):
                return line.split(":", 1)[1].strip()
    raise RuntimeError(
        "mapper %s exists but backing device is unknown; refusing"
        % mapper)


def _same_device(a, b):
    return bool(a and b) and os.path.realpath(a) == os.path.realpath(b)


def _find_marock_disk(runner):
    """Disk carrying the Marock installer partitions, or None.

    ESP and LIVE must be on the SAME disk, uniquely; a disk whose
    partition is mounted at / is the running system disk and is
    never a partitioning target.
    """
    esp_disks, live_disks, root_disks = set(), set(), set()
    for dev in _block_devices(runner):
        pkname = dev.get("pkname")
        if not pkname or not _PKNAME_RE.match(str(pkname)):
            continue
        if dev.get("mountpoint") == "/":
            root_disks.add(pkname)
        if dev.get("partlabel") == "MAROCK-ESP" \
                or dev.get("label") == "MAROCKESP":
            esp_disks.add(pkname)
        if dev.get("partlabel") == "MAROCK-LIVE" \
                or dev.get("label") == "MAROCKLIVE":
            live_disks.add(pkname)
    both = (esp_disks & live_disks) - root_disks
    if len(both) == 1:
        return "/dev/" + both.pop()
    return None


def _mounts(mounts_path):
    """List of (source, mountpoint) from a /proc/mounts-format file."""
    result = []
    try:
        with open(mounts_path, "r", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2:
                    result.append((parts[0],
                                   parts[1].replace("\\040", " ")))
    except OSError:
        pass
    return result


def _unescape_mountinfo(field):
    # mountinfo octal-escapes space/tab/newline/backslash in the
    # root, mountpoint and source fields (\040 etc.).
    return re.sub(r"\\([0-7]{3})",
                  lambda m: chr(int(m.group(1), 8)), field)


def _mountinfo(mountinfo_path):
    """Parse /proc/self/mountinfo: [(root, mountpoint, source)].

    /proc/mounts cannot identify a bind mount: its source field is
    the underlying device, never the bound directory, so the old
    "~/Persistent source == <mountpoint>/Persistent" check never
    matched a real bind and lock() left it mounted. mountinfo's
    root field is the path inside the filesystem ("/Persistent"
    for our bind, "/" for the main mount), which together with
    the mapper source identifies our mounts exactly.

    Format: id parent major:minor root mountpoint options
    [optional fields...] - fstype source super-options.
    Raises OSError if unreadable: callers that must prove a mount
    is gone fail closed instead of guessing.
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
            result.append((_unescape_mountinfo(parts[3]),
                           _unescape_mountinfo(parts[4]),
                           _unescape_mountinfo(parts[sep + 2])))
    return result


_DENYLIST = ("password", "marock", "tails", "123456", "qwerty",
             "letmein", "admin", "welcome", "contrasena", "clave123")


def _check_passphrase(passphrase, what="passphrase"):
    if not isinstance(passphrase, str) \
            or len(passphrase) < MIN_PASSPHRASE \
            or len(passphrase) > 1024 \
            or any(c in passphrase for c in "\x00\n\r"):
        # NUL/newline in a keyfile can make cryptsetup see a
        # different (truncated) passphrase than the user typed.
        raise ValueError(
            "%s must be %d..1024 characters, no NUL/newline"
            % (what, MIN_PASSPHRASE))
    if any(word in passphrase.lower() for word in _DENYLIST):
        raise ValueError("%s contains a predictable word/sequence" % what)
    if len(set(passphrase)) <= 2:
        raise ValueError("%s is too repetitive" % what)
    classes = sum([
        any(c.islower() for c in passphrase),
        any(c.isupper() for c in passphrase),
        any(c.isdigit() for c in passphrase),
        any(not c.isalnum() for c in passphrase),
    ])
    if classes < 3 and len(passphrase) < 20:
        raise ValueError(
            "%s needs 3+ character classes, or 20+ characters" % what)


def _check_existing_passphrase(passphrase, what="passphrase"):
    """Sanity only for a passphrase being presented: it may predate
    current policy, so no strength rules here."""
    if not isinstance(passphrase, str) or not passphrase \
            or len(passphrase) > 1024 \
            or any(c in passphrase for c in "\x00\n\r"):
        raise ValueError("%s required (max 1024, no NUL/newline)"
                         % what)


def _chown_amnesia(path):
    # Never follow a symlink: subdirs inside persistence are
    # user-controlled, and chowning through a planted link
    # (Persistent -> /etc/shadow) would hand that file to amnesia.
    try:
        if stat.S_ISLNK(os.lstat(path).st_mode):
            return
        entry = pwd.getpwnam("amnesia")
    except (KeyError, OSError):
        return
    try:
        os.lchown(path, entry.pw_uid, entry.pw_gid)
    except OSError:
        pass


def _ensure_subdirs(mountpoint):
    for sub in ("Persistent", "dotfiles", "marock"):
        path = os.path.join(mountpoint, sub)
        if os.path.islink(path):
            raise ValueError(
                "%s is a symlink inside persistence; refusing"
                % path)
        os.makedirs(path, exist_ok=True)
        if os.path.islink(path) or not os.path.isdir(path):
            raise ValueError("%s is not a directory; refusing"
                             % path)
        _chown_amnesia(path)


# ---------------------------------------------------------------- status
def status(runner=None, mapper=DEFAULT_MAPPER,
           mountpoint=DEFAULT_MOUNTPOINT, mounts_path="/proc/mounts"):
    runner = runner or _default_runner
    devices = _block_devices(runner)
    candidates = [d for d in devices if _is_persist(d)]
    persist = candidates[0] if len(candidates) == 1 else None
    legacy = any(d.get("label") == LEGACY_LABEL for d in devices)
    mounted_at = [mp for src, mp in _mounts(mounts_path)
                  if mp == mountpoint and _same_device(src, mapper)]
    return {
        "ok": True,
        "exists": bool(candidates),
        "ambiguous": len(candidates) > 1,
        "device": persist.get("path") if persist else None,
        "size_bytes": persist.get("size") if persist else None,
        "is_luks": bool(persist and persist.get("fstype") == "crypto_LUKS"),
        "unlocked": os.path.exists(mapper),
        "mounted": bool(mounted_at),
        "mountpoint": mountpoint,
        "legacy_detected": legacy,
    }


# ---------------------------------------------------------------- create
@_serialized
def create(passphrase, size_gib, runner=None,
           mountpoint=DEFAULT_MOUNTPOINT, mapper=DEFAULT_MAPPER,
           backup_dir=DEFAULT_BACKUP_DIR):
    runner = runner or _default_runner
    _check_passphrase(passphrase, "persistence passphrase")
    if isinstance(size_gib, bool) \
            or not isinstance(size_gib, (int, float)) \
            or not math.isfinite(size_gib) \
            or size_gib < 0.5 or size_gib > 1024:
        raise ValueError("size_gib must be between 0.5 and 1024")
    if os.path.islink(mountpoint):
        raise ValueError("mountpoint is a symlink; refusing")
    if _mapper_device(runner, mapper) is not None:
        raise ValueError("persistence mapper already open; lock first")
    existing = _find_persist(runner)
    reuse = None
    if existing is not None:
        # After crypto-erase the partition remains with no filesystem:
        # allow re-creating on it instead of a GUI dead end. Any real
        # filesystem/LUKS header still refuses.
        if existing.get("fstype"):
            raise ValueError(
                "Marock persistence partition already exists")
        if (existing.get("size") or 0) < int(size_gib * 1024 ** 3 * 0.95):
            raise ValueError(
                "erased persistence partition is smaller than %.1f GiB; "
                "choose a smaller size" % size_gib)
        reuse = existing
    disk = _find_marock_disk(runner)
    if disk is None:
        raise ValueError(
            "Marock USB not found (no MAROCK-ESP/MAROCKLIVE partition)")
    if reuse is not None and reuse.get("pkname") != \
            os.path.basename(disk):
        # An erased-looking MAROCK-PERSIST partition on some other
        # disk is not ours to format.
        raise ValueError(
            "erased persistence partition is not on the Marock "
            "disk %s; refusing to format it" % disk)

    device = reuse["path"] if reuse else None
    backup = None
    if reuse is None:
      # Free space + sector size from sfdisk JSON.
        _, out, _ = _run(runner, ["sfdisk", "-J", "-F", disk])
        try:
            free = json.loads(out).get("freespace") or []
            _, out, _ = _run(runner, ["sfdisk", "-J", disk])
            sector = (json.loads(out).get("partitiontable") or {}) \
                .get("sectorsize", 512)
        except (ValueError, AttributeError):
            raise RuntimeError("sfdisk output not JSON")
        if sector not in (512, 1024, 2048, 4096):
            raise RuntimeError("implausible sector size %r" % sector)
        # Validate extents before they reach the sfdisk spec: only
        # plain non-negative ints, so the append input can never
        # carry injected fields.
        extents = []
        for entry in free:
            if not isinstance(entry, dict):
                continue
            start_e, size_e = entry.get("start"), entry.get("size")
            if isinstance(start_e, bool) \
                    or isinstance(size_e, bool) \
                    or not isinstance(start_e, int) \
                    or not isinstance(size_e, int) \
                    or start_e < 0 or size_e < 0:
                continue
            extents.append(entry)
        need_sectors = int(size_gib * 1024 ** 3) // sector
        extent = max(extents, key=lambda e: e["size"], default=None)
        if extent is None or extent["size"] < need_sectors:
            raise ValueError(
                "not enough free space on %s for %.1f GiB persistence"
                % (disk, size_gib))
        start = extent["start"]
        align = (1024 * 1024) // sector          # 1 MiB alignment
        if start % align:
            start += align - (start % align)
        if start + need_sectors > extent["start"] + extent["size"]:
            raise ValueError("aligned persistence partition does not fit")

        # Back up the partition table before touching anything.
        _, dump, _ = _run(runner, ["sfdisk", "--dump", disk])
        if os.path.islink(backup_dir):
            raise ValueError("backup directory is a symlink; "
                             "refusing")
        os.makedirs(backup_dir, exist_ok=True)
        fd, backup = tempfile.mkstemp(
            prefix="partition-table-backup-", suffix=".sfdisk",
            dir=backup_dir)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(dump)
            fh.flush()
            os.fsync(fh.fileno())

        # Re-check right before appending: no persistence partition
        # may have appeared since the first check.
        if _find_persist(runner) is not None:
            raise ValueError(
                "Marock persistence partition appeared meanwhile; "
                "refusing to create another")
        # Append ONE new partition in free space; existing ones untouched.
        spec = 'start=%d, size=%d, type=%s, name="%s"\n' % (
            start, need_sectors, LINUX_FS_GUID, PARTLABEL)
        _run(runner, ["sfdisk", "--append", disk],
             input_bytes=spec.encode("utf-8"))
        _run(runner, ["partprobe", disk], check=False)
        _run(runner, ["udevadm", "settle"], check=False)

        persist = _find_persist(runner)
        if persist is None:
            raise RuntimeError(
                "partition created on %s but MAROCK-PERSIST not visible yet; "
                "reboot and check status (partition was NOT deleted)" % disk)
        if persist.get("pkname") != os.path.basename(disk):
            raise RuntimeError(
                "MAROCK-PERSIST appeared on %s, not on Marock disk "
                "%s; refusing to format it"
                % (persist.get("pkname"), disk))
        device = persist["path"]
    fields = _verify_persist_device(runner, device,
                                    require_luks=False)

    opened = False
    try:
        with _keyfile(passphrase) as key:
            # Re-verify identity (incl. PARTUUID) immediately
            # before the destructive format.
            _verify_persist_device(
                runner, device, require_luks=False,
                expect_partuuid=fields.get("PARTUUID"))
            _run(runner, ["cryptsetup", "luksFormat", "--batch-mode",
                          "--label", LUKS_LABEL]
                 + LUKS_ARGS + ARGON_ARGS
                 + ["--key-file", key, device])
            _run(runner, ["cryptsetup", "open", "--key-file", key,
                          device, MAPPER_NAME])
        opened = True
        _run(runner, ["mkfs.ext4", "-L", FS_LABEL, "-m", "0", mapper])
        os.makedirs(mountpoint, exist_ok=True)
        _run(runner, ["mount", "-o", "nosuid,nodev", mapper, mountpoint])
        try:
            _ensure_subdirs(mountpoint)
            _chown_amnesia(mountpoint)
        finally:
            _run(runner, ["umount", mountpoint], check=False)
    except Exception as exc:
        # Fail-closed: leave the partition in place, report clearly.
        raise RuntimeError(
            "persistence partition %s was created but setup failed (%s); "
            "partition left untouched for inspection/retry"
            % (device, exc)) from exc
    finally:
        if opened:
            _run(runner, ["cryptsetup", "close", MAPPER_NAME],
                 check=False)
    return {"ok": True, "device": device, "size_gib": size_gib,
            "backup": backup, "locked": True}


# ---------------------------------------------------------------- unlock
@_serialized
def unlock(passphrase, runner=None, mountpoint=DEFAULT_MOUNTPOINT,
           mapper=DEFAULT_MAPPER, home=DEFAULT_HOME,
           mounts_path="/proc/mounts"):
    runner = runner or _default_runner
    _check_existing_passphrase(passphrase, "persistence passphrase")
    persist = _find_persist(runner)
    if persist is None:
        raise ValueError("no Marock persistence partition found")
    device = persist["path"]
    fields = _verify_persist_device(runner, device)
    if os.path.islink(mountpoint):
        raise ValueError("mountpoint is a symlink; refusing")
    mounts = _mounts(mounts_path)
    for src, mp in mounts:
        if mp == mountpoint:
            if not _same_device(src, mapper):
                raise ValueError(
                    "mountpoint already mounted from %s; refusing" % src)
            return {"ok": True, "already_unlocked": True,
                    "mountpoint": mountpoint}

    opened = False
    backing = _mapper_device(runner, mapper)
    if backing is not None and not _same_device(backing, device):
        raise ValueError(
            "mapper already open for %s, not persistence %s; refusing"
            % (backing, device))
    if backing is None:
        with _keyfile(passphrase) as key:
            _verify_persist_device(
                runner, device,
                expect_partuuid=fields.get("PARTUUID"))
            _run(runner, ["cryptsetup", "open", "--key-file", key,
                          device, MAPPER_NAME])
        opened = True
    try:
        # The wizard LUKS-formats but never mkfs the inner fs: init on
        # first use if the mapper has no filesystem yet.
        rc, out, _ = _run(runner, ["blkid", "-o", "value", "-s", "TYPE",
                                   mapper], check=False)
        if rc != 0 or not out.strip():
            # Only mkfs a truly blank volume (wizard first use). Any
            # existing signature we do not recognize = refuse, never
            # destroy possible data.
            _, sig, _ = _run(runner, ["wipefs", "-n", mapper],
                             check=False)
            rows = [ln for ln in sig.splitlines()
                    if ln.strip() and not ln.startswith("DEVICE")]
            if rows:
                raise RuntimeError(
                    "persistence volume has an unrecognized signature; "
                    "refusing to mkfs over possible data")
            _run(runner, ["mkfs.ext4", "-L", FS_LABEL, "-m", "0", mapper])
        os.makedirs(mountpoint, exist_ok=True)
        # nosuid,nodev only: noexec would break scripts in Persistent/.
        _run(runner, ["mount", "-o", "nosuid,nodev", mapper, mountpoint])
        _ensure_subdirs(mountpoint)

        bound = False
        if os.path.isdir(home):
            target = os.path.join(home, "Persistent")
            if os.path.islink(target):
                raise ValueError(
                    "~/Persistent is a symlink; refusing bind mount")
            os.makedirs(target, exist_ok=True)
            _chown_amnesia(target)
            if not any(mp == target for _, mp in _mounts(mounts_path)):
                _run(runner, ["mount", "--bind",
                              os.path.join(mountpoint, "Persistent"), target])
                bound = True
        return {"ok": True, "device": device, "mountpoint": mountpoint,
                "bound_home_persistent": bound}
    except Exception:
        # Fail-closed cleanup: do not leave a half-unlocked volume.
        _run(runner, ["umount", mountpoint], check=False)
        if opened:
            _run(runner, ["cryptsetup", "close", MAPPER_NAME],
                 check=False)
        raise


# ---------------------------------------------------------------- lock
@_serialized
def lock(runner=None, mountpoint=DEFAULT_MOUNTPOINT,
         mapper=DEFAULT_MAPPER, home=DEFAULT_HOME,
         mounts_path="/proc/mounts",
         mountinfo_path="/proc/self/mountinfo"):
    runner = runner or _default_runner
    # mounts_path is kept for API compatibility; mount identity
    # (especially the ~/Persistent bind) is only provable from
    # mountinfo, see _mountinfo(). Unreadable mountinfo fails
    # closed: reporting "locked" while a bind may still expose
    # plaintext would be a lie.
    try:
        entries = _mountinfo(mountinfo_path)
    except OSError as exc:
        raise RuntimeError(
            "cannot read %s (%s); refusing to claim locked"
            % (mountinfo_path, exc))
    _run(runner, ["sync"], check=False)
    target = os.path.join(home, "Persistent")

    def unmount_ours(mp, root):
        # Only while the TOPMOST mount at mp is provably ours
        # (same mapper device AND same in-filesystem root:
        # "/Persistent" for the bind, "/" for the main mount).
        # A foreign mount stacked on top, another mapper, or a
        # bind of a different subtree is never unmounted by us;
        # if it keeps our filesystem busy, the checked umount /
        # cryptsetup close below fails and lock() reports it.
        while True:
            stacked = [e for e in entries if e[1] == mp]
            if not stacked:
                return
            top_root, _, top_src = stacked[-1]
            if top_root != root or not _same_device(top_src, mapper):
                return
            _run(runner, ["umount", mp])
            entries.remove(stacked[-1])

    unmount_ours(target, "/Persistent")
    unmount_ours(mountpoint, "/")
    backing = _mapper_device(runner, mapper)
    if backing is not None:
        persist = _find_persist(runner)
        if persist is not None and not _same_device(
                backing, persist["path"]):
            raise ValueError(
                "mapper is open for %s, not persistence; refusing close"
                % backing)
        _run(runner, ["cryptsetup", "close", MAPPER_NAME])
    return {"ok": True, "locked": True}


# ---------------------------------------------------------------- passwd
def _kdf_args(kdf):
    """Validated cryptsetup args reproducing a slot's KDF, or None.

    KDF fields come from LUKS metadata on a possibly foreign
    volume: hash names and numeric ranges are allowlisted so a
    crafted header cannot smuggle options or absurd work factors
    (memory exhaustion) into the root daemon.
    """
    if not isinstance(kdf, dict):
        return None
    def bounded(name, lo, hi):
        value = kdf.get(name)
        if isinstance(value, bool) or not isinstance(value, int) \
                or not (lo <= value <= hi):
            return None
        return str(value)
    if kdf.get("type") == "argon2id":
        memory = bounded("memory", 32768, 4194304)
        cpus = bounded("cpus", 1, 64)
        time_cost = bounded("time", 1, 100)
        if None in (memory, cpus, time_cost):
            return None
        return ["--pbkdf", "argon2id", "--pbkdf-memory", memory,
                "--pbkdf-parallel", cpus,
                "--pbkdf-force-iterations", time_cost]
    if kdf.get("type") == "pbkdf2":
        if kdf.get("hash", "sha512") not in (
                "sha1", "sha224", "sha256", "sha384", "sha512",
                "ripemd160"):
            return None
        iterations = bounded("iterations", 1000, 100000000)
        if iterations is None:
            return None
        return ["--pbkdf", "pbkdf2",
                "--hash", kdf.get("hash", "sha512"),
                "--pbkdf-force-iterations", iterations]
    return None


@_serialized
def change_passphrase(old, new, runner=None):
    runner = runner or _default_runner
    _check_existing_passphrase(old, "current passphrase")
    _check_passphrase(new, "new persistence passphrase")
    if new == old:
        raise ValueError("new passphrase must differ from current")
    persist = _find_persist(runner)
    if persist is None:
        raise ValueError("no Marock persistence partition found")
    device = persist["path"]
    fields = _verify_persist_device(runner, device)
    # Change EVERY slot the old passphrase opens, preserving each
    # slot's KDF: a plain luksChangeKey changes only one slot and
    # leaves the old passphrase valid on any other (verified).
    _, dump, _ = _run(runner, ["cryptsetup", "luksDump",
                               "--dump-json-metadata", device])
    try:
        keyslots = json.loads(dump).get("keyslots") or {}
    except (ValueError, AttributeError):
        raise RuntimeError("luksDump metadata not JSON")
    if not isinstance(keyslots, dict):
        raise RuntimeError("luksDump metadata invalid")
    # Preflight ALL matched slots before mutating any: discovering
    # an unknown KDF on slot 2 after slot 1 already changed leaves
    # old+new both valid on different slots.
    matched = []
    for slot in sorted(keyslots):
        if not re.fullmatch(r"[0-9]{1,2}", str(slot)) \
                or int(slot) > 31 \
                or not isinstance(keyslots[slot], dict):
            raise RuntimeError("invalid keyslot id %r; refusing"
                               % (slot,))
        with _keyfile(old) as old_key:
            rc, _, _ = _run(runner, ["cryptsetup", "open",
                                     "--test-passphrase",
                                     "--key-slot", slot,
                                     "--key-file", old_key, device],
                            check=False)
        if rc != 0:
            continue
        kdf_args = _kdf_args(keyslots[slot].get("kdf") or {})
        if kdf_args is None:
            raise RuntimeError(
                "slot %s unknown/invalid KDF; refusing before "
                "changing any slot" % slot)
        matched.append((slot, kdf_args))
    if not matched:
        raise ValueError("current passphrase opens no persistence slot")
    changed = []
    for slot, kdf_args in matched:
        with _keyfile(old) as old_key, _keyfile(new) as new_key:
            _verify_persist_device(
                runner, device,
                expect_partuuid=fields.get("PARTUUID"))
            _run(runner, ["cryptsetup", "luksChangeKey",
                          "--key-slot", slot] + kdf_args
                 + ["--key-file", old_key, device, new_key])
        changed.append(slot)
    return {"ok": True, "device": device, "slots_changed": changed}


# ---------------------------------------------------------------- erase
@_serialized
def erase(confirm, runner=None, mountpoint=DEFAULT_MOUNTPOINT,
          mapper=DEFAULT_MAPPER, home=DEFAULT_HOME,
          mounts_path="/proc/mounts",
          mountinfo_path="/proc/self/mountinfo"):
    """Crypto-erase the LUKS header. Partition remains, data is gone."""
    runner = runner or _default_runner
    if confirm != "BORRAR":
        raise ValueError('erase requires confirm="BORRAR"')
    persist = _find_persist(runner)
    if persist is None:
        raise ValueError("no Marock persistence partition found")
    device = persist["path"]
    fields = _verify_persist_device(runner, device)
    lock(runner=runner, mountpoint=mountpoint, mapper=mapper, home=home,
         mounts_path=mounts_path, mountinfo_path=mountinfo_path)
    # Re-verify right before, incl. PARTUUID continuity across lock.
    _verify_persist_device(runner, device,
                           expect_partuuid=fields.get("PARTUUID"))
    _run(runner, ["cryptsetup", "erase", "--batch-mode", device])
    return {"ok": True, "device": device, "erased": True,
            "note": "partition remains; data unrecoverable"}
