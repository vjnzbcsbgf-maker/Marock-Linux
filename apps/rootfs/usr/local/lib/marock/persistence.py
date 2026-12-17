#!/usr/bin/env python3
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

import json
import os
import pwd
import subprocess
import tempfile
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
ARGON_ARGS = ["--pbkdf", "argon2id", "--pbkdf-memory", "524288",
              "--pbkdf-parallel", "4", "--iter-time", "3000"]


# ---------------------------------------------------------------- runner
def _default_runner(argv, input_bytes=None):
    """Run argv (list form only); return (rc, stdout, stderr) as text."""
    proc = subprocess.run(argv, input=input_bytes,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return (proc.returncode,
            proc.stdout.decode("utf-8", "replace"),
            proc.stderr.decode("utf-8", "replace"))


def _run(runner, argv, input_bytes=None, check=True):
    rc, out, err = runner(argv, input_bytes)
    if check and rc != 0:
        raise RuntimeError(
            "command failed (%s): %s" % (argv[0], err.strip()[:300]))
    return rc, out, err


@contextmanager
def _keyfile(passphrase):
    """0600 temp keyfile holding passphrase; zeroed and unlinked after."""
    fd, path = tempfile.mkstemp(prefix="marock-persist-")
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, passphrase.encode("utf-8"))
        os.close(fd)
        yield path
    finally:
        try:
            with open(path, "r+b") as fh:
                fh.write(b"\0" * max(1, os.path.getsize(path)))
                fh.flush()
                os.fsync(fh.fileno())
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
            devices.append(node)
            walk(node.get("children"))

    walk(json.loads(out).get("blockdevices"))
    return devices


def _is_persist(dev):
    return (dev.get("partlabel") == PARTLABEL
            or dev.get("label") == LUKS_LABEL)


def _find_persist(runner):
    for dev in _block_devices(runner):
        if _is_persist(dev):
            return dev
    return None


def _verify_persist_device(runner, device):
    """Re-check labels on `device` right before a destructive action."""
    labels = {}
    for tag in ("PARTLABEL", "LABEL"):
        rc, out, _ = _run(runner, ["blkid", "-o", "value", "-s", tag,
                                   device], check=False)
        labels[tag] = out.strip() if rc == 0 else ""
    if labels["PARTLABEL"] != PARTLABEL and labels["LABEL"] != LUKS_LABEL:
        raise ValueError(
            "refusing: %s is not Marock persistence "
            "(PARTLABEL=%r LABEL=%r)" % (device, labels["PARTLABEL"],
                                         labels["LABEL"]))
    return labels


def _find_marock_disk(runner):
    """Disk carrying the Marock installer partitions, or None."""
    for dev in _block_devices(runner):
        if dev.get("partlabel") in ("MAROCK-ESP", "MAROCK-LIVE") \
                or dev.get("label") in ("MAROCKESP", "MAROCKLIVE"):
            pkname = dev.get("pkname")
            if pkname:
                return "/dev/" + pkname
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


def _check_passphrase(passphrase, what="passphrase"):
    if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE:
        raise ValueError(
            "%s must be at least %d characters" % (what, MIN_PASSPHRASE))


def _chown_amnesia(path):
    try:
        entry = pwd.getpwnam("amnesia")
    except KeyError:
        return
    try:
        os.chown(path, entry.pw_uid, entry.pw_gid)
    except OSError:
        pass


# ---------------------------------------------------------------- status
def status(runner=None, mapper=DEFAULT_MAPPER,
           mountpoint=DEFAULT_MOUNTPOINT, mounts_path="/proc/mounts"):
    runner = runner or _default_runner
    devices = _block_devices(runner)
    persist = next((d for d in devices if _is_persist(d)), None)
    legacy = any(d.get("label") == LEGACY_LABEL for d in devices)
    mounted_at = [mp for src, mp in _mounts(mounts_path)
                  if mp == mountpoint]
    return {
        "ok": True,
        "exists": persist is not None,
        "device": persist.get("path") if persist else None,
        "size_bytes": persist.get("size") if persist else None,
        "is_luks": bool(persist and persist.get("fstype") == "crypto_LUKS"),
        "unlocked": os.path.exists(mapper),
        "mounted": bool(mounted_at),
        "mountpoint": mountpoint,
        "legacy_detected": legacy,
    }


# ---------------------------------------------------------------- create
def create(passphrase, size_gib, runner=None,
           mountpoint=DEFAULT_MOUNTPOINT, mapper=DEFAULT_MAPPER,
           backup_dir=DEFAULT_BACKUP_DIR):
    runner = runner or _default_runner
    _check_passphrase(passphrase, "persistence passphrase")
    if not isinstance(size_gib, (int, float)) or size_gib < 0.5:
        raise ValueError("size_gib must be at least 0.5")
    if _find_persist(runner) is not None:
        raise ValueError("Marock persistence partition already exists")
    disk = _find_marock_disk(runner)
    if disk is None:
        raise ValueError(
            "Marock USB not found (no MAROCK-ESP/MAROCKLIVE partition)")

    # Free space + sector size from sfdisk JSON.
    _, out, _ = _run(runner, ["sfdisk", "-J", "-F", disk])
    free = json.loads(out).get("freespace") or []
    _, out, _ = _run(runner, ["sfdisk", "-J", disk])
    sector = (json.loads(out).get("partitiontable") or {}) \
        .get("sectorsize", 512)
    need_sectors = int(size_gib * 1024 ** 3) // sector
    extent = max(free, key=lambda e: e.get("size", 0), default=None)
    if extent is None or extent.get("size", 0) < need_sectors:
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
    os.makedirs(backup_dir, exist_ok=True)
    backup = os.path.join(
        backup_dir,
        "partition-table-backup-%d.sfdisk" % int(time.time()))
    with open(backup, "w", encoding="utf-8") as fh:
        fh.write(dump)
    os.chmod(backup, 0o600)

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
    device = persist["path"]
    _verify_persist_device(runner, device)

    opened = False
    try:
        with _keyfile(passphrase) as key:
            _run(runner, ["cryptsetup", "luksFormat", "--type", "luks2",
                          "--batch-mode", "--label", LUKS_LABEL]
                 + ARGON_ARGS + ["--key-file", key, device])
            _run(runner, ["cryptsetup", "open", "--key-file", key,
                          device, MAPPER_NAME])
        opened = True
        _run(runner, ["mkfs.ext4", "-L", FS_LABEL, "-m", "0", mapper])
        os.makedirs(mountpoint, exist_ok=True)
        _run(runner, ["mount", "-o", "nosuid,nodev", mapper, mountpoint])
        try:
            for sub in ("Persistent", "dotfiles", "marock"):
                path = os.path.join(mountpoint, sub)
                os.makedirs(path, exist_ok=True)
                _chown_amnesia(path)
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
def unlock(passphrase, runner=None, mountpoint=DEFAULT_MOUNTPOINT,
           mapper=DEFAULT_MAPPER, home=DEFAULT_HOME,
           mounts_path="/proc/mounts"):
    runner = runner or _default_runner
    if not passphrase:
        raise ValueError("passphrase required")
    persist = _find_persist(runner)
    if persist is None:
        raise ValueError("no Marock persistence partition found")
    device = persist["path"]
    _verify_persist_device(runner, device)
    mounts = _mounts(mounts_path)
    if any(mp == mountpoint for _, mp in mounts):
        return {"ok": True, "already_unlocked": True,
                "mountpoint": mountpoint}

    if not os.path.exists(mapper):
        with _keyfile(passphrase) as key:
            _run(runner, ["cryptsetup", "open", "--key-file", key,
                          device, MAPPER_NAME])
    # The wizard LUKS-formats but never mkfs the inner fs: init on
    # first use if the mapper has no filesystem yet.
    rc, out, _ = _run(runner, ["blkid", "-o", "value", "-s", "TYPE",
                               mapper], check=False)
    if rc != 0 or not out.strip():
        _run(runner, ["mkfs.ext4", "-L", FS_LABEL, "-m", "0", mapper])
    os.makedirs(mountpoint, exist_ok=True)
    # nosuid,nodev only: noexec would break scripts in Persistent/.
    _run(runner, ["mount", "-o", "nosuid,nodev", mapper, mountpoint])
    for sub in ("Persistent", "dotfiles", "marock"):
        path = os.path.join(mountpoint, sub)
        os.makedirs(path, exist_ok=True)
        _chown_amnesia(path)

    bound = False
    if os.path.isdir(home):
        target = os.path.join(home, "Persistent")
        os.makedirs(target, exist_ok=True)
        _chown_amnesia(target)
        if not any(mp == target for _, mp in _mounts(mounts_path)):
            _run(runner, ["mount", "--bind",
                          os.path.join(mountpoint, "Persistent"), target])
            bound = True
    return {"ok": True, "device": device, "mountpoint": mountpoint,
            "bound_home_persistent": bound}


# ---------------------------------------------------------------- lock
def lock(runner=None, mountpoint=DEFAULT_MOUNTPOINT,
         mapper=DEFAULT_MAPPER, home=DEFAULT_HOME,
         mounts_path="/proc/mounts"):
    runner = runner or _default_runner
    mounts = _mounts(mounts_path)
    _run(runner, ["sync"], check=False)
    target = os.path.join(home, "Persistent")
    if any(mp == target for _, mp in mounts):
        _run(runner, ["umount", target])
    if any(mp == mountpoint for _, mp in mounts):
        _run(runner, ["umount", mountpoint])
    if os.path.exists(mapper):
        _run(runner, ["cryptsetup", "close", MAPPER_NAME])
    return {"ok": True, "locked": True}


# ---------------------------------------------------------------- passwd
def change_passphrase(old, new, runner=None):
    runner = runner or _default_runner
    if not old:
        raise ValueError("current passphrase required")
    _check_passphrase(new, "new persistence passphrase")
    persist = _find_persist(runner)
    if persist is None:
        raise ValueError("no Marock persistence partition found")
    device = persist["path"]
    _verify_persist_device(runner, device)
    with _keyfile(old) as old_key, _keyfile(new) as new_key:
        _run(runner, ["cryptsetup", "luksChangeKey",
                      "--key-file", old_key, device, new_key])
    return {"ok": True, "device": device}


# ---------------------------------------------------------------- erase
def erase(confirm, runner=None, mountpoint=DEFAULT_MOUNTPOINT,
          mapper=DEFAULT_MAPPER, home=DEFAULT_HOME,
          mounts_path="/proc/mounts"):
    """Crypto-erase the LUKS header. Partition remains, data is gone."""
    runner = runner or _default_runner
    if confirm != "BORRAR":
        raise ValueError('erase requires confirm="BORRAR"')
    persist = _find_persist(runner)
    if persist is None:
        raise ValueError("no Marock persistence partition found")
    device = persist["path"]
    _verify_persist_device(runner, device)
    lock(runner=runner, mountpoint=mountpoint, mapper=mapper, home=home,
         mounts_path=mounts_path)
    _verify_persist_device(runner, device)   # re-verify right before
    _run(runner, ["cryptsetup", "erase", "--batch-mode", device])
    return {"ok": True, "device": device, "erased": True,
            "note": "partition remains; data unrecoverable"}
