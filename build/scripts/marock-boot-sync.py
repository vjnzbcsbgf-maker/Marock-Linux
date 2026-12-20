#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Plan / verify / apply a kernel+initrd+manifest sync into Marock BOOT.

Context: at provisioning time the wizard copies ``vmlinuz`` and
``initrd.img`` into the LUKS2-encrypted BOOT partition. Reflashing the
installer image afterwards does NOT update those copies, so Secure Mode
keeps booting the initrd from provisioning day. This standalone tool is
the missing update path for an *already unlocked and mounted* BOOT
filesystem: it syncs a new kernel / initrd / manifest (+ detached
signature) into the BOOT root, with hashes, a dry-run plan by default,
staged atomic replaces, a journal, backups and rollback.

It deliberately does NOT unlock LUKS, mount anything, touch the wizard,
the ESP, ``grub/grub.cfg``, ``marock-key.cpio.gz`` or the per-install
verity signing key that also lives in BOOT. Destination names are a
fixed allowlist (``vmlinuz``, ``initrd.img``, ``manifest``,
``manifest.sig``); nothing else in BOOT is ever written except this
tool's own journal/backup/staging entries (``.marock-boot-sync*``).

Honest limits:
  * The caller must supply trusted source files and a BOOT directory
    that really is the unlocked Marock BOOT mount. This tool cannot
    prove either: hashes here prove consistency (source == staged ==
    destination, manifest bindings match), not authenticity. It does
    not verify manifest signatures.
  * Multi-file updates cannot be atomic on POSIX. Each file is replaced
    atomically (stage in the same directory, fsync, hash-verify,
    ``os.replace``), the manifest+signature go last as the commit
    point, a journal is written before the first replace, and any
    failure (including a crash, via ``--recover``) rolls back to the
    backed-up previous contents. A power cut mid-transaction can still
    leave a mixed set until ``--recover`` runs; the manifest hash
    binding is what makes that state detectable.
  * The advisory ``flock`` on the BOOT directory only excludes other
    cooperating runs of this tool.

Usage (dry-run plan is the default; nothing is written without
``--apply``)::

    marock-boot-sync.py --boot-dir /run/marock-boot \
        --kernel /path/vmlinuz --initrd /path/initrd.img \
        --manifest /path/manifest --manifest-sig /path/manifest.sig
    marock-boot-sync.py --boot-dir /run/marock-boot --verify \
        --kernel /path/vmlinuz --initrd /path/initrd.img
    marock-boot-sync.py --boot-dir /run/marock-boot --apply \
        --kernel /path/vmlinuz --initrd /path/initrd.img \
        --manifest /path/manifest --manifest-sig /path/manifest.sig
    marock-boot-sync.py --boot-dir /run/marock-boot --list-backups
    marock-boot-sync.py --boot-dir /run/marock-boot --rollback latest
    marock-boot-sync.py --boot-dir /run/marock-boot --rollback latest --apply
    marock-boot-sync.py --boot-dir /run/marock-boot --recover [--apply]

Exit codes: 0 = ok (plan ready / verify matches / apply or rollback
done), 1 = blockers, verify mismatch or operational failure (state
rolled back or journal left for ``--recover``), 2 = usage / invalid
input. ``--json`` emits one machine-readable object on stdout.
"""
import argparse
import datetime
import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import sys
from pathlib import Path

SCHEMA = "marock-boot-sync/1"
JOURNAL_NAME = ".marock-boot-sync-journal.json"
BACKUPS_NAME = ".marock-boot-sync-backups"
STAGE_PREFIX = ".marock-sync-"
STAGE_SUFFIX = ".tmp"
# Fixed destination allowlist, in replace order: manifest and its
# signature last, as the commit point of the transaction.
ROLES = (
    ("kernel", "vmlinuz"),
    ("initrd", "initrd.img"),
    ("manifest", "manifest"),
    ("manifest_sig", "manifest.sig"),
)
DEST_BY_ROLE = dict(ROLES)
ROLE_BY_DEST = {dest: role for role, dest in ROLES}
# Presence of any of these suggests a provisioned Marock BOOT rather
# than some unrelated directory the operator pointed at by mistake.
BOOT_MARKERS = ("vmlinuz", "initrd.img", "grub/grub.cfg",
                "marock-key.cpio.gz")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
TXN_RE = re.compile(r"^\d{8}T\d{6}Z-[0-9a-f]{8}$")
MANIFEST_MAX_BYTES = 1 << 20


class SyncError(Exception):
    """Operational failure (exit 1)."""


class InputError(SyncError):
    """Invalid input (exit 2)."""


def sha256_stream(fh):
    h = hashlib.sha256()
    size = 0
    for chunk in iter(lambda: fh.read(1 << 20), b""):
        h.update(chunk)
        size += len(chunk)
    return h.hexdigest(), size


def hash_regular_file(path, what):
    """SHA-256 + size of a non-symlink regular file, else InputError."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise InputError(f"{what} not accessible: {path}: {exc}")
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise InputError(f"{what} is not a regular file (symlinks "
                         f"refused): {path}")
    if st.st_size == 0:
        raise InputError(f"{what} is empty: {path}")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as fh:
        digest, size = sha256_stream(fh)
    if size != st.st_size:
        raise InputError(f"{what} changed size while hashing: {path}")
    return digest, size, stat.S_IMODE(st.st_mode)


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_json_atomic(path, obj, mode=0o600):
    """Write JSON via a same-directory temp file + os.replace + fsync."""
    tmp = path.with_name(STAGE_PREFIX + secrets.token_hex(4)
                         + STAGE_SUFFIX)
    data = (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    fsync_dir(path.parent)


def read_json_file(path, what):
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise SyncError(f"{what} not accessible: {path}: {exc}")
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SyncError(f"{what} is not a regular file: {path}")
    if st.st_size == 0 or st.st_size > MANIFEST_MAX_BYTES:
        raise SyncError(f"{what} has implausible size "
                        f"({st.st_size} bytes): {path}")
    try:
        obj = json.loads(path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SyncError(f"{what} is not valid JSON: {path}: {exc}")
    if not isinstance(obj, dict) or obj.get("schema") != SCHEMA:
        raise SyncError(f"{what} has unknown schema (expected "
                        f"{SCHEMA}): {path}")
    return obj


def new_txn():
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y%m%dT%H%M%SZ")
    return f"{stamp}-{secrets.token_hex(4)}"


class BootDir:
    """Validated handle on the (already unlocked) BOOT directory."""

    def __init__(self, raw):
        path = Path(raw)
        try:
            st = os.lstat(path)
        except OSError as exc:
            raise InputError(f"--boot-dir not accessible: {raw}: {exc}")
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise InputError(f"--boot-dir is not a directory "
                             f"(symlinks refused): {raw}")
        self.path = path.resolve()
        if self.path == Path(self.path.anchor):
            raise InputError("--boot-dir must not be the filesystem root")
        self._lock_fd = None

    def dest(self, dest_name):
        return self.path / dest_name

    @property
    def journal(self):
        return self.path / JOURNAL_NAME

    @property
    def backups(self):
        return self.path / BACKUPS_NAME

    def markers_present(self):
        return [m for m in BOOT_MARKERS
                if os.path.lexists(self.path / m)]

    def stale_staging(self):
        try:
            return sorted(n for n in os.listdir(self.path)
                          if n.startswith(STAGE_PREFIX)
                          and n.endswith(STAGE_SUFFIX))
        except OSError:
            return []

    def dest_state(self, dest_name):
        """{'present', 'sha256', 'size', 'mode'}; refuses odd entries."""
        path = self.dest(dest_name)
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return {"present": False, "sha256": None, "size": None,
                    "mode": None}
        except OSError as exc:
            raise SyncError(f"cannot stat {path}: {exc}")
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise InputError(
                f"destination {path} exists but is not a regular file "
                f"(symlink/fifo/device refused; not following it)")
        if st.st_size == 0:
            # An empty vmlinuz/initrd/manifest can never boot; treat
            # it as present-but-broken so a sync can repair it, and
            # hash it (sha256 of empty) for backup/rollback records.
            digest, size = hashlib.sha256(b"").hexdigest(), 0
        else:
            digest, size, _ = hash_regular_file(path, "destination")
        return {"present": True, "sha256": digest, "size": size,
                "mode": stat.S_IMODE(st.st_mode)}

    def acquire_lock(self):
        """Advisory exclusive flock on the directory itself.

        No lock file is created in BOOT, and the lock dies with the
        process, so a crash never leaves a stale lock behind.
        """
        fd = os.open(self.path, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(fd)
            raise SyncError(
                f"another marock-boot-sync run holds the lock on "
                f"{self.path} (or flock is unsupported there): {exc}")
        self._lock_fd = fd

    def release_lock(self):
        if self._lock_fd is not None:
            os.close(self._lock_fd)
            self._lock_fd = None


def parse_manifest_bindings(path):
    """Extract kernel/initrd hash bindings from a manifest, if any.

    Supports the canonical JSON manifest (components.kernel_sha256 /
    initramfs_sha256, see encryption/authenticated-boot/make-manifest.py)
    and the env-style manifest v2 the wizard writes (KERNEL_SHA256 /
    INITRAMFS_SHA256 / INITRD_SHA256 keys, when present). Returns
    (bindings, parsed) where bindings maps role -> sha256 hex.
    """
    data = path.read_bytes()
    if len(data) > MANIFEST_MAX_BYTES:
        raise InputError(f"manifest too large "
                         f"({len(data)} > {MANIFEST_MAX_BYTES}): {path}")
    bindings = {}
    try:
        obj = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        obj = None
    if isinstance(obj, dict):
        comp = obj.get("components") or {}
        for role, keys in (("kernel", ("kernel_sha256",)),
                           ("initrd", ("initramfs_sha256",
                                       "initrd_sha256"))):
            for key in keys:
                val = comp.get(key)
                if val is not None:
                    if not (isinstance(val, str) and HEX64.match(val)):
                        raise InputError(
                            f"manifest components.{key} is not a "
                            f"SHA-256 hex digest")
                    bindings[role] = val
        return bindings, True
    # Env-style KEY=VALUE (manifest v2). Require at least one known
    # Marock key so random text is not mistaken for a manifest.
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return bindings, False
    env = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            return bindings, False
        key, _, val = line.partition("=")
        env[key.strip()] = val.strip()
    if not any(k in env for k in ("MAROCK_MANIFEST_VERSION",
                                  "VERITY_ROOT_HASH", "KERNEL_SHA256",
                                  "INITRAMFS_SHA256", "INITRD_SHA256")):
        return bindings, False
    for role, keys in (("kernel", ("KERNEL_SHA256",)),
                       ("initrd", ("INITRAMFS_SHA256", "INITRD_SHA256"))):
        for key in keys:
            if key in env:
                if not HEX64.match(env[key]):
                    raise InputError(f"manifest {key} is not a "
                                     f"SHA-256 hex digest")
                bindings[role] = env[key]
    return bindings, True


def parse_security_version(path):
    """SECURITY_VERSION/security_version int or None; malformed raises."""
    try:
        data=path.read_bytes()
    except OSError:
        return None
    if len(data)>MANIFEST_MAX_BYTES:
        raise InputError(f"manifest too large: {path}")
    try:
        obj=json.loads(data.decode("utf-8"))
    except Exception:
        obj=None
    val=None
    if isinstance(obj,dict):
        val=obj.get("security_version",obj.get("SECURITY_VERSION"))
    else:
        try: text=data.decode("utf-8")
        except UnicodeDecodeError: return None
        for line in text.splitlines():
            if line.strip().startswith("SECURITY_VERSION="):
                val=line.strip().split("=",1)[1].strip()
    if val is None: return None
    if isinstance(val,bool) or not str(val).isdigit():
        raise InputError("manifest SECURITY_VERSION is not a non-negative integer")
    return int(val)


class Desired:
    """One managed file's desired post-transaction state."""

    def __init__(self, role, source, sha256, size):
        self.role = role
        self.dest_name = DEST_BY_ROLE[role]
        self.source = source          # Path, or None = must be absent
        self.sha256 = sha256          # None iff source is None
        self.size = size

    def action(self, current):
        if self.source is None:
            return "remove" if current["present"] else "unchanged"
        if not current["present"]:
            return "create"
        return ("unchanged" if current["sha256"] == self.sha256
                else "update")


def collect_desired(args, boot):
    """Validate operator-supplied sources; return [Desired] in order."""
    supplied = {}
    for role, _dest in ROLES:
        raw = getattr(args, role)
        if raw:
            supplied[role] = Path(raw)
    if not supplied:
        raise InputError("nothing to sync: pass at least one of "
                         "--kernel / --initrd / --manifest")
    if "manifest_sig" in supplied and "manifest" not in supplied:
        raise InputError("--manifest-sig requires --manifest")
    desired = []
    for role, dest_name in ROLES:
        if role not in supplied:
            continue
        src = supplied[role]
        digest, size, _mode = hash_regular_file(src, f"--{role}")
        resolved = src.resolve()
        if resolved == boot.dest(dest_name) or \
                boot.path in resolved.parents:
            raise InputError(
                f"--{role} source {src} is inside --boot-dir; sync "
                f"from outside BOOT so the source cannot be clobbered")
        pin = getattr(args, f"expect_{role}_sha256", None)
        if pin:
            if not HEX64.match(pin):
                raise InputError(f"--expect-{role.replace('_', '-')}"
                                 f"-sha256 is not a SHA-256 hex digest")
            if pin != digest:
                raise InputError(
                    f"--{role} sha256 {digest} does not match pinned "
                    f"--expect-{role.replace('_', '-')}-sha256 {pin}")
        desired.append(Desired(role, resolved, digest, size))
    return desired


def plan_sync(args, boot, desired):
    """Build the plan dict (no writes). Shared by plan/verify/apply."""
    blockers, warnings, files = [], [], []
    current = {}
    for item in desired:
        cur = boot.dest_state(item.dest_name)
        current[item.role] = cur
        files.append({
            "role": item.role, "dest": item.dest_name,
            "action": item.action(cur),
            "source": str(item.source) if item.source else None,
            "source_sha256": item.sha256, "source_size": item.size,
            "dest_sha256": cur["sha256"], "dest_size": cur["size"],
        })
    # Manifest hash binding vs the effective post-sync contents.
    by_role = {d.role: d for d in desired}
    if "manifest" in by_role:
        bindings, parsed = parse_manifest_bindings(
            by_role["manifest"].source)
        if not parsed and not args.allow_unparsed_manifest:
            blockers.append(
                "manifest is neither canonical JSON nor env-style "
                "manifest v2; refusing to sync a manifest whose hash "
                "bindings cannot be checked "
                "(--allow-unparsed-manifest overrides)")
        elif parsed and not bindings:
            warnings.append(
                "manifest does not bind kernel/initrd hashes; "
                "consistency of the synced set rests on the hashes "
                "in this plan alone")
        for role, bound in sorted(bindings.items()):
            if role in by_role:
                effective = by_role[role].sha256
                where = f"supplied --{role}"
            else:
                state = boot.dest_state(DEST_BY_ROLE[role])
                effective = state["sha256"]
                where = f"existing BOOT {DEST_BY_ROLE[role]}"
            if effective != bound:
                blockers.append(
                    f"manifest binds {role} sha256 {bound} but "
                    f"{where} is {effective}; syncing would leave "
                    f"BOOT inconsistent")
        # A changed manifest with a stale signature left behind would
        # fail the boot gate; require the matching signature.
        man = by_role["manifest"]
        man_cur = current["manifest"]
        sig_state = boot.dest_state(DEST_BY_ROLE["manifest_sig"])
        if "manifest_sig" not in by_role and sig_state["present"] \
                and man_cur["sha256"] != man.sha256 \
                and not args.allow_stale_manifest_sig:
            blockers.append(
                "manifest changes but BOOT manifest.sig would be "
                "left stale; pass the matching --manifest-sig "
                "(--allow-stale-manifest-sig overrides)")
        installed_manifest=boot.dest(DEST_BY_ROLE["manifest"])
        if installed_manifest.is_file() and not installed_manifest.is_symlink():
            old_sv=parse_security_version(installed_manifest)
            new_sv=parse_security_version(man.source)
            if old_sv is not None and new_sv is not None and new_sv<old_sv:
                blockers.append(f"refusing BOOT downgrade: SECURITY_VERSION {new_sv} < installed {old_sv}")
            elif old_sv is not None and new_sv is None:
                blockers.append("new manifest lacks SECURITY_VERSION; refusing possible downgrade")
        if "manifest_sig" not in by_role and not sig_state["present"]:
            warnings.append("no manifest.sig in BOOT and none "
                            "supplied; signature verification at "
                            "boot would have nothing to check")
    if not boot.markers_present() and not args.allow_unmarked_boot:
        blockers.append(
            f"no Marock BOOT markers ({', '.join(BOOT_MARKERS)}) in "
            f"{boot.path}; is this really the unlocked BOOT mount? "
            f"(--allow-unmarked-boot overrides)")
    if os.path.lexists(boot.journal):
        blockers.append(
            f"journal {boot.journal} exists: a previous transaction "
            f"did not commit; run --recover before syncing again")
    stale = boot.stale_staging()
    if stale:
        warnings.append(f"{len(stale)} stale staging file(s) from an "
                        f"interrupted run: {', '.join(stale)} "
                        f"(removed under lock on --apply)")
    # Space: staging copies of changed files + backups of the current
    # contents they replace, both inside BOOT.
    needed = 0
    for item, entry in zip(desired, files):
        if entry["action"] in ("create", "update"):
            needed += item.size
            cur = current[item.role]
            if cur["present"]:
                needed += cur["size"]
    free = shutil.disk_usage(boot.path).free
    if needed > free:
        blockers.append(
            f"insufficient free space in BOOT: need ~{needed} bytes "
            f"for staging+backup, have {free}")
    return {
        "files": files, "blockers": blockers, "warnings": warnings,
        "space": {"needed_bytes": needed, "free_bytes": free},
        "changed": any(f["action"] != "unchanged" for f in files),
    }


def copy_verified(src, dst_tmp, expect_sha256, mode):
    """Copy src to a fresh dst_tmp, fsync, verify hash while copying."""
    fd = os.open(dst_tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    h = hashlib.sha256()
    try:
        src_fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "wb") as out, os.fdopen(src_fd, "rb") as inp:
            for chunk in iter(lambda: inp.read(1 << 20), b""):
                h.update(chunk)
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
    except BaseException:
        try:
            os.unlink(dst_tmp)
        except OSError:
            pass
        raise
    if h.hexdigest() != expect_sha256:
        os.unlink(dst_tmp)
        raise SyncError(f"hash mismatch copying {src} -> {dst_tmp}: "
                        f"source changed during copy or media error")


def stage_and_backup(boot, txn, desired, current):
    """Stage new contents and back up current ones. No dest touched.

    Returns (staged {role: Path}, backup_meta). Backup metadata records
    every managed file in the transaction, including unchanged ones
    (recorded by hash only, not copied) and absent ones, so rollback
    can restore the exact previous set.
    """
    if os.path.lexists(boot.backups) and (
            boot.backups.is_symlink() or not boot.backups.is_dir()):
        raise SyncError(f"{boot.backups} exists but is not a "
                        f"directory; refusing to write backups there")
    backup_dir = boot.backups / txn
    files_dir = backup_dir / "files"
    staged = {}
    entries = []
    try:
        files_dir.mkdir(parents=True, mode=0o700)
        for item in desired:
            cur = current[item.role]
            entry = {
                "role": item.role, "dest": item.dest_name,
                "was_present": cur["present"],
                "old_sha256": cur["sha256"], "old_size": cur["size"],
                "old_mode": cur["mode"],
                "new_sha256": item.sha256, "new_size": item.size,
                "backed_up": False,
            }
            if item.action(cur) in ("create", "update", "remove"):
                if cur["present"]:
                    copy_verified(
                        boot.dest(item.dest_name),
                        files_dir / item.dest_name,
                        cur["sha256"], 0o600)
                    entry["backed_up"] = True
                if item.source is not None:
                    tmp = boot.path / (
                        f"{STAGE_PREFIX}{txn}-{item.dest_name}"
                        f"{STAGE_SUFFIX}")
                    mode = cur["mode"] if cur["present"] else 0o644
                    copy_verified(item.source, tmp, item.sha256, mode)
                    # Re-hash the staged bytes as they landed on the
                    # BOOT filesystem, not just the stream we wrote.
                    digest, _size, _m = hash_regular_file(tmp, "staged")
                    if digest != item.sha256:
                        raise SyncError(
                            f"staged {item.dest_name} hash mismatch "
                            f"after write; aborting before replace")
                    staged[item.role] = tmp
            entries.append(entry)
        meta = {"schema": SCHEMA, "txn": txn,
                "created_utc": datetime.datetime.now(
                    datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "files": entries}
        write_json_atomic(backup_dir / "backup.json", meta)
        fsync_dir(boot.backups)
        return staged, meta
    except BaseException:
        for tmp in staged.values():
            try:
                os.unlink(tmp)
            except OSError:
                pass
        shutil.rmtree(backup_dir, ignore_errors=True)
        raise


def apply_replaces(boot, desired, staged):
    """Replace/remove destinations in order (manifest last)."""
    for item in desired:
        if item.role in staged:
            os.replace(staged[item.role], boot.dest(item.dest_name))
        elif item.source is None and \
                os.path.lexists(boot.dest(item.dest_name)):
            os.unlink(boot.dest(item.dest_name))
    fsync_dir(boot.path)


def verify_state(boot, expectations):
    """expectations: [(dest_name, sha256-or-None)]; raise on mismatch."""
    for dest_name, expect in expectations:
        state = boot.dest_state(dest_name)
        if expect is None:
            if state["present"]:
                raise SyncError(f"{dest_name} should be absent but "
                                f"is present")
        elif not state["present"] or state["sha256"] != expect:
            raise SyncError(
                f"{dest_name} hash mismatch: expected {expect}, "
                f"found {state['sha256']}")


def restore_from_meta(boot, meta, force=False):
    """Roll destinations back to the state recorded in backup meta.

    Preflights everything before touching a destination: a file whose
    current hash is neither the recorded old nor new hash was changed
    by someone else since the transaction and is not clobbered without
    --force; an unchanged file that was not copied into the backup can
    only be verified, not restored.
    """
    txn = meta["txn"]
    backup_files = boot.backups / txn / "files"
    plan = []
    for entry in meta["files"]:
        dest_name = entry["dest"]
        if dest_name not in ROLE_BY_DEST:
            raise SyncError(f"backup metadata names unmanaged file "
                            f"{dest_name!r}; refusing")
        cur = boot.dest_state(dest_name)
        if cur["sha256"] not in (entry["old_sha256"],
                                 entry["new_sha256"]) and not force:
            raise SyncError(
                f"{dest_name} changed since transaction {txn} "
                f"(current {cur['sha256']}, expected old "
                f"{entry['old_sha256']} or new {entry['new_sha256']}); "
                f"refusing to clobber it (--force overrides)")
        if entry["was_present"]:
            if entry["backed_up"]:
                src = backup_files / dest_name
                digest, _s, _m = hash_regular_file(src, "backup file")
                if digest != entry["old_sha256"]:
                    raise SyncError(f"backup of {dest_name} is "
                                    f"corrupt (hash mismatch)")
                plan.append((entry, src))
            elif cur["sha256"] != entry["old_sha256"]:
                raise SyncError(
                    f"{dest_name} was unchanged by transaction {txn} "
                    f"so no backup copy exists, but it has since "
                    f"changed; cannot restore it from this backup")
            else:
                plan.append((entry, None))  # already correct
        else:
            plan.append((entry, None))      # restore = remove
    # Stage restores first, then replace in manifest-last order.
    staged = {}
    try:
        for entry, src in plan:
            if src is not None and \
                    boot.dest_state(entry["dest"])["sha256"] \
                    != entry["old_sha256"]:
                tmp = boot.path / (f"{STAGE_PREFIX}restore-{txn}-"
                                   f"{entry['dest']}{STAGE_SUFFIX}")
                mode = entry["old_mode"] or 0o644
                copy_verified(src, tmp, entry["old_sha256"], mode)
                staged[entry["dest"]] = tmp
        for entry, _src in plan:
            dest = boot.dest(entry["dest"])
            if entry["dest"] in staged:
                os.replace(staged.pop(entry["dest"]), dest)
            elif not entry["was_present"] and os.path.lexists(dest):
                os.unlink(dest)
        fsync_dir(boot.path)
    finally:
        for tmp in staged.values():
            try:
                os.unlink(tmp)
            except OSError:
                pass
    verify_state(boot, [(e["dest"],
                         e["old_sha256"] if e["was_present"] else None)
                        for e in meta["files"]])


def list_backups(boot):
    out = []
    if boot.backups.is_dir() and not boot.backups.is_symlink():
        for name in sorted(os.listdir(boot.backups)):
            if not TXN_RE.match(name):
                continue
            meta_path = boot.backups / name / "backup.json"
            entry = {"txn": name, "valid": False}
            try:
                meta = read_json_file(meta_path, "backup metadata")
                entry["valid"] = meta.get("txn") == name
                entry["created_utc"] = meta.get("created_utc")
                entry["files"] = [
                    {"dest": f["dest"], "was_present": f["was_present"],
                     "old_sha256": f["old_sha256"],
                     "new_sha256": f["new_sha256"]}
                    for f in meta.get("files", [])]
            except SyncError as exc:
                entry["error"] = str(exc)
            out.append(entry)
    return out


def prune_backups(boot, keep, warnings):
    """Keep the newest `keep` valid backups; never delete unknowns."""
    backups = list_backups(boot)
    valid = [b for b in backups if b["valid"]]
    for entry in valid[:-keep] if keep else []:
        shutil.rmtree(boot.backups / entry["txn"], ignore_errors=True)
        warnings.append(f"pruned old backup {entry['txn']} "
                        f"(--keep-backups {keep})")
    if valid[:-keep] if keep else []:
        fsync_dir(boot.backups)


def run_transaction(args, boot, desired, result):
    """Apply `desired` with staging, journal, backup, auto-rollback."""
    current = {d.role: boot.dest_state(d.dest_name) for d in desired}
    if all(d.action(current[d.role]) == "unchanged" for d in desired):
        result["note"] = "already in sync; nothing written"
        return
    for name in boot.stale_staging():
        os.unlink(boot.path / name)
        result["warnings"].append(f"removed stale staging file {name}")
    txn = new_txn()
    staged, meta = stage_and_backup(boot, txn, desired, current)
    result["backup_id"] = txn
    journal = {"schema": SCHEMA, "txn": txn, "state": "prepared",
               "files": meta["files"]}
    try:
        write_json_atomic(boot.journal, journal)
        apply_replaces(boot, desired, staged)
        staged = {}
        verify_state(boot, [(d.dest_name, d.sha256) for d in desired])
    except BaseException as exc:
        for tmp in staged.values():
            try:
                os.unlink(tmp)
            except OSError:
                pass
        try:
            restore_from_meta(boot, meta)
        except BaseException as rb_exc:
            raise SyncError(
                f"transaction {txn} failed ({exc}) AND rollback "
                f"failed ({rb_exc}); journal and backup {txn} left "
                f"in place -- fix the cause, then run --recover")
        try:
            os.unlink(boot.journal)
            fsync_dir(boot.path)
        except OSError:
            pass
        raise SyncError(f"transaction {txn} failed and was rolled "
                        f"back to the previous contents: {exc}")
    # Commit: journal removal is the commit record; backup stays for
    # explicit --rollback.
    os.unlink(boot.journal)
    fsync_dir(boot.path)
    prune_backups(boot, args.keep_backups, result["warnings"])


def resolve_backup(boot, wanted):
    backups = [b for b in list_backups(boot) if b["valid"]]
    if not backups:
        raise SyncError(f"no valid backups under {boot.backups}")
    if wanted == "latest":
        return backups[-1]["txn"]
    if not TXN_RE.match(wanted):
        raise InputError(f"--rollback expects 'latest' or a backup id "
                         f"from --list-backups, got {wanted!r}")
    if wanted not in [b["txn"] for b in backups]:
        raise SyncError(f"backup {wanted} not found (see "
                        f"--list-backups)")
    return wanted


def rollback_desired(boot, meta):
    """Desired state that restores a backup, for plan display and for
    running the restore itself as a journaled transaction (so a crash
    mid-rollback is recoverable and the rollback is itself undoable
    from the pre-rollback backup the transaction creates)."""
    desired = []
    for entry in meta["files"]:
        role = ROLE_BY_DEST[entry["dest"]]
        if entry["was_present"] and entry["backed_up"]:
            src = boot.backups / meta["txn"] / "files" / entry["dest"]
            digest, size, _m = hash_regular_file(src, "backup file")
            if digest != entry["old_sha256"]:
                raise SyncError(f"backup of {entry['dest']} is "
                                f"corrupt (hash mismatch)")
            desired.append(Desired(role, src, digest, size))
        elif entry["was_present"]:
            # Unchanged by that transaction: no copy exists. Desired
            # = current contents, verified by hash in restore checks.
            cur = boot.dest_state(entry["dest"])
            if cur["sha256"] != entry["old_sha256"]:
                raise SyncError(
                    f"{entry['dest']} was unchanged by transaction "
                    f"{meta['txn']} so no backup copy exists, but it "
                    f"has since changed; cannot roll it back")
            desired.append(Desired(role, boot.dest(entry["dest"]),
                                   cur["sha256"], cur["size"]))
        else:
            desired.append(Desired(role, None, None, None))
    # Manifest-last order regardless of metadata order.
    order = {role: i for i, (role, _d) in enumerate(ROLES)}
    return sorted(desired, key=lambda d: order[d.role])


def emit(args, result):
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return
    mode = result["mode"]
    dry = " (dry-run, nothing written)" if result["dry_run"] else ""
    print(f"marock-boot-sync {mode}{dry}: BOOT={result['boot_dir']}")
    for entry in result.get("files", []):
        print(f"  {entry['action']:<9} {entry['dest']:<13} "
              f"dest={entry['dest_sha256'] or '-'} "
              f"-> new={entry['source_sha256'] or '(absent)'}"
              + (f" ({entry['source_size']} bytes)"
                 if entry["source_size"] is not None else ""))
    for backup in result.get("backups", []):
        state = "ok" if backup["valid"] else \
            f"INVALID: {backup.get('error', 'metadata mismatch')}"
        print(f"  backup {backup['txn']}  {state}")
    if result.get("space"):
        print(f"  space: need ~{result['space']['needed_bytes']} "
              f"bytes, free {result['space']['free_bytes']}")
    if result.get("backup_id"):
        print(f"  backup of previous contents: {result['backup_id']} "
              f"(undo: --rollback {result['backup_id']} --apply)")
    if result.get("note"):
        print(f"  {result['note']}")
    for warning in result.get("warnings", []):
        print(f"  warning: {warning}")
    for blocker in result.get("blockers", []):
        print(f"  BLOCKER: {blocker}", file=sys.stderr)
    print(f"  result: {'ok' if result['ok'] else 'NOT ok'}")


def build_parser():
    p = argparse.ArgumentParser(
        description="Sync kernel/initrd/manifest into an already "
                    "unlocked Marock BOOT mount. Dry-run plan by "
                    "default; --apply is required to write anything.")
    p.add_argument("--boot-dir", required=True,
                   help="mounted, unlocked BOOT directory "
                        "(e.g. /run/marock-boot)")
    p.add_argument("--kernel", help="source kernel -> BOOT/vmlinuz")
    p.add_argument("--initrd", help="source initrd -> BOOT/initrd.img")
    p.add_argument("--manifest", help="source manifest -> BOOT/manifest")
    p.add_argument("--manifest-sig",
                   help="detached signature -> BOOT/manifest.sig "
                        "(requires --manifest)")
    for role in ("kernel", "initrd", "manifest"):
        p.add_argument(f"--expect-{role}-sha256",
                       dest=f"expect_{role}_sha256",
                       help=f"pin the expected SHA-256 of --{role}")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--verify", action="store_true",
                      help="read-only: exit 0 only if BOOT already "
                           "matches the supplied sources exactly")
    mode.add_argument("--list-backups", action="store_true",
                      help="read-only: list rollback backups in BOOT")
    mode.add_argument("--rollback", metavar="ID",
                      help="plan (or with --apply, perform) rollback "
                           "to backup ID or 'latest'")
    mode.add_argument("--recover", action="store_true",
                      help="plan (or with --apply, perform) recovery "
                           "of an interrupted transaction from its "
                           "journal")
    p.add_argument("--apply", action="store_true",
                   help="actually write (default is a dry-run plan)")
    p.add_argument("--force", action="store_true",
                   help="rollback/recover even if a destination "
                        "changed since the transaction")
    p.add_argument("--keep-backups", type=int, default=1,
                   help="backups to retain after a successful apply "
                        "(default 1; BOOT is small)")
    p.add_argument("--allow-unmarked-boot", action="store_true",
                   help="sync even if no Marock BOOT markers are "
                        "present in --boot-dir")
    p.add_argument("--allow-unparsed-manifest", action="store_true",
                   help="sync a manifest whose hash bindings cannot "
                        "be parsed/checked")
    p.add_argument("--allow-stale-manifest-sig", action="store_true",
                   help="change the manifest without supplying its "
                        "new signature")
    p.add_argument("--json", action="store_true",
                   help="machine-readable output")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.keep_backups < 1:
        print("marock-boot-sync: error: --keep-backups must be >= 1",
              file=sys.stderr)
        return 2
    if args.verify and args.apply:
        print("marock-boot-sync: error: --verify is read-only and "
              "cannot combine with --apply", file=sys.stderr)
        return 2
    result = {"tool": "marock-boot-sync", "schema": SCHEMA,
              "boot_dir": args.boot_dir, "dry_run": not args.apply,
              "files": [], "warnings": [], "blockers": [], "ok": False}
    boot = None
    try:
        boot = BootDir(args.boot_dir)
        result["boot_dir"] = str(boot.path)

        if args.list_backups:
            result["mode"] = "list-backups"
            result["dry_run"] = True
            result["backups"] = list_backups(boot)
            result["ok"] = True
            emit(args, result)
            return 0

        if args.recover:
            result["mode"] = "recover"
            if not os.path.lexists(boot.journal):
                result["note"] = "no journal present; nothing to recover"
                result["ok"] = True
                emit(args, result)
                return 0
            journal = read_json_file(boot.journal, "journal")
            txn = journal.get("txn", "")
            if not TXN_RE.match(txn):
                raise SyncError(f"journal names invalid txn {txn!r}; "
                                f"inspect {boot.journal} manually")
            meta = read_json_file(
                boot.backups / txn / "backup.json", "backup metadata")
            desired = rollback_desired(boot, meta)
            for item in desired:
                cur = boot.dest_state(item.dest_name)
                result["files"].append({
                    "role": item.role, "dest": item.dest_name,
                    "action": item.action(cur),
                    "source": str(item.source) if item.source else None,
                    "source_sha256": item.sha256,
                    "source_size": item.size,
                    "dest_sha256": cur["sha256"],
                    "dest_size": cur["size"]})
            result["backup_id"] = txn
            if not args.apply:
                result["note"] = ("interrupted transaction found; "
                                  "re-run with --apply to restore "
                                  "the pre-transaction contents")
                result["ok"] = True
                emit(args, result)
                return 0
            boot.acquire_lock()
            # Re-read under lock: the journal may have been resolved
            # by another run between the plan above and the lock.
            if not os.path.lexists(boot.journal):
                result["note"] = "journal already resolved"
                result["ok"] = True
                emit(args, result)
                return 0
            restore_from_meta(boot, meta, force=args.force)
            os.unlink(boot.journal)
            fsync_dir(boot.path)
            result["note"] = (f"recovered: BOOT restored to "
                              f"pre-transaction state of {txn}")
            result["ok"] = True
            emit(args, result)
            return 0

        if args.rollback:
            result["mode"] = "rollback"
            if os.path.lexists(boot.journal):
                raise SyncError(
                    f"journal {boot.journal} exists; run --recover "
                    f"before --rollback")
            txn = resolve_backup(boot, args.rollback)
            meta = read_json_file(
                boot.backups / txn / "backup.json", "backup metadata")
            desired = rollback_desired(boot, meta)
            # Guard against clobbering post-transaction edits, same
            # rule as restore_from_meta, checked before any write.
            for entry in meta["files"]:
                cur = boot.dest_state(entry["dest"])
                if cur["sha256"] not in (entry["old_sha256"],
                                         entry["new_sha256"]) \
                        and not args.force:
                    result["blockers"].append(
                        f"{entry['dest']} changed since transaction "
                        f"{txn}; refusing to clobber it "
                        f"(--force overrides)")
            for item in desired:
                cur = boot.dest_state(item.dest_name)
                result["files"].append({
                    "role": item.role, "dest": item.dest_name,
                    "action": item.action(cur),
                    "source": str(item.source) if item.source else None,
                    "source_sha256": item.sha256,
                    "source_size": item.size,
                    "dest_sha256": cur["sha256"],
                    "dest_size": cur["size"]})
            result["rolling_back_to"] = txn
            if result["blockers"]:
                emit(args, result)
                return 1
            if not args.apply:
                result["note"] = "re-run with --apply to roll back"
                result["ok"] = True
                emit(args, result)
                return 0
            boot.acquire_lock()
            if os.path.lexists(boot.journal):
                raise SyncError("journal appeared while waiting for "
                                "the lock; run --recover first")
            # Fresh metadata + desired under lock, then restore as a
            # journaled transaction (creates its own pre-rollback
            # backup, so the rollback itself can be undone).
            meta = read_json_file(
                boot.backups / txn / "backup.json", "backup metadata")
            desired = rollback_desired(boot, meta)
            run_transaction(args, boot, desired, result)
            result["note"] = f"rolled back to backup {txn}"
            result["ok"] = True
            emit(args, result)
            return 0

        # plan / verify / apply of operator-supplied sources.
        desired = collect_desired(args, boot)
        plan = plan_sync(args, boot, desired)
        result.update(plan)
        if args.verify:
            result["mode"] = "verify"
            result["dry_run"] = True
            mismatched = [f["dest"] for f in plan["files"]
                          if f["action"] != "unchanged"]
            if mismatched:
                result["blockers"].append(
                    "BOOT does not match supplied sources: "
                    + ", ".join(mismatched))
            result["ok"] = not result["blockers"]
            emit(args, result)
            return 0 if result["ok"] else 1
        result["mode"] = "apply" if args.apply else "plan"
        if plan["blockers"]:
            emit(args, result)
            return 1
        if not args.apply:
            result["note"] = ("dry-run only; re-run with --apply to "
                              "write" if plan["changed"] else
                              "already in sync")
            result["ok"] = True
            emit(args, result)
            return 0
        boot.acquire_lock()
        # Re-plan under lock so the transaction acts on current
        # destination hashes, not the pre-lock snapshot.
        desired = collect_desired(args, boot)
        plan = plan_sync(args, boot, desired)
        result.update(plan)
        if plan["blockers"]:
            emit(args, result)
            return 1
        run_transaction(args, boot, desired, result)
        verify_state(boot, [(d.dest_name, d.sha256) for d in desired])
        result["ok"] = True
        emit(args, result)
        return 0
    except InputError as exc:
        result.setdefault("mode", "error")
        result["blockers"].append(str(exc))
        emit(args, result)
        return 2
    except SyncError as exc:
        result.setdefault("mode", "error")
        result["blockers"].append(str(exc))
        emit(args, result)
        return 1
    except OSError as exc:
        result.setdefault("mode", "error")
        result["blockers"].append(f"I/O error: {exc}")
        emit(args, result)
        return 1
    finally:
        if boot is not None:
            boot.release_lock()


if __name__ == "__main__":
    sys.exit(main())
