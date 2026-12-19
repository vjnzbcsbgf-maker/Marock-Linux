#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Marock encrypted backup of the persistence volume (root, via agentd).

Design (see docs/product/backup.md):
  * Streamed pipeline, NO plaintext temp file ever:
        tar (python tarfile, in-process) -> encryptor -> dest file
    Decrypt/restore is the mirror image. Plaintext exists only in RAM
    pipes and in the already-unlocked persistence volume itself.
  * Two encryption backends, chosen explicitly, never silently weaker:
      - "age" recipient mode (preferred when age is installed):
        `age -r age1...` encrypts to a public key; the private
        identity never needs to be on the Marock stick. Restore needs
        the identity file (`age -d -i identity.txt`).
      - "gpg" symmetric mode (always available: Tails ships GnuPG):
        AES-256, S2K mode 3, SHA-512, maximum S2K count, no
        compression, no symkey cache. Passphrase travels via a 0600
        temp keyfile (zeroed+unlinked after), never in argv, never
        logged. The backup passphrase must be DIFFERENT from the boot
        and persistence passphrases (enforced only by strength check;
        sameness cannot be detected without storing them -- docs say so).
    age passphrase mode (`age -p`) is deliberately NOT used: it reads
    from the tty and cannot be driven safely by the daemon.
  * Every archive carries marock-backup-manifest.json as first member:
    per-file SHA-256 + size, created_utc, format version. No hostname,
    no username, no machine ids -- the manifest must not deanonymize.
  * Restore is paranoid: members with absolute paths, ".." traversal,
    device/fifo/hardlink types, duplicates, or unsafe symlinks are
    rejected. A symlink target may only climb with leading "../"
    components that stay inside the target -- a ".." after a named
    component is rejected, because that component may itself be a
    symlink and the kernel would resolve the ".." from somewhere
    else entirely (symlink-chain escape). Extraction and the final
    move walk every parent component with dir_fd + O_NOFOLLOW, so a
    planted symlink (in the archive or pre-existing in the target)
    is never followed; symlinks are created last, after all files,
    and their targets are additionally resolved against the target
    tree (archive links overlaying pre-existing entries) before
    anything is moved. Files are extracted to a staging dir inside
    the target and only moved into place after the decryptor exits
    0 AND every manifest hash matches. A wrong passphrase or
    tampered archive leaves the target untouched (staging removed).
    Manifest/member/total/path/PAX-header sizes are capped, sparse
    and contiguous tar members are rejected, and restore refuses a
    manifest whose total cannot fit in the target's free space, so
    a hostile archive cannot fill the persistence or RAM either.
  * Destination safety: dest must not be inside the source tree
    (backing up into the volume being backed up), existing files are
    never overwritten, output is written to "<name>.part" and renamed
    atomically after fsync, mode 0600. Free space is checked against
    the source size before starting.
  * Exclusions: caches/trash/socket dirs (.cache, .local/share/Trash,
    .gnupg sockets etc. -- see EXCLUDE_DIRS), sockets/fifos/devices.
    Everything else under the persistence mountpoint is included,
    including dotfiles/ and marock/ state.

Honest limits:
  * Full backup every time: no incremental/dedup (age/gpg streams).
  * Archive size and mtime are visible to whoever holds the file;
    filenames are not (inside the ciphertext).
  * A backup is only as good as its last TESTED restore; verify()
    decrypts and hash-checks without extracting.
  * If both the stick and the backup passphrase/identity are lost,
    data is unrecoverable by design. No backdoor, no escrow.

Daemon integration (marock-agentd, integrator registers exactly the
actions in DAEMON_ACTIONS below and calls handle(action, params);
see docs/product/backup.md "Cableado exacto"):
  backup_status   {} -> status, sanitized (no paths)
  backup_create   {dest_dir, passphrase XOR recipient}
  backup_verify   {path, passphrase XOR identity_path}
  backup_list     {path, passphrase XOR identity_path}
  backup_restore  {path, passphrase XOR identity_path,
                   confirm="RESTAURAR"}   (target is ALWAYS
                   DEFAULT_SOURCE; the caller never picks it)
  backup_prune    {dest_dir, keep, confirm="PODAR"}
handle() is the ONLY daemon entry point: it validates types/params,
confines paths to ALLOWED_ROOT/<volume>[/<backup file>] (matching the
AppArmor grant), requires the confirm word for destructive actions,
serializes heavy operations, and returns errors as
"<code>: <mensaje>" with NO filesystem paths, member names, tool
stderr or secret values. The library functions above keep detailed
errors for local/trusted callers and must not be wired directly.
GUI hook: marock-control "Copia de seguridad" page: tool status,
dest picker (second USB under /media/amnesia/<volume>), passphrase
x2 or age recipient field, create/verify/restore with a long socket
timeout, typed confirm dialogs, and the docs warnings verbatim.
"""

import hashlib
import io
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import tarfile
import tempfile
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone

DEFAULT_SOURCE = "/live/persistence/marock"
MANIFEST_NAME = "marock-backup-manifest.json"
FORMAT_VERSION = 1
MIN_PASSPHRASE = 14
# GnuPG S2K maximum count; ~tens of ms..seconds depending on CPU.
S2K_COUNT = 65011712
AGE_RECIPIENT_RE = re.compile(r"^age1[0-9a-z]{58}\Z")
BACKUP_NAME_RE = re.compile(
    r"^marock-backup-\d{8}-\d{6}\.tar\.(age|gpg)\Z")
MAX_MANIFEST_BYTES = 32 << 20
# Restore/verify caps: a hostile archive must not be able to fill
# the persistence volume or RAM. create() enforces the same caps
# so it never produces a backup restore would refuse.
MAX_MEMBERS = 200_000
MAX_TOTAL_BYTES = 256 << 30
MAX_PATH_BYTES = 4096
MAX_PATH_DEPTH = 2048
MAX_LINK_TARGET_BYTES = 4096
MAX_PAX_HEADER_BYTES = 16 << 10
MAX_GNU_LONG_BYTES = 8 << 10
EXCLUDE_DIRS = {".cache", "Trash", ".Trash-1000", "cache"}
EXCLUDE_SUFFIXES = (".sock", ".socket")
_DENYLIST = ("password", "marock", "tails", "123456", "qwerty",
             "letmein", "admin", "welcome", "contrasena", "clave123")


# ------------------------------------------------------------------ utils
def _check_passphrase(passphrase):
    if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE:
        raise ValueError("backup passphrase must be at least %d "
                         "characters" % MIN_PASSPHRASE)
    if any(w in passphrase.lower() for w in _DENYLIST):
        raise ValueError("backup passphrase contains a predictable word")
    if len(set(passphrase)) <= 2:
        raise ValueError("backup passphrase is too repetitive")
    classes = sum([any(c.islower() for c in passphrase),
                   any(c.isupper() for c in passphrase),
                   any(c.isdigit() for c in passphrase),
                   any(not c.isalnum() for c in passphrase)])
    if classes < 3 and len(passphrase) < 20:
        raise ValueError("backup passphrase needs 3+ character "
                         "classes, or 20+ characters")


def _encoded_len(text):
    return len(text.encode("utf-8", "surrogateescape"))


def _normalize_member_name(name):
    """Canonical relative archive path, or None if unsafe.

    Rejects absolute paths, any ".." component, NUL, and the empty
    path. "." and empty components (e.g. "a//b", "dir/") collapse.
    A backslash is an ordinary Linux filename character, but a
    ".." hidden behind one ("..\\x") is still rejected so the
    archive stays safe if ever unpacked by a Windows tool.
    """
    if not isinstance(name, str) or not name or "\x00" in name:
        return None
    if _encoded_len(name) > MAX_PATH_BYTES:
        return None
    if name.startswith("/") or name.startswith("\\"):
        return None
    if ".." in name.replace("\\", "/").split("/"):
        return None
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or len(parts) > MAX_PATH_DEPTH \
            or any(_encoded_len(p) > 255 for p in parts):
        return None
    return "/".join(parts)


def _safe_link_target(member_name, target):
    """True if a symlink at `member_name` pointing to `target`
    cannot escape the restore root, even through other symlinks.

    Only leading "../" climbs are allowed, and no more of them
    than the link's parent depth. A ".." after a named component
    (e.g. "d/e/../..") is rejected: if d/e is itself a symlink,
    the kernel resolves the ".." from the link target's real
    location, not lexically, which is the classic chain escape.
    With leading climbs only, every hop starts from the link's
    real parent directory (restore guarantees parents are real
    dirs, never symlinks) and then only descends, so composition
    of such links stays inside the root.
    """
    if not isinstance(target, str) or not target \
            or "\x00" in target or os.path.isabs(target) \
            or target.startswith("\\") \
            or _encoded_len(target) > MAX_LINK_TARGET_BYTES \
            or len(target.split("/")) > MAX_PATH_DEPTH:
        return False
    if ".." in target.replace("\\", "/").split("/") \
            and ".." not in target.split("/"):
        return False        # ".." smuggled behind a backslash
    parts = [p for p in target.split("/") if p not in ("", ".")]
    if not parts:
        return True         # "." -- the link's own parent dir
    leading = 0
    descending = False
    for part in parts:
        if part == "..":
            if descending:
                return False    # ".." after a named component
            leading += 1
        else:
            descending = True
    # Parent depth of the link: "a/b/link" may climb at most 2.
    return leading <= member_name.count("/")


@contextmanager
def _keyfile(passphrase):
    """0600 temp keyfile; zeroed and unlinked after use."""
    fd, path = tempfile.mkstemp(prefix="marock-backup-")
    try:
        os.fchmod(fd, 0o600)
        data = passphrase.encode("utf-8")
        while data:
            data = data[os.write(fd, data):]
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


@contextmanager
def _tool_env():
    """Fixed environment for age/gpg children.

    The daemon runs as root under AppArmor with /root/** denied, so
    gpg must not use $HOME/.gnupg; it gets a fresh 0700 GNUPGHOME
    in tmpfs (symmetric mode needs no keyring) that is removed
    after the operation. PATH is pinned, loader vars never inherit.
    """
    home = tempfile.mkdtemp(prefix="marock-gnupg-")
    try:
        os.chmod(home, 0o700)
        yield {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
               "LC_ALL": "C", "LANG": "C",
               "HOME": home, "GNUPGHOME": home}
    finally:
        shutil.rmtree(home, ignore_errors=True)


def tools(which=shutil.which):
    return {"age": which("age"), "gpg": which("gpg")}


def _sha256_file(path):
    h = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _walk_source(source):
    """Yield (abspath, arcname, size) for includable regular files,
    plus (abspath, arcname, None) for safe relative symlinks."""
    for root, dirs, files in os.walk(source):
        dirs[:] = sorted(d for d in dirs
                         if d not in EXCLUDE_DIRS
                         and not os.path.islink(os.path.join(root, d)))
        for name in sorted(files):
            path = os.path.join(root, name)
            arc = os.path.relpath(path, source)
            if arc == MANIFEST_NAME or name.endswith(EXCLUDE_SUFFIXES):
                continue
            if _normalize_member_name(arc) != arc:
                continue          # name restore would reject: skip
            if os.path.islink(path):
                target = os.readlink(path)
                if not _safe_link_target(arc, target):
                    continue      # absolute/escaping/chain-unsafe
                yield path, arc, None
            elif os.path.isfile(path):
                yield path, arc, os.path.getsize(path)
            # sockets/fifos/devices silently skipped (not backup data)


def estimate(source=DEFAULT_SOURCE):
    total, count = 0, 0
    for _path, _arc, size in _walk_source(source):
        count += 1
        total += size or 0
    return {"files": count, "bytes": total}


def status(source=DEFAULT_SOURCE, which=shutil.which):
    t = tools(which)
    mounted = os.path.isdir(source) and bool(os.listdir(source)) \
        if os.path.isdir(source) else False
    return {
        "ok": True,
        "source": source,
        "source_present": os.path.isdir(source),
        "source_nonempty": mounted,
        "tools": t,
        "preferred_backend": "age" if t["age"] else
                             ("gpg" if t["gpg"] else None),
        "estimate": estimate(source) if os.path.isdir(source) else None,
    }


def _encryptor_argv(backend, passphrase, recipient, keyfile_path,
                    s2k_count=S2K_COUNT, executable=None):
    if backend == "age":
        return [executable or "age", "-r", recipient]
    return [executable or "gpg", "--batch", "--yes", "--pinentry-mode", "loopback",
            "--passphrase-file", keyfile_path,
            "--symmetric", "--cipher-algo", "AES256",
            "--s2k-mode", "3", "--s2k-digest-algo", "SHA512",
            "--s2k-count", str(s2k_count),
            "--compress-algo", "none", "--no-symkey-cache"]


def _decryptor_argv(path, passphrase, identity_path, keyfile_path):
    if path.endswith(".age"):
        if not identity_path or not os.path.isfile(identity_path):
            raise ValueError("age backup needs identity_path "
                             "(private key file)")
        return [shutil.which("age") or "age", "-d", "-i",
                identity_path, path]
    if path.endswith(".gpg"):
        if not passphrase:
            raise ValueError("gpg backup needs passphrase")
        return [shutil.which("gpg") or "gpg", "--batch", "--yes",
                "--pinentry-mode", "loopback", "--passphrase-file",
                keyfile_path, "--no-symkey-cache", "--decrypt", path]
    raise ValueError("not a Marock backup file (.tar.age/.tar.gpg): %s"
                     % path)


# ------------------------------------------------------------------ create
def create(dest_dir, passphrase=None, recipient=None,
           source=DEFAULT_SOURCE, which=shutil.which,
           s2k_count=S2K_COUNT, now=None):
    """Create an encrypted full backup of `source` in `dest_dir`."""
    if not os.path.isdir(source):
        raise ValueError("persistence not unlocked/mounted: %s" % source)
    if not os.path.isdir(dest_dir):
        raise ValueError("destination is not a directory: %s" % dest_dir)
    src_real = os.path.realpath(source)
    dst_real = os.path.realpath(dest_dir)
    if dst_real == src_real or dst_real.startswith(src_real + os.sep):
        raise ValueError("destination inside the persistence volume; "
                         "use a second device")
    t = tools(which)
    if recipient:
        if not AGE_RECIPIENT_RE.match(recipient):
            raise ValueError("invalid age recipient (age1...)")
        if not t["age"]:
            raise ValueError("age not installed; recipient mode "
                             "unavailable (use passphrase/gpg)")
        backend, ext = "age", "age"
    elif passphrase:
        _check_passphrase(passphrase)
        if not t["gpg"]:
            raise ValueError("gpg not installed; cannot encrypt")
        backend, ext = "gpg", "gpg"
    else:
        raise ValueError("provide recipient (age) or passphrase (gpg)")

    entries = list(_walk_source(source))
    total = sum(size or 0 for _p, _a, size in entries)
    if len(entries) + 1 > MAX_MEMBERS or total > MAX_TOTAL_BYTES:
        raise ValueError("persistence too large for one backup "
                         "(member/total cap); split it manually")
    free = shutil.disk_usage(dest_dir).free
    if free < total + (16 << 20):
        raise ValueError("not enough free space at destination: "
                         "need ~%d bytes, have %d" % (total, free))

    stamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%d-%H%M%S")
    name = "marock-backup-%s.tar.%s" % (stamp, ext)
    final = os.path.join(dest_dir, name)
    if os.path.exists(final):
        raise ValueError("backup already exists: %s" % final)
    part = final + ".part"

    manifest = {
        "format": FORMAT_VERSION,
        "product": "marock-linux",
        "created_utc": (now or datetime.now(timezone.utc)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"),
        "backend": backend,
        "files": [{"path": arc, "size": size,
                   "sha256": _sha256_file(path)}
                  for path, arc, size in entries if size is not None],
        "symlinks": [arc for _p, arc, size in entries if size is None],
        "total_bytes": total,
    }
    manifest_bytes = (json.dumps(manifest, sort_keys=True,
                                 separators=(",", ":")) + "\n").encode()
    if len(manifest_bytes) > MAX_MANIFEST_BYTES:
        raise ValueError("backup manifest too large; too many or "
                         "too-long paths for one backup")

    part_created = False

    def run(keyfile_path, env):
        nonlocal part_created
        argv = _encryptor_argv(backend, passphrase, recipient,
                               keyfile_path, s2k_count,
                               executable=t[backend])
        # O_EXCL|O_NOFOLLOW: a planted "<name>.part" symlink in
        # the destination must never be truncated through.
        try:
            part_fd = os.open(
                part, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                0o600)
        except FileExistsError as exc:
            raise ValueError("backup already exists: %s"
                             % part) from exc
        part_created = True
        with os.fdopen(part_fd, "wb") as out:
            os.fchmod(out.fileno(), 0o600)
            proc = subprocess.Popen(argv, stdin=subprocess.PIPE,
                                    stdout=out,
                                    stderr=subprocess.PIPE, env=env)
            try:
                with tarfile.open(fileobj=proc.stdin, mode="w|") as tar:
                    info = tarfile.TarInfo(MANIFEST_NAME)
                    info.size = len(manifest_bytes)
                    info.mtime = int(time.time())
                    info.mode = 0o600
                    tar.addfile(info, io.BytesIO(manifest_bytes))
                    for path, arc, size in entries:
                        # Never tar.add(): it turns the second of
                        # two hardlinked files into a LNKTYPE member,
                        # and restore rejects hardlinks outright.
                        info = tar.gettarinfo(path, arcname=arc)
                        if size is None:
                            info.type = tarfile.SYMTYPE
                            info.linkname = os.readlink(path)
                            info.size = 0
                            tar.addfile(info)
                        else:
                            info.type = tarfile.REGTYPE
                            info.linkname = ""
                            fd = os.open(path, os.O_RDONLY
                                         | os.O_NOFOLLOW)
                            with os.fdopen(fd, "rb") as fh:
                                info.size = os.fstat(
                                    fh.fileno()).st_size
                                tar.addfile(info, fh)
            except (BrokenPipeError, OSError):
                pass        # encryptor died; rc check below reports it
            finally:
                try:
                    proc.stdin.close()
                except (BrokenPipeError, OSError):
                    pass
            err = proc.stderr.read().decode("utf-8", "replace")
            proc.stderr.close()
            rc = proc.wait()
            out.flush()
            os.fsync(out.fileno())
        if rc != 0:
            raise RuntimeError("encryption failed (%s rc=%d): %s"
                               % (backend, rc, err.strip()[:300]))

    try:
        with _tool_env() as env:
            if backend == "gpg":
                with _keyfile(passphrase) as key:
                    run(key, env)
            else:
                run(None, env)
        os.replace(part, final)
    except BaseException:
        if part_created:        # never delete a planted .part
            try:
                os.unlink(part)
            except OSError:
                pass
        raise
    return {"ok": True, "path": final, "backend": backend,
            "files": len(manifest["files"]),
            "total_bytes": total,
            "archive_bytes": os.path.getsize(final),
            "archive_sha256": _sha256_file(final)}


# ------------------------------------------------------- decrypt plumbing
@contextmanager
def _decrypt_stream(path, passphrase, identity_path):
    if not os.path.isfile(path):
        raise ValueError("backup file not found: %s" % path)
    with _tool_env() as env:
        if path.endswith(".gpg"):
            with _keyfile(passphrase or "") as key:
                argv = _decryptor_argv(path, passphrase,
                                       identity_path, key)
                yield from _spawn_decryptor(argv, env)
        else:
            argv = _decryptor_argv(path, passphrase, identity_path,
                                   None)
            yield from _spawn_decryptor(argv, env)


def _spawn_decryptor(argv, env):
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=env)
    def finish():
        try:
            proc.stdout.close()
        except OSError:
            pass
        err = proc.stderr.read().decode("utf-8", "replace")
        proc.stderr.close()
        return proc.wait(), err

    def failed(rc, err):
        return RuntimeError(
            "decryption failed (rc=%d; wrong passphrase/identity "
            "or corrupted archive): %s" % (rc, err.strip()[:200]))

    try:
        yield proc.stdout
    except BaseException as exc:
        rc, err = finish()
        # A safety rejection (ValueError) must surface as itself,
        # even if aborting the stream also killed the decryptor;
        # a broken/empty tar stream with a dead decryptor is a
        # decryption failure (wrong passphrase yields no output).
        if rc != 0 and isinstance(exc, (tarfile.ReadError,
                                        EOFError)):
            raise failed(rc, err) from exc
        raise
    rc, err = finish()
    if rc != 0:
        raise failed(rc, err)


class _BoundedTarInfo(tarfile.TarInfo):
    """TarInfo that caps extension headers BEFORE tarfile reads
    them into RAM. A PAX/GNU-long header claiming gigabytes is
    otherwise joined in memory by tarfile before _validate_member
    ever sees the member. Legit headers only carry a path and a
    link target, each already capped at 4 KiB."""

    def _proc_pax(self, tarfile_obj):
        if self.type == tarfile.XGLTYPE:
            raise ValueError("unsupported member type: global pax "
                             "header in archive")
        if self.size < 0 or self.size > MAX_PAX_HEADER_BYTES:
            raise ValueError("unsafe path in archive: pax header "
                             "too large")
        return super()._proc_pax(tarfile_obj)

    def _proc_gnulong(self, tarfile_obj):
        if self.size < 0 or self.size > MAX_GNU_LONG_BYTES:
            raise ValueError("unsafe path in archive: gnu long "
                             "name/link too large")
        return super()._proc_gnulong(tarfile_obj)

    def _proc_sparse(self, tarfile_obj):
        raise ValueError("unsupported member type: sparse member "
                         "in archive")


def _validate_member(member, reserved_name=None):
    """Return the member's normalized name or raise ValueError.

    Only regular files, directories and chain-safe symlinks may
    appear. Hardlinks are rejected outright (create() never emits
    them): a hardlink member is just another name for content the
    manifest cannot hash-check under that name.
    """
    name = _normalize_member_name(member.name)
    if name is None:
        raise ValueError("unsafe path in archive: %r" % member.name)
    if reserved_name is not None \
            and name.split("/", 1)[0] == reserved_name:
        raise ValueError("unsafe path in archive: %r collides "
                         "with the restore staging dir" % name)
    if member.size < 0 or member.size > MAX_TOTAL_BYTES:
        raise ValueError("unsafe path in archive: member size "
                         "out of bounds for %r" % name)
    if any(k.startswith("GNU.sparse")
           for k in getattr(member, "pax_headers", {})):
        raise ValueError("unsupported member type: sparse member "
                         "%r" % name)
    if member.islnk():
        raise ValueError("hardlink member rejected: %r" % name)
    if member.isdev() or member.isfifo():
        raise ValueError("device/fifo member rejected: %r" % name)
    if member.issym():
        if member.type != tarfile.SYMTYPE or member.size != 0:
            raise ValueError("unsupported member type: symlink "
                             "with data %r" % name)
        if not _safe_link_target(name, member.linkname):
            raise ValueError("unsafe symlink in archive: %r -> %r"
                             % (name, member.linkname))
    elif member.isdir():
        if member.type != tarfile.DIRTYPE or member.size != 0:
            raise ValueError("unsupported member type: directory "
                             "with data %r" % name)
    elif member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE):
        # isfile() also accepts CONTTYPE/GNUTYPE_SPARSE; neither
        # is ever emitted by create() and sparse expansion is a
        # classic disk-fill vector.
        raise ValueError("unsupported member type: %r" % name)
    return name


# ------------------------------------------------------- dir_fd plumbing
# Every filesystem step of restore is anchored on a directory fd
# and opens each component with O_NOFOLLOW, so no symlink -- from
# the archive, pre-existing in the target, or swapped in mid-run --
# is ever followed. Renames/unlinks act on the final component
# itself, which the kernel never dereferences.
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW \
    | getattr(os, "O_CLOEXEC", 0)


def _parent_fd(root_fd, parts, create_mode=None):
    """Fd for the directory at `parts` under root_fd.

    With create_mode, missing components are mkdir'ed. Returns
    None if a component is missing (only without create_mode).
    Raises ValueError if any component exists but is not a real
    directory (symlink, file, ...).
    """
    cur = os.dup(root_fd)
    try:
        for part in parts:
            if create_mode is not None:
                try:
                    os.mkdir(part, create_mode, dir_fd=cur)
                except FileExistsError:
                    pass
            try:
                nxt = os.open(part, _DIR_FLAGS, dir_fd=cur)
            except FileNotFoundError as exc:
                if create_mode is not None:
                    raise ValueError(
                        "unsafe path component %r vanished during "
                        "restore" % part) from exc
                os.close(cur)
                return None
            except OSError as exc:
                raise ValueError(
                    "unsafe path component %r (symlink or not a "
                    "directory)" % part) from exc
            os.close(cur)
            cur = nxt
        return cur
    except BaseException:
        try:
            os.close(cur)
        except OSError:
            pass
        raise


def _ensure_dirs(root_fd, parts, mode):
    fd = _parent_fd(root_fd, parts, create_mode=mode)
    assert fd is not None
    return fd


def _lstat_at(root_fd, parts):
    """lstat of `parts` under root_fd, or None if any component
    is missing. Intermediate components must be real dirs."""
    parent = _parent_fd(root_fd, parts[:-1])
    if parent is None:
        return None
    try:
        return os.stat(parts[-1], dir_fd=parent,
                       follow_symlinks=False)
    except FileNotFoundError:
        return None
    finally:
        os.close(parent)


def _readlink_at(root_fd, parts):
    parent = _parent_fd(root_fd, parts[:-1])
    if parent is None:
        raise ValueError("symlink vanished during restore check")
    try:
        return os.readlink(parts[-1], dir_fd=parent)
    except OSError as exc:
        raise ValueError("unsafe symlink changed during restore "
                         "check") from exc
    finally:
        os.close(parent)


def _check_link_targets(root_fd, links, restored_dirs,
                        restored_files):
    """Resolve every restored symlink against the target tree.

    Archive links overlay pre-existing entries (they will replace
    them); any other symlink met during resolution is followed
    virtually, component by component, and the walk must never
    climb above the root or hit an absolute target. This closes
    the chain where a restored link points through a pre-existing
    planted symlink (e.g. enlace -> puente/x, puente -> /etc).
    """
    overlay = {tuple(name.split("/")): target
               for name, target in links}
    for name, target in links:
        _resolve_link(root_fd, overlay, restored_dirs,
                      restored_files, name.split("/")[:-1],
                      target, name)


def _resolve_link(root_fd, overlay, restored_dirs, restored_files,
                  start_dir, target, link_name):
    cur = list(start_dir)       # verified real-dir components
    queue = target.split("/")
    idx = 0
    expansions = 0
    while idx < len(queue):
        comp = queue[idx]
        idx += 1
        if comp in ("", "."):
            continue
        if comp == "..":
            if not cur:
                raise ValueError(
                    "symlink escapes target: %r" % link_name)
            cur.pop()
            continue
        cand = tuple(cur + [comp])
        if cand in overlay:
            expansions += 1
            if expansions > 40:
                raise ValueError(
                    "symlink loop in archive: %r" % link_name)
            tgt = overlay[cand]
            if os.path.isabs(tgt):
                raise ValueError(
                    "symlink escapes target: %r" % link_name)
            queue[idx:idx] = tgt.split("/")
            continue
        if cand in restored_dirs:
            cur.append(comp)    # dir restore itself creates
            continue
        if cand in restored_files:
            return              # file restore puts there first,
                                # replacing any planted symlink
        st = _lstat_at(root_fd, cand)
        if st is None:
            return              # dangling below a missing dir
        if stat.S_ISLNK(st.st_mode):
            expansions += 1
            if expansions > 40:
                raise ValueError(
                    "symlink loop through target: %r" % link_name)
            tgt = _readlink_at(root_fd, cand)
            if os.path.isabs(tgt):
                raise ValueError(
                    "symlink escapes target via pre-existing "
                    "link: %r" % link_name)
            queue[idx:idx] = tgt.split("/")
            continue
        if stat.S_ISDIR(st.st_mode):
            cur.append(comp)
            continue
        return                  # file/other: deeper is ENOTDIR


def _parse_manifest(data, expected_backend=None):
    """Validate manifest bytes; return (manifest, expected_files,
    expected_symlinks) with expected_files path -> (size, sha256).
    Anything malformed is a ValueError, never a crash."""
    def no_duplicates(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError("duplicate manifest key")
            obj[key] = value
        return obj

    try:
        manifest = json.loads(data.decode("utf-8"),
                              object_pairs_hook=no_duplicates)
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("invalid backup manifest") from exc
    if not isinstance(manifest, dict) \
            or set(manifest) != {"format", "product", "created_utc",
                                 "backend", "files", "symlinks",
                                 "total_bytes"} \
            or isinstance(manifest.get("format"), bool) \
            or manifest.get("format") != FORMAT_VERSION \
            or manifest.get("product") != "marock-linux" \
            or manifest.get("backend") not in ("age", "gpg") \
            or (expected_backend is not None
                and manifest.get("backend") != expected_backend) \
            or not isinstance(manifest.get("created_utc"), str) \
            or not re.fullmatch(
                r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",
                manifest["created_utc"]):
        raise ValueError("unsupported backup format")
    files = manifest.get("files")
    symlinks = manifest.get("symlinks")
    if not isinstance(files, list) \
            or not isinstance(symlinks, list) \
            or len(files) + len(symlinks) + 1 > MAX_MEMBERS:
        raise ValueError("invalid backup manifest")
    expected = {}
    for entry in files:
        if not isinstance(entry, dict) \
                or set(entry) != {"path", "size", "sha256"}:
            raise ValueError("invalid backup manifest")
        path, size, sha = entry.get("path"), entry.get("size"), \
            entry.get("sha256")
        if not isinstance(path, str) \
                or _normalize_member_name(path) != path \
                or path == MANIFEST_NAME \
                or isinstance(size, bool) \
                or not isinstance(size, int) or size < 0 \
                or size > MAX_TOTAL_BYTES \
                or not isinstance(sha, str) \
                or not re.fullmatch(r"[0-9a-f]{64}", sha) \
                or path in expected:
            raise ValueError("invalid backup manifest file entry")
        expected[path] = (size, sha)
    link_names = set()
    for path in symlinks:
        if not isinstance(path, str) \
                or _normalize_member_name(path) != path \
                or path == MANIFEST_NAME or path in expected \
                or path in link_names:
            raise ValueError("invalid backup manifest symlink")
        link_names.add(path)
    leaves = set(expected) | link_names
    for path in leaves:
        parts = path.split("/")
        if any("/".join(parts[:i]) in leaves
               for i in range(1, len(parts))):
            raise ValueError("manifest paths overlap: %r" % path)
    total = manifest.get("total_bytes")
    if isinstance(total, bool) or not isinstance(total, int) \
            or total < 0 or total > MAX_TOTAL_BYTES \
            or total != sum(s for s, _h in expected.values()):
        raise ValueError("invalid backup manifest total")
    return manifest, expected, link_names


class _HashingReader:
    """File-like wrapper hashing everything read through it, so
    restore streams to disk (no whole-file RAM buffering)."""

    def __init__(self, fh, hasher):
        self._fh, self._h = fh, hasher
        self.count = 0

    def read(self, size=-1):
        data = self._fh.read(size)
        self._h.update(data)
        self.count += len(data)
        return data


def _read_archive_inner(path, passphrase, identity_path, sink=None,
                        reserved_name=None,
                        max_total_bytes=MAX_TOTAL_BYTES,
                        total_limit_error=None):
    manifest, expected, expected_links = None, {}, set()
    hashes, seen_links = {}, set()
    seen, dir_names, leaf_names = set(), set(), set()
    member_count = 0
    if path.endswith(".age"):
        expected_backend = "age"
    elif path.endswith(".gpg"):
        expected_backend = "gpg"
    else:
        raise ValueError("not a Marock backup file "
                         "(.tar.age/.tar.gpg): %s" % path)
    with _decrypt_stream(path, passphrase, identity_path) as stream:
        with tarfile.open(fileobj=stream, mode="r|",
                          tarinfo=_BoundedTarInfo) as tar:
            for member in tar:
                member_count += 1
                if member_count > MAX_MEMBERS:
                    raise ValueError("unsafe path in archive: too "
                                     "many members")
                name = _validate_member(member,
                                        reserved_name=reserved_name)
                member.name = name
                parts = name.split("/")
                ancestors = ["/".join(parts[:i])
                             for i in range(1, len(parts))]
                if any(a in leaf_names for a in ancestors):
                    raise ValueError(
                        "member below a file/symlink: %r" % name)
                if member.isdir():
                    if name in seen or name in leaf_names:
                        raise ValueError(
                            "duplicate member: %r" % name)
                elif name in seen or name in dir_names:
                    # Duplicate, or a leaf where a directory
                    # (explicit or implicit) already stands: the
                    # file-after-symlink / symlink-after-file
                    # type-confusion that follows planted links.
                    raise ValueError("duplicate member: %r" % name)
                seen.add(name)
                dir_names.update(ancestors)
                if member.isdir():
                    dir_names.add(name)
                else:
                    leaf_names.add(name)

                if manifest is None:
                    # Manifest first, as create() writes it: its
                    # sizes/hashes bound everything extracted
                    # afterwards, before a byte reaches staging.
                    if name != MANIFEST_NAME \
                            or not member.isfile():
                        raise ValueError(
                            "archive has no leading %s; not a "
                            "Marock backup" % MANIFEST_NAME)
                    if member.size > MAX_MANIFEST_BYTES:
                        raise ValueError("backup manifest too large")
                    fh = tar.extractfile(member)
                    if fh is None:
                        raise ValueError("unreadable manifest")
                    data = fh.read(MAX_MANIFEST_BYTES + 1)
                    if len(data) != member.size:
                        raise ValueError("invalid backup manifest: "
                                         "truncated")
                    manifest, expected, expected_links = \
                        _parse_manifest(data, expected_backend)
                    if manifest["total_bytes"] > max_total_bytes:
                        raise ValueError(
                            total_limit_error or
                            "unsafe path in archive: total size "
                            "over cap")
                    continue
                if member.isdir():
                    if sink:
                        sink(member, None)
                    continue
                if member.issym():
                    if name not in expected_links:
                        raise ValueError(
                            "symlink not in manifest: %r" % name)
                    seen_links.add(name)
                    if sink:
                        sink(member, None)
                    continue
                if name not in expected:
                    raise ValueError(
                        "file not in manifest: %r" % name)
                if member.size != expected[name][0]:
                    raise ValueError(
                        "size mismatch for %r" % name)
                fh = tar.extractfile(member)
                if fh is None:
                    raise ValueError("unsupported member type: %r"
                                     % name)
                h = hashlib.sha256()
                reader = _HashingReader(fh, h)
                if sink:
                    sink(member, reader)
                for chunk in iter(lambda: reader.read(1 << 20),
                                  b""):
                    pass            # drain if sink stopped early
                if reader.count != member.size:
                    raise ValueError("size mismatch for %r: "
                                     "truncated member" % name)
                hashes[name] = h.hexdigest()
    if manifest is None:
        raise ValueError("archive has no %s; not a Marock backup"
                         % MANIFEST_NAME)
    expected_hashes = {p: sha for p, (_s, sha) in expected.items()}
    if hashes != expected_hashes:
        bad = sorted(set(hashes) ^ set(expected_hashes)) or sorted(
            p for p in expected_hashes
            if hashes.get(p) != expected_hashes[p])
        raise ValueError("manifest hash mismatch for: %s"
                         % ", ".join(bad[:5]))
    if seen_links != expected_links:
        raise ValueError("manifest symlink mismatch for: %s"
                         % ", ".join(sorted(
                             seen_links ^ expected_links)[:5]))
    return manifest, hashes


def _read_archive(path, passphrase, identity_path, sink=None,
                  reserved_name=None,
                  max_total_bytes=MAX_TOTAL_BYTES,
                  total_limit_error=None):
    """Decrypt + walk tar. sink(member, fileobj_or_None) optional.
    Returns (manifest, {arcname: sha256}) verifying content hashes.
    A malformed tar from a decryptor that exited 0 is an invalid
    archive (ValueError); a dead decryptor stays a decryption
    failure (RuntimeError from _spawn_decryptor)."""
    try:
        return _read_archive_inner(
            path, passphrase, identity_path, sink=sink,
            reserved_name=reserved_name,
            max_total_bytes=max_total_bytes,
            total_limit_error=total_limit_error)
    except (tarfile.TarError, EOFError) as exc:
        raise ValueError("unsupported member type: malformed "
                         "archive") from exc


def verify(path, passphrase=None, identity_path=None):
    manifest, hashes = _read_archive(path, passphrase, identity_path)
    return {"ok": True, "path": path, "backend": manifest["backend"],
            "created_utc": manifest["created_utc"],
            "files": len(hashes),
            "total_bytes": manifest["total_bytes"],
            "manifest_verified": True}


def list_contents(path, passphrase=None, identity_path=None):
    manifest, _hashes = _read_archive(path, passphrase, identity_path)
    return {"ok": True, "created_utc": manifest["created_utc"],
            "backend": manifest["backend"],
            "files": manifest["files"],
            "symlinks": manifest.get("symlinks", []),
            "total_bytes": manifest["total_bytes"]}


# ----------------------------------------------------------------- restore
def _preflight_target(target_fd, written):
    """Check every destination before anything moves: parents
    must be real directories (a pre-existing symlink parent would
    redirect the restore outside the target), the final component
    must not be a real directory. Returns existing names that
    would be overwritten."""
    collisions = []
    for name in written:
        parts = name.split("/")
        parent = _parent_fd(target_fd, parts[:-1])
        if parent is None:
            continue            # parents will be created fresh
        try:
            st = os.stat(parts[-1], dir_fd=parent,
                         follow_symlinks=False)
        except FileNotFoundError:
            continue
        finally:
            os.close(parent)
        if stat.S_ISDIR(st.st_mode):
            raise ValueError(
                "cannot overwrite directory in target: %r" % name)
        collisions.append(name)
    return collisions


def _move_into_place(staging_fd, target_fd, name):
    parts = name.split("/")
    src_parent = _parent_fd(staging_fd, parts[:-1])
    if src_parent is None:
        raise ValueError("staged file vanished: %r" % name)
    try:
        dst_parent = _ensure_dirs(target_fd, parts[:-1], 0o755)
        try:
            os.rename(parts[-1], parts[-1],
                      src_dir_fd=src_parent, dst_dir_fd=dst_parent)
        finally:
            os.close(dst_parent)
    finally:
        os.close(src_parent)


def _create_staging(target_fd):
    """Random 0700 staging dir created under the pinned target
    fd (never by path, so a swapped target path cannot redirect
    extraction). Returns (name, fd); the name is reserved: an
    archive member using it is rejected in _validate_member."""
    for _ in range(100):
        name = ".marock-restore-" + secrets.token_hex(8)
        try:
            os.mkdir(name, 0o700, dir_fd=target_fd)
        except FileExistsError:
            continue
        try:
            return name, os.open(name, _DIR_FLAGS,
                                 dir_fd=target_fd)
        except BaseException:
            try:
                os.rmdir(name, dir_fd=target_fd)
            except OSError:
                pass
            raise
    raise OSError("cannot create restore staging directory")


def _listdir_fd(fd):
    # A directory fd opened before entries were created can
    # report an empty listing until rewound (overlayfs getdents
    # cookie); lseek to 0 makes the listing current.
    try:
        os.lseek(fd, 0, os.SEEK_SET)
    except OSError:
        pass
    return os.listdir(fd)


def _empty_dir(root_fd):
    """Best-effort recursive emptying anchored on fds: symlinks
    are unlinked themselves, never followed, and a component
    swapped mid-cleanup cannot redirect deletion outside."""
    stack = [(root_fd, iter(_listdir_fd(root_fd)), None, None)]
    while stack:
        fd, entries, parent_fd, name = stack[-1]
        try:
            entry = next(entries)
        except StopIteration:
            stack.pop()
            if parent_fd is not None:
                os.close(fd)
                try:
                    os.rmdir(name, dir_fd=parent_fd)
                except OSError:
                    pass
            continue
        try:
            st = os.stat(entry, dir_fd=fd, follow_symlinks=False)
        except OSError:
            continue
        if stat.S_ISDIR(st.st_mode):
            try:
                child = os.open(entry, _DIR_FLAGS, dir_fd=fd)
                child_entries = iter(_listdir_fd(child))
            except OSError:
                try:
                    os.unlink(entry, dir_fd=fd)
                except OSError:
                    pass
                continue
            stack.append((child, child_entries, fd, entry))
        else:
            try:
                os.unlink(entry, dir_fd=fd)
            except OSError:
                pass


def _remove_staging(target_fd, name, staging_fd):
    try:
        _empty_dir(staging_fd)
    except OSError:
        pass
    try:
        # Only rmdir the name if it still is the inode we pinned;
        # a replacement planted by a racer is not ours to delete.
        st = os.stat(name, dir_fd=target_fd, follow_symlinks=False)
        fst = os.fstat(staging_fd)
        if stat.S_ISDIR(st.st_mode) \
                and (st.st_dev, st.st_ino) == (fst.st_dev,
                                               fst.st_ino):
            os.rmdir(name, dir_fd=target_fd)
    except OSError:
        pass
    finally:
        os.close(staging_fd)


def restore(path, target_dir, passphrase=None, identity_path=None,
            confirm=None):
    """Restore into target_dir (persistence mountpoint). Staging +
    hash verification first; existing files need confirm="RESTAURAR"."""
    if not os.path.isdir(target_dir):
        raise ValueError("target is not a directory: %s" % target_dir)
    # The root itself is the operator's chosen destination (may
    # legitimately be a symlink to the mountpoint); pin it once,
    # then everything below it -- staging included -- is walked
    # O_NOFOLLOW from this fd.
    target_fd = os.open(target_dir,
                        os.O_RDONLY | os.O_DIRECTORY
                        | getattr(os, "O_CLOEXEC", 0))
    try:
        staging_name, staging_fd = _create_staging(target_fd)
    except BaseException:
        os.close(target_fd)
        raise
    files, links = [], []       # links: (name, target), deferred

    def sink(member, fh):
        parts = member.name.split("/")
        if member.isdir():
            os.close(_ensure_dirs(staging_fd, parts, 0o700))
        elif member.issym():
            # Deferred until every file is extracted and hashes
            # verified: no file is ever written through, under,
            # or over a restored symlink.
            links.append((member.name, member.linkname))
        else:
            parent = _ensure_dirs(staging_fd, parts[:-1], 0o700)
            try:
                fd = os.open(parts[-1],
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | os.O_NOFOLLOW
                             | getattr(os, "O_CLOEXEC", 0),
                             0o600, dir_fd=parent)
            except FileExistsError as exc:
                raise ValueError("duplicate member: %r"
                                 % member.name) from exc
            finally:
                os.close(parent)
            with os.fdopen(fd, "wb") as out:
                shutil.copyfileobj(fh, out)
                out.flush()
                os.fchmod(out.fileno(), member.mode & 0o777)
            files.append(member.name)

    try:
        # Staging lives on the target filesystem and duplicates
        # the restored bytes until the move: refuse up front (at
        # manifest time, before extracting) what cannot fit.
        free = shutil.disk_usage(target_dir).free
        staging_limit = max(0, free - (16 << 20))
        if staging_limit < MAX_TOTAL_BYTES:
            max_total = staging_limit
            limit_error = ("not enough free space in target for "
                           "restore staging")
        else:
            max_total = MAX_TOTAL_BYTES
            limit_error = None
        manifest, _ = _read_archive(
            path, passphrase, identity_path, sink=sink,
            reserved_name=staging_name, max_total_bytes=max_total,
            total_limit_error=limit_error)
        # Materialize symlinks in staging only now. A link whose
        # parent is another link, or whose name is a directory
        # created for a file below it, fails here (O_NOFOLLOW /
        # EEXIST) with the target still untouched.
        for name, target in links:
            parts = name.split("/")
            parent = _ensure_dirs(staging_fd, parts[:-1], 0o700)
            try:
                os.symlink(target, parts[-1], dir_fd=parent)
            except FileExistsError as exc:
                raise ValueError(
                    "symlink collides with restored path: %r"
                    % name) from exc
            finally:
                os.close(parent)

        written = files + [name for name, _t in links]
        collisions = _preflight_target(target_fd, written)
        if collisions and confirm != "RESTAURAR":
            raise ValueError(
                "%d file(s) already exist in target (e.g. %s); "
                'pass confirm="RESTAURAR" to overwrite'
                % (len(collisions), collisions[0]))
        restored_dirs = {
            tuple(name.split("/")[:i])
            for name in written
            for i in range(1, len(name.split("/")))}
        _check_link_targets(
            target_fd, links, restored_dirs,
            {tuple(name.split("/")) for name in files})
        # Files first, symlinks last; rename(2) replaces a
        # pre-existing final symlink itself, never its target.
        for name in written:
            _move_into_place(staging_fd, target_fd, name)
    finally:
        _remove_staging(target_fd, staging_name, staging_fd)
        os.close(target_fd)
    return {"ok": True, "target": target_dir,
            "files_restored": len(manifest["files"]),
            "created_utc": manifest["created_utc"],
            "manifest_verified": True}


# ------------------------------------------------------------------- prune
def prune(dest_dir, keep, confirm=None):
    """Keep the `keep` newest Marock backups in dest_dir, delete rest.
    Only files matching the strict backup name pattern are touched."""
    if confirm != "PODAR":
        raise ValueError('prune requires confirm="PODAR"')
    if isinstance(keep, bool) or not isinstance(keep, int) or keep < 1:
        raise ValueError("keep must be an int >= 1")
    names = sorted(n for n in os.listdir(dest_dir)
                   if BACKUP_NAME_RE.match(n))
    doomed = names[:-keep] if len(names) > keep else []
    for name in doomed:
        os.unlink(os.path.join(dest_dir, name))
    return {"ok": True, "kept": names[-keep:], "deleted": doomed}


# ------------------------------------------------------- daemon/GUI layer
# Wiring contract for marock-agentd + marock-control. The daemon
# registers exactly these actions, with PARAM_ALLOWLIST = params,
# SECRET_ACTIONS += every action with secret=True (passphrase guessing
# through verify/restore must be rate-limited), READONLY_ACTIONS +=
# backup_status/verify/list (they must not hold MUTATION_LOCK; the
# _OP_LOCK below serializes them against create/restore/prune), and
# the rest go through MUTATION_LOCK as usual. Confirm words are
# checked by handle() again even if the daemon pre-checks them.
ALLOWED_ROOT = "/media/amnesia"
MAX_LIST_ENTRIES = 500
MAX_KEEP = 100
_IDENTITY_NAME_RE = re.compile(r"^marock-[A-Za-z0-9._-]{1,64}\.txt\Z")
DAEMON_ACTIONS = {
    "backup_status": {"params": (), "confirm": None,
                      "secret": False, "mutating": False},
    "backup_create": {"params": ("dest_dir", "passphrase", "recipient"),
                      "confirm": None,
                      "secret": True, "mutating": True},
    "backup_verify": {"params": ("path", "passphrase", "identity_path"),
                      "confirm": None,
                      "secret": True, "mutating": False},
    "backup_list": {"params": ("path", "passphrase", "identity_path"),
                    "confirm": None,
                    "secret": True, "mutating": False},
    "backup_restore": {"params": ("path", "passphrase", "identity_path",
                                  "confirm"),
                       "confirm": "RESTAURAR",
                       "secret": True, "mutating": True},
    "backup_prune": {"params": ("dest_dir", "keep", "confirm"),
                     "confirm": "PODAR",
                     "secret": False, "mutating": True},
}
# One heavy backup operation at a time, whatever the daemon locks do:
# parallel gpg/age streams are a CPU/disk DoS and a restore racing a
# create of the same volume must never interleave.
_OP_LOCK = threading.Lock()


class _Reject(Exception):
    """Validation failure carrying a stable code + safe message."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def _error(code, message):
    # The daemon forwards only the "error" string to the GUI, so the
    # stable machine-readable code rides as its prefix; "code" is for
    # direct handle() callers/tests. Neither field ever contains a
    # path, a member name, tool stderr or a secret value.
    return {"ok": False, "code": code,
            "error": "%s: %s" % (code, message)}


def _v_str(params, name, required=True, max_len=4096):
    value = params.get(name)
    if value is None:
        if required:
            raise _Reject("invalid_params",
                          "falta el parámetro %s" % name)
        return None
    if not isinstance(value, str) or not 1 <= len(value) <= max_len \
            or any(ord(c) < 0x20 or ord(c) == 0x7f for c in value):
        raise _Reject("invalid_params",
                      "parámetro %s inválido" % name)
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise _Reject("invalid_params",
                      "parámetro %s inválido" % name) from None
    return value


def _confined(value, allowed_root, kind):
    """Canonical path for dest_dir (root/<volume>) or a file directly
    inside it (root/<volume>/<name>); nothing else is reachable as
    root through the daemon. Symlinks (final or volume component)
    are rejected, matching the name-pinned AppArmor grant."""
    if not os.path.isabs(value) or ".." in value.split("/"):
        raise _Reject("path_not_allowed",
                      "la ruta debe estar en el segundo dispositivo "
                      "montado (/media/amnesia/<volumen>)")
    real = os.path.realpath(value)
    root = os.path.realpath(allowed_root)
    parts = os.path.relpath(real, root).split(os.sep)
    want = 1 if kind == "dir" else 2
    if len(parts) != want or parts[0] in (".", "..", ""):
        raise _Reject("path_not_allowed",
                      "la ruta debe estar en el segundo dispositivo "
                      "montado (/media/amnesia/<volumen>)")
    try:
        st = os.lstat(value)
        parent_st = os.lstat(os.path.dirname(
            os.path.normpath(value))) if kind == "file" else None
    except OSError:
        raise _Reject("not_found",
                      "destino o archivo no encontrado") from None
    if stat.S_ISLNK(st.st_mode) or (parent_st is not None
                                     and stat.S_ISLNK(parent_st.st_mode)):
        raise _Reject("path_not_allowed",
                      "no se aceptan enlaces simbólicos")
    if kind == "dir" and not stat.S_ISDIR(st.st_mode):
        raise _Reject("not_found", "el destino no es una carpeta")
    if kind == "file" and not stat.S_ISREG(st.st_mode):
        raise _Reject("not_found", "el archivo no es regular")
    return real


def _backup_path(params, allowed_root):
    path = _confined(_v_str(params, "path"), allowed_root, "file")
    if not BACKUP_NAME_RE.match(os.path.basename(path)):
        raise _Reject("invalid_backup_file",
                      "no es un archivo de copia de Marock "
                      "(marock-backup-AAAAMMDD-HHMMSS.tar.gpg/.age)")
    return path


def _decrypt_credential(params, path, allowed_root):
    """Exactly the credential the extension needs, never both: a
    passphrase sent for an age file (or an identity for gpg) is a
    caller bug and must not be silently ignored."""
    passphrase = _v_str(params, "passphrase", required=False,
                        max_len=1024)
    identity = _v_str(params, "identity_path", required=False)
    if path.endswith(".gpg"):
        if identity is not None:
            raise _Reject("invalid_params",
                          "una copia .gpg usa frase de paso, no "
                          "archivo de identidad")
        if passphrase is None:
            raise _Reject("credential_required",
                          "esta copia necesita su frase de paso")
        return passphrase, None
    if passphrase is not None:
        raise _Reject("invalid_params",
                      "una copia .age usa archivo de identidad, no "
                      "frase de paso")
    if identity is None:
        raise _Reject("credential_required",
                      "esta copia necesita el archivo de identidad "
                      "age (marock-*.txt en el segundo dispositivo)")
    identity = _confined(identity, allowed_root, "file")
    if not _IDENTITY_NAME_RE.match(os.path.basename(identity)) \
            or not 1 <= os.path.getsize(identity) <= 65536:
        raise _Reject("invalid_identity",
                      "identidad age inválida: debe llamarse "
                      "marock-*.txt y estar en el segundo dispositivo")
    return None, identity


def _safe_error(exc):
    """Map a core exception to (code, message) WITHOUT echoing it:
    core messages carry paths, member names and tool stderr."""
    if isinstance(exc, OSError):
        if exc.errno == 28:                       # ENOSPC
            return _error("no_space",
                          "no hay espacio libre suficiente en el "
                          "destino")
        if exc.errno in (1, 13):                  # EPERM/EACCES
            return _error("permission_denied",
                          "sin permiso sobre el destino o el archivo")
        return _error("backup_failed",
                      "la operación de copia falló")
    if isinstance(exc, tarfile.TarError):
        return _error("invalid_archive",
                      "archivo de copia inválido o manipulado; "
                      "no se tocó nada")
    text = str(exc).lower()
    table = (
        (("already exist in target",
          "cannot overwrite directory"), "restore_collision",
         "ya existen archivos en la persistencia; confirma "
         "RESTAURAR para sobrescribirlos"),
        (("decryption failed",), "decrypt_failed",
         "frase o identidad incorrecta, o archivo corrupto"),
        (("encryption failed",), "encrypt_failed",
         "el cifrado falló; no se creó ninguna copia"),
        (("passphrase must be at least", "predictable word",
          "too repetitive", "character classes"), "weak_passphrase",
         "frase de respaldo débil: usa al menos %d caracteres con "
         "3 tipos de caracteres (o 20+), distinta de las demás "
         "frases" % MIN_PASSPHRASE),
        (("not enough free space", "persistence too large"),
         "no_space",
         "no hay espacio libre suficiente en el destino"),
        (("destination inside",), "dest_inside_source",
         "el destino está dentro de la propia persistencia; usa un "
         "segundo dispositivo"),
        (("persistence not unlocked", "target is not a directory"),
         "persistence_locked",
         "la persistencia no está desbloqueada"),
        (("backup already exists",), "backup_exists",
         "ya existe una copia con ese nombre; espera un segundo y "
         "reintenta"),
        (("unsafe path", "unsafe symlink", "unsupported member",
          "hash mismatch", "no marock-backup-manifest",
          "no leading", "unsupported backup format", "manifest",
          "duplicate member", "not in manifest", "size mismatch",
          "member below", "hardlink", "device/fifo", "vanished",
          "symlink escapes", "symlink loop", "symlink collides",
          "symlink changed"),
         "invalid_archive",
         "archivo de copia inválido o manipulado; no se tocó nada"),
        (("invalid age recipient",), "invalid_recipient",
         "destinatario age inválido (debe ser age1…)"),
        (("age not installed", "gpg not installed"),
         "backend_unavailable",
         "el cifrador pedido no está instalado en esta imagen"),
        (("provide recipient", "needs identity", "needs passphrase"),
         "credential_required",
         "falta la frase de paso o el destinatario/identidad"),
        (("not a marock backup file",), "invalid_backup_file",
         "no es un archivo de copia de Marock (.tar.gpg/.tar.age)"),
        (("not a directory", "file not found"), "not_found",
         "destino o archivo no encontrado"),
        (("requires confirm",), "confirm_required",
         "falta la confirmación explícita"),
        (("keep must",), "invalid_params",
         "keep debe ser un entero entre 1 y %d" % MAX_KEEP),
    )
    for needles, code, message in table:
        if any(n in text for n in needles):
            return _error(code, message)
    return _error("backup_failed", "la operación de copia falló")


def _data(result):
    return {"ok": True, "data": result}


def handle(action, params=None, *, allowed_root=ALLOWED_ROOT,
           source=DEFAULT_SOURCE, s2k_count=S2K_COUNT,
           which=shutil.which):
    """Daemon dispatcher. Returns {"ok": True, "data": {...}} or
    {"ok": False, "code": ..., "error": "<code>: <mensaje>"}.
    Keyword overrides exist for tests only; the daemon passes none,
    so paths stay confined to ALLOWED_ROOT and restore always targets
    DEFAULT_SOURCE."""
    spec = DAEMON_ACTIONS.get(action) \
        if isinstance(action, str) else None
    if spec is None:
        return _error("unknown_action", "acción de copia desconocida")
    if params is None:
        params = {}
    if not isinstance(params, dict) \
            or set(params) - set(spec["params"]):
        return _error("invalid_params", "parámetros inválidos")
    if spec["confirm"] is not None \
            and params.get("confirm") != spec["confirm"]:
        return _error(
            "confirm_required",
            'esta acción exige confirm="%s"' % spec["confirm"])
    if action != "backup_status" and not _OP_LOCK.acquire(False):
        return _error("backup_busy",
                      "ya hay una operación de copia en curso")
    try:
        if action == "backup_status":
            st = status(source=source, which=which)
            return _data({
                "source_present": st["source_present"],
                "source_nonempty": st["source_nonempty"],
                "backends": {name: bool(path)
                             for name, path in st["tools"].items()},
                "preferred_backend": st["preferred_backend"],
                "estimate": st["estimate"],
                "allowed_root": ALLOWED_ROOT,
                "confirm_words": {
                    name: s["confirm"] for name, s in
                    DAEMON_ACTIONS.items() if s["confirm"]},
            })
        if action == "backup_create":
            dest = _confined(_v_str(params, "dest_dir"),
                             allowed_root, "dir")
            passphrase = _v_str(params, "passphrase", required=False,
                                max_len=1024)
            recipient = _v_str(params, "recipient", required=False,
                               max_len=128)
            if bool(passphrase) == bool(recipient):
                raise _Reject(
                    "credential_required",
                    "elige frase de paso (GPG) o destinatario age, "
                    "solo uno")
            r = create(dest, passphrase=passphrase,
                       recipient=recipient, source=source,
                       which=which, s2k_count=s2k_count)
            return _data({"name": os.path.basename(r["path"]),
                          "backend": r["backend"],
                          "files": r["files"],
                          "total_bytes": r["total_bytes"],
                          "archive_bytes": r["archive_bytes"],
                          "archive_sha256": r["archive_sha256"]})
        if action in ("backup_verify", "backup_list",
                      "backup_restore"):
            path = _backup_path(params, allowed_root)
            passphrase, identity = _decrypt_credential(
                params, path, allowed_root)
            if action == "backup_verify":
                r = verify(path, passphrase=passphrase,
                           identity_path=identity)
                return _data({"name": os.path.basename(path),
                              "backend": r["backend"],
                              "created_utc": r["created_utc"],
                              "files": r["files"],
                              "total_bytes": r["total_bytes"],
                              "manifest_verified": True})
            if action == "backup_list":
                r = list_contents(path, passphrase=passphrase,
                                  identity_path=identity)
                files = [{"path": f["path"], "size": f["size"]}
                         for f in r["files"][:MAX_LIST_ENTRIES]]
                return _data({"name": os.path.basename(path),
                              "backend": r["backend"],
                              "created_utc": r["created_utc"],
                              "files": files,
                              "files_total": len(r["files"]),
                              "truncated":
                                  len(r["files"]) > len(files),
                              "symlinks":
                                  r["symlinks"][:MAX_LIST_ENTRIES],
                              "total_bytes": r["total_bytes"]})
            if not os.path.isdir(source):
                raise _Reject("persistence_locked",
                              "la persistencia no está desbloqueada")
            r = restore(path, source, passphrase=passphrase,
                        identity_path=identity, confirm="RESTAURAR")
            return _data({"name": os.path.basename(path),
                          "files_restored": r["files_restored"],
                          "created_utc": r["created_utc"],
                          "manifest_verified": True})
        # backup_prune (confirm already checked above)
        dest = _confined(_v_str(params, "dest_dir"), allowed_root,
                         "dir")
        keep = params.get("keep")
        if isinstance(keep, bool) or not isinstance(keep, int) \
                or not 1 <= keep <= MAX_KEEP:
            raise _Reject("invalid_params",
                          "keep debe ser un entero entre 1 y %d"
                          % MAX_KEEP)
        return _data(prune(dest, keep, confirm="PODAR"))
    except _Reject as exc:
        return _error(exc.code, exc.message)
    except (ValueError, RuntimeError, OSError,
            tarfile.TarError) as exc:
        return _safe_error(exc)
    except Exception:            # never leak internals to the GUI
        return _error("backup_failed", "la operación de copia falló")
    finally:
        if action != "backup_status":
            try:
                _OP_LOCK.release()
            except RuntimeError:
                pass             # busy path: lock was never ours
