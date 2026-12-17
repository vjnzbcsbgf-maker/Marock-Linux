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
  * Restore is paranoid: members with absolute paths, "..", device/
    fifo types, or symlinks escaping the target are rejected; files
    are extracted to a staging dir inside the target and only moved
    into place after the decryptor exits 0 AND every manifest hash
    matches. A wrong passphrase or tampered archive leaves the target
    untouched (staging is removed).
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

Daemon integration (marock-agentd, integrator adds these actions):
  backup_status   -> status()
  backup_create{dest_dir, passphrase?, recipient?} -> create(...)
  backup_verify{path, passphrase?, identity_path?} -> verify(...)
  backup_list{path, passphrase?, identity_path?}   -> list_contents(...)
  backup_restore{path, target_dir, passphrase?, identity_path?,
                 confirm} -> restore(...)
  backup_prune{dest_dir, keep, confirm} -> prune(...)
GUI hook: marock-control "Copia de seguridad" page: tool status,
dest picker (second USB), passphrase x2 or age recipient field,
create/verify/restore with progress note (size estimate from
status/estimate), and the docs warnings verbatim.
"""

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone

DEFAULT_SOURCE = "/live/persistence/marock"
MANIFEST_NAME = "marock-backup-manifest.json"
FORMAT_VERSION = 1
MIN_PASSPHRASE = 14
# GnuPG S2K maximum count; ~tens of ms..seconds depending on CPU.
S2K_COUNT = 65011712
AGE_RECIPIENT_RE = re.compile(r"^age1[0-9a-z]{58}$")
BACKUP_NAME_RE = re.compile(
    r"^marock-backup-\d{8}-\d{6}\.tar\.(age|gpg)$")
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


def tools(which=shutil.which):
    return {"age": which("age"), "gpg": which("gpg")}


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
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
            if os.path.islink(path):
                target = os.readlink(path)
                if os.path.isabs(target):
                    continue          # absolute symlink: skip, unsafe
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
        return ["age", "-d", "-i", identity_path, path]
    if path.endswith(".gpg"):
        if not passphrase:
            raise ValueError("gpg backup needs passphrase")
        return ["gpg", "--batch", "--yes", "--pinentry-mode",
                "loopback", "--passphrase-file", keyfile_path,
                "--decrypt", path]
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

    def run(keyfile_path):
        argv = _encryptor_argv(backend, passphrase, recipient,
                               keyfile_path, s2k_count,
                               executable=t[backend])
        with open(part, "wb") as out:
            os.fchmod(out.fileno(), 0o600)
            proc = subprocess.Popen(argv, stdin=subprocess.PIPE,
                                    stdout=out,
                                    stderr=subprocess.PIPE)
            try:
                with tarfile.open(fileobj=proc.stdin, mode="w|") as tar:
                    info = tarfile.TarInfo(MANIFEST_NAME)
                    info.size = len(manifest_bytes)
                    info.mtime = int(time.time())
                    info.mode = 0o600
                    tar.addfile(info, io.BytesIO(manifest_bytes))
                    for path, arc, size in entries:
                        tar.add(path, arcname=arc, recursive=False)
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
        if backend == "gpg":
            with _keyfile(passphrase) as key:
                run(key)
        else:
            run(None)
        os.replace(part, final)
    except BaseException:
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
    if path.endswith(".gpg"):
        with _keyfile(passphrase or "") as key:
            argv = _decryptor_argv(path, passphrase, identity_path, key)
            yield from _spawn_decryptor(argv)
    else:
        argv = _decryptor_argv(path, passphrase, identity_path, None)
        yield from _spawn_decryptor(argv)


def _spawn_decryptor(argv):
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)
    try:
        yield proc.stdout
    finally:
        try:
            proc.stdout.close()
        except OSError:
            pass
        err = proc.stderr.read().decode("utf-8", "replace")
        proc.stderr.close()
        rc = proc.wait()
        if rc != 0:
            raise RuntimeError(
                "decryption failed (rc=%d; wrong passphrase/identity "
                "or corrupted archive): %s" % (rc, err.strip()[:200]))


def _safe_member(member):
    name = member.name
    if name.startswith("/") or name.startswith("\\"):
        return False
    parts = name.replace("\\", "/").split("/")
    if any(p in ("", "..") for p in parts):
        return False
    if member.isdev() or member.isfifo():
        return False
    if member.issym() or member.islnk():
        target = member.linkname
        if os.path.isabs(target):
            return False
        joined = os.path.normpath(os.path.join(
            os.path.dirname(name), target))
        if joined.startswith("..") or os.path.isabs(joined):
            return False
    return True


class _HashingReader:
    """File-like wrapper hashing everything read through it, so
    restore streams to disk (no whole-file RAM buffering)."""

    def __init__(self, fh, hasher):
        self._fh, self._h = fh, hasher

    def read(self, size=-1):
        data = self._fh.read(size)
        self._h.update(data)
        return data


def _read_archive(path, passphrase, identity_path, sink=None):
    """Decrypt + walk tar. sink(member, fileobj_or_None) optional.
    Returns (manifest, {arcname: sha256}) verifying content hashes."""
    manifest, hashes = None, {}
    with _decrypt_stream(path, passphrase, identity_path) as stream:
        with tarfile.open(fileobj=stream, mode="r|") as tar:
            for member in tar:
                if not _safe_member(member):
                    raise ValueError("unsafe path in archive: %r"
                                     % member.name)
                if member.isdir():
                    if sink:
                        sink(member, None)
                    continue
                if member.issym() or member.islnk():
                    if sink:
                        sink(member, None)
                    continue
                if not member.isfile():
                    raise ValueError("unsupported member type: %r"
                                     % member.name)
                fh = tar.extractfile(member)
                if member.name == MANIFEST_NAME:
                    manifest = json.loads(fh.read().decode("utf-8"))
                    continue
                if fh is None:
                    raise ValueError("unsupported member type: %r"
                                     % member.name)
                h = hashlib.sha256()
                if sink:
                    sink(member, _HashingReader(fh, h))
                    for chunk in iter(lambda: fh.read(1 << 20), b""):
                        h.update(chunk)   # drain if sink stopped early
                else:
                    for chunk in iter(lambda: fh.read(1 << 20), b""):
                        h.update(chunk)
                hashes[member.name] = h.hexdigest()
    if manifest is None:
        raise ValueError("archive has no %s; not a Marock backup"
                         % MANIFEST_NAME)
    if manifest.get("format") != FORMAT_VERSION \
            or manifest.get("product") != "marock-linux":
        raise ValueError("unsupported backup format")
    expected = {f["path"]: f["sha256"] for f in manifest["files"]}
    if hashes != expected:
        bad = sorted(set(hashes) ^ set(expected)) or sorted(
            p for p in expected if hashes.get(p) != expected[p])
        raise ValueError("manifest hash mismatch for: %s"
                         % ", ".join(bad[:5]))
    return manifest, hashes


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
def restore(path, target_dir, passphrase=None, identity_path=None,
            confirm=None):
    """Restore into target_dir (persistence mountpoint). Staging +
    hash verification first; existing files need confirm="RESTAURAR"."""
    if not os.path.isdir(target_dir):
        raise ValueError("target is not a directory: %s" % target_dir)
    staging = tempfile.mkdtemp(prefix=".marock-restore-",
                               dir=target_dir)
    written = []

    def sink(member, fh):
        dest = os.path.join(staging, member.name)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        if member.isdir():
            os.makedirs(dest, exist_ok=True)
        elif member.issym() or member.islnk():
            if os.path.lexists(dest):
                os.unlink(dest)
            os.symlink(member.linkname, dest)
            written.append(member.name)
        else:
            with open(dest, "wb") as out:
                shutil.copyfileobj(fh, out)
            os.chmod(dest, member.mode & 0o777)
            written.append(member.name)

    try:
        manifest, _ = _read_archive(path, passphrase, identity_path,
                                    sink=sink)
        collisions = [n for n in written
                      if os.path.lexists(os.path.join(target_dir, n))]
        if collisions and confirm != "RESTAURAR":
            raise ValueError(
                "%d file(s) already exist in target (e.g. %s); "
                'pass confirm="RESTAURAR" to overwrite'
                % (len(collisions), collisions[0]))
        for name in written:
            src = os.path.join(staging, name)
            dst = os.path.join(target_dir, name)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            if os.path.lexists(dst) and not os.path.isdir(dst):
                os.unlink(dst)
            os.replace(src, dst)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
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
