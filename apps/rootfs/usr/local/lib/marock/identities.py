# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Marock identity profiles (GrapheneOS-style, live-OS honest limits).

Each identity is an isolated home subtree with its own encrypted vault
(scrypt + ChaCha20 + HMAC-SHA256 encrypt-then-MAC, stdlib only) holding
notes/metadata, plus separate app-data directories (Tor Browser profile
dir, downloads, documents) under ~/Identidades/<name>/ when unlocked.
Vaults persist only inside already-unlocked encrypted persistence
(/live/persistence/marock/identities); otherwise session-only RAM.

Honest limits vs GrapheneOS user profiles: this is NOT a separate OS
user/session with kernel-enforced app sandboxing. All identities share
the amnesia uid, kernel, Tor daemon and network namespace; separation
is filesystem + vault encryption + separate browser profile dirs.
Circuit separation per identity is best-effort via Tor Browser's own
profile isolation, not a separate Tor daemon. Secure delete overwrites
the vault file; on flash/overlay media that is best-effort, not a
physical guarantee.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import stat

PERSIST_DIR = "/live/persistence/marock/identities"
SESSION_DIR = "/run/marock/identities"
HOME_BASE = "/home/amnesia/Identidades"
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _\-]{0,39}\Z")
MAX_VAULT = 1_000_000
SCRYPT_N = 2 ** 15


def _base():
    if os.path.isdir("/live/persistence/marock"):
        return PERSIST_DIR, True
    return SESSION_DIR, False


def _chacha20(key, nonce, data):
    def rotl(v, n):
        return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF

    def qr(x, a, b, c, d):
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = rotl(x[d] ^ x[a], 16)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = rotl(x[b] ^ x[c], 12)
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = rotl(x[d] ^ x[a], 8)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = rotl(x[b] ^ x[c], 7)

    consts = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    kw = [int.from_bytes(key[i:i + 4], "little") for i in range(0, 32, 4)]
    nw = [int.from_bytes(nonce[i:i + 4], "little") for i in range(0, 12, 4)]
    out = bytearray()
    counter = 0
    for off in range(0, len(data), 64):
        state = consts + kw + [counter] + nw
        work = state[:]
        for _ in range(10):
            qr(work, 0, 4, 8, 12); qr(work, 1, 5, 9, 13)
            qr(work, 2, 6, 10, 14); qr(work, 3, 7, 11, 15)
            qr(work, 0, 5, 10, 15); qr(work, 1, 6, 11, 12)
            qr(work, 2, 7, 8, 13); qr(work, 3, 4, 9, 14)
        block = b"".join(((work[i] + state[i]) & 0xFFFFFFFF).to_bytes(4, "little")
                         for i in range(16))
        chunk = data[off:off + 64]
        out += bytes(a ^ b for a, b in zip(chunk, block))
        counter += 1
    return bytes(out)


def _keys(passphrase, salt):
    material = hashlib.scrypt(passphrase.encode(), salt=salt, n=SCRYPT_N,
                              r=8, p=1, dklen=32, maxmem=64 * 1024 * 1024)
    enc = hmac.new(material, b"marock-identity-enc-v1", hashlib.sha256).digest()
    mac = hmac.new(material, b"marock-identity-mac-v1", hashlib.sha256).digest()
    return enc, mac


def _vault_path(name):
    if not NAME_RE.match(name or ""):
        raise ValueError("nombre de identidad inválido")
    base, _ = _base()
    return os.path.join(base, name + ".vault.json")


def list_identities():
    base, persistent = _base()
    names = []
    if os.path.isdir(base):
        names = sorted(f[:-11] for f in os.listdir(base)
                       if f.endswith(".vault.json"))
    return {"ok": True, "identities": names, "persistent": persistent,
            "limits": "misma sesión uid/Tor; separación de archivos y "
                      "vault cifrada, no usuario OS separado"}


def create(name, passphrase, notes=""):
    if not passphrase or len(passphrase) < 10:
        raise ValueError("contraseña de identidad: mínimo 10 caracteres")
    path = _vault_path(name)
    if os.path.exists(path):
        raise ValueError("la identidad ya existe")
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    enc, mac = _keys(passphrase, salt)
    plain = json.dumps({"name": name, "notes": notes}).encode()
    ct = _chacha20(enc, nonce, plain)
    tag = hmac.new(mac, salt + nonce + ct, hashlib.sha256).digest()
    env = {"v": 1, "kdf": "scrypt", "n": SCRYPT_N,
           "salt": base64.b64encode(salt).decode(),
           "nonce": base64.b64encode(nonce).decode(),
           "ct": base64.b64encode(ct).decode(),
           "mac": base64.b64encode(tag).decode()}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(env, fh)
    return {"ok": True, "name": name, "persistent": _base()[1]}


def unlock(name, passphrase):
    path = _vault_path(name)
    with open(path, "rb") as fh:
        raw = fh.read(MAX_VAULT + 1)
    if len(raw) > MAX_VAULT:
        raise ValueError("vault demasiado grande")
    env = json.loads(raw)
    salt = base64.b64decode(env["salt"]); nonce = base64.b64decode(env["nonce"])
    ct = base64.b64decode(env["ct"]); tag = base64.b64decode(env["mac"])
    enc, mac = _keys(passphrase, salt)
    expect = hmac.new(mac, salt + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(expect, tag):
        raise ValueError("contraseña incorrecta o vault alterada")
    data = json.loads(_chacha20(enc, nonce, ct))
    home = os.path.join(HOME_BASE, name)
    for sub in ("", "Documentos", "Descargas", "tor-browser-profile"):
        os.makedirs(os.path.join(home, sub), mode=0o700, exist_ok=True)
    if os.geteuid() == 0:
        for root, dirs, files in os.walk(HOME_BASE):
            os.chown(root, 1000, 1000)
            for entry in dirs + files:
                os.chown(os.path.join(root, entry), 1000, 1000)
    return {"ok": True, "name": name, "home": home,
            "notes": data.get("notes", ""),
            "tor_browser_profile": os.path.join(home, "tor-browser-profile")}


def delete(name, confirm=""):
    if confirm != "BORRAR":
        raise ValueError("escribe BORRAR para eliminar la identidad")
    path = _vault_path(name)
    if os.path.isfile(path):
        size = os.path.getsize(path)
        with open(path, "r+b") as fh:
            fh.write(secrets.token_bytes(size)); fh.flush(); os.fsync(fh.fileno())
        os.unlink(path)
    home = os.path.join(HOME_BASE, name)
    if os.path.isdir(home) and not os.path.islink(home):
        shutil.rmtree(home)
    return {"ok": True, "name": name, "deleted": True}
