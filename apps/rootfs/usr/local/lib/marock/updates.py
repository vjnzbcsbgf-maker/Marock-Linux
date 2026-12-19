# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Marock signed update check: Ed25519 manifest, anti-rollback, channels.

Product update model (see docs/product/updates.md):
  * The release manifest is canonical JSON (sorted keys, compact, LF)
    signed with an OFFLINE Ed25519 release key held by Mario. The image
    pins only the public key at /etc/marock/release-key.pub plus its
    key_id at /etc/marock/release-key.id (a manifest naming any other
    key_id is rejected even if the signature verifies: rotation/revocation
    must not be smuggled past the pin). Until the key ceremony is done
    those files do not exist and update checks FAIL CLOSED with a clear
    error, before any network fetch -- never "assume latest is fine".
  * Verification uses the openssl CLI (stdlib has no Ed25519):
        openssl pkeyutl -verify -pubin -inkey release-key.pub \\
            -rawin -sigfile sig.bin -in manifest.canonical.json
    Pure Ed25519 (-rawin), detached 64-byte signature, same scheme as
    encryption/authenticated-boot/sign-manifest.sh.
  * Anti-rollback: every manifest carries a monotonic
    ``security_version``. The highest verified value is persisted
    (/etc/marock/update-state.json, mirrored to encrypted persistence
    when already unlocked) and any manifest below it -- or below the
    installed system's security_version -- is rejected, even if its
    signature is valid. A valid signature on an old release must not
    become a downgrade attack.
  * Channels: "stable" and "experimental", separate manifest URLs.
    A manifest whose channel does not match the requested channel is
    rejected (no cross-channel replay).
  * Fetch goes through Tor (curl --socks5-hostname 127.0.0.1:9050):
    the update server must not learn the user's IP, and the ISP must
    not learn an update check happened. HTTPS + signature both apply;
    either failing aborts.
  * This module CHECKS and VERIFIES downloads. It never installs,
    flashes or reboots: applying an update is a deliberate user action
    (download artifact, verify SHA-256 here, flash/reinstall per docs).
    No silent/auto updates, ever -- amnesic live system, user in control.

Daemon integration (marock-agentd, wired):
  update_status            -> status()
  update_check{channel}    -> check(channel)   channel: stable|experimental
  update_set_channel{channel} -> set_channel(channel)
  update_verify_artifact{path, sha256} -> verify_artifact(path, sha256)
      (daemon restricts path to user download areas: it hashes as root)
GUI: marock-control "Actualizaciones" page (--page updates) calls
update_status on open, update_check only on button press (no automatic
network check), shows version/security_version/channel/artifacts with
SHA-256, and displays verification failures verbatim, never a generic
"up to date" on error.
"""
import base64
import hashlib
import json
import os
import re
import subprocess
import tempfile
from datetime import datetime, timezone

CHANNELS = ("stable", "experimental")
DEFAULT_CHANNEL = "experimental"  # until first stable release is signed
PUBKEY_PATH = "/etc/marock/release-key.pub"
KEY_ID_PATH = "/etc/marock/release-key.id"
STATE_DIR = "/etc/marock"
PERSISTENCE_DIR = "/live/persistence/marock/marock"
STATE_FILE = "update-state.json"
CONFIG_FILE = "update.conf"
VERSION_FILE = "/etc/marock/version.json"
# Installed-system defaults until the image ships version.json.
CURRENT_VERSION = "0.3.0-experimental"
CURRENT_SECURITY_VERSION = 3
MANIFEST_URLS = {
    "stable": "https://github.com/vjnzbcsbgf-maker/Marock-Linux/"
              "releases/download/stable/update-manifest.json",
    "experimental": "https://github.com/vjnzbcsbgf-maker/Marock-Linux/"
                    "releases/download/experimental/update-manifest.json",
}
HEX64 = re.compile(r"^[0-9a-f]{64}\Z")
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?\Z")
MAX_MANIFEST_BYTES = 256 * 1024


def canonical(manifest):
    """Exact bytes that are signed: canonical JSON + trailing LF."""
    return (json.dumps(manifest, sort_keys=True,
                       separators=(",", ":")) + "\n").encode()


def _runner(argv, **kw):
    return subprocess.run(argv, capture_output=True, timeout=60, **kw)


def _now():
    return datetime.now(timezone.utc)


def parse_version(v):
    """(major, minor, patch, prerelease_tuple) comparable; release > pre."""
    m = VERSION_RE.match(v or "")
    if not m:
        raise ValueError("invalid version: %r" % (v,))
    core, _, pre = v.partition("-")
    nums = tuple(int(x) for x in core.split("."))
    # Empty prerelease sorts after any prerelease of the same core.
    return nums + ((1,) if not pre else (0,) + tuple(
        (0, int(p)) if p.isdigit() else (1, p) for p in pre.split(".")))


def validate_manifest(manifest, channel):
    """Strict schema check; raises ValueError with a clear reason."""
    if not isinstance(manifest, dict):
        raise ValueError("manifest is not an object")
    if manifest.get("schema_version") != 1 or \
            isinstance(manifest.get("schema_version"), bool):
        raise ValueError("unsupported manifest schema_version")
    if manifest.get("product") != "marock-linux":
        raise ValueError("manifest product is not marock-linux")
    if manifest.get("channel") not in CHANNELS:
        raise ValueError("manifest channel invalid")
    if manifest["channel"] != channel:
        raise ValueError("manifest channel %r != requested %r "
                         "(cross-channel replay refused)"
                         % (manifest["channel"], channel))
    parse_version(manifest.get("version", ""))
    if channel == "stable" and "-" in manifest["version"]:
        raise ValueError("stable manifest announces a prerelease version")
    tails_base = manifest.get("tails_base")
    if tails_base is not None and not re.fullmatch(
            r"\d+(\.\d+)+", str(tails_base)):
        raise ValueError("tails_base invalid")
    if manifest.get("notes_url") is not None and not str(
            manifest["notes_url"]).startswith("https://"):
        raise ValueError("notes_url must be https")
    sv = manifest.get("security_version")
    if not isinstance(sv, int) or isinstance(sv, bool) or sv < 1:
        raise ValueError("security_version must be int >= 1")
    if not isinstance(manifest.get("key_id"), str) or not manifest["key_id"]:
        raise ValueError("key_id missing")
    dates = {}
    for field in ("released_utc", "expires_utc"):
        try:
            dates[field] = datetime.strptime(
                manifest[field], "%Y-%m-%dT%H:%M:%SZ")
        except Exception:
            raise ValueError("%s must be YYYY-MM-DDTHH:MM:SSZ" % field)
    if dates["expires_utc"] <= dates["released_utc"]:
        raise ValueError("expires_utc must be after released_utc")
    arts = manifest.get("artifacts")
    if not isinstance(arts, list) or not arts:
        raise ValueError("artifacts must be a non-empty list")
    seen_names = set()
    for a in arts:
        if not isinstance(a, dict):
            raise ValueError("artifact is not an object")
        if a.get("kind") not in ("iso", "installer-img"):
            raise ValueError("artifact kind invalid: %r" % a.get("kind"))
        if not isinstance(a.get("name"), str) or not a["name"] or \
                a["name"] in (".", "..") or "/" in a["name"] or \
                "\\" in a["name"]:
            raise ValueError("artifact name invalid")
        if a["name"] in seen_names:
            raise ValueError("duplicate artifact name: %r" % a["name"])
        seen_names.add(a["name"])
        if not str(a.get("url", "")).startswith("https://"):
            raise ValueError("artifact url must be https")
        if not HEX64.match(str(a.get("sha256", ""))):
            raise ValueError("artifact sha256 invalid")
        if not isinstance(a.get("size"), int) or \
                isinstance(a.get("size"), bool) or a["size"] <= 0:
            raise ValueError("artifact size invalid")
    return manifest


def verify_signature(manifest, signature_b64, pubkey_path=PUBKEY_PATH,
                     runner=_runner):
    """Ed25519 verify via openssl CLI. Returns True/False, never raises
    on a bad signature; raises ValueError if no key is pinned."""
    if not os.path.isfile(pubkey_path):
        raise ValueError(
            "no release public key pinned at %s; update checks disabled "
            "until the offline key ceremony is done "
            "(docs/product/updates.md)" % pubkey_path)
    try:
        sig = base64.b64decode(signature_b64, validate=True)
    except Exception:
        return False
    if len(sig) != 64:
        return False
    with tempfile.TemporaryDirectory() as td:
        msg = os.path.join(td, "manifest.json")
        sigf = os.path.join(td, "sig.bin")
        with open(msg, "wb") as fh:
            fh.write(canonical(manifest))
        with open(sigf, "wb") as fh:
            fh.write(sig)
        r = runner(["openssl", "pkeyutl", "-verify", "-pubin",
                    "-inkey", pubkey_path, "-rawin",
                    "-sigfile", sigf, "-in", msg])
    return r.returncode == 0


def pinned_key_id(key_id_path=KEY_ID_PATH):
    """The key_id pinned in the image, or None if the ceremony pin is
    absent/invalid. Fail closed: no pin, no update checks."""
    try:
        with open(key_id_path, encoding="utf-8") as fh:
            value = fh.read().strip()
    except OSError:
        return None
    return value if re.fullmatch(
        r"marock-release-\d{4}(-[a-z0-9]+)?", value) else None


def key_fingerprint(pubkey_path=PUBKEY_PATH, runner=_runner):
    """SHA-256 of the DER public key, for display/comparison."""
    if not os.path.isfile(pubkey_path):
        return None
    r = runner(["openssl", "pkey", "-pubin", "-in", pubkey_path,
                "-outform", "DER"])
    if r.returncode != 0:
        return None
    return hashlib.sha256(r.stdout).hexdigest()


def _load_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return None


def current_system(version_file=VERSION_FILE):
    data = _load_json(version_file) or {}
    return {
        "version": data.get("version", CURRENT_VERSION),
        "security_version": data.get("security_version",
                                     CURRENT_SECURITY_VERSION),
        "channel": data.get("channel", DEFAULT_CHANNEL),
    }


def _state_paths(state_dir, persistence_dir):
    paths = [os.path.join(state_dir, STATE_FILE)]
    if persistence_dir and os.path.isdir(persistence_dir):
        paths.append(os.path.join(persistence_dir, STATE_FILE))
    return paths


def load_state(state_dir=STATE_DIR, persistence_dir=PERSISTENCE_DIR):
    best = {"highest_security_version": 0, "channel": DEFAULT_CHANNEL,
            "last_check_utc": None, "last_seen_version": None}
    for path in _state_paths(state_dir, persistence_dir):
        data = _load_json(path)
        if isinstance(data, dict):
            hsv = data.get("highest_security_version", 0)
            if isinstance(hsv, int) and not isinstance(hsv, bool) \
                    and hsv > best["highest_security_version"]:
                best["highest_security_version"] = hsv
            if data.get("channel") in CHANNELS:
                best["channel"] = data["channel"]
            for k in ("last_check_utc", "last_seen_version"):
                if data.get(k):
                    best[k] = data[k]
    return best


def save_state(state, state_dir=STATE_DIR,
               persistence_dir=PERSISTENCE_DIR):
    for path in _state_paths(state_dir, persistence_dir):
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(state, fh, sort_keys=True)
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        except OSError:
            continue  # session dir may be read-only; persistence is bonus


def set_channel(channel, state_dir=STATE_DIR,
                persistence_dir=PERSISTENCE_DIR):
    if channel not in CHANNELS:
        return {"ok": False, "error": "channel must be stable|experimental"}
    state = load_state(state_dir, persistence_dir)
    state["channel"] = channel
    save_state(state, state_dir, persistence_dir)
    return {"ok": True, "channel": channel}


def status(pubkey_path=PUBKEY_PATH, key_id_path=KEY_ID_PATH,
           state_dir=STATE_DIR,
           persistence_dir=PERSISTENCE_DIR, version_file=VERSION_FILE):
    cur = current_system(version_file)
    state = load_state(state_dir, persistence_dir)
    return {
        "ok": True,
        "current_version": cur["version"],
        "current_security_version": cur["security_version"],
        "channel": state["channel"],
        "highest_security_version_seen": state["highest_security_version"],
        "last_check_utc": state["last_check_utc"],
        "last_seen_version": state["last_seen_version"],
        "release_key_pinned": os.path.isfile(pubkey_path)
        and pinned_key_id(key_id_path) is not None,
        "release_key_id": pinned_key_id(key_id_path),
        "release_key_fingerprint": key_fingerprint(pubkey_path),
        "auto_update": False,
    }


def _fetch_tor(url, runner=_runner):
    """HTTPS fetch through Tor SOCKS; returns bytes or raises."""
    r = runner(["curl", "-fsSL", "--proto", "=https",
                "--proto-redir", "=https", "--tlsv1.2",
                "--max-time", "120",
                "--socks5-hostname", "127.0.0.1:9050",
                "--max-filesize", str(MAX_MANIFEST_BYTES), url])
    if r.returncode != 0:
        raise ValueError("fetch via Tor failed (curl rc=%d); is Tor "
                         "bootstrapped?" % r.returncode)
    if len(r.stdout) > MAX_MANIFEST_BYTES:
        raise ValueError("manifest too large")
    return r.stdout


def check(channel=None, fetch=None, pubkey_path=PUBKEY_PATH,
          key_id_path=KEY_ID_PATH,
          state_dir=STATE_DIR, persistence_dir=PERSISTENCE_DIR,
          version_file=VERSION_FILE, runner=_runner, now=None):
    """Fetch + verify + anti-rollback. Never installs anything."""
    state = load_state(state_dir, persistence_dir)
    channel = channel or state["channel"]
    if channel not in CHANNELS:
        return {"ok": False, "error": "channel must be stable|experimental"}
    cur = current_system(version_file)
    # Fail closed BEFORE any network traffic: without the ceremony pin
    # there is nothing trustworthy to verify against, and even a Tor
    # fetch would leak that this machine checks for Marock updates.
    expected_key_id = pinned_key_id(key_id_path)
    if not os.path.isfile(pubkey_path) or expected_key_id is None:
        return {"ok": False, "channel": channel,
                "error": "no release key pinned (need %s + %s); update "
                         "checks disabled until the offline key "
                         "ceremony is done (docs/product/"
                         "release-signing-ceremony.md)"
                         % (pubkey_path, key_id_path)}
    try:
        raw = (fetch or (lambda u: _fetch_tor(u, runner)))(
            MANIFEST_URLS[channel])
        envelope = json.loads(raw.decode("utf-8"))
        manifest = envelope["manifest"]
        signature = envelope["signature_b64"]
    except Exception as exc:
        return {"ok": False, "error": "manifest fetch/parse: %s" % exc,
                "channel": channel}
    try:
        validate_manifest(manifest, channel)
        if manifest["key_id"] != expected_key_id:
            return {"ok": False, "channel": channel,
                    "error": "manifest key_id %r != pinned %r; refusing "
                             "(rotation/revocation goes through a new "
                             "image pin, never a manifest claim)"
                             % (manifest["key_id"], expected_key_id)}
        if not verify_signature(manifest, signature, pubkey_path, runner):
            return {"ok": False, "channel": channel,
                    "error": "SIGNATURE VERIFICATION FAILED; manifest "
                             "rejected, do not download anything"}
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "channel": channel}
    now = now or _now()
    expires = datetime.strptime(manifest["expires_utc"],
                                "%Y-%m-%dT%H:%M:%SZ").replace(
                                    tzinfo=timezone.utc)
    if now > expires:
        return {"ok": False, "channel": channel,
                "error": "manifest expired %s; refusing stale metadata"
                         % manifest["expires_utc"]}
    floor = max(cur["security_version"],
                state["highest_security_version"])
    if manifest["security_version"] < floor:
        return {"ok": False, "channel": channel,
                "error": "ANTI-ROLLBACK: manifest security_version %d "
                         "< floor %d; downgrade refused even though "
                         "signature is valid"
                         % (manifest["security_version"], floor)}
    state["highest_security_version"] = max(
        state["highest_security_version"], manifest["security_version"])
    state["channel"] = channel
    state["last_check_utc"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    state["last_seen_version"] = manifest["version"]
    save_state(state, state_dir, persistence_dir)
    available = parse_version(manifest["version"]) > \
        parse_version(cur["version"]) or \
        manifest["security_version"] > cur["security_version"]
    return {
        "ok": True,
        "channel": channel,
        "current_version": cur["version"],
        "latest_version": manifest["version"],
        "security_version": manifest["security_version"],
        "update_available": available,
        "released_utc": manifest["released_utc"],
        "expires_utc": manifest["expires_utc"],
        "key_id": manifest["key_id"],
        "artifacts": manifest["artifacts"],
        "notes_url": manifest.get("notes_url"),
        "signature_verified": True,
    }


def verify_artifact(path, expected_sha256, expected_size=None):
    """SHA-256 a downloaded artifact before flashing. Fail closed."""
    if not HEX64.match(str(expected_sha256 or "")):
        return {"ok": False, "error": "expected sha256 invalid"}
    if expected_size is not None and (
            not isinstance(expected_size, int)
            or isinstance(expected_size, bool) or expected_size <= 0):
        return {"ok": False, "error": "expected size invalid"}
    if not os.path.isfile(path):
        return {"ok": False, "error": "file not found: %s" % path}
    if expected_size is not None and \
            os.path.getsize(path) != expected_size:
        return {"ok": False, "size": os.path.getsize(path),
                "expected_size": expected_size,
                "error": "SIZE MISMATCH; do not flash this file"}
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    digest = h.hexdigest()
    return {"ok": digest == expected_sha256, "sha256": digest,
            "expected": expected_sha256,
            "size": os.path.getsize(path),
            "error": None if digest == expected_sha256 else
                     "SHA-256 MISMATCH; do not flash this file"}
