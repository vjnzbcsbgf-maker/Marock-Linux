# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Marock multi-profile presets: one tap applies a whole security posture.

A profile bundles firewall mode, tracking kill-switches (camera, mic,
GPS, Bluetooth) and Tor settings (circuit rotation, bridges, node
preferences, random exit). Built-in presets ship with Marock; custom
profiles are stored in /etc/marock/profiles.json (0600) and mirrored to
the encrypted persistence volume when it is already unlocked
(/live/persistence/marock/marock/profiles.json). This module NEVER
creates or unlocks persistence: without it, profiles are session-only
(amnesic), which the GUI states honestly.

Daemon integration (marock-agentd, integrator adds these actions,
delegating here with ctx built from its own action functions):
  profile_list            -> list_profiles()
  profile_apply{name}     -> apply(name, ctx)
  profile_save{name,settings} -> save(name, settings)
  profile_delete{name}    -> delete(name)
  profile_save_current{name}  -> save(name, capture(status, tracking))
ctx maps daemon action names to callables taking a params dict and
returning a result dict ({"ok": bool, ...} or raising on failure):
  firewall_set, camera_set, mic_set, gps_set, bluetooth_set,
  tor_set_rotation, tor_set_bridges, tor_clear_node_prefs,
  tor_set_exit_country, tor_random_relay

Honest limits: Anti-ISP bridges only work if bridges were configured
in the Tails Welcome Screen; frequent rotation / random exit location
can REDUCE anonymity (Tor defaults are the safe baseline); applying a
profile is best-effort per step with every error reported, never a
silent partial success.
"""
import copy
import json
import os
import re
import secrets
import stat

DEFAULT_DIR = "/etc/marock"
PERSISTENCE_DIR = "/live/persistence/marock/marock"
PROFILES_FILE = "profiles.json"
CURRENT_FILE = "current-profile"
MAX_CUSTOM_PROFILES = 100
MAX_STORE_BYTES = 1_000_000
ROTATION_CONF = "/etc/marock/tor-rotation.conf"
TORRC_PATHS = ("/etc/tor/torrc",)

FIREWALL_MODES = ("normal", "secure", "lockdown")
BRIDGE_MODES = ("off", "obfs4", "snowflake", "meek")
BOOL_KEYS = ("camera", "microphone", "gps", "bluetooth", "random_exit")
NAME_RE = re.compile(r"^[A-Za-zÁÉÍÓÚÜÑáéíóúüñ0-9][A-Za-zÁÉÍÓÚÜÑáéíóúüñ0-9 _\-]{0,39}\Z")
CC_RE = re.compile(r"^[A-Z]{2}\Z")

DEFAULT_SETTINGS = {
    "firewall": "normal",
    "camera": True,
    "microphone": True,
    "gps": False,
    "bluetooth": True,
    "tor_rotation_minutes": 0,
    "tor_bridges": "off",
    "tor_exit_country": None,
    "random_exit": False,
}


def _preset(description, **overrides):
    settings = dict(DEFAULT_SETTINGS)
    settings.update(overrides)
    return {"description": description, "settings": settings,
            "builtin": True}


BUILTIN_PROFILES = {
    "Normal": _preset(
        "Tails de siempre: cortafuegos compatible, cámara y "
        "micrófono disponibles, GPS y Bluetooth apagados "
        "(Bluetooth se apaga automáticamente al arrancar), Tor "
        "automático sin rotación forzada. No toca datos cifrados.",
        bluetooth=False),
    "Blindado": _preset(
        "Seguridad máxima diaria: cortafuegos secure, cámara, "
        "micrófono, GPS y Bluetooth apagados a nivel sistema, "
        "Tor automático sin rotación forzada (rotar seguido reduce anonimato).",
        firewall="secure", camera=False, microphone=False,
        bluetooth=False),
    "Lockdown": _preset(
        "Paranoia total: cortafuegos lockdown (solo Tor sale, LAN/"
        "DNS/IPv6/ICMP denegados), todo el rastreo apagado, "
        "Tor automático sin rotación forzada. Portales cautivos no "
        "funcionarán en este perfil.",
        firewall="lockdown", camera=False, microphone=False,
        bluetooth=False),
    "Anti-ISP": _preset(
        "Oculta a tu proveedor que usas Tor: cortafuegos secure, "
        "rastreo apagado y puentes Snowflake. Requiere puentes "
        "configurados en la pantalla de bienvenida de Tails.",
        firewall="secure", camera=False, microphone=False,
        bluetooth=False,
        tor_bridges="snowflake"),
    "Ubicación cambiante": _preset(
        "Al aplicar se elige un relay de salida aleatorio y los "
        "circuitos rotan cada 3 minutos (vuelve a aplicar el "
        "perfil para elegir otro relay). "
        "Ojo: cambiar de ubicación tan seguido puede REDUCIR tu "
        "anonimato frente al comportamiento automático de Tor.",
        firewall="secure", camera=False, microphone=False,
        bluetooth=False, tor_rotation_minutes=3, random_exit=True),
}


def validate_name(name):
    if not isinstance(name, str) or not NAME_RE.match(name.strip()):
        raise ValueError(
            "nombre de perfil inválido (1-40 caracteres, letras, "
            "números, espacios, guiones)")
    return name.strip()


def validate_description(description):
    if not isinstance(description, str) or len(description) > 200 \
            or any(ord(c) < 0x20 or ord(c) == 0x7f
                   for c in description):
        raise ValueError(
            "descripción inválida (texto de hasta 200 caracteres, "
            "sin caracteres de control)")
    try:
        description.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("descripción no es UTF-8 válido") from None
    return description


def _clean_error(exc):
    return "".join(
        c if (c >= " " and c != "\x7f") else "?"
        for c in str(exc))[:512]


def validate_settings(settings):
    """Return a normalized full settings dict or raise ValueError."""
    if not isinstance(settings, dict):
        raise ValueError("settings debe ser un objeto")
    unknown = set(settings) - set(DEFAULT_SETTINGS)
    if unknown:
        raise ValueError("ajustes desconocidos: %s"
                         % ", ".join(sorted(str(k) for k in unknown)))
    out = dict(DEFAULT_SETTINGS)
    out.update(settings)
    if out["firewall"] not in FIREWALL_MODES:
        raise ValueError("firewall debe ser normal|secure|lockdown")
    if out["tor_bridges"] not in BRIDGE_MODES:
        raise ValueError("tor_bridges debe ser off|obfs4|snowflake|meek")
    for key in BOOL_KEYS:
        if not isinstance(out[key], bool):
            raise ValueError("%s debe ser true/false" % key)
    minutes = out["tor_rotation_minutes"]
    if isinstance(minutes, bool) or not isinstance(minutes, int) \
            or not 0 <= minutes <= 1440:
        raise ValueError("tor_rotation_minutes debe ser entero 0..1440")
    cc = out["tor_exit_country"]
    if cc is not None and not (isinstance(cc, str) and CC_RE.match(cc)):
        raise ValueError("tor_exit_country debe ser null o código ISO-2")
    if out["random_exit"] and cc is not None:
        raise ValueError(
            "random_exit y tor_exit_country se excluyen: elige salida "
            "aleatoria o país fijo, no ambos")
    return out


class ProfileStore:
    """Custom-profile storage; injectable dirs for tests."""

    def __init__(self, base_dir=DEFAULT_DIR,
                 persistence_dir=PERSISTENCE_DIR):
        self.base_dir = base_dir
        self.persistence_dir = persistence_dir

    @property
    def _path(self):
        return os.path.join(self.base_dir, PROFILES_FILE)

    @property
    def _current_path(self):
        return os.path.join(self.base_dir, CURRENT_FILE)

    def _read_one(self, path):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) \
                        or st.st_size > MAX_STORE_BYTES:
                    return {}
                with os.fdopen(fd, encoding="utf-8") as fh:
                    fd = None
                    data = json.load(fh)
            finally:
                if fd is not None:
                    os.close(fd)
        except (OSError, ValueError, RecursionError):
            return {}
        if not isinstance(data, dict):
            return {}
        custom = {}
        for name, entry in list(data.items())[:MAX_CUSTOM_PROFILES]:
            try:
                clean = validate_name(name)
                if clean in BUILTIN_PROFILES or clean in custom \
                        or not isinstance(entry, dict) \
                        or not isinstance(entry.get("settings"), dict):
                    continue  # never shadow builtins; skip corrupt rows
                custom[clean] = {
                    "description": validate_description(
                        entry.get("description", "")),
                    "settings": validate_settings(entry["settings"]),
                    "builtin": False}
            except ValueError:
                continue
        return custom

    def _read_custom(self):
        # Merge persistence + session (session wins per profile) so
        # unlocking persistence later never loses profiles saved in
        # either place when the next save mirrors both copies.
        custom = self._read_one(
            os.path.join(self.persistence_dir, PROFILES_FILE))
        custom.update(self._read_one(self._path))
        return custom

    def _persistence_writable(self):
        return os.path.isdir(self.persistence_dir) \
            and not os.path.islink(self.persistence_dir)

    def _write_custom(self, custom):
        payload = {name: {"description": e["description"],
                          "settings": e["settings"]}
                   for name, e in custom.items()}
        text = json.dumps(payload, ensure_ascii=False, indent=2,
                          sort_keys=True)
        self._atomic_write(self._path, text)
        # Mirror to persistence only if already unlocked/mounted.
        if self._persistence_writable():
            try:
                self._atomic_write(
                    os.path.join(self.persistence_dir, PROFILES_FILE),
                    text)
                return True
            except OSError:
                pass  # session copy saved; mirror is best-effort
        return False

    @staticmethod
    def _atomic_write(path, text):
        directory = os.path.dirname(path)
        if os.path.islink(directory):
            raise OSError("directorio de perfiles es un enlace "
                          "simbólico; no se escribe a través de él")
        os.makedirs(directory, exist_ok=True)
        st = os.lstat(directory)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise OSError("directorio de perfiles inseguro")
        # Random O_EXCL temp name + O_NOFOLLOW: a pre-planted symlink
        # in a user-writable persistence dir must not redirect this
        # root daemon's write onto another file.
        for _attempt in range(10):
            tmp = os.path.join(
                directory, ".profiles-%s.tmp" % secrets.token_hex(8))
            try:
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | getattr(os, "O_NOFOLLOW", 0), 0o600)
                break
            except FileExistsError:
                continue
        else:
            raise OSError("no se pudo crear archivo temporal seguro")
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(text.encode("utf-8"))
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        except BaseException:
            os.close(fd)
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        os.close(fd)
        os.replace(tmp, path)
        try:
            dir_fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass

    def list_profiles(self):
        profiles = copy.deepcopy(BUILTIN_PROFILES)
        profiles.update(copy.deepcopy(self._read_custom()))
        current = self.current()
        if current not in profiles:
            current = None  # stale marker (profile deleted elsewhere)
        return {"ok": True, "profiles": profiles,
                "current": current,
                "persistence_available": self._persistence_writable()}

    def current(self):
        try:
            fd = os.open(self._current_path,
                         os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, encoding="utf-8") as fh:
                name = fh.read(200).strip()
            return validate_name(name)
        except (OSError, ValueError):
            return None

    def get(self, name):
        name = validate_name(name)
        if name in BUILTIN_PROFILES:
            return copy.deepcopy(BUILTIN_PROFILES[name])
        custom = self._read_custom()
        if name in custom:
            return copy.deepcopy(custom[name])
        raise ValueError("perfil no existe: %s" % name)

    def save(self, name, settings, description=""):
        name = validate_name(name)
        if name in BUILTIN_PROFILES:
            raise ValueError("«%s» es un perfil integrado; usa otro "
                             "nombre" % name)
        normalized = validate_settings(settings)
        custom = self._read_custom()
        if name not in custom and len(custom) >= MAX_CUSTOM_PROFILES:
            raise ValueError("máximo %d perfiles personalizados"
                             % MAX_CUSTOM_PROFILES)
        custom[name] = {"description": validate_description(description),
                        "settings": normalized, "builtin": False}
        persisted = self._write_custom(custom)
        return {"ok": True, "name": name,
                "settings": copy.deepcopy(normalized),
                "persisted": persisted}

    def delete(self, name):
        name = validate_name(name)
        if name in BUILTIN_PROFILES:
            raise ValueError("los perfiles integrados no se pueden "
                             "borrar")
        custom = self._read_custom()
        if name not in custom:
            raise ValueError("perfil no existe: %s" % name)
        del custom[name]
        self._write_custom(custom)
        if self.current() == name:
            self.clear_current()
        return {"ok": True, "deleted": name}

    def set_current(self, name):
        self._atomic_write(self._current_path,
                           validate_name(name) + "\n")

    def clear_current(self):
        try:
            os.unlink(self._current_path)
        except OSError:
            pass


def capture(status=None, tracking=None, rotation_conf=ROTATION_CONF,
            torrc_paths=TORRC_PATHS):
    """Build settings from daemon status/tracking_status payloads."""
    status = status if isinstance(status, dict) else {}
    tracking = tracking if isinstance(tracking, dict) else {}
    settings = dict(DEFAULT_SETTINGS)
    mode = status.get("firewall_mode") or status.get("firewall")
    if mode in FIREWALL_MODES:
        settings["firewall"] = mode

    def _enabled(*sources_keys):
        for source, key in sources_keys:
            if not isinstance(source, dict):
                continue
            value = source.get(key)
            if isinstance(value, dict):
                value = value.get("enabled")
            if isinstance(value, bool):
                return value
        return None

    for key, action_key in (("camera", "camera"),
                            ("microphone", "microphone"),
                            ("gps", "gps"),
                            ("bluetooth", "bluetooth")):
        value = _enabled((tracking, action_key), (status, action_key),
                         (status, "mic" if key == "microphone" else key))
        if value is not None:
            settings[key] = value
    tor = status.get("tor") if isinstance(status.get("tor"), dict) else {}
    minutes = tor.get("rotation_minutes", status.get("rotation_minutes"))
    if not (isinstance(minutes, int) and not isinstance(minutes, bool)
            and 0 <= minutes <= 1440):
        # Daemon status carries no Tor detail; read the rotation conf
        # the Tor app itself writes, so save-current is truthful.
        minutes = None
        try:
            with open(rotation_conf, encoding="utf-8") as fh:
                for line in fh.read(65536).splitlines():
                    match = re.fullmatch(r"ROTATION_MINUTES=(\d{1,4})",
                                         line.strip())
                    if match:
                        minutes = min(1440, int(match.group(1)))
        except OSError:
            pass
    if isinstance(minutes, int):
        settings["tor_rotation_minutes"] = minutes
    bridges = tor.get("bridges", status.get("bridges"))
    if bridges not in BRIDGE_MODES:
        bridges = _bridges_from_torrc(torrc_paths)
    if bridges in BRIDGE_MODES:
        settings["tor_bridges"] = bridges
    cc = tor.get("exit_country", status.get("tor_exit_country"))
    if isinstance(cc, str) and CC_RE.match(cc):
        settings["tor_exit_country"] = cc
    if isinstance(tor.get("random_exit"), bool):
        settings["random_exit"] = tor["random_exit"]
    if settings["random_exit"]:
        settings["tor_exit_country"] = None
    return validate_settings(settings)


def _bridges_from_torrc(torrc_paths):
    """Bridge mode from torrc UseBridges + first Bridge transport."""
    try:
        text = ""
        for path in torrc_paths or ():
            with open(path, encoding="utf-8", errors="replace") as fh:
                text += fh.read(262144) + "\n"
    except OSError:
        return None
    if not re.search(r"(?mi)^\s*UseBridges\s+1\s*$", text):
        return "off" if text else None
    match = re.search(r"(?mi)^\s*Bridge\s+(obfs4|snowflake|meek)\b",
                      text)
    return match.group(1) if match else None


def apply(name, ctx, store=None):
    """Apply a profile through ctx callables in a safe order.

    Order: tracking switches turning OFF first (close leaks before
    anything else), then firewall, then Tor (node prefs, bridges,
    rotation, random exit), finally tracking switches turning ON.
    Every step is attempted; errors are collected, never hidden.
    current-profile is written only when no step failed.
    """
    store = store or ProfileStore()
    entry = store.get(name)
    s = entry["settings"]
    steps = []  # (label, action, params)
    for key, action in (("camera", "camera_set"),
                        ("microphone", "mic_set"),
                        ("gps", "gps_set"),
                        ("bluetooth", "bluetooth_set")):
        if s[key] is False:
            steps.append((key + "_off", action, {"enabled": False}))
    steps.append(("firewall", "firewall_set", {"mode": s["firewall"]}))
    if s["tor_exit_country"]:
        steps.append(("tor_exit_country", "tor_set_exit_country",
                      {"cc": s["tor_exit_country"]}))
    else:
        steps.append(("tor_node_prefs_auto", "tor_clear_node_prefs", {}))
    steps.append(("tor_bridges", "tor_set_bridges",
                  {"mode": s["tor_bridges"]}))
    steps.append(("tor_rotation", "tor_set_rotation",
                  {"minutes": s["tor_rotation_minutes"]}))
    if s["random_exit"]:
        steps.append(("tor_random_exit", "tor_random_relay",
                      {"role": "exit"}))
    for key, action in (("camera", "camera_set"),
                        ("microphone", "mic_set"),
                        ("gps", "gps_set"),
                        ("bluetooth", "bluetooth_set")):
        if s[key] is True:
            steps.append((key + "_on", action, {"enabled": True}))

    applied, errors = [], []
    ctx = ctx if isinstance(ctx, dict) else {}
    for label, action, params in steps:
        if label.endswith("_on") and errors:
            # Fail closed: never re-enable camera/mic/GPS/Bluetooth
            # when an earlier posture step failed.
            errors.append({"step": label, "error":
                           "omitido: un paso anterior falló"})
            continue
        fn = ctx.get(action)
        if fn is None:
            errors.append({"step": label,
                           "error": "acción no disponible: %s" % action})
            continue
        try:
            result = fn(params)
        except Exception as exc:  # report, keep applying the rest
            errors.append({"step": label, "error": _clean_error(exc)})
            continue
        if isinstance(result, dict) and result.get("ok") is False:
            errors.append({"step": label, "error": _clean_error(
                result.get("error", "falló"))})
        else:
            applied.append(label)
    ok = not errors
    if not ok:
        # Posture changed partially: the old ACTIVE badge would lie.
        store.clear_current()
    if ok:
        try:
            store.set_current(validate_name(name))
        except OSError as exc:
            errors.append({"step": "current_profile",
                           "error": _clean_error(exc)})
            ok = False
    return {"ok": ok, "profile": validate_name(name),
            "applied": applied, "errors": errors, "settings": s}


# Module-level convenience API (daemon delegation targets).
_default_store = ProfileStore()


def list_profiles(store=None):
    return (store or _default_store).list_profiles()


def save(name, settings, description="", store=None):
    return (store or _default_store).save(name, settings, description)


def delete(name, store=None):
    return (store or _default_store).delete(name)


def current(store=None):
    return (store or _default_store).current()
