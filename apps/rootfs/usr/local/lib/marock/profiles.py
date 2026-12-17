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
import json
import os
import re

DEFAULT_DIR = "/etc/marock"
PERSISTENCE_DIR = "/live/persistence/marock/marock"
PROFILES_FILE = "profiles.json"
CURRENT_FILE = "current-profile"

FIREWALL_MODES = ("normal", "secure", "lockdown")
BRIDGE_MODES = ("off", "obfs4", "snowflake", "meek")
BOOL_KEYS = ("camera", "microphone", "gps", "bluetooth", "random_exit")
NAME_RE = re.compile(r"^[A-Za-zÁÉÍÓÚÜÑáéíóúüñ0-9][A-Za-zÁÉÍÓÚÜÑáéíóúüñ0-9 _\-]{0,39}$")
CC_RE = re.compile(r"^[A-Z]{2}$")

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
        "Tails de siempre: cortafuegos compatible, cámara/micrófono/"
        "Bluetooth disponibles, GPS apagado, Tor automático sin "
        "rotación forzada. No toca datos cifrados."),
    "Blindado": _preset(
        "Seguridad máxima diaria: cortafuegos secure, cámara, "
        "micrófono, GPS y Bluetooth apagados a nivel sistema, "
        "rotación de circuitos Tor cada 10 minutos.",
        firewall="secure", camera=False, microphone=False,
        bluetooth=False, tor_rotation_minutes=10),
    "Lockdown": _preset(
        "Paranoia total: cortafuegos lockdown (solo Tor sale, LAN/"
        "DNS/IPv6/ICMP denegados), todo el rastreo apagado, "
        "rotación Tor cada 5 minutos. Portales cautivos no "
        "funcionarán en este perfil.",
        firewall="lockdown", camera=False, microphone=False,
        bluetooth=False, tor_rotation_minutes=5),
    "Anti-ISP": _preset(
        "Oculta a tu proveedor que usas Tor: cortafuegos secure, "
        "rastreo apagado y puentes Snowflake. Requiere puentes "
        "configurados en la pantalla de bienvenida de Tails.",
        firewall="secure", camera=False, microphone=False,
        bluetooth=False, tor_rotation_minutes=10,
        tor_bridges="snowflake"),
    "Ubicación cambiante": _preset(
        "Tu país de salida Tor cambia seguido: rotación cada "
        "3 minutos y relay de salida aleatorio en cada cambio. "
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


def validate_settings(settings):
    """Return a normalized full settings dict or raise ValueError."""
    if not isinstance(settings, dict):
        raise ValueError("settings debe ser un objeto")
    unknown = set(settings) - set(DEFAULT_SETTINGS)
    if unknown:
        raise ValueError("ajustes desconocidos: %s"
                         % ", ".join(sorted(unknown)))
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

    def _read_custom(self):
        for path in (self._path,
                     os.path.join(self.persistence_dir, PROFILES_FILE)):
            try:
                with open(path, encoding="utf-8") as fh:
                    data = json.load(fh)
            except (OSError, ValueError):
                continue
            if isinstance(data, dict):
                custom = {}
                for name, entry in data.items():
                    try:
                        custom[validate_name(name)] = {
                            "description": str(
                                entry.get("description", ""))[:200],
                            "settings": validate_settings(
                                entry.get("settings", {})),
                            "builtin": False}
                    except (ValueError, AttributeError):
                        continue  # skip corrupt entries, never crash
                return custom
        return {}

    def _write_custom(self, custom):
        payload = {name: {"description": e["description"],
                          "settings": e["settings"]}
                   for name, e in custom.items()}
        text = json.dumps(payload, ensure_ascii=False, indent=2,
                          sort_keys=True)
        self._atomic_write(self._path, text)
        # Mirror to persistence only if already unlocked/mounted.
        if os.path.isdir(self.persistence_dir):
            try:
                self._atomic_write(
                    os.path.join(self.persistence_dir, PROFILES_FILE),
                    text)
            except OSError:
                pass  # session copy already saved; mirror is best-effort

    @staticmethod
    def _atomic_write(path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, text.encode("utf-8"))
        finally:
            os.close(fd)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)

    def list_profiles(self):
        profiles = {name: dict(entry)
                    for name, entry in BUILTIN_PROFILES.items()}
        profiles.update(self._read_custom())
        return {"ok": True, "profiles": profiles,
                "current": self.current(),
                "persistence_available": os.path.isdir(
                    self.persistence_dir)}

    def current(self):
        try:
            with open(self._current_path, encoding="utf-8") as fh:
                name = fh.read().strip()
        except OSError:
            return None
        return name or None

    def get(self, name):
        name = validate_name(name)
        if name in BUILTIN_PROFILES:
            return BUILTIN_PROFILES[name]
        custom = self._read_custom()
        if name in custom:
            return custom[name]
        raise ValueError("perfil no existe: %s" % name)

    def save(self, name, settings, description=""):
        name = validate_name(name)
        if name in BUILTIN_PROFILES:
            raise ValueError("«%s» es un perfil integrado; usa otro "
                             "nombre" % name)
        normalized = validate_settings(settings)
        custom = self._read_custom()
        custom[name] = {"description": str(description)[:200],
                        "settings": normalized, "builtin": False}
        self._write_custom(custom)
        return {"ok": True, "name": name, "settings": normalized,
                "persisted": os.path.isdir(self.persistence_dir)}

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
            try:
                os.unlink(self._current_path)
            except OSError:
                pass
        return {"ok": True, "deleted": name}

    def set_current(self, name):
        self._atomic_write(self._current_path, name + "\n")


def capture(status=None, tracking=None):
    """Build settings from daemon status/tracking_status payloads."""
    status = status or {}
    tracking = tracking or {}
    settings = dict(DEFAULT_SETTINGS)
    mode = status.get("firewall_mode") or status.get("firewall")
    if mode in FIREWALL_MODES:
        settings["firewall"] = mode

    def _enabled(*sources_keys):
        for source, key in sources_keys:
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
    if isinstance(minutes, int) and not isinstance(minutes, bool) \
            and 0 <= minutes <= 1440:
        settings["tor_rotation_minutes"] = minutes
    bridges = tor.get("bridges", status.get("bridges"))
    if bridges in BRIDGE_MODES:
        settings["tor_bridges"] = bridges
    return validate_settings(settings)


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
    for label, action, params in steps:
        fn = (ctx or {}).get(action)
        if fn is None:
            errors.append({"step": label,
                           "error": "acción no disponible: %s" % action})
            continue
        try:
            result = fn(params)
        except Exception as exc:  # report, keep applying the rest
            errors.append({"step": label, "error": str(exc)})
            continue
        if isinstance(result, dict) and result.get("ok") is False:
            errors.append({"step": label,
                           "error": result.get("error", "falló")})
        else:
            applied.append(label)
    ok = not errors
    if ok:
        try:
            store.set_current(validate_name(name))
        except OSError as exc:
            errors.append({"step": "current_profile", "error": str(exc)})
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
