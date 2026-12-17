"""Marock per-app network choice (GNOME menu overrides).

Default for every app is "tor": the stock Tails behavior, where traffic
is forced through Tor by the system firewall. Choosing "nonet" for an
app writes a user .desktop override in
~/.local/share/applications whose Exec is wrapped with
`marock-run --mode=nonet -- <original>`, so the launcher starts it in a
network namespace with no network at all (marock-run is provided by the
Marock runtime; this module only manages the menu entries). Choosing
"tor" again removes the override.

HONEST LIMITS:
- There is deliberately no "clearnet/direct" mode: on Tails/Marock an
  app either goes through Tor or gets no network. Offering direct
  egress would deanonymize the user.
- Overrides only affect launches from the GNOME menu / desktop files.
  Starting the binary from a terminal bypasses the wrapper (but still
  goes through Tor, never clearnet).
- The original Exec is tokenized with shlex and field codes
  (%f %F %u %U etc.) are stripped, so "Open With" file passing does not
  work for nonet apps. Tokens containing shell metacharacters are
  refused rather than passed through.

No side effects on import. Stdlib only.
"""

import configparser
import os
import re
import shlex

SYSTEM_APPS_DIR = "/usr/share/applications"
USER_APPS_DIR = "/home/amnesia/.local/share/applications"
APP_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
SHELL_META = set(";&|$`><\n\r")
FIELD_CODES = {"%f", "%F", "%u", "%U", "%d", "%D", "%n", "%N",
               "%i", "%c", "%k", "%v", "%m"}
MODES = ("tor", "nonet")


def _parse_desktop(path):
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.optionxform = str
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            parser.read_file(fh)
    except (OSError, configparser.Error):
        return None
    if not parser.has_section("Desktop Entry"):
        return None
    return dict(parser["Desktop Entry"])


def _override_mode(app_id, user_dir):
    path = os.path.join(user_dir, app_id + ".desktop")
    entry = _parse_desktop(path) if os.path.exists(path) else None
    if entry and entry.get("X-Marock-NetMode") == "nonet":
        return "nonet"
    return "tor"


def list_apps(system_dir=SYSTEM_APPS_DIR, user_dir=USER_APPS_DIR):
    """Return [{id, name, exec, mode}] for Type=Application entries."""
    apps = []
    try:
        names = sorted(os.listdir(system_dir))
    except OSError:
        return apps
    for filename in names:
        if not filename.endswith(".desktop"):
            continue
        entry = _parse_desktop(os.path.join(system_dir, filename))
        if not entry or entry.get("Type") != "Application":
            continue
        if entry.get("NoDisplay", "").lower() == "true":
            continue
        app_id = filename[:-len(".desktop")]
        apps.append({
            "id": app_id,
            "name": entry.get("Name", app_id),
            "exec": entry.get("Exec", ""),
            "mode": _override_mode(app_id, user_dir),
        })
    return apps


def sanitize_exec(exec_line):
    """Tokenize an Exec line, strip field codes, refuse shell metachars.

    Returns the cleaned token list, or None if unsafe/empty.
    """
    try:
        tokens = shlex.split(exec_line)
    except ValueError:
        return None
    cleaned = []
    for token in tokens:
        if token in FIELD_CODES:
            continue
        for code in FIELD_CODES:
            token = token.replace(code, "")
        if not token:
            continue
        if any(ch in SHELL_META for ch in token):
            return None
        cleaned.append(token)
    return cleaned or None


def set_mode(app_id, mode, system_dir=SYSTEM_APPS_DIR,
             user_dir=USER_APPS_DIR, owner=None):
    """Set app network mode: "tor" (default, removes override) or "nonet".

    owner: optional (uid, gid) to chown the override to; defaults to the
    amnesia user when it exists.
    """
    if mode not in MODES:
        return {"ok": False, "errors": ["mode must be one of %s"
                                        % (MODES,)]}
    if not APP_ID_RE.match(app_id or "") or ".." in app_id:
        return {"ok": False, "errors": ["invalid app id"]}
    override_path = os.path.join(user_dir, app_id + ".desktop")
    if mode == "tor":
        try:
            os.unlink(override_path)
            return {"ok": True, "mode": "tor",
                    "actions": ["removed override %s" % override_path]}
        except FileNotFoundError:
            return {"ok": True, "mode": "tor",
                    "actions": ["no override present; already tor"]}
        except OSError as exc:
            return {"ok": False, "errors": [str(exc)]}
    # mode == "nonet"
    source_path = os.path.join(system_dir, app_id + ".desktop")
    entry = _parse_desktop(source_path)
    if entry is None:
        return {"ok": False,
                "errors": ["no such application: %s" % app_id]}
    tokens = sanitize_exec(entry.get("Exec", ""))
    if tokens is None:
        return {"ok": False,
                "errors": ["refusing unsafe/empty Exec for %s" % app_id]}
    wrapped = ["marock-run", "--mode=nonet", "--"] + tokens
    lines = ["[Desktop Entry]"]
    for key in ("Type", "Name", "GenericName", "Comment", "Icon",
                "Categories", "MimeType", "StartupWMClass", "Terminal"):
        if key in entry:
            lines.append("%s=%s" % (key, entry[key]))
    lines.append("Exec=%s" % shlex.join(wrapped))
    lines.append("X-Marock-NetMode=nonet")
    try:
        os.makedirs(user_dir, exist_ok=True)
        with open(override_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        os.chmod(override_path, 0o644)
    except OSError as exc:
        return {"ok": False, "errors": [str(exc)]}
    actions = ["wrote override %s" % override_path]
    if owner is None:
        try:
            import pwd
            record = pwd.getpwnam("amnesia")
            owner = (record.pw_uid, record.pw_gid)
        except (ImportError, KeyError):
            owner = None
    if owner is not None:
        try:
            os.chown(override_path, owner[0], owner[1])
            actions.append("chowned to %d:%d" % owner)
        except OSError as exc:
            return {"ok": False, "mode": "nonet", "actions": actions,
                    "errors": ["chown failed: %s" % exc]}
    return {"ok": True, "mode": "nonet", "actions": actions, "errors": []}
