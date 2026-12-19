# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Marock per-app network choice (GNOME menu overrides).

Default for every app is "tor": the stock Tails behavior, where traffic
is forced through Tor by the system firewall. Choosing "nonet" for an
app writes a user .desktop override in
~/.local/share/applications whose Exec is wrapped with
`marock-run --mode=nonet -- <original>`, so the launcher starts it in a
network namespace with no network at all (marock-run is provided by the
Marock runtime; this module only manages the menu entries). Choosing
"tor" again removes the override.

Apps are collected from every XDG applications directory Marock
ships or commonly carries (local, system, Flatpak exports), with XDG
precedence: the first directory containing an id wins. Entries hidden
from GNOME (Hidden, NoDisplay, OnlyShowIn/NotShowIn) and entries
whose TryExec binary is absent are not listed. A DBusActivatable app
would normally be started by the session bus, ignoring Exec entirely,
so the override forces DBusActivatable=false; without that, "nonet"
would be a lie.

Before any override is written, the marock-run wrapper itself is
verified (regular file, not a symlink, expected shape and nonet
mechanisms present): an override pointing at a missing or planted
wrapper must fail closed here, not at launch time. An existing
override only counts as "nonet" if its Exec really is the wrapper
invocation; a tampered override is reported as tor, never as
protected.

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
- Desktop Actions (right-click menu entries) are not copied into the
  override; the main entry is what gets wrapped.

This module runs inside the root daemon while writing into a directory
the live user controls, so every write is symlink-safe: the override
directory must not be (or sit under) a symlink, the file is created as
an O_EXCL temp file and os.replace()d over whatever was there (a
planted symlink is replaced, never followed), and a pre-existing
override that is not Marock's is never overwritten or deleted.

No side effects on import. Stdlib only.
"""

import configparser
import os
import re
import secrets
import shlex
import stat

SYSTEM_APPS_DIR = "/usr/share/applications"
# XDG precedence order: earlier directories shadow later ones.
SYSTEM_APPS_DIRS = (
    "/usr/local/share/applications",
    SYSTEM_APPS_DIR,
    "/var/lib/flatpak/exports/share/applications",
    "/home/amnesia/.local/share/flatpak/exports/share/applications",
)
USER_APPS_DIR = "/home/amnesia/.local/share/applications"
WRAPPER_NAME = "marock-run"
# Markers a genuine marock-run must contain; catches a truncated,
# replaced or wrong file before an override starts trusting it.
_WRAPPER_MARKERS = (b"--mode=nonet", b"PrivateNetwork=yes", b"unshare")
MAX_WRAPPER_BYTES = 64 * 1024
_TRYEXEC_DIRS = ("/usr/local/bin", "/usr/bin", "/bin",
                 "/usr/local/sbin", "/usr/sbin", "/sbin")
APP_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
SHELL_META = set(";&|$`><\n\r")
FIELD_CODES = {"%f", "%F", "%u", "%U", "%d", "%D", "%n", "%N",
               "%i", "%c", "%k", "%v", "%m"}
MODES = ("tor", "nonet")
MAX_DESKTOP_BYTES = 256 * 1024
MAX_EXEC_CHARS = 4096
MAX_EXEC_TOKENS = 64
MAX_TOKEN_CHARS = 1024
_COPY_KEYS = ("Name", "GenericName", "Comment", "Icon",
              "Categories", "MimeType", "StartupWMClass", "Terminal",
              "StartupNotify", "Keywords")
_LOCALIZED_KEY_RE = re.compile(
    r"^(?:Name|GenericName|Comment|Keywords)"
    r"\[[A-Za-z]{2,3}(?:_[A-Za-z]{2})?(?:@[A-Za-z]+)?\]\Z")
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_@%+=:,./-]+\Z")


def _has_control(text):
    return any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in text)


def _parse_desktop(path, follow_symlink=True):
    """Parse a .desktop file; None on any problem. Size-capped."""
    flags = os.O_RDONLY
    if not follow_symlink:
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_DESKTOP_BYTES:
            return None
        with os.fdopen(fd, "r", encoding="utf-8",
                       errors="replace") as fh:
            fd = None
            text = fh.read(MAX_DESKTOP_BYTES + 1)
    except OSError:
        return None
    finally:
        if fd is not None:
            os.close(fd)
    if len(text) > MAX_DESKTOP_BYTES:
        return None
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.optionxform = str
    try:
        parser.read_string(text)
    except configparser.Error:
        return None
    if not parser.has_section("Desktop Entry"):
        return None
    return dict(parser["Desktop Entry"])


def _override_marked(app_id, user_dir):
    """Parsed override carrying Marock's marker, or None. This only
    proves we may replace/delete the file; it does NOT prove the app
    is protected (see _override_entry)."""
    path = os.path.join(user_dir, app_id + ".desktop")
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    entry = _parse_desktop(path, follow_symlink=False)
    if entry and entry.get("X-Marock-NetMode") == "nonet":
        return entry
    return None


def _override_entry(app_id, user_dir):
    """Marock override that really wraps Exec in marock-run nonet, or
    None. A symlinked override is not ours (it is a plant), and a
    marker-carrying override whose Exec was tampered with must never
    be reported as protected."""
    entry = _override_marked(app_id, user_dir)
    if entry is None:
        return None
    if entry.get("DBusActivatable", "").lower() == "true":
        return None  # bus activation would bypass the wrapper
    try:
        tokens = shlex.split(entry.get("Exec", ""))
    except ValueError:
        return None
    if tokens[:3] != [WRAPPER_NAME, "--mode=nonet", "--"] \
            or len(tokens) < 4:
        return None
    return entry


def _override_mode(app_id, user_dir):
    return "nonet" if _override_entry(app_id, user_dir) else "tor"


def _clean_display(text, limit=256):
    return "".join(
        ch if (ch >= " " and ch != "\x7f") else "?"
        for ch in str(text))[:limit]


def _system_dirs(system_dir):
    """Normalize the system_dir argument: None means every XDG
    applications directory; a string is one directory (tests, legacy
    callers); an iterable is used as-is, in precedence order."""
    if system_dir is None:
        return list(SYSTEM_APPS_DIRS)
    if isinstance(system_dir, str):
        return [system_dir]
    return [d for d in system_dir if isinstance(d, str) and d]


def _iter_desktop_files(directory):
    """Yield (app_id, path) for .desktop files in a directory and its
    immediate subdirectories (XDG: subdir files get dash-joined ids).
    Symlinked directories are never descended into; symlinked files
    (Flatpak exports) are yielded and parsed through the link, which
    is fine for system locations."""
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        return
    for name in names:
        path = os.path.join(directory, name)
        if name.endswith(".desktop"):
            yield name[:-len(".desktop")], path
        elif not os.path.islink(path) and os.path.isdir(path):
            try:
                sub_names = sorted(os.listdir(path))
            except OSError:
                continue
            for sub in sub_names:
                if sub.endswith(".desktop"):
                    yield (name + "-" + sub[:-len(".desktop")],
                           os.path.join(path, sub))


def _find_source_entry(app_id, system_dir):
    """First (highest-precedence) source entry for app_id, or None."""
    for directory in _system_dirs(system_dir):
        for found_id, path in _iter_desktop_files(directory):
            if found_id == app_id:
                return _parse_desktop(path)
    return None


def _visible_in_gnome(entry):
    if entry.get("Hidden", "").lower() == "true":
        return False
    if entry.get("NoDisplay", "").lower() == "true":
        return False
    only = [v for v in entry.get("OnlyShowIn", "").split(";") if v]
    if only and "GNOME" not in only:
        return False
    never = [v for v in entry.get("NotShowIn", "").split(";") if v]
    if "GNOME" in never:
        return False
    return True


def _tryexec_present(entry):
    """False only when TryExec names a binary that clearly is not
    installed, so dead toggles are not offered. Anything ambiguous
    (no TryExec, odd value) keeps the app listed."""
    tryexec = entry.get("TryExec", "").strip()
    if not tryexec or _has_control(tryexec) or " " in tryexec:
        return True
    if "/" in tryexec:
        return os.access(tryexec, os.X_OK)
    return any(os.access(os.path.join(d, tryexec), os.X_OK)
               for d in _TRYEXEC_DIRS)


def list_apps(system_dir=None, user_dir=USER_APPS_DIR):
    """Return [{id, name, exec, mode, can_nonet, dbus_activatable}]
    for visible Type=Application entries across all XDG application
    directories (or the given one), XDG precedence applied, sorted
    by display name. can_nonet is False when the Exec is not safe to
    wrap, so the GUI can disable the toggle instead of erroring."""
    apps = []
    seen = set()
    for directory in _system_dirs(system_dir):
        for app_id, path in _iter_desktop_files(directory):
            if app_id in seen:
                continue
            seen.add(app_id)
            if not APP_ID_RE.match(app_id) or ".." in app_id:
                continue  # never surface an id set_mode would refuse
            entry = _parse_desktop(path)
            if not entry or entry.get("Type") != "Application":
                continue
            if not _visible_in_gnome(entry):
                continue
            if not _tryexec_present(entry):
                continue
            apps.append({
                "id": app_id,
                "name": _clean_display(entry.get("Name", app_id)),
                "exec": _clean_display(entry.get("Exec", ""),
                                       MAX_EXEC_CHARS),
                "mode": _override_mode(app_id, user_dir),
                "can_nonet": sanitize_exec(entry.get("Exec", ""))
                             is not None,
                "dbus_activatable":
                    entry.get("DBusActivatable", "").lower() == "true",
            })
    apps.sort(key=lambda app: (app["name"].casefold(), app["id"]))
    return apps


def _default_wrapper_path():
    """marock-run next to this module in the installed layout
    (usr/local/lib/marock/appnet.py -> usr/local/bin/marock-run),
    falling back to the absolute installed path."""
    here = os.path.dirname(os.path.abspath(__file__))
    candidate = os.path.normpath(
        os.path.join(here, "..", "..", "bin", WRAPPER_NAME))
    if os.path.lexists(candidate):
        return candidate
    return os.path.join("/usr/local/bin", WRAPPER_NAME)


def wrapper_status(wrapper_path=None):
    """Verify the marock-run wrapper before trusting it in an
    override: regular file (never a symlink), size-capped, /bin/sh
    shebang, and carrying the nonet mechanisms. Returns
    {ok, path, errors}; never executes the wrapper."""
    path = wrapper_path or _default_wrapper_path()
    result = {"ok": False, "path": path, "errors": []}
    if not isinstance(path, str) or not path:
        result["errors"] = ["invalid wrapper path"]
        return result
    try:
        st = os.lstat(path)
    except OSError:
        result["errors"] = ["marock-run wrapper not found: %s" % path]
        return result
    if stat.S_ISLNK(st.st_mode):
        result["errors"] = ["marock-run wrapper is a symlink: %s" % path]
        return result
    if not stat.S_ISREG(st.st_mode):
        result["errors"] = ["marock-run wrapper is not a regular file"]
        return result
    if st.st_size > MAX_WRAPPER_BYTES:
        result["errors"] = ["marock-run wrapper is implausibly large"]
        return result
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            data = os.read(fd, MAX_WRAPPER_BYTES + 1)
        finally:
            os.close(fd)
    except OSError as exc:
        result["errors"] = [str(exc)[:256]]
        return result
    if not data.startswith(b"#!/bin/sh"):
        result["errors"] = ["marock-run wrapper has no /bin/sh shebang"]
        return result
    missing = [m.decode() for m in _WRAPPER_MARKERS if m not in data]
    if missing:
        result["errors"] = [
            "marock-run wrapper lacks nonet mechanism markers: %s"
            % ", ".join(missing)]
        return result
    result["ok"] = True
    return result


def sanitize_exec(exec_line):
    """Tokenize an Exec line, strip field codes, refuse shell metachars.

    Returns the cleaned token list, or None if unsafe/empty. Unknown
    %-codes are refused (parser-differential risk); %% stays a literal
    percent. Control characters anywhere refuse the whole line.
    """
    if not isinstance(exec_line, str) or not exec_line \
            or len(exec_line) > MAX_EXEC_CHARS \
            or _has_control(exec_line):
        return None
    try:
        tokens = shlex.split(exec_line)
    except ValueError:
        return None
    if not tokens or len(tokens) > MAX_EXEC_TOKENS:
        return None
    cleaned = []
    for token in tokens:
        if len(token) > MAX_TOKEN_CHARS or _has_control(token):
            return None
        if token in FIELD_CODES:
            continue
        # Protect literal %% while stripping embedded known codes.
        token = token.replace("%%", "\x01")
        for code in FIELD_CODES:
            token = token.replace(code, "")
        if "%" in token:
            return None  # unknown field code: refuse, don't guess
        token = token.replace("\x01", "%")
        if not token:
            continue
        if any(ch in SHELL_META for ch in token):
            return None
        cleaned.append(token)
    return cleaned or None


def _desktop_quote(token):
    """Quote one Exec token per the Desktop Entry spec (double quotes,
    backslash-escaping \\, \", \\`, \\$). shlex.join's single quotes are
    NOT desktop-spec quoting and some launchers take them literally."""
    if token and _SAFE_TOKEN_RE.match(token):
        # A literal % must be written %% or the launcher expands it
        # as a field code.
        return token.replace("%", "%%")
    escaped = "".join(
        "\\" + ch if ch in '\\"`$' else ch for ch in token)
    return '"%s"' % escaped.replace("%", "%%")


def _desktop_escape_value(value):
    """Escape a copied string value so it cannot inject new keys:
    control chars are refused by the caller; backslashes are doubled
    (GKeyFile escape) and edge spaces become \\s."""
    value = value.replace("\\", "\\\\")
    stripped = value.strip(" ")
    lead = len(value) - len(value.lstrip(" "))
    trail = len(value) - len(value.rstrip(" "))
    if not stripped:
        return "\\s" * len(value)
    return "\\s" * lead + stripped + "\\s" * trail


def _check_user_dir(user_dir, create):
    """The override dir is user-controlled; root must not write through
    a symlink at any component. Returns an error string or None."""
    if not isinstance(user_dir, str) or not user_dir:
        return "invalid user applications directory"
    if create:
        try:
            os.makedirs(user_dir, exist_ok=True)
        except OSError as exc:
            return str(exc)[:256]
    # Walk existing components: none may be a symlink.
    path = os.path.abspath(user_dir)
    parts = path.split(os.sep)
    current = os.sep if path.startswith(os.sep) else ""
    for part in parts:
        if not part:
            continue
        current = os.path.join(current, part) if current else part
        try:
            st = os.lstat(current)
        except OSError:
            return None if not create else \
                "cannot access user applications directory"
        if stat.S_ISLNK(st.st_mode):
            return "user applications directory contains a symlink"
    try:
        st = os.lstat(path)
    except OSError:
        return None if not create else \
            "cannot access user applications directory"
    if not stat.S_ISDIR(st.st_mode):
        return "user applications path is not a directory"
    return None


def _valid_owner(owner):
    return (isinstance(owner, tuple) and len(owner) == 2
            and all(isinstance(v, int) and not isinstance(v, bool)
                    and 0 <= v <= 2 ** 32 - 1 for v in owner))


def set_mode(app_id, mode, system_dir=None,
             user_dir=USER_APPS_DIR, owner=None, wrapper_path=None):
    """Set app network mode: "tor" (default, removes override) or "nonet".

    owner: optional (uid, gid) to chown the override to; defaults to the
    amnesia user when it exists.
    """
    if mode not in MODES:
        return {"ok": False, "errors": ["mode must be one of %s"
                                        % (MODES,)]}
    if not isinstance(app_id, str) or not APP_ID_RE.match(app_id) \
            or ".." in app_id:
        return {"ok": False, "errors": ["invalid app id"]}
    if owner is not None and not _valid_owner(owner):
        return {"ok": False, "errors": ["invalid owner"]}
    override_path = os.path.join(user_dir, app_id + ".desktop")
    if mode == "tor":
        error = _check_user_dir(user_dir, create=False)
        if error:
            return {"ok": False, "errors": [error]}
        try:
            st = os.lstat(override_path)
        except FileNotFoundError:
            return {"ok": True, "mode": "tor",
                    "actions": ["no override present; already tor"]}
        except OSError as exc:
            return {"ok": False, "errors": [str(exc)[:256]]}
        if stat.S_ISLNK(st.st_mode):
            # Removing the link itself is safe and clears the plant.
            try:
                os.unlink(override_path)
            except OSError as exc:
                return {"ok": False, "errors": [str(exc)[:256]]}
            return {"ok": True, "mode": "tor",
                    "actions": ["removed symlinked override %s"
                                % override_path]}
        if not stat.S_ISREG(st.st_mode):
            return {"ok": False,
                    "errors": ["override path is not a regular file"]}
        if _override_marked(app_id, user_dir) is None:
            return {"ok": False, "errors": [
                "existing override is not Marock's; refusing to "
                "delete a user file"]}
        try:
            os.unlink(override_path)
            return {"ok": True, "mode": "tor",
                    "actions": ["removed override %s" % override_path]}
        except OSError as exc:
            return {"ok": False, "errors": [str(exc)[:256]]}
    # mode == "nonet": verify the wrapper before writing an override
    # that trusts it; a missing/planted wrapper fails closed here.
    status = wrapper_status(wrapper_path)
    if not status["ok"]:
        return {"ok": False, "errors": status["errors"]}
    entry = _find_source_entry(app_id, system_dir)
    if entry is None or entry.get("Type") != "Application":
        return {"ok": False,
                "errors": ["no such application: %s" % app_id]}
    tokens = sanitize_exec(entry.get("Exec", ""))
    if tokens is None:
        return {"ok": False,
                "errors": ["refusing unsafe/empty Exec for %s" % app_id]}
    wrapped = [WRAPPER_NAME, "--mode=nonet", "--"] + tokens
    lines = ["[Desktop Entry]", "Type=Application"]
    copy_keys = [key for key in _COPY_KEYS if key in entry]
    copy_keys += sorted(key for key in entry
                        if _LOCALIZED_KEY_RE.match(key))
    for key in copy_keys:
        value = entry[key]
        if _has_control(value) or len(value) > 1024:
            return {"ok": False, "errors": [
                "refusing %s with control characters for %s"
                % (key, app_id)]}
        if key in ("Terminal", "StartupNotify") \
                and value.lower() not in ("true", "false"):
            continue
        lines.append("%s=%s" % (key, _desktop_escape_value(value)))
    # Session-bus activation would ignore Exec and bypass the
    # wrapper entirely; force plain Exec launching.
    lines.append("DBusActivatable=false")
    if not any(line.startswith("Name=") for line in lines):
        lines.append("Name=%s" % app_id)
    lines.append("Exec=%s" % " ".join(_desktop_quote(t) for t in wrapped))
    lines.append("X-Marock-NetMode=nonet")
    content = ("\n".join(lines) + "\n").encode("utf-8")

    error = _check_user_dir(user_dir, create=True)
    if error:
        return {"ok": False, "errors": [error]}
    # Never clobber a user's own override; a symlink is replaced
    # atomically below, never followed.
    try:
        st = os.lstat(override_path)
        if stat.S_ISREG(st.st_mode) \
                and _override_marked(app_id, user_dir) is None:
            return {"ok": False, "errors": [
                "existing override is not Marock's; refusing to "
                "overwrite a user file"]}
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode)):
            return {"ok": False,
                    "errors": ["override path is not a regular file"]}
    except FileNotFoundError:
        pass
    except OSError as exc:
        return {"ok": False, "errors": [str(exc)[:256]]}

    if owner is None:
        try:
            import pwd
            record = pwd.getpwnam("amnesia")
            owner = (record.pw_uid, record.pw_gid)
        except (ImportError, KeyError):
            owner = None
    tmp_path = None
    try:
        for _ in range(16):
            candidate = os.path.join(
                user_dir, ".marock-override-%s.tmp"
                % secrets.token_hex(8))
            try:
                fd = os.open(candidate,
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | os.O_NOFOLLOW, 0o644)
                tmp_path = candidate
                break
            except FileExistsError:
                continue
        if tmp_path is None:
            return {"ok": False, "errors": ["cannot create temp file"]}
        try:
            os.fchmod(fd, 0o644)
            if owner is not None:
                os.fchown(fd, owner[0], owner[1])
            view = memoryview(content)
            while view:
                view = view[os.write(fd, view):]
        finally:
            os.close(fd)
        os.replace(tmp_path, override_path)
        tmp_path = None
    except OSError as exc:
        return {"ok": False, "errors": [str(exc)[:256]]}
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    actions = ["wrote override %s" % override_path]
    if owner is not None:
        actions.append("chowned to %d:%d" % owner)
    return {"ok": True, "mode": "nonet", "actions": actions, "errors": []}
