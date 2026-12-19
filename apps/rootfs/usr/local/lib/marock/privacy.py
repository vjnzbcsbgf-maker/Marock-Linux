# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Marock privacy kill switches: camera and microphone, system level.

Camera OFF is a real kernel-level kill: the uvcvideo module is unloaded,
a modprobe blacklist+install-false rule prevents reload, and USBGuard (when
present) blocks USB devices exposing a video interface class (0e).
Camera ON reverses all of it. Boot default is OFF: the static
/etc/modprobe.d/marock-privacy.conf blacklists uvcvideo and
snd-usb-audio (no install-false), which stops modalias auto-loading
but not an explicit `modprobe <module>` by name -- so toggle ON
below still loads the module, and toggle OFF writes the stronger
runtime install-false file on top.

Microphone OFF: capture is muted at PipeWire (wpctl) and ALSA (amixer),
and snd-usb-audio is blacklisted/unloaded so USB mics disappear.
HONEST LIMIT: the Lenovo's internal microphone shares snd_hda_intel with
the speakers; unloading that module would kill audio output too, so for
the internal mic the system-level approach is capture mute + policy,
not module removal. A sufficiently privileged local attacker could
unmute; this switch is protection against apps and accidents, not
against root. Same for the camera blacklist: root can remove it.

Anti-tracking beyond camera/mic: GPS/location (geoclue +
iio-sensor-proxy masked, GNOME location default off via dconf system
db), Bluetooth (rfkill block + bluetooth.service masked), and
tracking_status() reporting Wi-Fi MAC randomization, hostname and
timezone. HONEST LIMITS: the Lenovo L340 has no real GPS chip;
"GPS" here is OS location services (geoclue Wi-Fi/IP geolocation,
which over Tor resolves to the exit relay anyway). Sensors
(accelerometer/light via iio-sensor-proxy) are masked with location;
kernel sensor drivers are not blacklisted because that can break
display rotation/brightness and a web page cannot read them without
the proxy. Hostname/timezone are reported, not changed: Tails already
uses a generic hostname and UTC by default, which is the
anti-fingerprinting choice; changing them per-user would fingerprint.

All subprocess calls are list-form (no shell). Every function degrades
gracefully when tools are absent and returns
{"ok": bool, "actions": [...], "errors": [...]}.
Network kill button: network_kill_set(True) cuts Wi-Fi (rfkill +
NetworkManager off) and Ethernet (ip link down) until clicked
again; independent from the killswitch panic.
No side effects on import. Stdlib only.
"""

import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import time

CAMERA_CONF = "marock-camera.conf"
MIC_CONF = "marock-mic.conf"
DEFAULT_MODPROBE_DIR = "/etc/modprobe.d"
DEFAULT_PROC_MODULES = "/proc/modules"
DEFAULT_DCONF_DIR = "/etc/dconf/db/local.d"
LOCATION_CONF = "01-marock-location"
LOCATION_UNITS = ("geoclue.service", "iio-sensor-proxy.service")
NM_CONF_PATHS = ("/etc/NetworkManager/NetworkManager.conf",)
NM_CONF_DIRS = ("/etc/NetworkManager/conf.d",)


def _default_runner(cmd, input_bytes=None):
    """Run cmd (list) -> (returncode, stdout, stderr) as text."""
    try:
        proc = subprocess.run(
            cmd, input=input_bytes, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=30, check=False)
        return (proc.returncode,
                proc.stdout.decode("utf-8", "replace"),
                proc.stderr.decode("utf-8", "replace"))
    except (OSError, subprocess.TimeoutExpired) as exc:
        return (127, "", str(exc))


def _require_bool(value, name="enabled"):
    if not isinstance(value, bool):
        raise ValueError("%s debe ser booleano" % name)


def _loaded_modules(proc_modules):
    try:
        with open(proc_modules, "r", encoding="utf-8", errors="replace") as fh:
            return {line.split()[0] for line in fh if line.strip()}
    except OSError:
        return set()


def _atomic_write_text(path, content, mode=0o644):
    """Write via O_EXCL random tmp + replace: never follow a
    planted symlink at the target (root writing blacklist/dconf/
    state files must not truncate an attacker-chosen file)."""
    directory = os.path.dirname(path)
    if directory:
        if os.path.islink(directory):
            raise OSError("directory is a symlink: %s" % directory)
        os.makedirs(directory, exist_ok=True)
    tmp = "%s.tmp.%d.%s" % (path, os.getpid(), secrets.token_hex(8))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | getattr(os, "O_NOFOLLOW", 0), mode)
    try:
        os.fchmod(fd, mode)
        data = content.encode("utf-8")
        while data:
            data = data[os.write(fd, data):]
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.replace(tmp, path)
    except OSError:
        if fd is not None:
            os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _is_regular(path):
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def _write_blacklist(path, module):
    if module not in ("uvcvideo", "snd-usb-audio"):
        raise ValueError("module not allowlisted: %r" % module)
    _atomic_write_text(
        path,
        "# Managed by Marock privacy switch; do not edit.\n"
        "blacklist %s\n"
        "install %s /bin/false\n" % (module, module))


def _remove_file(path):
    try:
        os.unlink(path)
        return True
    except FileNotFoundError:
        return False


def _usbguard_video_devices(runner):
    """Return USBGuard ids of devices with a video interface class (0e)."""
    rc, out, _ = runner(["usbguard", "list-devices"])
    if rc != 0:
        return None
    ids = []
    for line in out.splitlines():
        # e.g. "12: allow id 1234:5678 serial ... { 0e:01:00 0e:02:00 }"
        m = re.match(r"\s*(\d+):", line)
        if m and re.search(r"\{\s*[^}]*\b0e:[0-9a-f]{2}:[0-9a-f]{2}\b", line):
            ids.append(m.group(1))
    return ids


def camera_set(enabled, runner=None, modprobe_dir=DEFAULT_MODPROBE_DIR,
               proc_modules=DEFAULT_PROC_MODULES, which=shutil.which):
    _require_bool(enabled)
    runner = runner or _default_runner
    actions, errors = [], []
    conf = os.path.join(modprobe_dir, CAMERA_CONF)
    if enabled:
        if _remove_file(conf):
            actions.append("removed camera blacklist %s" % conf)
        # Explicit modprobe by name loads despite the static boot
        # blacklist in marock-privacy.conf (blacklist only blocks
        # modalias auto-loading; only the runtime install-false
        # file removed above blocks this).
        rc, _, err = runner(["modprobe", "uvcvideo"])
        if rc == 0:
            actions.append("loaded uvcvideo")
        else:
            errors.append("modprobe uvcvideo failed: %s" % err.strip())
        if which("usbguard"):
            ids = _usbguard_video_devices(runner)
            if ids is None:
                errors.append("usbguard present but list-devices failed")
            for dev in ids or []:
                rc, _, err = runner(["usbguard", "allow-device", dev])
                if rc == 0:
                    actions.append("usbguard allow-device %s" % dev)
                else:
                    errors.append("usbguard allow-device %s: %s"
                                  % (dev, err.strip()))
    else:
        try:
            os.makedirs(modprobe_dir, exist_ok=True)
            _write_blacklist(conf, "uvcvideo")
            actions.append("wrote camera blacklist %s" % conf)
        except OSError as exc:
            errors.append("cannot write %s: %s" % (conf, exc))
        if "uvcvideo" in _loaded_modules(proc_modules):
            rc, _, err = runner(["modprobe", "-r", "uvcvideo"])
            if rc == 0:
                actions.append("unloaded uvcvideo")
            else:
                errors.append("modprobe -r uvcvideo failed (camera in "
                              "use?): %s" % err.strip())
        else:
            actions.append("uvcvideo not loaded")
        if which("usbguard"):
            ids = _usbguard_video_devices(runner)
            if ids is None:
                errors.append("usbguard present but list-devices failed")
            for dev in ids or []:
                rc, _, err = runner(["usbguard", "block-device", dev])
                if rc == 0:
                    actions.append("usbguard block-device %s" % dev)
                else:
                    errors.append("usbguard block-device %s: %s"
                                  % (dev, err.strip()))
        else:
            actions.append("usbguard not present; module kill only")
    return {"ok": not errors, "enabled": bool(enabled),
            "actions": actions, "errors": errors}


def mic_set(enabled, runner=None, modprobe_dir=DEFAULT_MODPROBE_DIR,
            proc_modules=DEFAULT_PROC_MODULES, which=shutil.which):
    _require_bool(enabled)
    runner = runner or _default_runner
    actions, errors = [], []
    conf = os.path.join(modprobe_dir, MIC_CONF)
    if enabled:
        if _remove_file(conf):
            actions.append("removed snd-usb-audio blacklist %s" % conf)
        # Same as camera: explicit modprobe by name overrides the
        # static boot blacklist in marock-privacy.conf.
        rc, _, err = runner(["modprobe", "snd-usb-audio"])
        if rc == 0:
            actions.append("loaded snd-usb-audio")
        else:
            errors.append("modprobe snd-usb-audio failed: %s" % err.strip())
        unmuted = False
        for cmd in (["wpctl", "set-mute", "@DEFAULT_AUDIO_SOURCE@", "0"],
                    ["amixer", "set", "Capture", "cap"]):
            if which(cmd[0]):
                rc, _, err = runner(cmd)
                if rc == 0:
                    unmuted = True
                    actions.append("ran %s" % " ".join(cmd))
                else:
                    errors.append("%s failed: %s" % (cmd[0], err.strip()))
        if not unmuted:
            errors.append("no capture unmute tool succeeded (wpctl/amixer)")
    else:
        # Capture mute first (covers internal HDA mic), then USB-audio kill.
        muted = False
        for cmd in (["wpctl", "set-mute", "@DEFAULT_AUDIO_SOURCE@", "1"],
                    ["amixer", "set", "Capture", "nocap"]):
            if which(cmd[0]):
                rc, _, err = runner(cmd)
                if rc == 0:
                    muted = True
                    actions.append("ran %s" % " ".join(cmd))
                else:
                    errors.append("%s failed: %s" % (cmd[0], err.strip()))
        # Mute every PipeWire/Pulse source, not just the default:
        # a second mic must not stay live.
        if which("pactl"):
            rc, out, _ = runner(["pactl", "list", "sources", "short"])
            if rc == 0:
                for line in out.splitlines():
                    parts = line.split()
                    if parts and parts[0].isdigit():
                        rc2, _, err2 = runner(
                            ["pactl", "set-source-mute", parts[0], "1"])
                        if rc2 == 0:
                            muted = True
                            actions.append("pactl mute source %s"
                                           % parts[0])
                        else:
                            errors.append("pactl mute %s: %s"
                                          % (parts[0], err2.strip()))
        if not muted:
            errors.append("no capture mute tool succeeded (wpctl/amixer)")
        try:
            os.makedirs(modprobe_dir, exist_ok=True)
            _write_blacklist(conf, "snd-usb-audio")
            actions.append("wrote snd-usb-audio blacklist %s" % conf)
        except OSError as exc:
            errors.append("cannot write %s: %s" % (conf, exc))
        if "snd_usb_audio" in _loaded_modules(proc_modules):
            rc, _, err = runner(["modprobe", "-r", "snd-usb-audio"])
            if rc == 0:
                actions.append("unloaded snd-usb-audio")
            else:
                errors.append("modprobe -r snd-usb-audio failed: %s"
                              % err.strip())
        else:
            actions.append("snd_usb_audio not loaded")
    return {"ok": not errors, "enabled": bool(enabled),
            "actions": actions, "errors": errors,
            "limit": "internal mic shares snd_hda_intel with speakers; "
                     "capture mute + policy, not module removal"}


def state(runner=None, modprobe_dir=DEFAULT_MODPROBE_DIR,
          proc_modules=DEFAULT_PROC_MODULES, which=shutil.which):
    runner = runner or _default_runner
    loaded = _loaded_modules(proc_modules)
    # Regular file only: a planted symlink must not fake "blacklisted".
    camera_blacklisted = _is_regular(os.path.join(modprobe_dir,
                                                  CAMERA_CONF))
    mic_blacklisted = _is_regular(os.path.join(modprobe_dir, MIC_CONF))
    mic_muted = None
    if which("wpctl"):
        rc, out, _ = runner(["wpctl", "get-volume",
                             "@DEFAULT_AUDIO_SOURCE@"])
        if rc == 0:
            mic_muted = "[MUTED]" in out
    return {
        "camera": {
            # Loaded module means the camera is usable NOW, even if a
            # blacklist is pending reboot (unload can fail when in use).
            "enabled": "uvcvideo" in loaded,
            "module_loaded": "uvcvideo" in loaded,
            "blacklisted": camera_blacklisted,
        },
        "mic": {
            "enabled": mic_muted is False,
            "mute_known": mic_muted is not None,
            "capture_muted": mic_muted,
            "usb_audio_loaded": "snd_usb_audio" in loaded,
            "usb_audio_blacklisted": mic_blacklisted,
            "limit": "internal mic shares snd_hda_intel with speakers; "
                     "capture mute + policy, not module removal",
        },
    }


# ---------------------------------------------------------------------------
# Anti-tracking: GPS/location, Bluetooth, tracking status
# ---------------------------------------------------------------------------

def _systemctl(runner, *args):
    return runner(["systemctl"] + list(args))


def _unit_missing(stderr):
    text = (stderr or "").lower()
    return ("does not exist" in text or "not found" in text
            or "no such file" in text)


def gps_set(enabled, runner=None, dconf_dir=DEFAULT_DCONF_DIR,
            which=shutil.which):
    """Location services kill switch. OFF masks geoclue +
    iio-sensor-proxy (sensors) and sets GNOME location default off in
    the dconf system db. ON reverses. No real GPS chip on the Lenovo;
    this kills OS geolocation (Wi-Fi/IP based)."""
    _require_bool(enabled)
    runner = runner or _default_runner
    actions, errors = [], []
    conf = os.path.join(dconf_dir, LOCATION_CONF)
    if enabled:
        for unit in LOCATION_UNITS:
            rc, _, err = _systemctl(runner, "unmask", unit)
            if rc == 0:
                actions.append("unmasked %s" % unit)
            elif not _unit_missing(err):
                errors.append("unmask %s: %s" % (unit, err.strip()))
            # geoclue is D-Bus activated; start is best-effort.
            _systemctl(runner, "start", unit)
        if _remove_file(conf):
            actions.append("removed location-off dconf %s" % conf)
    else:
        for unit in LOCATION_UNITS:
            rc, _, err = _systemctl(runner, "mask", "--now", unit)
            if rc == 0:
                actions.append("masked+stopped %s" % unit)
            elif _unit_missing(err):
                actions.append("%s not present" % unit)
            else:
                errors.append("mask %s: %s" % (unit, err.strip()))
        try:
            _atomic_write_text(
                conf,
                "# Managed by Marock privacy switch.\n"
                "[org/gnome/system/location]\n"
                "enabled=false\n")
            actions.append("wrote location-off dconf %s" % conf)
        except OSError as exc:
            errors.append("cannot write %s: %s" % (conf, exc))
    if not which("dconf"):
        errors.append("dconf not present; location default not compiled")
    if which("dconf"):
        rc, _, err = runner(["dconf", "update"])
        if rc == 0:
            actions.append("dconf update")
        else:
            errors.append("dconf update: %s" % err.strip())
    return {"ok": not errors, "enabled": bool(enabled),
            "actions": actions, "errors": errors,
            "limit": "no GPS chip on this hardware; kills geoclue "
                     "Wi-Fi/IP geolocation + sensor proxy"}


def bluetooth_set(enabled, runner=None, which=shutil.which):
    """Bluetooth kill switch. OFF: rfkill block + mask
    bluetooth.service (no radio, no beacon scanning/advertising).
    ON reverses."""
    _require_bool(enabled)
    runner = runner or _default_runner
    actions, errors = [], []
    if enabled:
        # Explicit modprobe works despite the Marock blacklist (which
        # only stops automatic modalias loading at boot).
        loaded_any = False
        for module in ("btusb", "hci_uart", "bluetooth"):
            rc, _, err = runner(["modprobe", module])
            if rc == 0:
                loaded_any = True
                actions.append("modprobe %s" % module)
        if not loaded_any:
            errors.append("no Bluetooth kernel module could be loaded")
        rc, _, err = _systemctl(runner, "unmask", "bluetooth.service")
        if rc == 0:
            actions.append("unmasked bluetooth.service")
        elif not _unit_missing(err):
            errors.append("unmask bluetooth: %s" % err.strip())
        rc, _, err = _systemctl(runner, "start", "bluetooth.service")
        if rc == 0:
            actions.append("started bluetooth.service")
        elif not _unit_missing(err):
            errors.append("start bluetooth: %s" % err.strip())
        if which("rfkill"):
            rc, _, err = runner(["rfkill", "unblock", "bluetooth"])
            if rc == 0:
                actions.append("rfkill unblock bluetooth")
            else:
                errors.append("rfkill unblock: %s" % err.strip())
    else:
        if which("rfkill"):
            rc, _, err = runner(["rfkill", "block", "bluetooth"])
            if rc == 0:
                actions.append("rfkill block bluetooth")
            else:
                errors.append("rfkill block: %s" % err.strip())
        else:
            errors.append("rfkill not present")
        rc, _, err = _systemctl(runner, "mask", "--now",
                                "bluetooth.service")
        if rc == 0:
            actions.append("masked+stopped bluetooth.service")
        elif _unit_missing(err):
            actions.append("bluetooth.service not present")
        else:
            errors.append("mask bluetooth: %s" % err.strip())
    return {"ok": not errors, "enabled": bool(enabled),
            "actions": actions, "errors": errors}


def _unit_state(runner, unit):
    rc, out, _ = _systemctl(runner, "is-enabled", unit)
    enabled_state = out.strip() or None
    rc2, out2, _ = _systemctl(runner, "is-active", unit)
    return {"is_enabled": enabled_state,
            "is_active": out2.strip() or None,
            "masked": enabled_state == "masked"}


def _wifi_mac_randomization(nm_conf_paths, nm_conf_dirs):
    """Read NetworkManager conf for MAC randomization settings."""
    paths = list(nm_conf_paths)
    for directory in nm_conf_dirs:
        try:
            paths += [os.path.join(directory, name)
                      for name in sorted(os.listdir(directory))
                      if name.endswith(".conf")]
        except OSError:
            pass
    found = {}
    for path in paths:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read(262144)
        except OSError:
            continue
        for key in ("wifi.scan-rand-mac-address",
                    "wifi.cloned-mac-address",
                    "ethernet.cloned-mac-address",
                    "mac-address-randomization"):
            for match in re.finditer(
                    re.escape(key) + r"\s*=\s*(\S+)", text):
                found[key] = match.group(1)
    return found


def tracking_status(runner=None, modprobe_dir=DEFAULT_MODPROBE_DIR,
                    proc_modules=DEFAULT_PROC_MODULES,
                    which=shutil.which, nm_conf_paths=NM_CONF_PATHS,
                    nm_conf_dirs=NM_CONF_DIRS,
                    hostname_path="/etc/hostname",
                    timezone_path="/etc/timezone",
                    localtime_path="/etc/localtime"):
    """Anti-tracking snapshot: camera/mic/gps/bluetooth, Wi-Fi MAC
    randomization config, hostname, timezone. Read-only."""
    runner = runner or _default_runner
    base = state(runner=runner, modprobe_dir=modprobe_dir,
                 proc_modules=proc_modules, which=which)
    gps_units = {unit: _unit_state(runner, unit)
                 for unit in LOCATION_UNITS}
    gps_enabled = any(
        u["is_active"] == "active" or
        (u["is_enabled"] not in (None, "masked", "not-found")
         and not u["masked"])
        for u in gps_units.values())
    bt_unit = _unit_state(runner, "bluetooth.service")
    bt_soft_blocked = None
    if which("rfkill"):
        rc, out, _ = runner(["rfkill", "list", "bluetooth"])
        if rc == 0:
            match = re.search(r"Soft blocked:\s*(yes|no)", out)
            if match:
                bt_soft_blocked = match.group(1) == "yes"
    hostname = None
    try:
        with open(hostname_path, "r", encoding="utf-8") as fh:
            hostname = fh.read().strip() or None
    except OSError:
        pass
    timezone = None
    try:
        with open(timezone_path, "r", encoding="utf-8") as fh:
            timezone = fh.read().strip() or None
    except OSError:
        pass
    if not timezone:
        try:
            target = os.readlink(localtime_path)
            marker = "zoneinfo/"
            if marker in target:
                timezone = target.split(marker, 1)[1]
        except OSError:
            pass
    return {
        "camera": base["camera"],
        "mic": base["mic"],
        "gps": {"enabled": gps_enabled, "units": gps_units,
                "limit": "no GPS chip; geoclue Wi-Fi/IP geolocation "
                         "+ iio-sensor-proxy"},
        "bluetooth": {"enabled": bt_unit["is_active"] == "active"
                      and bt_soft_blocked is not True,
                      "unit": bt_unit, "soft_blocked": bt_soft_blocked},
        "wifi_mac_randomization": _wifi_mac_randomization(
            nm_conf_paths, nm_conf_dirs),
        "hostname": hostname,
        "timezone": timezone,
        "note": "hostname genérico y UTC (defaults Tails) son lo "
                "anti-huella; no se personalizan",
    }


# ---------------------------------------------------------------------------
# Network kill button: Wi-Fi + Ethernet, one click until clicked again
# ---------------------------------------------------------------------------

NETWORK_KILLED_PATH = "/run/marock/network-killed"
SYS_CLASS_NET = "/sys/class/net"


def ethernet_interfaces(sys_net=SYS_CLASS_NET):
    """Wired interfaces (en*/eth*) present, excluding wireless."""
    ifaces = []
    try:
        names = sorted(os.listdir(sys_net))
    except OSError:
        return ifaces
    for name in names:
        if not (name.startswith("en") or name.startswith("eth")):
            continue
        # Kernel iface names are restricted; anything else (a
        # planted entry in a fake sysfs, an option-like name) must
        # never reach `ip link set dev <name>` argv.
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", name) \
                or name.startswith("-"):
            continue
        if os.path.isdir(os.path.join(sys_net, name, "wireless")):
            continue
        ifaces.append(name)
    return ifaces


def _network_killed_ifaces(state_path):
    """Recorded ifaces from the state file, or None if unknown."""
    if not _is_regular(state_path):
        return None
    try:
        fd = os.open(state_path, os.O_RDONLY
                     | getattr(os, "O_NOFOLLOW", 0))
        try:
            if os.fstat(fd).st_size > 65536:
                return None
            with os.fdopen(fd, encoding="utf-8") as fh:
                fd = None
                data = json.load(fh)
        finally:
            if fd is not None:
                os.close(fd)
    except (OSError, ValueError):
        return None
    if isinstance(data, dict) and isinstance(data.get("ifaces"), list):
        return [n for n in data["ifaces"]
                if isinstance(n, str)
                and re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", n)
                and not n.startswith("-")]
    return None


def network_kill_state(state_path=NETWORK_KILLED_PATH,
                       sys_net=SYS_CLASS_NET):
    return {"ok": True, "killed": _is_regular(state_path),
            "ethernet": ethernet_interfaces(sys_net)}


def network_kill_set(killed, runner=None,
                     state_path=NETWORK_KILLED_PATH,
                     sys_net=SYS_CLASS_NET,
                     killswitch_triggered="/run/marock/killswitch.triggered"):
    """One-button kill/restore of Wi-Fi + Ethernet.

    Kill: rfkill block wlan, NetworkManager networking off, and
    `ip link set down` on every wired interface. Restore reverses
    exactly that. Independent from the killswitch panic (which also
    drops nftables/WWAN/Bluetooth); this is the everyday switch.
    State file in /run (tmpfs): reboot always comes back with
    network available unless the killswitch itself triggers.
    """
    if not isinstance(killed, bool):
        raise ValueError("killed debe ser booleano")
    runner = runner or _default_runner
    actions, errors = [], []

    def run(cmd, label):
        rc, _out, err = runner(cmd)
        if rc == 0:
            actions.append(label)
        else:
            errors.append("%s: %s" % (label, err.strip() or rc))

    ifaces = ethernet_interfaces(sys_net)
    core_ok = []
    if killed:
        before = len(errors)
        run(["rfkill", "block", "wlan"], "rfkill block wlan")
        run(["nmcli", "networking", "off"],
            "NetworkManager networking off")
        core_ok.append(len(errors) == before)
        for iface in ifaces:
            run(["ip", "link", "set", "dev", iface, "down"],
                "Ethernet %s down" % iface)
        if core_ok and core_ok[0]:
            try:
                # Record exactly which ifaces we downed so restore
                # reverses that set, not whatever is plugged in
                # later. Atomic+no-follow: no symlink truncation.
                _atomic_write_text(
                    state_path,
                    json.dumps({"killed": True, "ifaces": ifaces,
                                "ts": int(time.time())}) + "\n")
            except OSError as exc:
                errors.append("estado network-killed: %s" % exc)
        else:
            errors.append("kill parcial: estado no marcado como killed")
    else:
        if _is_regular(killswitch_triggered):
            errors.append("killswitch activado: restaura primero el "
                          "killswitch, no solo la red")
            return {"ok": False, "killed": True, "ethernet": ifaces,
                    "actions": actions, "errors": errors}
        recorded = _network_killed_ifaces(state_path)
        restore_ifaces = [n for n in (recorded if recorded is not None
                                      else ifaces) if n in ifaces]
        for iface in restore_ifaces:
            run(["ip", "link", "set", "dev", iface, "up"],
                "Ethernet %s up" % iface)
        run(["rfkill", "unblock", "wlan"], "rfkill unblock wlan")
        run(["nmcli", "networking", "on"],
            "NetworkManager networking on")
        if not errors:
            _remove_file(state_path)
    return {"ok": not errors, "killed": killed,
            "ethernet": ifaces, "actions": actions,
            "errors": errors}
