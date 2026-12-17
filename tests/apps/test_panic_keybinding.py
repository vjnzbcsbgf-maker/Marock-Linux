# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Tests estáticos + funcionales del atajo de pánico (Ctrl+Alt+P).

El atajo vive en los defaults dconf del sistema (00-marock) como
custom keybinding de GNOME: lock inmediato + acción killswitch_panic
al daemon. Aquí se verifica que el dconf declara lo que
docs/product/panico.md promete, que el comando extraído compila, y
que al ejecutarlo (con loginctl de mentira y socket falso) el orden
es lock -> pánico, sin apagado ni borrado.
"""
import ast
import json
import os
import shlex
import socket
import subprocess
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
DCONF = os.path.join(ROOT, "apps", "rootfs", "etc", "dconf", "db",
                     "local.d", "00-marock")
DOC = os.path.join(ROOT, "docs", "product", "panico.md")
MEDIA_KEYS = "org/gnome/settings-daemon/plugins/media-keys"
PANIC_PATH = ("/org/gnome/settings-daemon/plugins/media-keys/"
              "custom-keybindings/marock-panic/")
PANIC_SECTION = ("org/gnome/settings-daemon/plugins/media-keys/"
                 "custom-keybindings/marock-panic")


def parse_dconf(path):
    """{sección: {clave: valor_python}} para el subconjunto usado."""
    sections, current = {}, None
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("[") and line.endswith("]"):
                current = line[1:-1]
                sections[current] = {}
            elif "=" in line and current is not None:
                key, _, value = line.partition("=")
                value = value.strip()
                # GVariant: true/false y prefijos de tipo (uint32 N)
                # no son literales Python; se normalizan o se dejan
                # como texto crudo si no importan para estos tests.
                if value in ("true", "false"):
                    parsed = value == "true"
                else:
                    for prefix in ("uint32 ", "int32 ", "uint64 "):
                        if value.startswith(prefix):
                            value = value[len(prefix):]
                            break
                    try:
                        parsed = ast.literal_eval(value)
                    except (ValueError, SyntaxError):
                        parsed = value
                sections[current][key.strip()] = parsed
    return sections


class TestPanicKeybinding(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dconf = parse_dconf(DCONF)
        cls.command = cls.dconf[PANIC_SECTION]["command"]

    def test_custom_keybinding_registered(self):
        self.assertIn(PANIC_PATH,
                      self.dconf[MEDIA_KEYS]["custom-keybindings"])

    def test_binding_is_ctrl_alt_p(self):
        self.assertEqual(self.dconf[PANIC_SECTION]["binding"],
                         "<Control><Alt>p")

    def test_lock_shortcuts_pinned(self):
        self.assertEqual(self.dconf[MEDIA_KEYS]["screensaver"],
                         ["<Super>l", "<Control><Alt>l"])
        # El lock debe exigir contraseña al volver (ya existía).
        self.assertTrue(
            self.dconf["org/gnome/desktop/screensaver"]["lock-enabled"])

    def test_command_locks_then_panics_via_daemon(self):
        self.assertIn("loginctl lock-session", self.command)
        self.assertIn("/run/marock/agent.sock", self.command)
        self.assertIn("killswitch_panic", self.command)
        self.assertLess(self.command.index("lock-session"),
                        self.command.index("killswitch_panic"))

    def test_command_never_powers_off_or_erases(self):
        for forbidden in ("poweroff", "shutdown", "duress", "BORRAR",
                          "cryptsetup", "rm ", "reboot"):
            self.assertNotIn(forbidden, self.command)

    def test_command_argv_and_code_compile(self):
        argv = shlex.split(self.command)  # ~ g_shell_parse_argv
        self.assertEqual(argv[:2], ["python3", "-c"])
        compile(argv[2], "<panic>", "exec")

    def test_doc_matches_binding(self):
        with open(DOC, encoding="utf-8") as fh:
            doc = fh.read()
        self.assertIn("Ctrl+Alt+P", doc)
        self.assertIn("killswitch_panic", doc)

    def test_command_runs_lock_before_panic(self):
        events = []
        with tempfile.TemporaryDirectory() as tmp:
            # loginctl de mentira que registra su invocación.
            stub = os.path.join(tmp, "loginctl")
            with open(stub, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\necho lock >> %s/events\n" % tmp)
            os.chmod(stub, 0o755)
            # Daemon falso en un socket temporal.
            sock_path = os.path.join(tmp, "agent.sock")
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(sock_path)
            server.listen(1)
            request = {}

            def serve():
                conn, _ = server.accept()
                data = b""
                while not data.endswith(b"\n"):
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                request.update(json.loads(data.decode("utf-8")))
                with open(os.path.join(tmp, "events"),
                          encoding="utf-8") as fh:
                    events.extend(fh.read().split())
                events.append("panic")
                conn.sendall(b'{"ok": true, "data": {}}\n')
                conn.close()

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            command = self.command.replace("/run/marock/agent.sock",
                                           sock_path)
            env = dict(os.environ,
                       PATH=tmp + os.pathsep + os.environ["PATH"])
            proc = subprocess.run(shlex.split(command), env=env,
                                  capture_output=True, text=True,
                                  timeout=30)
            thread.join(timeout=10)
            server.close()
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(request.get("action"), "killswitch_panic")
            self.assertEqual(events, ["lock", "panic"])


if __name__ == "__main__":
    unittest.main()
