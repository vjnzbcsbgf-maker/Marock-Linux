# SPDX-License-Identifier: GPL-3.0-or-later
"""CI27 root-cause regressions: agentd import, identity params, overlay gates."""
import json
import os
import pathlib
import socket
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
R = ROOT / "apps/rootfs"
AGENTD = R / "usr/local/sbin/marock-agentd"


class TestAgentdCleanInterpreter(unittest.TestCase):
    def test_delegated_actions_work_without_sitecustomize(self):
        # python3 -S: no site/sitecustomize may mask a missing
        # `import importlib.util` in the daemon (CI27 root bug).
        with tempfile.TemporaryDirectory() as td:
            sock_dir = os.path.join(td, "run"); os.mkdir(sock_dir)
            sock = os.path.join(sock_dir, "agent.sock")
            agentd_copy = os.path.join(td, "marock-agentd")
            shutil.copyfile(AGENTD, agentd_copy)
            lib_copy = os.path.join(td, "lib")
            shutil.copytree(R / "usr/local/lib/marock", lib_copy,
                            ignore=shutil.ignore_patterns("__pycache__"))
            for root, dirs, files in os.walk(td):
                os.chmod(root, 0o777)
                for f in files:
                    os.chmod(os.path.join(root, f), 0o666)
            env = dict(os.environ, MAROCK_AGENTD_ALLOW_ENV="1",
                       MAROCK_AGENT_SOCKET=sock,
                       MAROCK_LIB_DIR=lib_copy,
                       MAROCK_ETC_DIR=td, MAROCK_NFT_DIR=td)
            # Env overrides are honored only for non-root (by design);
            # demote to nobody when the suite itself runs as root.
            preexec = None
            if os.geteuid() == 0:
                os.chmod(td, 0o777); os.chown(sock_dir, 65534, 65534)
                preexec = lambda: os.setuid(65534)  # noqa: E731
            proc = subprocess.Popen(
                [sys.executable, "-S", agentd_copy], env=env,
                preexec_fn=preexec,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            try:
                for _ in range(100):
                    if os.path.exists(sock):
                        break
                    if proc.poll() is not None:
                        self.fail("agentd died: " + proc.stdout.read())
                    time.sleep(0.05)
                else:
                    self.fail("agentd socket never appeared")

                def call(action, params=None):
                    with socket.socket(socket.AF_UNIX) as s:
                        s.settimeout(10)
                        s.connect(sock)
                        s.sendall((json.dumps(
                            {"action": action, "params": params or {}})
                            + "\n").encode())
                        return json.loads(s.makefile().readline())

                # Delegated read-only actions must load their modules.
                for action in ("tracking_status", "killswitch_status",
                               "identity_list", "profile_list"):
                    resp = call(action)
                    self.assertTrue(resp.get("ok"),
                                    f"{action}: {resp}")
                # Identity params must pass the allowlist (not
                # "unknown parameter"); wrong/short values may error
                # later, but never at the allowlist gate.
                resp = call("identity_create",
                            {"name": "X", "passphrase": "corta"})
                self.assertNotIn("unknown parameter",
                                 str(resp.get("error", "")))
                resp = call("identity_unlock",
                            {"name": "Nope", "passphrase": "contrasena-larga"})
                self.assertNotIn("unknown parameter",
                                 str(resp.get("error", "")))
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


class TestIdentityContract(unittest.TestCase):
    def test_allowlist_and_confirmable(self):
        s = AGENTD.read_text()
        self.assertIn('"identity_create": frozenset({"name", "passphrase"',
                      s)
        self.assertIn('"identity_unlock": frozenset({"name", "passphrase"})',
                      s)
        self.assertIn('"identity_delete": frozenset({"name", "confirm"})', s)
        confirmable = s.split("CONFIRMABLE_ACTIONS = frozenset({")[1] \
            .split("})")[0]
        self.assertIn('"identity_delete"', confirmable)

    def test_gui_typed_borrar_and_prompt(self):
        s = (R / "usr/local/bin/marock-identities").read_text()
        self.assertIn("set_confirmation_prompt", s)
        self.assertIn('typed != "BORRAR"', s)
        self.assertNotIn('lambda *_a: act("identity_delete"', s)

    def test_apparmor_identity_and_ptrace(self):
        s = (R / "etc/apparmor.d/usr.local.sbin.marock-agentd").read_text()
        self.assertIn("/home/amnesia/Identidades/** rw,", s)
        self.assertIn("ptrace (read) peer=unconfined,", s)
        self.assertIn("/etc/modprobe.d/marock-*.conf.tmp.* rw,", s)

    def test_shebangs_isolated(self):
        for p in (R / "usr/local/sbin").iterdir():
            if p.is_file():
                first = p.read_text(errors="ignore").splitlines()[0]
                if "python3" in first:
                    self.assertEqual(first, "#!/usr/bin/python3 -I", p.name)


class TestOverlayGates(unittest.TestCase):
    def _cpio(self, tree):
        out = pathlib.Path(tree) / "overlay.cpio.gz"
        src = pathlib.Path(tree) / "src"
        src.mkdir()
        return src, out

    def test_partial_apps_overlay_fails_build(self):
        with tempfile.TemporaryDirectory() as td:
            src, out = self._cpio(td)
            (src / "marock-rootfs/etc/marock").mkdir(parents=True)
            (src / "marock-rootfs/etc/marock/.keep").write_text("x")
            r = subprocess.run(
                [sys.executable,
                 str(ROOT / "build/scripts/make-overlay-cpio.py"),
                 str(src), str(out)], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("apps overlay missing sentinel",
                          r.stdout + r.stderr)

    def test_builders_refuse_missing_apps_overlay(self):
        for rel in ("build/scripts/make-installer-image.sh",
                    "build/scripts/remaster.sh"):
            s = (ROOT / rel).read_text()
            self.assertIn("refusing to build", s, rel)
            self.assertNotIn("building without Marock apps overlay", s, rel)
            self.assertNotIn("ISO built without Marock apps overlay", s, rel)

    def test_wizard_warns_stale_boot_after_reflash(self):
        s = (ROOT / "build/installer/initramfs-overlay/usr/bin/"
             "marock-wizard").read_text()
        self.assertIn("initrd viejo guardado en BOOT", s)
        self.assertIn("BORRAR+CREATE", s)


if __name__ == "__main__":
    unittest.main()
