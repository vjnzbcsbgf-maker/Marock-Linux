# SPDX-License-Identifier: GPL-3.0-or-later
import os, pathlib, re, sys, tempfile, unittest
ROOT = pathlib.Path(__file__).resolve().parents[2]
R = ROOT / "apps/rootfs"
class TestCi26Runtime(unittest.TestCase):
    def test_etc_marock_shipped(self):
        self.assertTrue((R/"etc/marock/.keep").is_file())
    def test_units_create_state_dirs(self):
        for p in (R/"lib/systemd/system").glob("marock-*.service"):
            s=p.read_text()
            if "ReadWritePaths=" in s and "/etc/marock" in s:
                self.assertIn("ConfigurationDirectory=marock",s,p.name)
            if "ReadWritePaths=" in s and "/run/marock" in s:
                self.assertIn("RuntimeDirectory=marock",s,p.name)
    def test_hook_creates_etc_marock_and_critical_agentd(self):
        s=(ROOT/"build/installer/initramfs-overlay/scripts/init-bottom/0060-marock-apps").read_text()
        self.assertIn('mkdir -p "${rootmnt}/etc/marock"',s)
        self.assertIn("marock-agentd.service",s.split("critical_units=")[1].split('"')[1])
    def test_animations_on(self):
        s=(R/"etc/dconf/db/local.d/00-marock").read_text()
        self.assertIn("enable-animations=true",s)
    def test_desktop_exec_targets_exist(self):
        for p in (R/"usr/share/applications").glob("marock-*.desktop"):
            m=re.search(r"^Exec=/usr/bin/python3 -I (\S+)",p.read_text(),re.M)
            self.assertIsNotNone(m,p.name)
            self.assertTrue((R/m.group(1).lstrip("/")).is_file(),p.name)
    def test_gui_icons_are_marock(self):
        for name in ("marock-control","marock-profiles","marock-stingray","marock-tor"):
            s=(R/f"usr/local/bin/{name}").read_text()
            self.assertIn(f'set_icon_name("{name}")',s,name)
    def test_identities_roundtrip(self):
        sys.path.insert(0,str(R/"usr/local/lib"))
        from marock import identities
        with tempfile.TemporaryDirectory() as td:
            identities.SESSION_DIR=td; identities.HOME_BASE=os.path.join(td,"home")
            identities.PERSIST_DIR=os.path.join(td,"persist")
            self.assertTrue(identities.create("Trabajo","contrasena-larga-1","nota")["ok"])
            self.assertEqual(identities.unlock("Trabajo","contrasena-larga-1")["notes"],"nota")
            with self.assertRaises(ValueError):
                identities.unlock("Trabajo","mala-contrasena")
            self.assertTrue(identities.delete("Trabajo","BORRAR")["deleted"])
if __name__=="__main__":
    unittest.main()
