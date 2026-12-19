import pathlib
import subprocess
import sys
import tempfile
import unittest

K = pathlib.Path(__file__).resolve().parent.parent
CHECK = [sys.executable, str(K / "scripts/check-config.py")]


def run_check(*args):
    return subprocess.run(CHECK + list(args), capture_output=True, text=True)


class T(unittest.TestCase):
    def test_fragment_syntax(self):
        for frag in ("marock-kernel.config", "marock-hardening.config"):
            r = run_check(str(K / "config" / frag))
            self.assertEqual(r.returncode, 0, frag + r.stdout + r.stderr)

    def test_required(self):
        s = (K / "config/marock-kernel.config").read_text()
        for o in ["CONFIG_DM_VERITY=y", "CONFIG_SECURITY_LOCKDOWN_LSM=y",
                  "CONFIG_BPF_UNPRIV_DEFAULT_OFF=y", "CONFIG_USER_NS=y",
                  "CONFIG_DRM_AMDGPU=m", "CONFIG_ATH10K=m", "CONFIG_RTW88=m"]:
            self.assertIn(o, s)

    def test_no_mitigations_off(self):
        for p in K.rglob("*"):
            if p.is_file() and p.suffix in (".txt", ".md", ".conf", ".config"):
                t = p.read_text(errors="ignore")
                if "mitigations=off" in t:
                    self.assertTrue(any(w in t.lower() for w in
                                        ("nunca", "never", "forbidden", "no ")))

    def test_cmdline(self):
        s = (K / "config/cmdline-secure.txt").read_text()
        for o in ["lockdown=integrity", "iommu=force", "debugfs=off"]:
            self.assertIn(o, s)
        # First line is the boot cmdline: no comment may be glued to a
        # parameter (panic=0#... would corrupt the panic timeout value).
        # panic=0: a kernel panic never auto-reboots (fail-closed);
        # panic=10 would reboot Secure Mode back to a menu after 10 s.
        first = s.splitlines()[0]
        self.assertNotIn("#", first)
        self.assertIn("panic=0", first.split())
        self.assertNotIn("panic=10", first.split())

    def test_conflict_set_vs_unset_both_orders(self):
        with tempfile.TemporaryDirectory() as d:
            for body in ("CONFIG_X=y\n# CONFIG_X is not set\n",
                         "# CONFIG_X is not set\nCONFIG_X=y\n",
                         "CONFIG_X=y\nCONFIG_X=m\n",
                         "CONFIG_X=\n",
                         "CONFIG_X =y\n"):
                frag = pathlib.Path(d, "frag.config")
                frag.write_text(body)
                r = run_check(str(frag))
                self.assertNotEqual(r.returncode, 0, body + r.stdout)

    def test_effective_quoted_values_and_missing_option(self):
        with tempfile.TemporaryDirectory() as d:
            frag = pathlib.Path(d, "frag.config")
            frag.write_text("CONFIG_X=y\n# CONFIG_Y is not set\n")
            eff = pathlib.Path(d, "eff.config")
            eff.write_text('CONFIG_CC_VERSION_TEXT="gcc (Debian 14) 14.2"\n'
                           "CONFIG_X=y\n# CONFIG_Y is not set\n")
            self.assertEqual(run_check(str(frag), str(eff)).returncode, 0)
            eff.write_text("CONFIG_X=m\n")  # dropped/changed + Y absent
            r = run_check(str(frag), str(eff))
            self.assertEqual(r.returncode, 1)
            self.assertIn("MISMATCH CONFIG_X", r.stdout)
            self.assertIn("MISMATCH CONFIG_Y", r.stdout)

    def test_verify_effective_covers_both_fragments(self):
        # Regression: verify-effective-config.sh used a hand-copied list
        # covering only marock-hardening.config, so a kernel without
        # lockdown (pinned in marock-kernel.config) reported PASS, and a
        # conflicting duplicate line passed via grep -qx on the "=y" line.
        opts = {}
        for frag in ("marock-hardening.config", "marock-kernel.config"):
            for line in (K / "config" / frag).read_text().splitlines():
                if line.startswith("CONFIG_") or "is not set" in line:
                    opts[line.split("=")[0].strip("# ").split()[0]] = line
        script = str(K / "config/verify-effective-config.sh")
        with tempfile.TemporaryDirectory() as d:
            eff = pathlib.Path(d, "eff.config")
            eff.write_text("\n".join(opts.values()) + "\n")
            r = subprocess.run(["bash", script, "--config", str(eff)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("CONFIG_SECURITY_LOCKDOWN_LSM=y", r.stdout)
            self.assertIn("CONFIG_TUN off", r.stdout)
            # Dropping a kernel-fragment option must fail.
            eff.write_text("\n".join(
                v for k, v in opts.items()
                if k != "CONFIG_SECURITY_LOCKDOWN_LSM") + "\n")
            r = subprocess.run(["bash", script, "--config", str(eff)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 1, r.stdout)
            # Conflicting duplicate must fail even though "=y" is present.
            eff.write_text("\n".join(opts.values()) +
                           "\n# CONFIG_STACKPROTECTOR_STRONG is not set\n")
            r = subprocess.run(["bash", script, "--config", str(eff)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn("conflicting", r.stdout)

    def test_usage_errors_are_clean(self):
        self.assertEqual(run_check().returncode, 2)
        self.assertNotEqual(run_check("/nonexistent/frag").returncode, 0)

    def test_build_kernel_checks_both_fragments_and_keeps_backup(self):
        # Fake kernel tree: merge stub appends fragments to .config,
        # olddefconfig is a no-op target. Proves build-kernel.sh validates
        # the hardening fragment too and never clobbers .config.debian-orig.
        with tempfile.TemporaryDirectory() as d:
            src = pathlib.Path(d)
            (src / "scripts/kconfig").mkdir(parents=True)
            merge = src / "scripts/kconfig/merge_config.sh"
            merge.write_text(
                "#!/bin/sh\n"
                "out=$3; shift 3\n"          # -m -O SRC, then .config frags
                "cfg=$1; shift\n"
                "for f in \"$@\"; do cat \"$f\" >> \"$cfg\"; done\n")
            merge.chmod(0o755)
            (src / "Makefile").write_text("olddefconfig:\n\t@true\n")
            (src / ".config").write_text("CONFIG_DEBIAN_BASE=y\n")
            script = str(K / "scripts/build-kernel.sh")
            for _ in range(2):  # second run must keep pristine backup
                r = subprocess.run(["sh", script, str(src)],
                                   capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual((src / ".config.debian-orig").read_text(),
                             "CONFIG_DEBIAN_BASE=y\n")
            # A tree whose merge drops hardening options must fail.
            merge.write_text("#!/bin/sh\nexit 0\n")
            merge.chmod(0o755)
            (src / ".config").write_text("CONFIG_DEBIAN_BASE=y\n")
            r = subprocess.run(["sh", script, str(src)],
                               capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
