#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Validation for every shipped .nft file (apps rootfs + firewall/).

Two layers:
  1. Structural invariants that run anywhere (no netlink needed):
     balanced braces, counters/sets referenced are defined, no
     `flush ruleset`, template placeholders fully rendered, and --
     the bug this file was written for -- named interval sets whose
     elements overlap (240.0.0.0/4 contains 255.255.255.255/32)
     must carry `auto-merge`, otherwise nft rejects the WHOLE file
     at load with "conflicting intervals specified" and the
     firewall/antichupon table silently never loads.
  2. Real `nft -c -f` on the rendered files (all firewall modes)
     whenever the environment permits netlink. Sandboxes that block
     NETLINK_NETFILTER sockets skip layer 2 with an explicit reason;
     set MAROCK_REQUIRE_NFT=1 (CI) to turn that skip into a failure
     so syntax is never silently unverified where it can be checked.
"""
import ipaddress
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
NFT_FILES = {
    "marock-firewall": ROOT / "apps/rootfs/etc/nftables/marock-firewall.nft",
    "marock-antichupon": ROOT / "apps/rootfs/etc/nftables/marock-antichupon.nft",
    "marock-killswitch": ROOT / "apps/rootfs/etc/nftables/marock-killswitch.nft",
    "anti-chupon-counters": ROOT / "firewall/anti-chupon/anti-chupon-counters.nft",
    "anti-chupon-enforce": ROOT / "firewall/anti-chupon/anti-chupon-enforce.nft",
    "marock": ROOT / "firewall/nftables/marock.nft",
}
# Same mode table as marock-agentd MODE_DEFINES (100=count, 101=drop).
MODES = {
    "normal": (100, 100, 100, 100, 100),
    "secure": (101, 101, 101, 100, 101),
    "lockdown": (101, 101, 101, 101, 101),
}
DEFINE_NAMES = ("MODE_DNS", "MODE_IPV6", "MODE_LAN", "MODE_ICMP", "MODE_FINAL")
TOR_UID = 109  # any non-root uid; rendering only


def render(name, mode="secure"):
    text = NFT_FILES[name].read_text(encoding="utf-8")
    text = text.replace("__TOR_UID__", str(TOR_UID))
    values = dict(zip(DEFINE_NAMES, MODES[mode]))
    values["TOR_UID"] = TOR_UID
    for key, value in values.items():
        text = re.sub(rf"^define {key} = .*$", f"define {key} = {value}",
                      text, flags=re.MULTILINE)
    return text


def rendered_variants():
    """(label, text) for every file as its loader would present it."""
    for mode in MODES:
        yield f"marock-firewall[{mode}]", render("marock-firewall", mode)
    for name in NFT_FILES:
        if name != "marock-firewall":
            yield name, render(name)


def strip_comments(text):
    return "\n".join(line.split("#", 1)[0] for line in text.splitlines())


class TestNftStructural(unittest.TestCase):
    def test_all_files_exist(self):
        for name, path in NFT_FILES.items():
            self.assertTrue(path.is_file(), f"{name}: {path} missing")

    def test_rendered_invariants(self):
        for label, text in rendered_variants():
            with self.subTest(label=label):
                body = strip_comments(text)
                self.assertEqual(body.count("{"), body.count("}"),
                                 "unbalanced braces")
                self.assertNotIn("flush ruleset", body)
                self.assertNotIn("__TOR_UID__", body)
                self.assertNotRegex(body, r"define TOR_UID = 0\b",
                                    "TOR_UID placeholder not rendered")
                defined_counters = set(re.findall(
                    r"counter\s+(\w+)\s*\{\s*\}", body))
                referenced = set(re.findall(r"counter name\s+(\w+)", body))
                self.assertLessEqual(
                    referenced, defined_counters,
                    f"undefined counters: {referenced - defined_counters}")
                defined_sets = set(re.findall(r"^\s*set\s+(\w+)\s*\{",
                                              body, re.MULTILINE))
                used_sets = set(re.findall(r"@(\w+)", body))
                self.assertLessEqual(
                    used_sets, defined_sets,
                    f"undefined sets: {used_sets - defined_sets}")
                defines = re.findall(r"^define\s+(\w+)\s*=", body, re.MULTILINE)
                self.assertEqual(len(defines), len(set(defines)),
                                 f"duplicate define in {label}: {defines}")

    def test_interval_sets_with_overlap_have_auto_merge(self):
        # Regression: lan_v4/ac_lan_v4 contain both 240.0.0.0/4 and
        # 255.255.255.255/32. Named interval sets reject overlapping
        # elements at load unless auto-merge is set.
        for label, text in rendered_variants():
            body = strip_comments(text)
            for match in re.finditer(
                    r"set\s+(\w+)\s*\{(.*?)\n\s*\}", body, re.DOTALL):
                set_name, block = match.groups()
                if "flags interval" not in block:
                    continue
                elements = re.search(r"elements\s*=\s*\{(.*?)\}",
                                     block, re.DOTALL)
                if not elements:
                    continue
                nets = []
                for tok in re.findall(r"([0-9a-fA-F:.]+/\d+)",
                                      elements.group(1)):
                    nets.append(ipaddress.ip_network(tok, strict=False))
                overlaps = [
                    (a, b) for i, a in enumerate(nets) for b in nets[i + 1:]
                    if a.version == b.version and a.overlaps(b)
                ]
                if overlaps:
                    self.assertIn(
                        "auto-merge", block,
                        f"{label} set {set_name}: overlapping elements "
                        f"{overlaps} without auto-merge; nft will reject "
                        f"the whole file (conflicting intervals)")


def nft_check(text):
    with tempfile.NamedTemporaryFile(
            "w", suffix=".nft", delete=False) as fh:
        fh.write(text)
        path = fh.name
    try:
        return subprocess.run(["nft", "-c", "-f", path], timeout=30,
                              capture_output=True, text=True)
    finally:
        os.unlink(path)


class TestNftSyntaxReal(unittest.TestCase):
    """Layer 2: the real nft parser, when netlink is permitted."""

    @classmethod
    def setUpClass(cls):
        cls.nft = shutil.which("nft")
        cls.blocked_reason = None
        if cls.nft is None:
            cls.blocked_reason = "nft binary not found"
        else:
            probe = nft_check(
                "table inet marock_probe {\n"
                "    chain c {\n"
                "        type filter hook output priority 0;\n"
                "        policy accept;\n"
                "    }\n"
                "}\n")
            if probe.returncode != 0:
                detail = (probe.stderr or probe.stdout).strip()
                if re.search(r"netlink|operation not permitted|"
                             r"cache initialization", detail, re.I):
                    cls.blocked_reason = f"netlink unavailable: {detail}"
                else:
                    raise AssertionError(
                        f"nft probe ruleset rejected: {detail}")
        if cls.blocked_reason and os.environ.get("MAROCK_REQUIRE_NFT") == "1":
            raise AssertionError(
                "MAROCK_REQUIRE_NFT=1 but nft -c cannot run: "
                + cls.blocked_reason)

    def setUp(self):
        if self.blocked_reason:
            self.skipTest(self.blocked_reason)

    def test_rendered_files_pass_nft_check(self):
        for label, text in rendered_variants():
            with self.subTest(label=label):
                proc = nft_check(text)
                self.assertEqual(
                    proc.returncode, 0,
                    f"nft -c rejected {label}:\n{proc.stderr}{proc.stdout}")

    def test_combined_apps_tables_pass_nft_check(self):
        # The three tables the installed image loads together.
        text = "\n".join([
            render("marock-antichupon"),
            render("marock-firewall", "lockdown"),
            render("marock-killswitch"),
        ])
        proc = nft_check(text)
        self.assertEqual(proc.returncode, 0,
                         f"nft -c rejected combined tables:\n"
                         f"{proc.stderr}{proc.stdout}")

    def test_negative_controls_are_rejected(self):
        # Prove the parser is really checking, not rubber-stamping.
        for bad in (
            "table inet x { chain c { type filter hook output "
            "priority 0; bogus_statement } }",
            "table inet x { chain c { type filter hook output "
            "priority 0; counter name undefined_counter } }",
            "table inet x { set s { type ipv4_addr; flags interval; "
            "elements = { 240.0.0.0/4, 255.255.255.255/32 } } }",
        ):
            proc = nft_check(bad + "\n")
            self.assertNotEqual(proc.returncode, 0,
                                f"nft -c accepted invalid ruleset: {bad}")


if __name__ == "__main__":
    unittest.main()
