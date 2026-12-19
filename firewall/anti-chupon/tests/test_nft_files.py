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


class TestMarockDhcpNdHardening(unittest.TestCase):
    """G-08: DHCP/ND exceptions in firewall/nftables/marock.nft must
    stay family/length/hop-limit pinned, never a bulk channel."""

    def test_dhcp_accepts_pinned(self):
        body = strip_comments(render("marock"))
        dhcp = [l.strip() for l in body.splitlines()
                if re.search(r"udp sport (67|68|546|547)\b", l)
                and "accept" in l]
        self.assertEqual(len(dhcp), 4, dhcp)
        for line in dhcp:
            self.assertRegex(line, r"meta nfproto ipv[46]\b", line)
            self.assertRegex(line, r"meta length <= (1024|1280|1500)\b",
                             line)
        # Client egress is the tightest cap (root exfil surface).
        out_v4 = [l for l in dhcp if "sport 68" in l]
        self.assertEqual(len(out_v4), 1)
        self.assertIn("meta skuid 0", out_v4[0])
        self.assertIn("meta length <= 1024", out_v4[0])

    def test_nd_mld_accepts_hop_limit_pinned(self):
        body = strip_comments(render("marock"))
        # Join multi-line icmpv6 type sets into logical lines.
        logical, buf = [], ""
        for raw in body.splitlines():
            buf = f"{buf} {raw.strip()}".strip()
            if buf.count("{") <= buf.count("}"):
                logical.append(buf)
                buf = ""
        nd = [l for l in logical if "icmpv6 type" in l and "accept" in l]
        self.assertTrue(nd)
        for line in nd:
            self.assertRegex(line, r"ip6 hoplimit (1|255)\b", line)
            # Length-capped: uncapped ND accepts are a bulk LAN
            # channel in crafted options. No RA/RS either (no
            # SLAAC in Secure Mode; rogue-RA channel).
            self.assertIn("meta length <= 512", line)
            self.assertNotIn("nd-router-", line)
            if "mld" in line:
                self.assertIn("ip6 hoplimit 1", line)
            else:
                self.assertIn("ip6 hoplimit 255", line)

    def test_dhcpv6_link_local_and_client_rate_limited(self):
        body = strip_comments(render("marock"))
        dhcp = [l.strip() for l in body.splitlines()
                if re.search(r"udp sport (67|68|546|547)\b", l)
                and "accept" in l]
        v6 = [l for l in dhcp if "546" in l or "547" in l]
        self.assertEqual(len(v6), 2)
        for line in v6:
            self.assertIn("fe80::/10", line, line)
        client = [l for l in dhcp if re.search(r"udp sport (68|546)\b", l)]
        self.assertEqual(len(client), 2)
        for line in client:
            self.assertIn("meta skuid 0", line)
            self.assertIn("limit rate", line)

    def test_enforce_table_no_tor_dns_exemption(self):
        body = strip_comments(render("anti-chupon-enforce"))
        self.assertIn("udp dport { 53, 853, 5353, 5355 }", body)
        self.assertIn("tcp dport { 53, 853, 5353, 5355 }", body)
        self.assertNotIn("skuid != $TOR_UID", body)


class TestValidatorNegativeControls(unittest.TestCase):
    """validate_rules.py must reject widenings a marker-only
    allowlist used to wave through (all verified rc=0 before)."""

    def validate(self, text):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".nft", delete=False) as fh:
            fh.write(text)
            path = fh.name
        try:
            return subprocess.run(
                ["python3", str(ROOT / "firewall/nftables/validate_rules.py"),
                 path], capture_output=True, text=True)
        finally:
            os.unlink(path)

    def test_rendered_template_passes(self):
        proc = self.validate(render("marock"))
        self.assertEqual(proc.returncode, 0, proc.stdout)

    def test_widenings_rejected(self):
        base = render("marock")
        cases = {
            # dport 680 rode the `udp dport 68` marker (no \b).
            "dport680": base.replace("udp sport 67 udp dport 68",
                                     "udp sport 67 udp dport 680"),
            # Negated icmpv6 type accepts every other type.
            "icmpv6-negated": base.replace(
                "icmpv6 type mld-listener-query",
                "icmpv6 type != mld-listener-query"),
            # Foreign-table flush/delete with variant whitespace.
            "flush-foreign": base + "\nflush  table inet filter\n",
            "delete-foreign": base + "\ndelete table inet filter\n",
            # Priority 0 races upstream instead of running after it.
            "priority0": base.replace("priority 10", "priority 0"),
            # Gutted PRIVATE_V4: LAN drop line present, set empty-ish.
            "private-gutted": base.replace("192.168.0.0/16,", ""),
            # Tor accept smuggled into the input chain.
            "tor-in-input": base.replace(
                "counter name ac_input_blocked drop",
                "meta skuid $TOR_UID accept\n"
                "        counter name ac_input_blocked drop"),
            # Helper chain reached by jump, accept marker inside it.
            "jump-helper": base.replace(
                "counter name ac_clearnet_blocked drop",
                "udp dport 53 jump helper\n"
                "        counter name ac_clearnet_blocked drop").replace(
                "chain forward {",
                'chain helper { iifname "lo" accept }\n'
                "    chain forward {"),
            # Router advertisements creeping back in.
            "ra-back": base.replace(
                "nd-neighbor-solicit, nd-neighbor-advert\n"
                "        } ip6 hoplimit 255",
                "nd-neighbor-solicit, nd-neighbor-advert, "
                "nd-router-advert\n        } ip6 hoplimit 255", 1),
            # Out-of-uid_t-range Tor UID.
            "uid-huge": base.replace("define TOR_UID = 109",
                                     "define TOR_UID = 99999999999"),
            # Any accept at all on forward.
            "forward-accept": base.replace(
                "counter name ac_forward_blocked drop",
                'oifname "lo" accept'),
        }
        for name, text in cases.items():
            with self.subTest(case=name):
                self.assertNotEqual(text, base, f"{name}: mutation no-op")
                proc = self.validate(text)
                self.assertEqual(proc.returncode, 1,
                                 f"{name} validated clean:\n{proc.stdout}")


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
