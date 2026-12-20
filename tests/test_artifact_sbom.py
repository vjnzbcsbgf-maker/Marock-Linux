#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Determinism + coverage tests for the shipped SBOM artifact.

The artifact under test is the SPDX-JSON document produced by
build/scripts/make-sbom.py --strict and embedded in the ISO
(/marock/sbom.json), the installer payload (payload/marock/sbom.json)
and the CI release files.  tests/test-sbom.py covers the basic shape
against the live tree; this file pins the two properties the artifact
is sold on:

  * Determinism: same tree + same pins => byte-identical SBOM,
    regardless of absolute root path, file creation order, mtimes,
    PYTHONHASHSEED, TZ/LANG or a stray SOURCE_DATE_EPOCH in the
    environment.  The document namespace must be stable for identical
    input and must change when content, a file name or a pin changes.
  * Coverage: every shipped file under apps/rootfs,
    build/installer/initramfs-overlay and build/scripts is listed
    exactly once (symlinks included, never followed; bytecode
    excluded), with a correct SHA-256, exactly one CONTAINS parent
    package, and every package DESCRIBEd by the document.  The oracle
    below walks the tree independently of make-sbom's scan_tree so a
    scanning bug cannot rubber-stamp itself.

Stdlib unittest only; runnable directly or via unittest discovery.
"""
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SCRIPT = os.path.join(ROOT, "build", "scripts", "make-sbom.py")

spec = importlib.util.spec_from_file_location("make_sbom_artifact", SCRIPT)
make_sbom = importlib.util.module_from_spec(spec)
spec.loader.exec_module(make_sbom)

# --- Synthetic fixture ---------------------------------------------------
# Valid pins; deliberately unlike the real ones so a test cannot pass by
# accidentally reading the live build/config.env.
PINS = {
    "MAROCK_VERSION": "9.9.9-test",
    "TAILS_VERSION": "7.0-test",
    "TAILS_ISO_FILENAME": "tails-amd64-7.0-test.iso",
    "TAILS_ISO_SHA256": "a" * 64,
    "TAILS_ISO_SIZE": "123456789",
    "TAILS_SIGNING_KEY_FPR": "B" * 40,
    "TAILS_IDF_URL": "https://example.invalid/idf.json",
    "SOURCE_DATE_EPOCH": "1700000000",  # 2023-11-14T22:13:20Z
}

# One entry per shipped group plus catch-all territory.  Includes the
# awkward cases coverage tends to lose: hidden, empty, binary,
# space/unicode names, nested dirs and SPDXID-collision-prone paths
# (a/b-c vs a/b/c vs a-b/c sanitize to the same base).
FILES = [
    ("apps/rootfs/usr/local/bin/marock-a", b"#!/bin/sh\necho a\n"),
    ("apps/rootfs/usr/local/bin/a/b-c", b"collision-1\n"),
    ("apps/rootfs/usr/local/bin/a/b/c", b"collision-2\n"),
    ("apps/rootfs/usr/local/bin/a-b/c", b"collision-3\n"),
    ("apps/rootfs/usr/local/sbin/marock-daemon", b"#!/bin/sh\necho d\n"),
    ("apps/rootfs/usr/local/lib/marock/backend.py", b"# backend\n"),
    ("apps/rootfs/usr/local/lib/marock/__pycache__/backend.cpython-312.pyc",
     b"bytecode-must-not-ship"),
    ("apps/rootfs/usr/local/lib/marock/stale.pyc", b"bytecode-must-not-ship"),
    ("apps/rootfs/usr/local/lib/marock/stale.pyo", b"bytecode-must-not-ship"),
    ("apps/rootfs/usr/share/applications/marock-a.desktop",
     b"[Desktop Entry]\nName=A\n"),
    ("apps/rootfs/usr/share/applications/my app.desktop",
     b"[Desktop Entry]\nName=Spaced\n"),
    ("apps/rootfs/etc/marock.conf", b"key=value\n"),
    ("apps/rootfs/etc/marock-ñ.conf", b"unicode-name\n"),
    ("apps/rootfs/etc/sub/nested.conf", b"nested\n"),
    ("apps/rootfs/etc/empty.conf", b""),
    # Catch-all: outside every named group, still shipped.
    ("apps/rootfs/usr/share/icons/marock.svg", b"<svg/>\n"),
    ("apps/rootfs/usr/share/backgrounds/bg.bin", bytes(range(256))),
    ("apps/rootfs/usr/lib/systemd/system/marock.service",
     b"[Unit]\nDescription=x\n"),
    ("apps/rootfs/opt/extra/tool", b"extra\n"),
    ("apps/rootfs/.hidden", b"hidden\n"),
    ("build/installer/initramfs-overlay/init", b"#!/bin/sh\nexec true\n"),
    ("build/installer/initramfs-overlay/etc/overlay.conf", b"overlay\n"),
    ("build/scripts/build.sh", b"#!/bin/sh\necho build\n"),
    ("build/scripts/helper.py", b"# helper\n"),
]

# (link path, target string).  Targets are never followed: the dangling
# one and the absolute one must be checksummed by target string, and
# the directory link must be listed once without being descended into
# (its target's files are already listed via their real path).
SYMLINKS = [
    ("apps/rootfs/usr/local/bin/marock-a-link", "marock-a"),
    ("apps/rootfs/etc/dangling.conf", "/nonexistent/runtime/only.conf"),
    ("apps/rootfs/usr/share/applications/icons-link", "../icons"),
    ("apps/rootfs/usr/lib/systemd/system/multi-user.target.wants/marock.service",
     "../marock.service"),
]

GROUP_BY_PREFIX = [
    ("apps/rootfs/usr/local/bin/", "marock-gui-apps"),
    ("apps/rootfs/usr/local/sbin/", "marock-daemons"),
    ("apps/rootfs/usr/local/lib/marock/", "marock-backends"),
    ("apps/rootfs/usr/share/applications/", "marock-desktop-entries"),
    ("apps/rootfs/etc/", "marock-system-config"),
    ("build/installer/initramfs-overlay/", "marock-initramfs-overlay"),
    ("build/scripts/", "marock-build-scripts"),
]
SCAN_ROOTS = ("apps/rootfs", "build/installer/initramfs-overlay",
              "build/scripts")
UPSTREAM_NAMES = {"tails", "linux-kernel", "tor", "tor-browser",
                  "gnome-shell", "debian-userland", "cryptsetup", "grub"}


def write_config(root, pins=None, kernel_comment=True):
    pins = dict(PINS if pins is None else pins)
    lines = ["# synthetic pins"]
    if kernel_comment:
        lines.append("# Pinned base, kernel 6.12.122, cross-checked.")
    lines += ['%s="%s"' % kv for kv in sorted(pins.items())]
    path = os.path.join(root, "build", "config.env")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def make_root(base, reverse=False, mtime=1700000000):
    """Build the synthetic shipped tree under base; return base."""
    write_config(base)
    entries = list(FILES)
    links = list(SYMLINKS)
    if reverse:
        entries.reverse()
        links.reverse()
    for rel, data in entries:
        path = os.path.join(base, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        os.utime(path, (mtime, mtime))
    for rel, target in links:
        path = os.path.join(base, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        os.symlink(target, path)
    # An empty directory ships nothing and must not appear.
    os.makedirs(os.path.join(base, "apps/rootfs/usr/share/empty-dir"),
                exist_ok=True)
    return base


def oracle_files(root):
    """Independent walk: {relpath: sha256} for everything that ships.

    Mirrors the documented contract, not make-sbom's code: regular
    files and symlinks (file, dangling and directory links; links are
    checksummed by target string and never followed) under SCAN_ROOTS,
    excluding __pycache__ directories and .pyc/.pyo bytecode.
    """
    found = {}
    for scan in SCAN_ROOTS:
        base = os.path.join(root, scan)
        if not os.path.isdir(base):
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d != "__pycache__"]
            names = list(filenames)
            names += [d for d in dirnames
                      if os.path.islink(os.path.join(dirpath, d))]
            for name in names:
                if name.endswith((".pyc", ".pyo")):
                    continue
                ap = os.path.join(dirpath, name)
                if os.path.islink(ap):
                    digest = hashlib.sha256(
                        os.readlink(ap).encode()).hexdigest()
                elif os.path.isfile(ap):
                    with open(ap, "rb") as fh:
                        digest = hashlib.sha256(fh.read()).hexdigest()
                else:
                    continue
                found[os.path.relpath(ap, root)] = digest
    return found


def expected_parent(relpath):
    for prefix, pkg in GROUP_BY_PREFIX:
        if relpath.startswith(prefix):
            return pkg
    assert relpath.startswith("apps/rootfs/"), relpath
    return "marock-apps-other"


def canonical(sbom):
    return json.dumps(sbom, indent=2, sort_keys=True) + "\n"


class ArtifactSbomCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = make_root(os.path.join(self._tmp.name, "root-a"))

    def build(self, root=None, strict=True):
        return make_sbom.build_sbom(root or self.root, strict=strict)

    def assert_full_coverage(self, sbom, root):
        oracle = oracle_files(root)
        listed = {}
        for entry in sbom["files"]:
            self.assertTrue(entry["fileName"].startswith("./"))
            rel = entry["fileName"][2:]
            self.assertNotIn(rel, listed, "listed twice: %s" % rel)
            listed[rel] = entry
        self.assertEqual(set(listed), set(oracle),
                         "missing=%s extra=%s" % (
                             sorted(set(oracle) - set(listed)),
                             sorted(set(listed) - set(oracle))))
        for rel, digest in oracle.items():
            checksums = listed[rel]["checksums"]
            self.assertEqual(len(checksums), 1, rel)
            self.assertEqual(checksums[0]["algorithm"], "SHA256", rel)
            self.assertEqual(checksums[0]["checksumValue"], digest, rel)
        # IDs unique across document, packages and files.
        ids = [sbom["SPDXID"]] + [p["SPDXID"] for p in sbom["packages"]] \
            + [f["SPDXID"] for f in sbom["files"]]
        self.assertEqual(len(ids), len(set(ids)))
        # Relationships: no duplicates, no dangling endpoints.
        rels = [(r["spdxElementId"], r["relatedSpdxElement"],
                 r["relationshipType"]) for r in sbom["relationships"]]
        self.assertEqual(len(rels), len(set(rels)))
        for src, dst, _kind in rels:
            self.assertIn(src, ids)
            self.assertIn(dst, ids)
        # Every file has exactly one CONTAINS parent, the right group.
        pkg_name = {p["SPDXID"]: p["name"] for p in sbom["packages"]}
        parents = {}
        for src, dst, kind in rels:
            if kind == "CONTAINS":
                self.assertNotIn(dst, parents, "two parents: %s" % dst)
                parents[dst] = pkg_name[src]
        self.assertEqual(set(parents),
                         {f["SPDXID"] for f in sbom["files"]})
        for entry in sbom["files"]:
            self.assertEqual(parents[entry["SPDXID"]],
                             expected_parent(entry["fileName"][2:]),
                             entry["fileName"])
        # Document DESCRIBES every package exactly once, nothing else.
        described = [dst for src, dst, kind in rels
                     if kind == "DESCRIBES" and src == sbom["SPDXID"]]
        self.assertEqual(sorted(described),
                         sorted(p["SPDXID"] for p in sbom["packages"]))


class TestDeterminism(ArtifactSbomCase):
    def test_repeated_build_byte_identical(self):
        self.assertEqual(canonical(self.build()), canonical(self.build()))

    def test_path_creation_order_and_mtime_do_not_leak(self):
        other = make_root(os.path.join(self._tmp.name, "elsewhere/root-b"),
                          reverse=True, mtime=123456789)
        self.assertEqual(canonical(self.build(self.root)),
                         canonical(self.build(other)))

    def test_cli_stdout_equals_out_file_and_is_sorted_json(self):
        out_path = os.path.join(self._tmp.name, "sbom.json")
        proc = subprocess.run(
            [sys.executable, SCRIPT, "--strict", "--root", self.root,
             "--out", out_path], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(out_path, encoding="utf-8") as fh:
            from_file = fh.read()
        proc = subprocess.run(
            [sys.executable, SCRIPT, "--strict", "--root", self.root],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, from_file)
        self.assertEqual(from_file, canonical(self.build()))
        self.assertTrue(from_file.endswith("}\n"))
        self.assertFalse(from_file.endswith("\n\n"))
        # Re-dumping the parsed document changes nothing: keys sorted,
        # no duplicate keys collapsed, no non-JSON values.
        self.assertEqual(canonical(json.loads(from_file)), from_file)

    def test_cli_immune_to_hashseed_tz_lang_and_env_epoch(self):
        outputs = []
        for seed, tz, lang, epoch in (
                ("0", "UTC", "C", "0"),
                ("1", "America/Mazatlan", "es_MX.UTF-8", "9999999999"),
                ("random", "Asia/Tokyo", "C.UTF-8", "1700000000")):
            env = dict(os.environ, PYTHONHASHSEED=seed, TZ=tz, LANG=lang,
                       SOURCE_DATE_EPOCH=epoch)
            proc = subprocess.run(
                [sys.executable, SCRIPT, "--strict", "--root", self.root],
                capture_output=True, text=True, env=env)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            outputs.append(proc.stdout)
        self.assertEqual(outputs[0], outputs[1])
        self.assertEqual(outputs[0], outputs[2])

    def test_created_comes_from_pin_not_wall_clock(self):
        sbom = self.build()
        self.assertEqual(sbom["creationInfo"]["created"],
                         "2023-11-14T22:13:20Z")
        self.assertEqual(sbom["name"], "marock-linux-9.9.9-test-sbom")

    def test_shell_default_epoch_syntax(self):
        pins = dict(PINS, SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1700000000}")
        write_config(self.root, pins)
        self.assertEqual(self.build()["creationInfo"]["created"],
                         "2023-11-14T22:13:20Z")

    def test_packages_files_relationships_sorted(self):
        sbom = self.build()
        self.assertEqual([p["SPDXID"] for p in sbom["packages"]],
                         sorted(p["SPDXID"] for p in sbom["packages"]))
        self.assertEqual([f["SPDXID"] for f in sbom["files"]],
                         sorted(f["SPDXID"] for f in sbom["files"]))
        keys = [(r["spdxElementId"], r["relatedSpdxElement"],
                 r["relationshipType"]) for r in sbom["relationships"]]
        self.assertEqual(keys, sorted(keys))

    def test_namespace_stable_and_sensitive(self):
        base = self.build()
        self.assertRegex(
            base["documentNamespace"],
            r"^https://marock-linux\.example/spdx/[0-9a-f]{32}$")
        self.assertEqual(base["documentNamespace"],
                         self.build()["documentNamespace"])

        def mutated(mutate):
            root = make_root(os.path.join(
                self._tmp.name, "mut-%d" % len(os.listdir(self._tmp.name))))
            mutate(root)
            return self.build(root)

        # One content byte.
        def flip(root):
            with open(os.path.join(
                    root, "apps/rootfs/etc/marock.conf"), "ab") as fh:
                fh.write(b"x")
        # Rename, same content: still a different document.
        def rename(root):
            os.rename(os.path.join(root, "apps/rootfs/etc/marock.conf"),
                      os.path.join(root, "apps/rootfs/etc/renamed.conf"))
        # Pin changes.
        def repin(root):
            write_config(root, dict(PINS, MAROCK_VERSION="9.9.10-test"))
        def repin_iso(root):
            write_config(root, dict(PINS, TAILS_ISO_SHA256="c" * 64))
        for mutate in (flip, rename, repin, repin_iso):
            self.assertNotEqual(mutated(mutate)["documentNamespace"],
                                base["documentNamespace"], mutate.__name__)

    def test_one_byte_change_touches_only_that_checksum(self):
        before = {f["fileName"]: f["checksums"][0]["checksumValue"]
                  for f in self.build()["files"]}
        with open(os.path.join(self.root, "apps/rootfs/etc/marock.conf"),
                  "ab") as fh:
            fh.write(b"x")
        after = {f["fileName"]: f["checksums"][0]["checksumValue"]
                 for f in self.build()["files"]}
        changed = {name for name in before if before[name] != after[name]}
        self.assertEqual(changed, {"./apps/rootfs/etc/marock.conf"})


class TestCoverage(ArtifactSbomCase):
    def test_fixture_fully_covered(self):
        self.assert_full_coverage(self.build(), self.root)

    def test_live_tree_fully_covered_strict(self):
        # The real artifact inputs: strict build must succeed and the
        # independent oracle must match exactly.  (If this flakes, the
        # tree changed mid-run or coverage really regressed.)
        self.assert_full_coverage(
            make_sbom.build_sbom(ROOT, strict=True), ROOT)

    def test_bytecode_and_empty_dirs_excluded(self):
        names = [f["fileName"] for f in self.build()["files"]]
        for name in names:
            self.assertNotIn("__pycache__", name)
            self.assertFalse(name.endswith((".pyc", ".pyo")), name)
            self.assertNotIn("empty-dir", name)

    def test_symlinks_listed_not_followed(self):
        by_name = {f["fileName"]: f for f in self.build()["files"]}
        for rel, target in SYMLINKS:
            entry = by_name["./" + rel]
            self.assertEqual(
                entry["checksums"][0]["checksumValue"],
                hashlib.sha256(target.encode()).hexdigest(), rel)
            self.assertEqual(entry["comment"], "symlink -> " + target)
        # Directory link listed once; its target's file appears only
        # under its real path, not again through the link.
        names = list(by_name)
        self.assertEqual(
            names.count("./apps/rootfs/usr/share/icons/marock.svg"), 1)
        self.assertFalse(any("icons-link/" in n for n in names))

    def test_absolute_symlink_target_not_read(self):
        outside = os.path.join(self._tmp.name, "outside-secret.txt")
        with open(outside, "wb") as fh:
            fh.write(b"outside content must not be hashed\n")
        os.symlink(outside, os.path.join(self.root,
                                         "apps/rootfs/etc/abs-link.conf"))
        by_name = {f["fileName"]: f for f in self.build()["files"]}
        entry = by_name["./apps/rootfs/etc/abs-link.conf"]
        self.assertEqual(entry["checksums"][0]["checksumValue"],
                         hashlib.sha256(outside.encode()).hexdigest())

    def test_collision_prone_paths_get_unique_ids(self):
        sbom = self.build()
        trio = [f for f in sbom["files"] if "/a/b-c" in f["fileName"]
                or "/a/b/c" in f["fileName"] or "/a-b/c" in f["fileName"]]
        self.assertEqual(len(trio), 3)
        self.assertEqual(len({f["SPDXID"] for f in trio}), 3)

    def test_package_set_and_honest_versions(self):
        sbom = self.build()
        pkgs = {p["name"]: p for p in sbom["packages"]}
        marock = {name for _prefix, name in GROUP_BY_PREFIX}
        marock.add("marock-apps-other")
        self.assertEqual(set(pkgs), marock | UPSTREAM_NAMES)
        for name in marock:
            self.assertEqual(pkgs[name]["versionInfo"], "9.9.9-test", name)
            self.assertTrue(pkgs[name]["filesAnalyzed"], name)
        for name in UPSTREAM_NAMES:
            self.assertFalse(pkgs[name]["filesAnalyzed"], name)
        # Pinned base carries the pins; unpinned upstream is NOASSERTION,
        # never an invented version.  Kernel comes from the pin comment.
        tails = pkgs["tails"]
        self.assertEqual(tails["versionInfo"], "7.0-test")
        self.assertEqual(tails["checksums"][0]["checksumValue"], "a" * 64)
        self.assertIn("tails-amd64-7.0-test.iso", tails["comment"])
        self.assertIn("123456789", tails["comment"])
        self.assertIn("B" * 40, tails["comment"])
        self.assertEqual(pkgs["linux-kernel"]["versionInfo"], "6.12.122")
        for name in UPSTREAM_NAMES - {"tails", "linux-kernel"}:
            self.assertEqual(pkgs[name]["versionInfo"], "NOASSERTION", name)
            self.assertIn("not pinned", pkgs[name]["comment"], name)

    def test_kernel_version_noassertion_without_comment(self):
        write_config(self.root, kernel_comment=False)
        pkgs = {p["name"]: p for p in self.build()["packages"]}
        self.assertEqual(pkgs["linux-kernel"]["versionInfo"], "NOASSERTION")

    def test_document_shape(self):
        sbom = self.build()
        self.assertEqual(sbom["spdxVersion"], "SPDX-2.3")
        self.assertEqual(sbom["dataLicense"], "CC0-1.0")
        self.assertEqual(sbom["SPDXID"], "SPDXRef-DOCUMENT")
        self.assertEqual(sbom["creationInfo"]["creators"],
                         ["Tool: marock-make-sbom-1.0"])
        for pkg in sbom["packages"]:
            for key in ("SPDXID", "name", "versionInfo", "supplier",
                        "downloadLocation", "filesAnalyzed",
                        "licenseConcluded", "copyrightText"):
                self.assertIn(key, pkg, pkg.get("name"))
        for entry in sbom["files"]:
            for key in ("SPDXID", "fileName", "checksums",
                        "licenseConcluded", "copyrightText"):
                self.assertIn(key, entry, entry.get("fileName"))


class TestFailClosed(ArtifactSbomCase):
    def test_strict_rejects_each_missing_or_empty_group(self):
        for prefix, pkg in GROUP_BY_PREFIX:
            with self.subTest(group=pkg):
                root = make_root(os.path.join(
                    self._tmp.name, "no-" + pkg))
                shutil.rmtree(os.path.join(root, prefix.rstrip("/")))
                with self.assertRaises(ValueError) as ctx:
                    self.build(root, strict=True)
                self.assertIn(pkg, str(ctx.exception))
                # Non-strict omits just that package, keeps the rest.
                names = {p["name"] for p in
                         self.build(root, strict=False)["packages"]}
                self.assertNotIn(pkg, names)
                self.assertIn("tails", names)

    def test_strict_rejects_missing_rootfs(self):
        shutil.rmtree(os.path.join(self.root, "apps"))
        with self.assertRaises(ValueError):
            self.build(strict=True)

    def test_missing_or_malformed_pins_rejected(self):
        required = ("MAROCK_VERSION", "TAILS_VERSION", "TAILS_ISO_FILENAME",
                    "TAILS_ISO_SHA256", "TAILS_ISO_SIZE",
                    "TAILS_SIGNING_KEY_FPR", "TAILS_IDF_URL")
        for pin in required:
            with self.subTest(missing=pin):
                pins = {k: v for k, v in PINS.items() if k != pin}
                write_config(self.root, pins)
                with self.assertRaises(ValueError):
                    self.build()
        malformed = [
            dict(PINS, TAILS_ISO_SHA256="a" * 63),
            dict(PINS, TAILS_ISO_SHA256="A" * 64),   # not lowercase hex
            dict(PINS, TAILS_ISO_SHA256="z" * 64),
            dict(PINS, TAILS_ISO_SIZE="12.5"),
            dict(PINS, TAILS_ISO_SIZE="-1"),
            dict(PINS, TAILS_SIGNING_KEY_FPR="B" * 39),
            dict(PINS, TAILS_SIGNING_KEY_FPR="b" * 40),
            dict(PINS, MAROCK_VERSION=""),
        ]
        for pins in malformed:
            with self.subTest(pins=pins):
                write_config(self.root, pins)
                with self.assertRaises(ValueError):
                    self.build()
        write_config(self.root)  # restore: fixture valid again
        self.build()

    def test_cli_failure_writes_no_artifact(self):
        write_config(self.root, dict(PINS, TAILS_ISO_SHA256="nope"))
        out_path = os.path.join(self._tmp.name, "must-not-exist.json")
        proc = subprocess.run(
            [sys.executable, SCRIPT, "--strict", "--root", self.root,
             "--out", out_path], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("make-sbom: error:", proc.stderr)
        self.assertFalse(os.path.exists(out_path))
        proc = subprocess.run(
            [sys.executable, SCRIPT, "--strict", "--root", self.root],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stdout, "")


if __name__ == "__main__":
    unittest.main()
