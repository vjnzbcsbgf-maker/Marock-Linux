#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Generate a deterministic SPDX-JSON SBOM for Marock Linux.

Stdlib only. Sources of truth, in order:
  * build/config.env  — pinned Tails base (version, ISO sha256/size,
    signing-key fingerprint, SOURCE_DATE_EPOCH, Marock version).
  * apps/rootfs/**    — Marock's own components (GUI apps, daemon,
    backends, configs), each file checksummed with SHA-256.
  * build/installer/initramfs-overlay/** — boot-time Marock components.

Honesty rules: upstream package versions we do not pin (Tor, GNOME,
Debian userland inside the Tails squashfs) are reported as
versionInfo "NOASSERTION" with a comment, never invented. The kernel
version is taken from the config.env comment only when present.

Output is deterministic: sorted packages/files, creation time derived
from SOURCE_DATE_EPOCH, document namespace derived from content hash.
Same tree + same pins => byte-identical SBOM.

Usage: make-sbom.py [--root DIR] [--out FILE]   (default: stdout)
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import sys

SKIP_DIRS = {"__pycache__"}
SKIP_SUFFIXES = (".pyc", ".pyo")

# Upstream components known to ship inside the pinned Tails base.
# Versions are NOASSERTION unless pinned in config.env comments.
UPSTREAM = [
    ("tails", "Tails live system (base image)", "GPL-3.0-or-later"),
    ("linux-kernel", "Linux kernel (Debian, Tails build)", "GPL-2.0-only"),
    ("tor", "Tor client", "BSD-3-Clause"),
    ("tor-browser", "Tor Browser", "MPL-2.0"),
    ("gnome-shell", "GNOME Shell desktop", "GPL-2.0-or-later"),
    ("debian-userland", "Debian userland packages (squashfs)",
     "NOASSERTION"),
    ("cryptsetup", "cryptsetup / libcryptsetup (LUKS2)",
     "GPL-2.0-or-later"),
    ("grub", "GRUB bootloader (upstream-signed shim chain)",
     "GPL-3.0-or-later"),
]


def parse_config_env(path):
    pins = {}
    comments = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line.startswith("#"):
                comments.append(line[1:].strip())
                continue
            m = re.match(r'^([A-Z_][A-Z0-9_]*)="?(.*?)"?$', line)
            if m and not line.startswith("export"):
                pins[m.group(1)] = m.group(2)
    return pins, " ".join(comments)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def scan_tree(root, rel):
    """Return sorted [(relpath, abspath)] for files under root/rel."""
    base = os.path.join(root, rel)
    out = []
    if not os.path.isdir(base):
        return out
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        # A symlinked directory is shipped as a symlink (cp -Rd /
        # cpio store the link), but os.walk lists it only in dirnames
        # and never descends: list it explicitly or the SBOM silently
        # omits a shipped entry.
        for name in dirnames:
            ap = os.path.join(dirpath, name)
            if os.path.islink(ap):
                out.append((os.path.relpath(ap, root), ap))
        for name in sorted(filenames):
            if name.endswith(SKIP_SUFFIXES):
                continue
            ap = os.path.join(dirpath, name)
            if not os.path.islink(ap) and not os.path.isfile(ap):
                continue
            out.append((os.path.relpath(ap, root), ap))
    return sorted(out)


def spdx_id(prefix, name):
    base = re.sub(r"[^A-Za-z0-9.-]", "-", name)
    if prefix == "File":
        # Sanitizing alone collides (a/b-c vs a/b/c); suffix a short
        # deterministic hash of the exact path so IDs stay unique.
        base += "-" + hashlib.sha256(name.encode()).hexdigest()[:8]
    return "SPDXRef-" + prefix + "-" + base


def build_sbom(root, strict=False):
    pins, comments = parse_config_env(
        os.path.join(root, "build", "config.env"))
    epoch = int(re.sub(r"\D", "", pins.get("SOURCE_DATE_EPOCH", "0"))
                or 0)
    # SOURCE_DATE_EPOCH may be ${SOURCE_DATE_EPOCH:-1797465600}
    m = re.search(r":-(\d+)\}", pins.get("SOURCE_DATE_EPOCH", ""))
    if m:
        epoch = int(m.group(1))
    created = datetime.datetime.fromtimestamp(
        epoch, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    # Fail closed on missing/malformed pins: an SBOM that silently
    # drops the pinned base is worse than no SBOM.
    for pin in ("MAROCK_VERSION", "TAILS_VERSION", "TAILS_ISO_FILENAME",
                "TAILS_ISO_SHA256", "TAILS_ISO_SIZE",
                "TAILS_SIGNING_KEY_FPR", "TAILS_IDF_URL"):
        if not pins.get(pin):
            raise ValueError("missing pin %s in build/config.env" % pin)
    if not re.fullmatch(r"[0-9a-f]{64}", pins["TAILS_ISO_SHA256"]):
        raise ValueError("TAILS_ISO_SHA256 is not a SHA-256 hex digest")
    if not pins["TAILS_ISO_SIZE"].isdigit():
        raise ValueError("TAILS_ISO_SIZE is not numeric")
    if not re.fullmatch(r"[0-9A-F]{40}", pins["TAILS_SIGNING_KEY_FPR"]):
        raise ValueError("TAILS_SIGNING_KEY_FPR is not a 40-hex fingerprint")
    marock_version = pins["MAROCK_VERSION"]
    tails_version = pins["TAILS_VERSION"]

    packages = []
    files = []
    relationships = []

    # --- Marock's own components, one package per file group ----------
    groups = [
        ("apps/rootfs/usr/local/bin", "marock-gui-apps"),
        ("apps/rootfs/usr/local/sbin", "marock-daemons"),
        ("apps/rootfs/usr/local/lib/marock", "marock-backends"),
        ("apps/rootfs/usr/share/applications", "marock-desktop-entries"),
        ("apps/rootfs/etc", "marock-system-config"),
        ("build/installer/initramfs-overlay", "marock-initramfs-overlay"),
        ("build/scripts", "marock-build-scripts"),
    ]
    # Catch-all so EVERY shipped apps/rootfs file is listed exactly
    # once (icons, backgrounds, lib/systemd units and .wants links
    # were previously omitted while the docstring claimed apps/rootfs/**).
    covered = set()
    for rel, _name in groups:
        covered.update(r for r, _ap in scan_tree(root, rel))
    rest = [(r, ap) for r, ap in scan_tree(root, "apps/rootfs")
            if r not in covered]
    for rel, pkg_name in groups:
        entries = scan_tree(root, rel)
        if not entries:
            if strict:
                raise ValueError(
                    "SBOM group %s (%s) is missing or empty" % (pkg_name, rel))
            continue
        pkg_id = spdx_id("Package", pkg_name)
        file_ids = []
        for relpath, ap in entries:
            fid = spdx_id("File", relpath)
            file_ids.append(fid)
            entry = {
                "SPDXID": fid,
                "fileName": "./" + relpath,
                "checksums": [{
                    "algorithm": "SHA256",
                    # Symlink: checksum the link target string itself,
                    # never follow it (target may be absolute/runtime).
                    "checksumValue": (
                        hashlib.sha256(os.readlink(ap).encode()).hexdigest()
                        if os.path.islink(ap) else sha256_file(ap)),
                }],
                "licenseConcluded": "NOASSERTION",
                "copyrightText": "NOASSERTION",
            }
            if os.path.islink(ap):
                entry["comment"] = "symlink -> " + os.readlink(ap)
            files.append(entry)
        packages.append({
            "SPDXID": pkg_id,
            "name": pkg_name,
            "versionInfo": marock_version,
            "supplier": "Organization: Marock Linux project",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": True,
            "licenseConcluded": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "comment": "Marock-authored component; see LICENSES/ in repo.",
        })
        for fid in file_ids:
            relationships.append({
                "spdxElementId": pkg_id,
                "relatedSpdxElement": fid,
                "relationshipType": "CONTAINS",
            })

    if rest:
        pkg_id = spdx_id("Package", "marock-apps-other")
        file_ids = []
        for relpath, ap in rest:
            fid = spdx_id("File", relpath)
            file_ids.append(fid)
            entry = {
                "SPDXID": fid,
                "fileName": "./" + relpath,
                "checksums": [{
                    "algorithm": "SHA256",
                    "checksumValue": (
                        hashlib.sha256(os.readlink(ap).encode()).hexdigest()
                        if os.path.islink(ap) else sha256_file(ap)),
                }],
                "licenseConcluded": "NOASSERTION",
                "copyrightText": "NOASSERTION",
            }
            if os.path.islink(ap):
                entry["comment"] = "symlink -> " + os.readlink(ap)
            files.append(entry)
        packages.append({
            "SPDXID": pkg_id,
            "name": "marock-apps-other",
            "versionInfo": marock_version,
            "supplier": "Organization: Marock Linux project",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": True,
            "licenseConcluded": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "comment": "Remaining apps/rootfs files (icons, systemd "
                       "units/links, backgrounds, misc config).",
        })
        for fid in file_ids:
            relationships.append({
                "spdxElementId": pkg_id,
                "relatedSpdxElement": fid,
                "relationshipType": "CONTAINS",
            })
    elif strict and not scan_tree(root, "apps/rootfs"):
        raise ValueError("SBOM apps/rootfs is missing or empty")

    # --- Pinned upstream base -----------------------------------------
    kernel_m = re.search(r"kernel (\d+\.\d+\.\d+)", comments)
    for name, desc, lic in UPSTREAM:
        version = "NOASSERTION"
        if name == "tails":
            version = tails_version
        elif name == "linux-kernel" and kernel_m:
            version = kernel_m.group(1)
        pkg = {
            "SPDXID": spdx_id("Package", name),
            "name": name,
            "versionInfo": version,
            "supplier": "Organization: Tails project / Debian",
            "downloadLocation": pins.get("TAILS_IDF_URL", "NOASSERTION"),
            "filesAnalyzed": False,
            "licenseConcluded": lic,
            "copyrightText": "NOASSERTION",
            "description": desc,
        }
        if name == "tails":
            pkg["checksums"] = [{
                "algorithm": "SHA256",
                "checksumValue": pins.get("TAILS_ISO_SHA256", ""),
            }]
            pkg["comment"] = (
                "Pinned ISO %s (%s bytes), OpenPGP signing key %s; "
                "fetch refuses IDF disagreement with these pins."
                % (pins.get("TAILS_ISO_FILENAME", "?"),
                   pins.get("TAILS_ISO_SIZE", "?"),
                   pins.get("TAILS_SIGNING_KEY_FPR", "?")))
        elif version == "NOASSERTION":
            pkg["comment"] = ("Version not pinned by Marock; ships inside "
                              "the verified Tails base image.")
        packages.append(pkg)

    doc_id = "SPDXRef-DOCUMENT"
    for pkg in packages:
        relationships.append({
            "spdxElementId": doc_id,
            "relatedSpdxElement": pkg["SPDXID"],
            "relationshipType": "DESCRIBES",
        })
    packages.sort(key=lambda p: p["SPDXID"])
    files.sort(key=lambda f: f["SPDXID"])
    relationships.sort(key=lambda r: (r["spdxElementId"],
                                      r["relatedSpdxElement"],
                                      r["relationshipType"]))

    namespace_seed = json.dumps(
        {"marock": marock_version, "tails": tails_version,
         "iso": pins.get("TAILS_ISO_SHA256", ""),
         # fileName included: renaming a file (same content) is a
        # different document and must not reuse the namespace.
        "files": [[f["fileName"], f["checksums"][0]["checksumValue"]]
                  for f in files]},
        sort_keys=True).encode()
    namespace = ("https://marock-linux.example/spdx/"
                 + hashlib.sha256(namespace_seed).hexdigest()[:32])

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": doc_id,
        "name": "marock-linux-%s-sbom" % marock_version,
        "documentNamespace": namespace,
        "creationInfo": {
            "created": created,
            "creators": ["Tool: marock-make-sbom-1.0"],
        },
        "packages": packages,
        "files": files,
        "relationships": relationships,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", default=os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "..")))
    ap.add_argument("--out", default="-", help="output file or - (stdout)")
    ap.add_argument("--strict", action="store_true",
                    help="fail if any component group is missing/empty")
    args = ap.parse_args(argv)
    try:
        sbom = build_sbom(os.path.abspath(args.root), strict=args.strict)
    except (OSError, ValueError) as exc:
        print("make-sbom: error: %s" % exc, file=sys.stderr)
        return 1
    text = json.dumps(sbom, indent=2, sort_keys=True) + "\n"
    if args.out == "-":
        sys.stdout.write(text)
    else:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
