#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Generate a deterministic SPDX-JSON SBOM for built Marock artifacts.

This is the publishable companion to make-sbom.py. That script describes
the *source* tree and is embedded in the image at /marock/sbom.json;
this one describes the *built artifact* and is meant to be emitted next
to it in CI / a release, covered by the same SHA256SUMS + signature.
It binds, in one document:

  * each artifact file (.iso / .img / ...): SHA-256 and size computed
    from the actual bytes, cross-checked fail-closed against its
    sidecars when present (<artifact>.build.json, <artifact>.sha256,
    as written by remaster.sh / make-installer-image.sh);
  * or, with --from-build-json, an artifact known only from its build
    metadata (e.g. a metadata-only CI bundle): the hash is then taken
    from the metadata and explicitly labelled NOT verified against
    artifact bytes, never silently presented as checked;
  * optionally, an extracted image tree (--tree DIR, e.g. the
    unsquashfs'd squashfs): the real dpkg inventory parsed from
    var/lib/dpkg/status (+ status.d/), a deterministic tree digest
    over every entry, and -- with --include-tree-files -- a checksummed
    SPDX file entry per shipped file. This is the inventory G-28 asks
    for; versions come from dpkg, never invented, and licences stay
    NOASSERTION because dpkg status carries none;
  * the pinned Tails base from build/config.env, when available, with
    discrepancies against the artifacts' recorded source hash /
    Marock version reported in the document (fatal under --strict)
    instead of being papered over: an SBOM for an older artifact must
    still be generatable, but must not claim it matches today's pins.

Determinism contract (same inputs => byte-identical SBOM, on any host):
  * no wall clock: creationInfo.created derives from
    --source-date-epoch, else $SOURCE_DATE_EPOCH, else the artifacts'
    build metadata (which must then agree), else the config.env pin,
    else the epoch;
  * no absolute paths, hostnames or usernames in the output: artifacts
    are named by basename, tree files by relative path;
  * packages, files and relationships sorted; JSON keys sorted;
  * documentNamespace derived from a hash of the content it describes;
  * symlinks are checksummed as their target string and never followed
    (tree entries); special files (devices, fifos, sockets) cannot be
    checksummed, so they enter the tree digest by type+path, are
    counted in a comment, and get no fabricated file checksum;
  * tree modes enter the digest only as the canonical exec/non-exec
    distinction (as in make-overlay-cpio.py), so extraction umask does
    not change the digest; content, names, types and symlink targets do.

Stdlib only, no network, no subprocess. Nothing is unpacked here:
extracting the image (unsquashfs, loop mount, ...) stays the caller's
job, on an image whose hash this SBOM records.

Usage:
  make-artifact-sbom.py [--root DIR] [--out FILE] [--strict]
                        [--require-sidecars] [--allow-empty]
                        [--source-date-epoch N]
                        [--tree DIR [--tree-label NAME]
                         [--include-tree-files] [--skip-tree-digest]]
                        [--from-build-json FILE ...]
                        [ARTIFACT ...]
  make-artifact-sbom.py --verify SBOM.json <same input options>
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import stat
import sys
import tempfile

HEX64 = re.compile(r"[0-9a-f]{64}\Z")
# dpkg Status is "<want> <flag> <state>"; these states mean the package
# payload is on disk. "config-files" (removed, config remains) and
# "not-installed" are excluded and counted, not silently dropped.
DPKG_PRESENT_STATES = {"installed", "triggers-awaited", "triggers-pending",
                       "half-installed", "half-configured", "unpacked"}


class SbomError(ValueError):
    """Input is missing, malformed or inconsistent: fail closed."""


# --------------------------------------------------------------------------
# Small shared helpers (kept local so this script also works copied out
# of the repo, e.g. next to a downloaded artifact bundle).
# --------------------------------------------------------------------------

def sha256_file(path):
    """Stream-hash a regular file; refuse if it changes under us."""
    before = os.stat(path)
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    after = os.stat(path)
    if (before.st_size, before.st_mtime_ns) != (after.st_size,
                                                after.st_mtime_ns):
        raise SbomError("file changed while hashing: %s" % path)
    return h.hexdigest(), after.st_size


def spdx_id(prefix, name, seed=None):
    base = re.sub(r"[^A-Za-z0-9.-]", "-", name).strip("-") or "unnamed"
    if seed is not None:
        # Sanitizing alone collides (a/b-c vs a/b/c, pkg amd64 vs arm64);
        # suffix a short deterministic hash of the exact seed.
        base += "-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8]
    return "SPDXRef-" + prefix + "-" + base


def require_utf8(text, what):
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise SbomError("%s is not valid UTF-8: %r" % (what, text))
    return text


def parse_config_env(path):
    """Same pin format as make-sbom.py: KEY="value" lines + comments."""
    pins, comments = {}, []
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


def config_epoch(pins):
    raw = pins.get("SOURCE_DATE_EPOCH", "")
    m = re.search(r":-(\d+)\}", raw)  # ${SOURCE_DATE_EPOCH:-1797465600}
    if m:
        return int(m.group(1))
    digits = re.sub(r"\D", "", raw)
    return int(digits) if digits else None


def epoch_to_iso(epoch):
    if not 0 <= epoch <= 4102444800:  # 1970..2100, catches unit mix-ups
        raise SbomError("source_date_epoch out of sane range: %r" % epoch)
    return datetime.datetime.fromtimestamp(
        epoch, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------
# Artifact + sidecar metadata
# --------------------------------------------------------------------------

def _check_hex64(value, what):
    if not isinstance(value, str) or not HEX64.match(value.lower()):
        raise SbomError("%s is not a SHA-256 hex digest: %r" % (what, value))
    return value.lower()


def _check_int(value, what):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise SbomError("%s is not a non-negative integer: %r"
                        % (what, value))
    return value


def parse_build_json(path):
    """Validate a <artifact>.build.json sidecar; return normalized dict.

    Unknown keys are reported by name only: their values could carry
    builder-local paths in some future schema, and this SBOM must stay
    free of builder identifiers.
    """
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError) as exc:
        raise SbomError("cannot read build metadata %s: %s" % (path, exc))
    if not isinstance(raw, dict):
        raise SbomError("build metadata %s is not a JSON object" % path)
    known = {"output", "output_sha256", "output_size", "source_sha256",
             "source_date_epoch", "marock_version", "grub_default"}
    meta = {"unknown_keys": sorted(set(raw) - known)}
    output = raw.get("output")
    if not isinstance(output, str) or not output \
            or os.path.basename(output) != output:
        raise SbomError("build metadata %s: output must be a plain "
                        "basename, got %r" % (path, output))
    meta["output"] = require_utf8(output, "artifact name")
    if "output_sha256" in raw:
        meta["output_sha256"] = _check_hex64(raw["output_sha256"],
                                             "output_sha256")
    if "output_size" in raw:
        meta["output_size"] = _check_int(raw["output_size"], "output_size")
    if "source_sha256" in raw:
        meta["source_sha256"] = _check_hex64(raw["source_sha256"],
                                             "source_sha256")
    if "source_date_epoch" in raw:
        meta["source_date_epoch"] = _check_int(raw["source_date_epoch"],
                                               "source_date_epoch")
        epoch_to_iso(meta["source_date_epoch"])  # range-check early
    for key in ("marock_version", "grub_default"):
        if key in raw:
            if not isinstance(raw[key], str) or not raw[key]:
                raise SbomError("%s must be a non-empty string" % key)
            meta[key] = raw[key]
    return meta


def parse_sha256_sidecar(path, basename):
    """Return the digest recorded for basename in a sha256sum file."""
    found = []
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            m = re.match(r"^([0-9a-fA-F]{64})[ \t]+\*?(.+)$", line)
            if not m:
                raise SbomError("%s:%d: malformed sha256sum line"
                                % (path, lineno))
            if m.group(2).strip() == basename:
                found.append(m.group(1).lower())
    if len(found) != 1:
        raise SbomError("%s: expected exactly one entry for %s, found %d"
                        % (path, basename, len(found)))
    return found[0]


def load_artifact(path, require_sidecars=False, allow_empty=False):
    """Hash one artifact file and cross-check its sidecars."""
    if os.path.isdir(path) and not os.path.islink(path):
        raise SbomError("%s is a directory; pass an extracted tree "
                        "with --tree instead" % path)
    if not os.path.isfile(path):
        raise SbomError("artifact not found or not a regular file: %s"
                        % path)
    name = require_utf8(os.path.basename(path), "artifact name")
    digest, size = sha256_file(path)
    if size == 0 and not allow_empty:
        raise SbomError("artifact %s is zero bytes (truncated download?); "
                        "pass --allow-empty to describe it anyway" % name)
    art = {"name": name, "sha256": digest, "size": size, "verified": True,
           "meta": None, "notes": []}
    if os.path.islink(path):
        # Basename only: the full target may embed a builder home path.
        art["notes"].append("artifact path is a symlink to %s"
                            % os.path.basename(os.readlink(path)))

    build_json = path + ".build.json"
    if os.path.isfile(build_json):
        meta = parse_build_json(build_json)
        if meta["output"] != name:
            raise SbomError("%s describes %r, not %r"
                            % (build_json, meta["output"], name))
        if meta.get("output_sha256", digest) != digest:
            raise SbomError("SHA-256 mismatch for %s: artifact bytes hash "
                            "to %s, build metadata claims %s"
                            % (name, digest, meta["output_sha256"]))
        if meta.get("output_size", size) != size:
            raise SbomError("size mismatch for %s: artifact is %d bytes, "
                            "build metadata claims %d"
                            % (name, size, meta["output_size"]))
        art["meta"] = meta
    elif require_sidecars:
        raise SbomError("missing required sidecar %s" % build_json)

    sha_sidecar = path + ".sha256"
    if os.path.isfile(sha_sidecar):
        recorded = parse_sha256_sidecar(sha_sidecar, name)
        if recorded != digest:
            raise SbomError("SHA-256 mismatch for %s: artifact bytes hash "
                            "to %s, %s claims %s"
                            % (name, digest, sha_sidecar, recorded))
        art["notes"].append("hash cross-checked against .sha256 sidecar")
    elif require_sidecars:
        raise SbomError("missing required sidecar %s" % sha_sidecar)
    return art


def load_metadata_artifact(build_json_path):
    """Artifact known only from build metadata: hash NOT verified."""
    meta = parse_build_json(build_json_path)
    for key in ("output_sha256", "output_size"):
        if key not in meta:
            raise SbomError("%s: %s is required to describe an artifact "
                            "from metadata alone" % (build_json_path, key))
    name = meta["output"]
    notes = ["artifact bytes were not present; SHA-256 and size are "
             "taken from build metadata and were NOT verified"]
    expected = name + ".build.json"
    if os.path.basename(build_json_path) != expected:
        notes.append("build metadata file is not named %s" % expected)
    sha_sidecar = os.path.join(os.path.dirname(
        os.path.abspath(build_json_path)), name + ".sha256")
    if os.path.isfile(sha_sidecar):
        recorded = parse_sha256_sidecar(sha_sidecar, name)
        if recorded != meta["output_sha256"]:
            raise SbomError("SHA-256 disagreement for %s: build metadata "
                            "claims %s, .sha256 sidecar claims %s"
                            % (name, meta["output_sha256"], recorded))
        notes.append("metadata hash agrees with .sha256 sidecar "
                     "(still not verified against artifact bytes)")
    return {"name": name, "sha256": meta["output_sha256"],
            "size": meta["output_size"], "verified": False,
            "meta": meta, "notes": notes}


# --------------------------------------------------------------------------
# Extracted tree: dpkg inventory + deterministic digest + optional files
# --------------------------------------------------------------------------

def parse_dpkg_status(text, source):
    """Parse dpkg status stanzas. Returns (present, excluded_count)."""
    stanzas, current, last_key = [], {}, None
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            if current:
                stanzas.append(current)
                current, last_key = {}, None
            continue
        if line[0] in " \t":  # folded continuation of previous field
            if last_key is None:
                raise SbomError("%s:%d: continuation without a field"
                                % (source, lineno))
            current[last_key] += "\n" + line[1:]
            continue
        key, sep, value = line.partition(":")
        if not sep or not key.strip():
            raise SbomError("%s:%d: malformed dpkg status line"
                            % (source, lineno))
        key = key.strip().lower()
        if key in current:
            raise SbomError("%s:%d: duplicate field %r in one stanza"
                            % (source, lineno, key))
        current[key] = value.strip()
        last_key = key
    if current:
        stanzas.append(current)

    present, excluded = [], 0
    for stanza in stanzas:
        status = stanza.get("status", "")
        state = status.split()[-1] if status.split() else ""
        if state not in DPKG_PRESENT_STATES:
            excluded += 1
            continue
        name, version = stanza.get("package"), stanza.get("version")
        if not name or not version:
            raise SbomError("%s: installed stanza without Package/Version "
                            "(%r)" % (source, stanza))
        present.append({
            "name": name,
            "version": version,
            "arch": stanza.get("architecture") or "NOASSERTION",
            "maintainer": stanza.get("maintainer", ""),
            "source_pkg": stanza.get("source", ""),
            "status": status,
        })
    return present, excluded


def scan_tree(tree):
    """All entries under tree, sorted, symlinks never followed.

    Returns [(relpath_posix, kind, abspath)] with kind in
    dir/file/symlink/special. The root itself is not an entry.
    """
    if not os.path.isdir(tree):
        raise SbomError("--tree is not a directory: %s" % tree)
    entries, stack = [], [tree]
    while stack:
        dirpath = stack.pop()
        with os.scandir(dirpath) as it:
            children = sorted(it, key=lambda e: os.fsencode(e.name))
        for child in children:
            rel = os.path.relpath(child.path, tree).replace(os.sep, "/")
            require_utf8(rel, "tree path")
            mode = child.stat(follow_symlinks=False).st_mode
            if stat.S_ISLNK(mode):
                entries.append((rel, "symlink", child.path))
            elif stat.S_ISDIR(mode):
                entries.append((rel, "dir", child.path))
                stack.append(child.path)
            elif stat.S_ISREG(mode):
                entries.append((rel, "file", child.path))
            else:
                entries.append((rel, "special", child.path))
    entries.sort(key=lambda e: e[0].encode("utf-8"))
    return entries


def _special_kind(path):
    mode = os.lstat(path).st_mode
    for test, label in ((stat.S_ISFIFO, "fifo"), (stat.S_ISSOCK, "socket"),
                        (stat.S_ISBLK, "block-device"),
                        (stat.S_ISCHR, "char-device")):
        if test(mode):
            return label
    return "special"


def analyze_tree(tree, label, include_files, skip_digest, strict):
    """Return (tree_package_seed, dpkg_packages, file_entries, notes).

    The digest is marock-tree-digest-v1: SHA-256 over sorted lines
    kind NUL relpath NUL exec-bit NUL content-hash|link-target|special
    kind, so it binds names, types, symlink targets, the canonical
    exec distinction and every regular file's bytes -- and nothing
    host-specific (uid/gid, mtimes, raw modes, absolute paths).
    """
    entries = scan_tree(tree)
    if not entries and strict:
        raise SbomError("--tree %s is empty" % tree)
    digest = hashlib.sha256()
    files, specials = [], 0
    for rel, kind, ap in entries:
        if kind == "file":
            content_hash, _size = sha256_file(ap)
            exec_bit = "x" if os.lstat(ap).st_mode & 0o111 else "-"
            payload = content_hash
            if include_files:
                files.append((rel, content_hash, None))
        elif kind == "symlink":
            target = require_utf8(os.readlink(ap), "symlink target")
            content_hash = hashlib.sha256(target.encode()).hexdigest()
            exec_bit, payload = "-", target
            if include_files:
                files.append((rel, content_hash, target))
        elif kind == "dir":
            exec_bit, payload = "x", ""
        else:
            specials += 1
            exec_bit, payload = "-", _special_kind(ap)
        if not skip_digest:
            digest.update(("%s\0%s\0%s\0%s\n"
                           % (kind, rel, exec_bit, payload)).encode())
    tree_digest = None if skip_digest else digest.hexdigest()

    # dpkg inventory: var/lib/dpkg/status plus status.d/* (the split
    # layout used by some images); both are plain status-format files.
    dpkg, excluded, status_sources = [], 0, []
    candidates = [os.path.join(tree, "var/lib/dpkg/status")]
    status_d = os.path.join(tree, "var/lib/dpkg/status.d")
    if os.path.isdir(status_d):
        candidates += [os.path.join(status_d, n)
                       for n in sorted(os.listdir(status_d))]
    for candidate in candidates:
        if os.path.isfile(candidate) and not os.path.islink(candidate):
            with open(candidate, encoding="utf-8",
                      errors="strict") as fh:
                present, excl = parse_dpkg_status(
                    fh.read(), os.path.relpath(candidate, tree))
            dpkg += present
            excluded += excl
            status_sources.append(os.path.relpath(candidate, tree)
                                  .replace(os.sep, "/"))
    # Same name+arch+version twice means a corrupt/duplicated status
    # source; same name in two arches (multiarch) is legitimate.
    seen = set()
    for pkg in dpkg:
        key = (pkg["name"], pkg["arch"], pkg["version"])
        if key in seen:
            raise SbomError("duplicate dpkg stanza for %s %s (%s)"
                            % (pkg["name"], pkg["version"], pkg["arch"]))
        seen.add(key)
    dpkg.sort(key=lambda p: (p["name"], p["arch"], p["version"]))

    notes = []
    if specials:
        notes.append("%d special file(s) (device/fifo/socket) enter the "
                     "tree digest by type+path only; no content checksum "
                     "is claimed for them" % specials)
    if status_sources:
        notes.append("dpkg inventory from %s: %d package(s) present, "
                     "%d stanza(s) excluded as not installed"
                     % (", ".join(status_sources), len(dpkg), excluded))
        if not dpkg and strict:
            raise SbomError("dpkg status in %s lists no installed "
                            "packages" % tree)
    else:
        notes.append("no var/lib/dpkg/status in tree; package inventory "
                     "is NOASSERTION, only the tree digest/files below "
                     "are described")
        if strict:
            raise SbomError("--strict: no dpkg status found under %s"
                            % tree)
    if skip_digest:
        notes.append("tree digest skipped at caller request; this SBOM "
                     "is NOT bound to the exact tree contents")

    # Bind the in-image source SBOM, if the tree carries one, by hash +
    # namespace instead of merging it (merging would duplicate every
    # Marock component make-sbom.py already describes).
    for rel in ("marock/sbom.json", "sbom.json"):
        ap = os.path.join(tree, rel)
        if os.path.isfile(ap) and not os.path.islink(ap):
            inner_hash, _ = sha256_file(ap)
            try:
                with open(ap, encoding="utf-8") as fh:
                    inner = json.load(fh)
                notes.append("in-image SBOM %s sha256=%s namespace=%s"
                             % (rel, inner_hash,
                                inner.get("documentNamespace",
                                          "NOASSERTION")))
            except (OSError, ValueError) as exc:
                if strict:
                    raise SbomError("in-image SBOM %s is malformed: %s"
                                    % (rel, exc))
                notes.append("in-image SBOM %s sha256=%s (unparseable: %s)"
                             % (rel, inner_hash, exc))
            break

    seed = {"label": label, "digest": tree_digest,
            "entries": len(entries), "files": files,
            "dpkg": dpkg, "notes": notes,
            "include_files": include_files}
    return seed


# --------------------------------------------------------------------------
# SBOM assembly
# --------------------------------------------------------------------------

def _originator(maintainer):
    m = re.match(r"^\s*(.*?)\s*<([^<>]+)>\s*$", maintainer or "")
    if m and m.group(1):
        return "Person: %s (%s)" % (m.group(1), m.group(2))
    if maintainer and "<" not in maintainer and "\n" not in maintainer:
        return "Person: %s" % maintainer.strip()
    return None


def build_artifact_sbom(artifacts=(), metadata_artifacts=(), trees=(),
                        root=None, strict=False, require_sidecars=False,
                        allow_empty=False, epoch_override=None):
    """Build the SPDX dict. trees: [(dir, label, include_files,
    skip_digest)]. root: repo root for config.env pins, or None."""
    loaded = [load_artifact(p, require_sidecars, allow_empty)
              for p in artifacts]
    loaded += [load_metadata_artifact(p) for p in metadata_artifacts]
    names = [a["name"] for a in loaded]
    if len(set(names)) != len(names):
        raise SbomError("duplicate artifact basename(s): %s"
                        % ", ".join(sorted(names)))
    if not loaded and not trees:
        raise SbomError("nothing to describe: pass at least one artifact, "
                        "--from-build-json, or --tree")

    pins, pin_comments = {}, ""
    if root is not None:
        config = os.path.join(root, "build", "config.env")
        if os.path.isfile(config):
            pins, pin_comments = parse_config_env(config)
        elif strict:
            raise SbomError("--strict: no build/config.env under %s" % root)

    # Epoch: override > environment > unanimous build metadata > pin > 0.
    # Never the wall clock: that is what makes reruns byte-identical.
    meta_epochs = sorted({a["meta"]["source_date_epoch"] for a in loaded
                          if a["meta"] and "source_date_epoch" in a["meta"]})
    if epoch_override is not None:
        epoch = _check_int(epoch_override, "--source-date-epoch")
    elif os.environ.get("SOURCE_DATE_EPOCH"):
        raw = os.environ["SOURCE_DATE_EPOCH"].strip()
        if not raw.isdigit():
            raise SbomError("SOURCE_DATE_EPOCH is not an integer: %r" % raw)
        epoch = int(raw)
    elif len(meta_epochs) == 1:
        epoch = meta_epochs[0]
    elif len(meta_epochs) > 1:
        raise SbomError("artifacts disagree on source_date_epoch %s; "
                        "pass --source-date-epoch to choose explicitly"
                        % meta_epochs)
    elif config_epoch(pins) is not None:
        epoch = config_epoch(pins)
    else:
        epoch = 0
    created = epoch_to_iso(epoch)

    doc_notes, packages, files, relationships = [], [], [], []
    used_ids = {"SPDXRef-DOCUMENT"}

    def claim_id(candidate):
        if candidate in used_ids:
            raise SbomError("SPDXID collision: %s" % candidate)
        used_ids.add(candidate)
        return candidate

    def relate(element, related, rel_type):
        relationships.append({"spdxElementId": element,
                              "relatedSpdxElement": related,
                              "relationshipType": rel_type})

    # --- pinned Tails base ---------------------------------------------
    tails_id = None
    if pins.get("TAILS_VERSION"):
        for pin in ("TAILS_ISO_SHA256", "TAILS_ISO_SIZE",
                    "TAILS_SIGNING_KEY_FPR", "TAILS_IDF_URL",
                    "TAILS_ISO_FILENAME"):
            if not pins.get(pin):
                raise SbomError("missing pin %s in build/config.env" % pin)
        _check_hex64(pins["TAILS_ISO_SHA256"], "TAILS_ISO_SHA256")
        kernel = re.search(r"kernel (\d+\.\d+\.\d+)", pin_comments)
        tails_id = claim_id(spdx_id("Package", "tails"))
        packages.append({
            "SPDXID": tails_id,
            "name": "tails",
            "versionInfo": pins["TAILS_VERSION"],
            "supplier": "Organization: Tails project / Debian",
            "downloadLocation": pins["TAILS_IDF_URL"],
            "filesAnalyzed": False,
            "licenseConcluded": "GPL-3.0-or-later",
            "copyrightText": "NOASSERTION",
            "description": "Tails live system (pinned base image)",
            "checksums": [{"algorithm": "SHA256",
                           "checksumValue": pins["TAILS_ISO_SHA256"]}],
            "comment": "Pinned ISO %s (%s bytes), OpenPGP signing key %s%s."
                       % (pins["TAILS_ISO_FILENAME"], pins["TAILS_ISO_SIZE"],
                          pins["TAILS_SIGNING_KEY_FPR"],
                          ", kernel " + kernel.group(1) if kernel else ""),
        })

    # --- artifacts -------------------------------------------------------
    versions = sorted({a["meta"]["marock_version"] for a in loaded
                       if a["meta"] and "marock_version" in a["meta"]})
    # Only a version the artifacts themselves declare. Falling back to
    # the config.env pin would label e.g. a 0.1.0 ISO (whose build.json
    # carries no marock_version) as the current release.
    marock_version = versions[0] if len(versions) == 1 else None
    artifact_ids = []
    for art in sorted(loaded, key=lambda a: a["name"]):
        meta = art["meta"] or {}
        pkg_id = claim_id(spdx_id("Package", art["name"], seed=art["name"]))
        artifact_ids.append(pkg_id)
        comment = ["%d bytes" % art["size"],
                   "SHA-256 %s against artifact bytes"
                   % ("verified" if art["verified"] else "NOT verified")]
        if meta.get("source_sha256"):
            comment.append("built from source ISO sha256=%s"
                           % meta["source_sha256"])
            if pins.get("TAILS_ISO_SHA256") and \
                    meta["source_sha256"] != pins["TAILS_ISO_SHA256"]:
                msg = ("artifact %s was built from source %s, which does "
                       "not match the current Tails pin %s"
                       % (art["name"], meta["source_sha256"],
                          pins["TAILS_ISO_SHA256"]))
                if strict:
                    raise SbomError("--strict: " + msg)
                doc_notes.append(msg)
        if meta.get("marock_version") and pins.get("MAROCK_VERSION") and \
                meta["marock_version"] != pins["MAROCK_VERSION"]:
            msg = ("artifact %s is Marock %s; build/config.env pins %s"
                   % (art["name"], meta["marock_version"],
                      pins["MAROCK_VERSION"]))
            if strict:
                raise SbomError("--strict: " + msg)
            doc_notes.append(msg)
        if meta.get("grub_default"):
            comment.append("grub_default=%s" % meta["grub_default"])
        if meta.get("unknown_keys"):
            comment.append("build metadata also carried key(s): %s "
                           "(values not reproduced)"
                           % ", ".join(meta["unknown_keys"]))
        comment += art["notes"]
        packages.append({
            "SPDXID": pkg_id,
            "name": art["name"],
            "fileName": "./" + art["name"],
            "versionInfo": meta.get("marock_version", "NOASSERTION"),
            "supplier": "Organization: Marock Linux project",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "checksums": [{"algorithm": "SHA256",
                           "checksumValue": art["sha256"]}],
            "comment": "; ".join(comment) + ".",
        })
        if tails_id:
            relate(pkg_id, tails_id, "GENERATED_FROM")

    # --- extracted trees -------------------------------------------------
    for tree_dir, label, include_files, skip_digest in trees:
        seed = analyze_tree(tree_dir, label, include_files, skip_digest,
                            strict)
        tree_id = claim_id(spdx_id("Package", label, seed=label))
        pkg = {
            "SPDXID": tree_id,
            "name": label,
            "versionInfo": marock_version or "NOASSERTION",
            "supplier": "Organization: Marock Linux project",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": bool(include_files),
            "licenseConcluded": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "comment": ("Extracted image tree, %d entries. " % seed["entries"]
                        + " ".join(seed["notes"])),
        }
        if seed["digest"]:
            pkg["checksums"] = [{"algorithm": "SHA256",
                                 "checksumValue": seed["digest"]}]
            pkg["comment"] += (" Checksum is marock-tree-digest-v1 over "
                               "sorted kind/path/exec/content-hash lines, "
                               "not a file hash.")
        packages.append(pkg)
        # One artifact + trees: the caller extracted them from it.
        # Several artifacts: containment would be a guess, so omit it.
        if len(artifact_ids) == 1:
            relate(artifact_ids[0], tree_id, "CONTAINS")
        elif len(artifact_ids) > 1:
            doc_notes.append("tree %s not attributed to one of %d "
                             "artifacts; no CONTAINS relationship claimed"
                             % (label, len(artifact_ids)))

        for rel, content_hash, link_target in seed["files"]:
            fid = claim_id(spdx_id("File", rel, seed=label + "\0" + rel))
            entry = {
                "SPDXID": fid,
                "fileName": "./" + rel,
                "checksums": [{"algorithm": "SHA256",
                               "checksumValue": content_hash}],
                "licenseConcluded": "NOASSERTION",
                "copyrightText": "NOASSERTION",
            }
            if link_target is not None:
                entry["comment"] = ("symlink -> %s; checksum is over the "
                                    "target string, link not followed"
                                    % link_target)
            files.append(entry)
            relate(tree_id, fid, "CONTAINS")

        for dpkg in seed["dpkg"]:
            dpkg_id = claim_id(spdx_id(
                "Package", dpkg["name"],
                seed="\0".join((label, dpkg["name"], dpkg["arch"],
                                dpkg["version"]))))
            comment = ("dpkg status %r, architecture %s; licence "
                       "NOASSERTION (dpkg status carries none; see "
                       "usr/share/doc/%s/copyright in the tree)"
                       % (dpkg["status"], dpkg["arch"], dpkg["name"]))
            if dpkg["source_pkg"]:
                comment += "; source package %s" % dpkg["source_pkg"]
            pkg = {
                "SPDXID": dpkg_id,
                "name": dpkg["name"],
                "versionInfo": dpkg["version"],
                "supplier": "NOASSERTION",
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "copyrightText": "NOASSERTION",
                "comment": comment + ".",
            }
            originator = _originator(dpkg["maintainer"])
            if originator:
                pkg["originator"] = originator
            packages.append(pkg)
            relate(tree_id, dpkg_id, "CONTAINS")

    for pkg in packages:
        relate("SPDXRef-DOCUMENT", pkg["SPDXID"], "DESCRIBES")
    packages.sort(key=lambda p: p["SPDXID"])
    files.sort(key=lambda f: f["SPDXID"])
    relationships = sorted(
        {(r["spdxElementId"], r["relatedSpdxElement"],
          r["relationshipType"]) for r in relationships})
    relationships = [{"spdxElementId": a, "relatedSpdxElement": b,
                      "relationshipType": c} for a, b, c in relationships]

    if marock_version:
        doc_name = "marock-linux-%s-artifact-sbom" % marock_version
    elif loaded:
        doc_name = "%s-artifact-sbom" % re.sub(
            r"\.[^.]*$", "", sorted(names)[0])
    else:
        doc_name = "marock-linux-artifact-sbom"
    # Namespace seed is the whole described content, so any difference
    # in the document (a note, a grub_default, a dpkg version) yields a
    # different namespace; a subset seed could reuse one namespace for
    # two different documents.
    namespace_seed = json.dumps({
        "name": doc_name, "epoch": epoch, "packages": packages,
        "files": files, "relationships": relationships,
        "comment": " ".join(sorted(set(doc_notes))),
    }, sort_keys=True).encode("utf-8")
    namespace = ("https://marock-linux.example/spdx/artifact/"
                 + hashlib.sha256(namespace_seed).hexdigest()[:32])

    doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": doc_name,
        "documentNamespace": namespace,
        "creationInfo": {"created": created,
                         "creators": ["Tool: marock-make-artifact-sbom-1.0"]},
        "packages": packages,
        "relationships": relationships,
    }
    if files:
        doc["files"] = files
    if doc_notes:
        doc["comment"] = " ".join(sorted(set(doc_notes)))
    return doc


def render(sbom):
    return json.dumps(sbom, indent=2, sort_keys=True) + "\n"


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Deterministic SPDX-JSON SBOM for built Marock "
                    "artifacts (see module docstring).")
    ap.add_argument("artifacts", nargs="*", metavar="ARTIFACT",
                    help="built artifact files (.iso/.img/...); sidecars "
                         "<artifact>.build.json/.sha256 are cross-checked "
                         "when present")
    ap.add_argument("--from-build-json", action="append", default=[],
                    metavar="FILE",
                    help="describe an artifact from build metadata alone "
                         "(hash labelled NOT verified); repeatable")
    ap.add_argument("--tree", action="append", default=[], metavar="DIR",
                    help="extracted image tree to inventory (dpkg status "
                         "+ tree digest); repeatable")
    ap.add_argument("--tree-label", default="extracted-image-tree",
                    help="package name for --tree (default %(default)s; "
                         "with several trees, -2, -3, ... are appended)")
    ap.add_argument("--include-tree-files", action="store_true",
                    help="also list a checksummed SPDX file entry for "
                         "every regular file/symlink in --tree")
    ap.add_argument("--skip-tree-digest", action="store_true",
                    help="do not hash tree contents for the tree digest "
                         "(weaker binding; disclosed in the SBOM)")
    ap.add_argument("--root", default=os.path.abspath(os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "..")),
        help="repo root holding build/config.env pins "
             "(default: relative to this script)")
    ap.add_argument("--no-pins", action="store_true",
                    help="do not read build/config.env pins")
    ap.add_argument("--strict", action="store_true",
                    help="fail on missing pins/sidecar-era discrepancies: "
                         "source-hash or version mismatch vs pins, tree "
                         "without dpkg status, empty tree")
    ap.add_argument("--require-sidecars", action="store_true",
                    help="fail unless every artifact has both "
                         ".build.json and .sha256 sidecars")
    ap.add_argument("--allow-empty", action="store_true",
                    help="describe zero-byte artifacts instead of failing")
    ap.add_argument("--source-date-epoch", type=int, default=None,
                    metavar="N", help="creation timestamp epoch "
                                      "(overrides env/metadata/pins)")
    ap.add_argument("--out", default="-",
                    help="output file, or - for stdout (default)")
    ap.add_argument("--verify", metavar="SBOM.json", default=None,
                    help="regenerate from the same inputs and compare "
                         "with an existing SBOM; exit 1 on any difference")
    args = ap.parse_args(argv)

    trees = []
    for i, tree in enumerate(args.tree):
        label = args.tree_label if i == 0 else "%s-%d" % (args.tree_label,
                                                          i + 1)
        trees.append((tree, label, args.include_tree_files,
                      args.skip_tree_digest))
    try:
        sbom = build_artifact_sbom(
            artifacts=args.artifacts,
            metadata_artifacts=args.from_build_json,
            trees=trees,
            root=None if args.no_pins else os.path.abspath(args.root),
            strict=args.strict,
            require_sidecars=args.require_sidecars,
            allow_empty=args.allow_empty,
            epoch_override=args.source_date_epoch)
    except (OSError, ValueError) as exc:  # SbomError, bad UTF-8, ...
        print("make-artifact-sbom: error: %s" % exc, file=sys.stderr)
        return 1
    text = render(sbom)

    if args.verify:
        try:
            with open(args.verify, encoding="utf-8") as fh:
                existing = fh.read()
        except OSError as exc:
            print("make-artifact-sbom: error: %s" % exc, file=sys.stderr)
            return 1
        if existing == text:
            print("make-artifact-sbom: %s matches inputs byte for byte"
                  % args.verify)
            return 0
        # Say what drifted, not just that bytes differ.
        try:
            old = json.loads(existing)
            old_pkgs = {p["SPDXID"] for p in old.get("packages", [])}
            new_pkgs = {p["SPDXID"] for p in sbom["packages"]}
            detail = ("packages only in file: %s; only regenerated: %s; "
                      "namespace file=%s regenerated=%s"
                      % (sorted(old_pkgs - new_pkgs) or "none",
                         sorted(new_pkgs - old_pkgs) or "none",
                         old.get("documentNamespace"),
                         sbom["documentNamespace"]))
        except ValueError:
            detail = "existing file is not valid JSON"
        print("make-artifact-sbom: %s does NOT match inputs (%s)"
              % (args.verify, detail), file=sys.stderr)
        return 1

    if args.out == "-":
        sys.stdout.write(text)
        return 0
    # Refuse to clobber an input, or to write inside a scanned tree
    # (the next run would then digest its own SBOM and drift).
    out_abs = os.path.abspath(args.out)
    inputs = [os.path.abspath(p) for p in args.artifacts]
    inputs += [os.path.abspath(p) for p in args.from_build_json]
    inputs += [p + suffix for p in inputs[:len(args.artifacts)]
               for suffix in (".build.json", ".sha256")]
    if out_abs in inputs:
        print("make-artifact-sbom: error: --out would overwrite an input",
              file=sys.stderr)
        return 1
    for tree in args.tree:
        if os.path.commonpath([out_abs, os.path.abspath(tree)]) == \
                os.path.abspath(tree):
            print("make-artifact-sbom: error: --out inside --tree would "
                  "make the SBOM digest itself on the next run",
                  file=sys.stderr)
            return 1
    # Atomic write: a crashed run must not leave a truncated SBOM that
    # a later signing step could pick up.
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(out_abs) or ".",
                               prefix=".sbom-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, out_abs)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
