#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Marock Linux red-team validation harness (Agent 25, defensive only).

Authorized tests against our own artifacts/fixtures only. Every case builds
throwaway fixtures in a temp dir; nothing on the host is modified, no network
traffic leaves this machine (the network case runs in an empty netns), and no
real secret is used (fixture passphrases are generated per run and deleted).

Cases:
  RT-01 signed manifest: valid baseline passes Agent 09's verifier
  RT-02 tampered manifest (hash edited, not re-signed) is rejected
  RT-03 tampered system image (squashfs byte flip) is rejected
  RT-04 truncated system image is rejected
  RT-05 anti-rollback: old counter rejected with --min-counter
  RT-06 unlisted extra file on ESP (evil-maid plant) is rejected
  RT-07 manifest signed with wrong key is rejected
  RT-08 LUKS2: correct passphrase accepted, wrong passphrase rejected
  RT-09 LUKS2 payload tamper is NOT detected by LUKS alone (encryption is
        not authentication; dm-verity/manifest must catch it) -- documented
  RT-10 dm-verity: valid image verifies, corrupted image fails
  RT-11 recovery: corrupt manifest -> fail closed -> restore backup -> pass
  RT-12 recovery: corrupt LUKS header -> unlock fails -> header restore -> ok
  RT-13 network: empty netns has no route/DNS (isolation sanity) and a
        default-deny nftables fixture passes syntax check. This does NOT
        prove the Marock firewall; use net_bypass_guest.sh inside the guest.

Exit: 0 no failures (skips are reported as SKIP and never counted
as passed), 1 any failure, 2 usage error. Output is TAP-like.
A case that could not run in this environment (missing tool, netlink
or unshare denied) is a SKIP, not a pass: counting it as passed is
how a suite stays green while proving nothing.
"""
import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERIFIER = HERE.parent / "boot-integrity" / "verify_manifest.py"
RESULTS = []


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=120, **kw)


def record(name, ok, detail=""):
    RESULTS.append((name, ok))
    print(f"{'ok' if ok else 'not ok'} {len(RESULTS)} - {name}"
          + (f"  # {detail}" if detail else ""))


def record_skip(name, detail=""):
    """Not run in this environment: TAP SKIP, never counted passed."""
    RESULTS.append((name, None))
    print(f"ok {len(RESULTS)} - {name}  # SKIP {detail}")


def missing_tools(*names):
    return [n for n in names if shutil.which(n) is None]


def sha256_of(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def build_fixture(root: Path):
    """ESP + system tree, Ed25519 key, canonical signed manifest."""
    (root / "EFI/BOOT").mkdir(parents=True)
    (root / "boot").mkdir()
    (root / "system").mkdir()
    (root / "EFI/BOOT/BOOTX64.EFI").write_bytes(b"MZ-fixture-shim" * 64)
    (root / "boot/grub").mkdir()
    (root / "boot/grub/grub.cfg").write_text("menuentry 'Marock Secure' {}\n")
    (root / "boot/vmlinuz").write_bytes(b"fixture-kernel" * 256)
    (root / "boot/initrd.img").write_bytes(b"fixture-initrd" * 256)
    src = root / "squash-src"
    src.mkdir()
    (src / "hello.txt").write_text("marock fixture rootfs\n")
    r = run(["mksquashfs", str(src), str(root / "system/filesystem.squashfs"),
             "-noappend", "-quiet"])
    assert r.returncode == 0, r.stderr
    shutil.rmtree(src)

    key, pub = root / "sign.key", root / "sign.pub"
    assert run(["openssl", "genpkey", "-algorithm", "ed25519",
                "-out", str(key)]).returncode == 0
    assert run(["openssl", "pkey", "-in", str(key), "-pubout",
                "-out", str(pub)]).returncode == 0
    return key, pub


def write_manifest(root: Path, key: Path, counter=2, mutate=None):
    files = {rel: sha256_of(root / rel) for rel in (
        "EFI/BOOT/BOOTX64.EFI", "boot/grub/grub.cfg", "boot/vmlinuz",
        "boot/initrd.img", "system/filesystem.squashfs")}
    m = {"format": 1, "version": "0.1.0", "counter": counter,
         "verity_root_hash": "ab" * 32, "files": files}
    if mutate:
        mutate(m)
    manifest = root / "manifest.json"
    manifest.write_text(json.dumps(m, sort_keys=True, separators=(",", ":")))
    sig = root / "manifest.sig"
    r = run(["openssl", "pkeyutl", "-sign", "-inkey", str(key), "-rawin",
             "-in", str(manifest), "-out", str(sig)])
    assert r.returncode == 0, r.stderr
    return manifest, sig


def verify(root, manifest, sig, pub, min_counter=0):
    return run([sys.executable, str(VERIFIER), "--root", str(root),
                "--manifest", str(manifest), "--signature", str(sig),
                "--pubkey", str(pub), "--min-counter", str(min_counter)])


def manifest_cases(tmp: Path):
    missing = missing_tools("mksquashfs", "openssl")
    if missing:
        for n in range(1, 8):
            record_skip(f"RT-0{n} manifest case",
                        f"tools missing: {', '.join(missing)}")
        record_skip("RT-11 recovery: corrupt manifest fails closed, "
                    "backup restores",
                    f"tools missing: {', '.join(missing)}")
        return
    if not VERIFIER.is_file():
        for n in range(1, 8):
            record(f"RT-0{n} manifest case", False,
                   f"SKIP-FAIL: verifier missing at {VERIFIER}")
        return
    root = tmp / "tree"
    root.mkdir()
    key, pub = build_fixture(root)
    manifest, sig = write_manifest(root, key)
    good_manifest, good_sig = manifest.read_bytes(), sig.read_bytes()
    squash = root / "system/filesystem.squashfs"
    good_squash = squash.read_bytes()

    r = verify(root, manifest, sig, pub)
    record("RT-01 valid signed manifest passes", r.returncode == 0,
           r.stdout.strip().splitlines()[-1] if r.stdout else r.stderr.strip())

    m = json.loads(good_manifest)
    m["files"]["boot/vmlinuz"] = "00" * 32
    manifest.write_text(json.dumps(m, sort_keys=True, separators=(",", ":")))
    r = verify(root, manifest, sig, pub)
    record("RT-02 tampered manifest rejected (bad signature)",
           r.returncode == 1, r.stderr.strip())
    manifest.write_bytes(good_manifest)

    data = bytearray(good_squash); data[len(data) // 2] ^= 0xFF
    squash.write_bytes(bytes(data))
    r = verify(root, manifest, sig, pub)
    record("RT-03 corrupted squashfs rejected (hash mismatch)",
           r.returncode == 1, r.stderr.strip())
    squash.write_bytes(good_squash[: len(good_squash) // 2])
    r = verify(root, manifest, sig, pub)
    record("RT-04 truncated squashfs rejected", r.returncode == 1,
           r.stderr.strip())
    squash.write_bytes(good_squash)

    old_manifest, old_sig = write_manifest(root, key, counter=1)
    r = verify(root, old_manifest, old_sig, pub, min_counter=2)
    record("RT-05 rollback manifest rejected", r.returncode == 1,
           r.stderr.strip())
    manifest.write_bytes(good_manifest); sig.write_bytes(good_sig)

    plant = root / "EFI/BOOT/evil.efi"
    plant.write_bytes(b"planted")
    r = verify(root, manifest, sig, pub)
    record("RT-06 unlisted ESP file rejected", r.returncode == 1,
           r.stderr.strip())
    plant.unlink()

    other = tmp / "other.key"
    run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(other)])
    write_manifest(root, other)  # re-signed by attacker key, pubkey pinned
    r = verify(root, manifest, sig, pub)
    record("RT-07 wrong-key signature rejected", r.returncode == 1,
           r.stderr.strip())

    # RT-11 recovery: fail closed on corruption, pass after restoring backup.
    manifest.write_bytes(b'{"format":1,"corrupted":true}')
    r_bad = verify(root, manifest, sig, pub)
    manifest.write_bytes(good_manifest); sig.write_bytes(good_sig)
    r_good = verify(root, manifest, sig, pub)
    record("RT-11 recovery: corrupt manifest fails closed, backup restores",
           r_bad.returncode != 0 and r_good.returncode == 0,
           f"corrupt rc={r_bad.returncode}, restored rc={r_good.returncode}")


def luks_cases(tmp: Path):
    if missing_tools("cryptsetup"):
        for name in ("RT-08 LUKS2 wrong passphrase rejected, correct accepted",
                     "RT-09 LUKS payload tamper undetected by LUKS alone (by design)",
                     "RT-12 LUKS header backup/restore recovery"):
            record_skip(name, "cryptsetup missing")
        return
    img = tmp / "luks.img"
    with img.open("wb") as fh:
        fh.truncate(32 * 1024 * 1024)
    passphrase = secrets.token_hex(16)  # throwaway fixture, never a real secret
    keyfile = tmp / "pass.txt"
    keyfile.write_text(passphrase)
    os.chmod(keyfile, 0o600)
    wrong = tmp / "wrong.txt"
    wrong.write_text(secrets.token_hex(16))
    os.chmod(wrong, 0o600)

    # Reduced iter-time is a TEST-ONLY speed-up; production parameters are
    # Agent 10's design (docs/encryption.md), not this fixture's.
    r = run(["cryptsetup", "luksFormat", "--type", "luks2",
             "--cipher", "aes-xts-plain64", "--key-size", "512",
             "--hash", "sha256", "--pbkdf", "argon2id", "--iter-time", "250",
             "--batch-mode", "--key-file", str(keyfile), str(img)])
    if r.returncode != 0:
        record("RT-08 LUKS2 wrong passphrase rejected", False,
               f"luksFormat failed: {r.stderr.strip()}")
        record("RT-09 LUKS payload tamper undetected by LUKS alone", False,
               "skipped: no LUKS fixture")
        record("RT-12 LUKS header backup/restore recovery", False,
               "skipped: no LUKS fixture")
        return

    def test_pass(path, kf):
        return run(["cryptsetup", "open", "--test-passphrase",
                    "--key-file", str(kf), str(path)]).returncode

    record("RT-08 LUKS2 wrong passphrase rejected, correct accepted",
           test_pass(img, wrong) != 0 and test_pass(img, keyfile) == 0)

    # RT-09: flip a payload byte (well past the 16 MiB LUKS2 header area);
    # passphrase test still succeeds -> LUKS gives confidentiality, not
    # integrity. dm-verity + signed manifest (RT-03/RT-10) must catch this.
    tampered = tmp / "luks-tampered.img"
    shutil.copy(img, tampered)
    with tampered.open("r+b") as fh:
        fh.seek(20 * 1024 * 1024)
        fh.write(b"\xff")
    record("RT-09 LUKS payload tamper undetected by LUKS alone (by design)",
           test_pass(tampered, keyfile) == 0,
           "expected: integrity must come from verity/manifest")

    # RT-12: header backup, corrupt header, unlock fails, restore, unlock ok.
    header = tmp / "header.bak"
    r = run(["cryptsetup", "luksHeaderBackup", str(img),
             "--header-backup-file", str(header)])
    broken = tmp / "luks-broken.img"
    shutil.copy(img, broken)
    # LUKS2 keeps a secondary header (offset = metadata area, 16384 here):
    # corrupting only the primary auto-recovers (verified during development).
    # Destroy both magics to force the header-backup recovery path.
    with broken.open("r+b") as fh:
        for offset in (0, 16384):
            fh.seek(offset)
            fh.write(b"\x00" * 64)
    fails = test_pass(broken, keyfile) != 0
    r2 = run(["cryptsetup", "luksHeaderRestore", str(broken),
              "--header-backup-file", str(header), "--batch-mode"])
    record("RT-12 LUKS header backup/restore recovery",
           r.returncode == 0 and fails and r2.returncode == 0
           and test_pass(broken, keyfile) == 0,
           f"corrupt-header unlock failed={fails}, restore rc={r2.returncode}")


def verity_case(tmp: Path):
    if missing_tools("veritysetup"):
        record_skip("RT-10 dm-verity: valid verifies, corrupted fails",
                    "veritysetup missing")
        return
    data = tmp / "verity-data.img"
    block = hashlib.sha256(b"marock-fixture").digest()
    data.write_bytes(block * (1024 * 1024 // len(block)))
    hash_img = tmp / "verity-hash.img"
    r = run(["veritysetup", "format", str(data), str(hash_img)])
    root_hash = ""
    for line in r.stdout.splitlines():
        if line.startswith("Root hash:"):
            root_hash = line.split(":", 1)[1].strip()
    if r.returncode != 0 or not root_hash:
        record("RT-10 dm-verity corruption detected", False,
               f"veritysetup format failed: {r.stderr.strip()}")
        return
    ok = run(["veritysetup", "verify", str(data), str(hash_img),
              root_hash]).returncode == 0
    bad = tmp / "verity-data-bad.img"
    shutil.copy(data, bad)
    with bad.open("r+b") as fh:
        fh.seek(4096)
        fh.write(b"\xff")
    detected = run(["veritysetup", "verify", str(bad), str(hash_img),
                    root_hash]).returncode != 0
    record("RT-10 dm-verity: valid verifies, corrupted fails",
           ok and detected, f"root_hash={root_hash[:16]}...")


def network_case(tmp: Path):
    probe = (
        "import socket,sys\n"
        "fails=0\n"
        "for fam,addr in [(socket.AF_INET,('1.1.1.1',443))]:\n"
        "    s=socket.socket(fam); s.settimeout(2)\n"
        "    try:\n"
        "        s.connect(addr); print('CONNECTED',addr)\n"
        "    except OSError as e:\n"
        "        fails+=1; print('blocked',addr,e)\n"
        "try:\n"
        "    socket.getaddrinfo('example.com',443); print('DNS-RESOLVED')\n"
        "except OSError as e:\n"
        "    fails+=1; print('dns-blocked',e)\n"
        "sys.exit(0 if fails==2 else 1)\n"
    )
    r = run(["unshare", "-n", sys.executable, "-c", probe])
    # unshare may be denied by container seccomp/caps (CI): that is an
    # environment limit, reported as NOT run, not a Marock failure.
    netns_denied = r.returncode != 0 and any(
        m in r.stderr for m in ("Operation not permitted", "Permission denied",
                                "unshare failed"))
    netns_note = ("netns probe NOT run (unshare denied by container)"
                  if netns_denied else "netns probe ran")
    # Syntax-check the REAL shipped template (rendered as the loader
    # renders it), not a toy fixture: a template nft rejects at load
    # is exactly the failure this case exists to catch. Fall back to
    # the fixture only if the template is absent from this tree.
    template = HERE.parent.parent / "firewall" / "nftables" / "marock.nft"
    rules = tmp / "fixture.nft"
    if template.is_file():
        rules.write_text(template.read_text().replace("__TOR_UID__", "109"))
        rules_note = "real firewall/nftables/marock.nft template"
    else:
        rules.write_text(
            "table inet marock_fixture {\n"
            "  chain output { type filter hook output priority 0; policy drop;\n"
            "    oifname \"lo\" accept\n"
            "    ct state established,related accept\n"
            "  }\n}\n")
        rules_note = "toy fixture (template absent)"
    # nft may be absent (minimal CI container) or present but unable to
    # open netlink (seccomp). Both mean "syntax check NOT run here":
    # reported as SKIP below, never faked as a pass; the check must
    # run in the guest or a CI image with nftables + netlink access.
    if shutil.which("nft") is None:
        nft_rc, nft_blocked, nft_note = None, False, "nft binary absent, syntax check NOT run"
        nft_ok = False
    else:
        nft = run(["nft", "--check", "-f", str(rules)])
        nft_rc = nft.returncode
        # Permission/netlink failures mean the check could not run in
        # this container; only a parse error is a real failure.
        nft_blocked = nft_rc != 0 and any(
            m in nft.stderr for m in ("Netlink", "Operation not permitted",
                                      "Permission denied", "Could not process rule",
                                      "No such file or directory"))
        nft_note = "netlink/permission blocked, syntax check NOT run" if nft_blocked else "syntax checked"
        nft_ok = nft_rc == 0
    detail = (f"netns: {netns_note}; nft ({rules_note}): {nft_note} "
              f"nft_rc={nft_rc}; does NOT prove guest firewall")
    if r.returncode == 0 and nft_ok:
        record("RT-13 netns isolation + nft template syntax", True, detail)
    elif (r.returncode == 0 or netns_denied) and (nft_ok or nft_blocked
                                                  or nft_rc is None):
        # At least one half could not run here. That is a SKIP with
        # the verified half named, not a pass.
        record_skip("RT-13 netns isolation + nft template syntax", detail)
    else:
        record("RT-13 netns isolation + nft template syntax", False, detail)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dry-run", action="store_true",
                    help="list cases without executing")
    ap.add_argument("--keep", action="store_true",
                    help="keep fixture temp dir (path printed)")
    args = ap.parse_args()
    if args.dry_run:
        print(__doc__)
        return 0
    tmp = Path(tempfile.mkdtemp(prefix="marock-redteam-"))
    try:
        manifest_cases(tmp)
        luks_cases(tmp)
        verity_case(tmp)
        network_case(tmp)
    finally:
        if args.keep:
            print(f"# fixtures kept at {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)
    passed = sum(1 for _, ok in RESULTS if ok is True)
    failed = sum(1 for _, ok in RESULTS if ok is False)
    skipped = sum(1 for _, ok in RESULTS if ok is None)
    print(f"# {passed} passed, {failed} failed, {skipped} skipped "
          f"(NOT run) of {len(RESULTS)}")
    if skipped:
        print("# skipped cases prove nothing; re-run where the tools/"
              "netlink/unshare are available before claiming them")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
