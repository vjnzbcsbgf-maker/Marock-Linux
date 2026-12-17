#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Generate/verify a GRUB password_pbkdf2 hash without grub-mkpasswd-pbkdf2.

Format (GRUB grub-core/lib/pbkdf2.c):
  grub.pbkdf2.sha512.<iterations>.<salt_hex>.<derived_key_hex>
PBKDF2-HMAC-SHA512, 64-byte derived key, 64-byte salt by default
(grub-mkpasswd-pbkdf2 defaults: 10000 iterations; Marock uses far more,
see provision-installed-usb.sh).

The password is read from stdin (one line, no echo handling here — the
wizard reads it from the TTY with echo off and pipes it). It never appears
in argv, env, or any file. Only the hash is printed.
"""

import argparse
import hashlib
import hmac
import os
import sys


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--iterations", type=int, default=600_000)
    ap.add_argument("--salt-hex", default="",
                    help="fixed salt for tests only; default is random")
    ap.add_argument("--verify", metavar="HASH",
                    help="verify stdin password against HASH; exit 0/1")
    args = ap.parse_args()

    password = sys.stdin.buffer.readline().rstrip(b"\n").rstrip(b"\r")
    if not password:
        sys.exit("error: empty password on stdin")

    if args.verify:
        parts = args.verify.split(".")
        if len(parts) != 6 or parts[:3] != ["grub", "pbkdf2", "sha512"]:
            sys.exit("error: unrecognized hash format")
        iterations = int(parts[3])
        salt = bytes.fromhex(parts[4])
        expected = bytes.fromhex(parts[5])
        derived = hashlib.pbkdf2_hmac("sha512", password, salt,
                                      iterations, dklen=len(expected))
        return 0 if hmac.compare_digest(derived, expected) else 1

    if args.iterations < 100_000:
        sys.exit("error: iterations below Marock floor (100000); "
                 "GRUB menu lock must not be the weak link")
    salt = bytes.fromhex(args.salt_hex) if args.salt_hex else os.urandom(64)
    derived = hashlib.pbkdf2_hmac("sha512", password, salt,
                                  args.iterations, dklen=64)
    print(f"grub.pbkdf2.sha512.{args.iterations}.{salt.hex()}.{derived.hex()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
