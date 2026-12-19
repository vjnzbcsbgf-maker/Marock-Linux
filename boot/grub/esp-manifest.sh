#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Marock Linux — ESP integrity manifest (anti-evil-maid, offline anchor).
#
# Generates or verifies a deterministic SHA-256 manifest of every regular
# file under an ESP tree (mounted ESP directory or an extracted copy).
#
# HONEST SCOPE — read docs/product/evil-maid.md before trusting this:
#   * This detects tampering ONLY when the manifest itself comes from a
#     trusted source (release download verified elsewhere, a copy kept on
#     another device, a signed manifest). A manifest stored on the same
#     ESP proves nothing: whoever edits grub.cfg can regenerate it.
#   * It is an OFFLINE check, run from a trusted machine BEFORE typing the
#     boot passphrase on a USB that was left unattended. GRUB cannot
#     meaningfully self-verify: GRUB script has no output capture for
#     `hashsum`, and a self-referential check inside an unsigned grub.cfg
#     is editable by the same attacker. Real at-boot authentication is
#     Secure Boot + MOK-signed GRUB with embedded config, or GRUB
#     check_signatures with a key embedded in a signed GRUB image.
#   * Verification fails closed: modified, missing, or EXTRA files all
#     fail. Extra files matter — an added .efi or grub module is exactly
#     how a passphrase-capture stub would arrive.
#
# Manifest format (one line per file, sorted by path, LC_ALL=C):
#   <sha256-hex>  <relative/path>
# Paths are relative to the ESP root, '/'-separated, no leading './'.
# Symlinks are refused outright: a FAT ESP has none, so one appearing in
# an extracted tree means the tree is not a faithful ESP copy.
set -euo pipefail

usage() {
	cat <<'EOF'
Usage:
  esp-manifest.sh generate ESP_DIR [MANIFEST]
      Write manifest of ESP_DIR to MANIFEST (default: stdout).
      Refuses to write the manifest inside ESP_DIR.
  esp-manifest.sh verify ESP_DIR MANIFEST
      Verify ESP_DIR against MANIFEST. Exit 0 only if every listed file
      matches and no extra/missing files exist. MANIFEST must live
      OUTSIDE ESP_DIR (a manifest on the ESP proves nothing).
EOF
}

die() {
	printf 'esp-manifest.sh: error: %s\n' "$1" >&2
	exit 1
}

command -v sha256sum >/dev/null 2>&1 || die "sha256sum not found"

# Print "sha256  relpath" lines for every regular file under $1, sorted.
# Refuses symlinks and filenames containing newline/backslash (manifest
# format cannot represent them unambiguously; FAT names never need them).
list_manifest() {
	local root="$1" f rel
	local -A seen_lower=()
	if find "$root" -type l -print -quit | grep -q .; then
		die "symlink found under $root; not a faithful ESP tree, refusing"
	fi
	# Anything that is neither a regular file nor a directory (fifo,
	# socket, device) cannot exist on a FAT ESP; ignoring it would let
	# an extracted tree verify while carrying entries the manifest
	# never saw.
	if find "$root" ! -type f ! -type d -print -quit | grep -q .; then
		die "non-regular entry found under $root; not a faithful ESP tree, refusing"
	fi
	# An empty tree must never verify: a wiped ESP plus a truncated
	# (empty) manifest would otherwise report "ok (0 files)" exactly
	# when the user is deciding whether to type the boot passphrase.
	if ! find "$root" -type f -print -quit | grep -q .; then
		die "no regular files under $root; refusing to generate/verify an empty ESP manifest"
	fi
	(
		cd -- "$root"
		find . -type f -print0 | LC_ALL=C sort -z |
		while IFS= read -r -d '' f; do
			rel="${f#./}"
			case "$rel" in
				*$'\n'*|*\\*) die "unrepresentable filename: $rel" ;;
			esac
			# FAT is case-insensitive: A.txt and a.txt cannot both exist
			# on the ESP, so a tree carrying both is not a faithful ESP
			# copy and copying it would silently collapse one file.
			if [[ -n "${seen_lower[${rel,,}]:-}" ]]; then
				die "case-insensitive duplicate path (impossible on FAT ESP): $rel"
			fi
			seen_lower["${rel,,}"]=1
			printf '%s  %s\n' "$(sha256sum -- "$f" | cut -d' ' -f1)" "$rel"
		done
	)
}

# Absolute, symlink-resolved path of $1 (file need not exist for generate).
abs_path() {
	local p="$1" d b
	d="$(dirname -- "$p")"; b="$(basename -- "$p")"
	[[ -d "$d" ]] || die "directory does not exist: $d"
	printf '%s/%s\n' "$(cd -- "$d" && pwd -P)" "$b"
}

cmd="${1:-}"
case "$cmd" in
	generate)
		[[ $# -ge 2 && $# -le 3 ]] || { usage >&2; exit 2; }
		esp="$2"; out="${3:-}"
		[[ -d "$esp" ]] || die "not a directory: $esp"
		esp_abs="$(cd -- "$esp" && pwd -P)"
		if [[ -n "$out" ]]; then
			out_abs="$(abs_path "$out")"
			case "$out_abs" in
				"$esp_abs"/*) die "refusing to write manifest inside the ESP tree: it would prove nothing" ;;
			esac
			tmp="$(mktemp "$(dirname -- "$out_abs")/.esp-manifest.XXXXXX")"
			trap 'rm -f "$tmp"' EXIT
			list_manifest "$esp_abs" >"$tmp"
			chmod 0644 "$tmp"
			mv -- "$tmp" "$out_abs"
			trap - EXIT
			printf 'wrote %s (%s files)\n' "$out_abs" "$(wc -l <"$out_abs")" >&2
		else
			list_manifest "$esp_abs"
		fi
		;;
	verify)
		[[ $# -eq 3 ]] || { usage >&2; exit 2; }
		esp="$2"; manifest="$3"
		[[ -d "$esp" ]] || die "not a directory: $esp"
		[[ -f "$manifest" ]] || die "manifest not found: $manifest"
		esp_abs="$(cd -- "$esp" && pwd -P)"
		# Resolve a symlinked manifest to its real target: a link outside
		# the ESP pointing at a file inside it is still self-stored.
		man_abs="$(readlink -f -- "$manifest" 2>/dev/null || abs_path "$manifest")"
		case "$man_abs" in
			"$esp_abs"/*) die "manifest is inside the ESP tree; a self-stored manifest proves nothing, refusing" ;;
		esac
		# Validate manifest shape strictly before trusting any line
		# (path may itself start with a space, hence ".", not "[^ ]"):
		# "<64 hex>  <path>", no absolute paths, no ".." components,
		# no duplicates, sorted order (generate output contract).
		if [[ ! -s "$man_abs" ]]; then
			die "manifest is empty; refusing (a truncated manifest proves nothing)"
		fi
		# Sort by the path field exactly as generate emits it (paths may
		# contain spaces, so sort -k2 field splitting is not equivalent).
		if ! awk '{ print substr($0,67) }' "$man_abs" | LC_ALL=C sort -c >/dev/null 2>&1; then
			die "manifest is not sorted by path; not a generate output, refusing"
		fi
		awk '
			!/^[0-9a-f]{64}  ./ { bad=1 }
			{ path=substr($0,67)
			  if (path ~ /^\// || path ~ /(^|\/)\.\.(\/|$)/) bad=1
			  if (path in seen) bad=1
			  seen[path]=1 }
			END { exit bad }' "$man_abs" \
			|| die "manifest malformed (bad hash, absolute/.. path, or duplicate); refusing"
		actual="$(list_manifest "$esp_abs")"
		expected="$(cat -- "$man_abs")"
		if [[ "$actual" == "$expected" ]]; then
			printf 'ok   ESP matches manifest (%s files): %s\n' \
				"$(wc -l <"$man_abs")" "$esp_abs"
			exit 0
		fi
		printf 'FAIL ESP does NOT match manifest — do not type the boot passphrase on this USB.\n' >&2
		diff <(printf '%s\n' "$expected") <(printf '%s\n' "$actual") >&2 || true
		printf 'Lines with "<" = expected (trusted), ">" = found on ESP (modified/missing/extra).\n' >&2
		exit 1
		;;
	-h|--help|"")
		usage ;;
	*)
		usage >&2; exit 2 ;;
esac
