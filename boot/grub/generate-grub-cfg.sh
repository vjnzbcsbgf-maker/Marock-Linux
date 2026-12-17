#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Render Marock Linux grub.cfg from grub.cfg.in (same directory).
#
# Profiles:
#   iso        Transport/live ISO. Default entry: Normal Mode.
#              Secure Mode entry is present but fails closed (no UKI on ISO).
#   installed  Installed USB (ESP + LUKS2 system partition).
#              Default entry: Secure Mode. Requires --system-uuid.
#
# No secret is accepted as an argument, ever: the ESP and the kernel command
# line are public. The LUKS2 passphrase is typed into the initramfs only.
set -euo pipefail

profile="iso"
timeout="10"
system_uuid=""
output=""
force=0
dry_run=0

usage() {
	cat <<'EOF'
Usage: generate-grub-cfg.sh [--profile iso|installed] [--timeout SECONDS]
                             [--system-uuid UUID] [--output FILE] [--force]
                             [--dry-run]
  --profile      iso (default, Normal Mode default) or installed
                 (Secure Mode default, requires --system-uuid)
  --timeout      GRUB menu timeout, 0-60 seconds (default 10)
  --system-uuid  UUID of the LUKS2 system partition (identifier, not a secret)
  --output       Write to FILE instead of stdout (refuses overwrite
                 unless --force is given)
  --dry-run      Print the rendered config, write nothing
EOF
}

die() {
	printf 'generate-grub-cfg.sh: error: %s\n' "$1" >&2
	exit 1
}

while [[ $# -gt 0 ]]; do
	case "$1" in
		--profile)
			[[ $# -ge 2 ]] || die "--profile needs a value"
			profile="$2"; shift 2 ;;
		--timeout)
			[[ $# -ge 2 ]] || die "--timeout needs a value"
			timeout="$2"; shift 2 ;;
		--system-uuid)
			[[ $# -ge 2 ]] || die "--system-uuid needs a value"
			system_uuid="$2"; shift 2 ;;
		--output)
			[[ $# -ge 2 ]] || die "--output needs a value"
			output="$2"; shift 2 ;;
		--force)   force=1; shift ;;
		--dry-run) dry_run=1; shift ;;
		-h|--help) usage; exit 0 ;;
		*pass*|*secret*|*keyfile*|*token*)
			die "refusing secret-like argument '$1': secrets never belong in grub.cfg" ;;
		*) die "unknown argument: $1" ;;
	esac
done

case "$profile" in
	iso)       default_entry=1 ;;  # Normal Mode
	installed) default_entry=0 ;;  # Secure Mode
	*) die "invalid --profile '$profile' (expected iso or installed)" ;;
esac

[[ "$timeout" =~ ^[0-9]+$ ]] || die "--timeout must be a number, got '$timeout'"
(( timeout <= 60 )) || die "--timeout must be between 0 and 60"

uuid_re='^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
if [[ -n "$system_uuid" ]]; then
	[[ "$system_uuid" =~ $uuid_re ]] || die "--system-uuid is not a valid UUID: '$system_uuid'"
elif [[ "$profile" == "installed" ]]; then
	die "--profile installed requires --system-uuid (LUKS2 system partition UUID)"
else
	# ISO profile: Secure Mode has no system partition yet. The all-zero UUID
	# matches nothing, so the initramfs must fail closed if ever selected.
	system_uuid="00000000-0000-0000-0000-000000000000"
fi

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
template="$script_dir/grub.cfg.in"
[[ -f "$template" ]] || die "template not found: $template"

# All substituted values are validated above to [0-9a-fA-F-], safe for sed.
rendered="$(sed \
	-e "s/@DEFAULT_ENTRY@/$default_entry/g" \
	-e "s/@TIMEOUT@/$timeout/g" \
	-e "s/@SYSTEM_UUID@/$system_uuid/g" \
	"$template")"

if grep -qE '@[A-Z_]+@' <<<"$rendered"; then
	die "unresolved placeholder left in rendered config"
fi
if grep -qiE 'passphrase=|password=|keyfile=|cryptkey=|marock\.pass' <<<"$rendered"; then
	die "rendered config contains a forbidden secret-like parameter"
fi

if [[ "$dry_run" -eq 1 || -z "$output" ]]; then
	printf '%s\n' "$rendered"
	exit 0
fi

if [[ -e "$output" && "$force" -ne 1 ]]; then
	die "$output already exists (use --force to overwrite, --dry-run to preview)"
fi
tmp="$(mktemp "$(dirname -- "$output")/.grub.cfg.XXXXXX")"
trap 'rm -f "$tmp"' EXIT
printf '%s\n' "$rendered" >"$tmp"
chmod 0644 "$tmp"
mv -- "$tmp" "$output"
trap - EXIT
printf 'wrote %s (profile=%s default=%s timeout=%s)\n' \
	"$output" "$profile" "$default_entry" "$timeout" >&2
