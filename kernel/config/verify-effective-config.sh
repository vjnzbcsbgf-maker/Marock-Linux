#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Marock Linux — verify the effective kernel config of a booted system
# against BOTH fragments beside this script (marock-hardening.config and
# marock-kernel.config). Read-only: changes nothing,
# so no --dry-run is needed. Exit: 0 pass, 1 check failed, 2 usage error.
set -euo pipefail

config_path=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --config)
            [[ $# -ge 2 ]] || { echo "usage: $0 [--config FILE]" >&2; exit 2; }
            config_path="$2"; shift 2 ;;
        -h|--help)
            echo "usage: $0 [--config FILE]   (default: /proc/config.gz)"; exit 0 ;;
        *)
            echo "usage: $0 [--config FILE]" >&2; exit 2 ;;
    esac
done

tmp_config="$(mktemp)"
trap 'rm -f "$tmp_config"' EXIT

if [[ -n "$config_path" ]]; then
    if [[ "$config_path" == *.gz ]]; then
        zcat "$config_path" > "$tmp_config"
    else
        cat "$config_path" > "$tmp_config"
    fi
elif [[ -r /proc/config.gz ]]; then
    zcat /proc/config.gz > "$tmp_config"
elif [[ -r "/boot/config-$(uname -r)" ]]; then
    cat "/boot/config-$(uname -r)" > "$tmp_config"
else
    echo "FAIL: no readable kernel config (/proc/config.gz or /boot/config-*)" >&2
    exit 1
fi

failures=0
# Derive the expected state from both fragments instead of a hand-copied
# subset: the old hard-coded list covered only marock-hardening.config, so
# a kernel missing e.g. CONFIG_SECURITY_LOCKDOWN_LSM or with CONFIG_TUN=y
# (both pinned in marock-kernel.config) still reported PASS. A duplicated
# option with conflicting values in the effective config is also a FAIL:
# grep -qx used to pass on the "=y" line even when a later "# ... is not
# set" line contradicted it.
script_dir="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
declare -A want=() eff=() eff_conflict=()
parse_into() { # parse_into FILE want|eff
    local file="$1" dest="$2" line opt val
    while IFS= read -r line || [[ -n "$line" ]]; do
        if [[ "$line" =~ ^(CONFIG_[A-Z0-9_]+)=(.+)$ ]]; then
            opt="${BASH_REMATCH[1]}"; val="${BASH_REMATCH[2]}"
        elif [[ "$line" =~ ^#\ (CONFIG_[A-Z0-9_]+)\ is\ not\ set$ ]]; then
            opt="${BASH_REMATCH[1]}"; val="n"
        elif [[ "$line" == CONFIG_* || "$line" == '# CONFIG_'* ]]; then
            echo "FAIL malformed config line in $file: $line"
            failures=$((failures + 1)); continue
        else
            continue
        fi
        if [[ "$dest" == want ]]; then
            if [[ -n "${want[$opt]+x}" && "${want[$opt]}" != "$val" ]]; then
                echo "FAIL fragments disagree on $opt: ${want[$opt]} vs $val"
                failures=$((failures + 1))
            else
                want["$opt"]="$val"
            fi
        else
            if [[ -n "${eff[$opt]+x}" && "${eff[$opt]}" != "$val" ]]; then
                eff_conflict["$opt"]=1
            else
                eff["$opt"]="$val"
            fi
        fi
    done < "$file"
}
for frag in marock-hardening.config marock-kernel.config; do
    if [[ ! -r "$script_dir/$frag" ]]; then
        echo "FAIL: fragment $script_dir/$frag unreadable; refusing partial check" >&2
        exit 1
    fi
    parse_into "$script_dir/$frag" want
done
parse_into "$tmp_config" eff

while IFS= read -r opt; do
    if [[ -n "${eff_conflict[$opt]+x}" ]]; then
        echo "FAIL $opt duplicated with conflicting values in effective config"
        failures=$((failures + 1))
    elif [[ -z "${eff[$opt]+x}" ]]; then
        echo "UNKNOWN $opt absent from config dump (dependency/rename?)"
        failures=$((failures + 1))
    elif [[ "${eff[$opt]}" != "${want[$opt]}" ]]; then
        echo "FAIL $opt is '${eff[$opt]}', want '${want[$opt]}'"
        failures=$((failures + 1))
    elif [[ "${want[$opt]}" == n ]]; then
        echo "PASS $opt off"
    else
        echo "PASS $opt=${want[$opt]}"
    fi
done < <(printf '%s\n' "${!want[@]}" | sort)

# Runtime state (only meaningful on the booted Marock system; skipped when
# checking a foreign config file with --config).
if [[ -z "$config_path" ]]; then
    # Token match: grep -w also matched e.g. "xmitigations=off" neighbours
    # inconsistently and missed "mitigations=off,..." spellings.
    mitigations_off=0
    for tok in $(cat /proc/cmdline); do
        case "$tok" in mitigations=off|mitigations=off,*) mitigations_off=1 ;; esac
    done
    if [[ "$mitigations_off" -eq 1 ]]; then
        echo "FAIL cmdline contains mitigations=off"
        failures=$((failures + 1))
    else
        echo "PASS cmdline has no mitigations=off"
    fi
    if [[ -r /sys/kernel/security/lockdown ]]; then
        echo "INFO lockdown: $(cat /sys/kernel/security/lockdown)"
    fi
fi

if [[ "$failures" -gt 0 ]]; then
    echo "RESULT: FAIL (${failures} check(s) failed)"
    exit 1
fi
echo "RESULT: PASS"
