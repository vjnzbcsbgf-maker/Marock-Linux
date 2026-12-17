#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
# Marock Linux — verify the effective kernel config of a booted system
# against kernel/config/marock-hardening.config. Read-only: changes nothing,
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
check_y() {
    local opt="$1"
    if grep -qx "${opt}=y" "$tmp_config"; then
        echo "PASS ${opt}=y"
    elif grep -qE "^${opt}=" "$tmp_config"; then
        echo "FAIL ${opt} is '$(grep -E "^${opt}=" "$tmp_config")', want =y"
        failures=$((failures + 1))
    else
        echo "UNKNOWN ${opt} absent from config dump (dependency/rename?)"
        failures=$((failures + 1))
    fi
}
check_off() {
    local opt="$1"
    if grep -qx "# ${opt} is not set" "$tmp_config"; then
        echo "PASS ${opt} off"
    elif grep -qE "^${opt}=" "$tmp_config"; then
        echo "FAIL ${opt} is '$(grep -E "^${opt}=" "$tmp_config")', want off"
        failures=$((failures + 1))
    else
        echo "UNKNOWN ${opt} absent from config dump (dependency/rename?)"
        failures=$((failures + 1))
    fi
}

for opt in CONFIG_STACKPROTECTOR_STRONG CONFIG_FORTIFY_SOURCE \
    CONFIG_HARDENED_USERCOPY CONFIG_INIT_STACK_ALL_ZERO \
    CONFIG_INIT_ON_ALLOC_DEFAULT_ON CONFIG_INIT_ON_FREE_DEFAULT_ON \
    CONFIG_SLAB_FREELIST_RANDOM CONFIG_SLAB_FREELIST_HARDENED \
    CONFIG_SHUFFLE_PAGE_ALLOCATOR CONFIG_RANDOM_KMALLOC_CACHES \
    CONFIG_LIST_HARDENED CONFIG_REFCOUNT_FULL \
    CONFIG_BUG_ON_DATA_CORRUPTION CONFIG_SCHED_STACK_END_CHECK \
    CONFIG_ZERO_CALL_USED_REGS CONFIG_RANDOM_KSTACK_OFFSET_DEFAULT \
    CONFIG_STRICT_KERNEL_RWX CONFIG_STRICT_MODULE_RWX CONFIG_DEBUG_WX \
    CONFIG_RANDOMIZE_BASE CONFIG_RANDOMIZE_MEMORY \
    CONFIG_STRICT_DEVMEM CONFIG_IO_STRICT_DEVMEM \
    CONFIG_PAGE_TABLE_ISOLATION CONFIG_RETPOLINE \
    CONFIG_CALL_DEPTH_TRACKING CONFIG_X86_SMAP CONFIG_X86_UMIP \
    CONFIG_LEGACY_VSYSCALL_NONE CONFIG_BPF_UNPRIV_DEFAULT_OFF \
    CONFIG_BPF_JIT_ALWAYS_ON CONFIG_AMD_IOMMU CONFIG_INTEL_IOMMU \
    CONFIG_IOMMU_DEFAULT_DMA_STRICT CONFIG_DM_CRYPT CONFIG_DM_VERITY \
    CONFIG_CRYPTO_XTS CONFIG_CRYPTO_AES_NI_INTEL CONFIG_SQUASHFS \
    CONFIG_SQUASHFS_ZSTD CONFIG_OVERLAY_FS CONFIG_TMPFS \
    CONFIG_SECCOMP CONFIG_SECCOMP_FILTER CONFIG_SECURITY_APPARMOR \
    CONFIG_SECURITY_YAMA CONFIG_SECURITY_LANDLOCK \
    CONFIG_HW_RANDOM_AMD CONFIG_MICROCODE_AMD \
    CONFIG_IKCONFIG CONFIG_IKCONFIG_PROC; do
    check_y "$opt"
done

for opt in CONFIG_SLAB_MERGE_DEFAULT CONFIG_KALLSYMS_ALL \
    CONFIG_PROC_KCORE CONFIG_DEVKMEM CONFIG_X86_X32_ABI \
    CONFIG_COMPAT_BRK CONFIG_KEXEC CONFIG_HIBERNATION \
    CONFIG_LEGACY_PTYS CONFIG_ACPI_CUSTOM_METHOD; do
    check_off "$opt"
done

# Runtime state (only meaningful on the booted Marock system; skipped when
# checking a foreign config file with --config).
if [[ -z "$config_path" ]]; then
    if grep -qw 'mitigations=off' /proc/cmdline; then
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
