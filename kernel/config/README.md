# Kernel configuration — Marock Linux (Agent 20)

Target: the Linux **6.12.x** kernel shipped by **Tails 7.19** (6.12.121 per
`docs/BASELINE.md`), x86_64/UEFI, Lenovo IdeaPad L340-15API
(Ryzen 7 3700U "Picasso", Zen+, Radeon Vega 10 iGPU).

## Files

| File | Purpose |
|---|---|
| `marock-hardening.config` | Main fragment: desired end state, safe to merge on the source path. |
| `marock-conditional.txt` | Options that need a precondition + hardware test first. **Do not merge wholesale.** |
| `verify-effective-config.sh` | Read-only checker for the config of a booted system. |

## Honesty boundary: where this can and cannot apply

- **Source path (Debian + KVM host):** merge the fragment into the
  Debian/Tails kernel config (`scripts/kconfig/merge_config.sh`), run
  `make olddefconfig`, and diff. Any option that does not take effect
  (unmet dependency) is a build failure to investigate, not a warning to
  ignore. Reproducibility and module signing are Agents 04/29 territory.
- **Remaster prototype (this workspace):** the compiled kernel is upstream's;
  **no compile-time option can be changed**. Only the cmdline/sysctl section
  below applies. Claiming otherwise would be a simulated security feature.
- Many fragment entries restate probable Debian defaults deliberately: the
  fragment pins the desired state so an upstream change cannot silently
  drop a protection. This document does **not** claim each one is currently
  missing in Tails 7.19 — that requires the extracted `/proc/config.gz`
  from a booted 7.19 image, which was not available in this workspace
  (see report `audits/reports/agent-20.md`).

## Rationale per option group

**Memory-corruption mitigation.** `STACKPROTECTOR_STRONG`, `FORTIFY_SOURCE`,
`HARDENED_USERCOPY`, `LIST_HARDENED`, `REFCOUNT_FULL`,
`BUG_ON_DATA_CORRUPTION`, `SCHED_STACK_END_CHECK`: turn common kernel bugs
into detected failures instead of silent corruption. `INIT_STACK_ALL_ZERO`,
`INIT_ON_ALLOC/FREE_DEFAULT_ON`, `ZERO_CALL_USED_REGS`: zero freed/returned
memory, shrinking info-leak and use-after-free value — complements Agent
13's RAM-exposure work, at a small measurable CPU cost (benchmark on the
3700U before release; do not assume). `SLAB_FREELIST_RANDOM/HARDENED`,
no `SLAB_MERGE_DEFAULT`, `SHUFFLE_PAGE_ALLOCATOR`, `RANDOM_KMALLOC_CACHES`,
`RANDOM_KSTACK_OFFSET_DEFAULT`: heap/stack layout randomization against
grooming attacks.

**Kernel/module memory protection.** `STRICT_KERNEL_RWX`,
`STRICT_MODULE_RWX`, `DEBUG_WX`: no writable+executable kernel mappings.
`RANDOMIZE_BASE` (KASLR) + `RANDOMIZE_MEMORY`: layout randomization.
No `KALLSYMS_ALL`, no `PROC_KCORE`, no `DEVKMEM`, `STRICT_DEVMEM` +
`IO_STRICT_DEVMEM`: remove classic kernel-memory read/write interfaces
while keeping the restricted `/dev/mem` some firmware tools expect.

**CPU mitigations.** `PAGE_TABLE_ISOLATION`, `RETPOLINE`,
`CALL_DEPTH_TRACKING` (Retbleed-class), `X86_SMAP`, `X86_UMIP`: Zen+ is
affected by Spectre-class issues; these are the in-kernel mitigations and
must stay, with `mitigations=auto` (never `off`) at boot. SMAP/UMIP support
compiled in is harmless if a given CPU lacks the feature — the kernel
detects it. `LEGACY_VSYSCALL_NONE`, no `X86_X32_ABI`, no `COMPAT_BRK`:
remove legacy ABI surface modern Tails userspace does not use.

**Attack-surface reduction.** No `KEXEC` (no second-kernel jump bypassing
boot verification; also removes kdump — accepted for a live OS), no
`HIBERNATION` (no RAM image to disk; matches Tails' amnesic model and
lockdown), no `LEGACY_PTYS`, no `ACPI_CUSTOM_METHOD` (no runtime ACPI
table injection). `BPF_UNPRIV_DEFAULT_OFF` + `BPF_JIT_ALWAYS_ON`:
unprivileged eBPF off by default and no BPF interpreter fallback; systemd
and nftables accounting (Agents 16/18) use privileged BPF and keep working.

**DMA/IOMMU.** `AMD_IOMMU` + `INTEL_IOMMU` (other x86_64 machines) with
`IOMMU_DEFAULT_DMA_STRICT`: strict DMA remapping by default instead of lazy
mode, against rogue-DMA devices. Caveat: IdeaPad firmware may expose the
AMD IOMMU disabled or with broken IVRS tables; the kernel then runs without
it. Verify on hardware (`dmesg | grep -i iommu`); do not force with
`amd_iommu=force` blindly — test Wi-Fi, USB storage and suspend first.
Strict mode can cost throughput on the Vega 10/Wi-Fi; measure, and only
then consider `iommu=pt` as a documented, weaker trade-off.

**Primitives Marock depends on.** `DM_CRYPT`, `DM_VERITY`, `CRYPTO_XTS`,
`CRYPTO_AES_NI_INTEL` (covers AMD AES-NI too; the 3700U has it, so LUKS2
XTS-AES is hardware-accelerated), `SQUASHFS(_ZSTD)`, `OVERLAY_FS`, `TMPFS`:
the encrypted/verified root design (Agents 10–12) breaks without them.
Note: LUKS2 Argon2id runs in userspace (cryptsetup), not the kernel.
`SECCOMP(_FILTER)`, `SECURITY_APPARMOR/YAMA/LANDLOCK`: sandboxing substrate
for Tor Browser and Agents 21/22 — compile-time presence only; policy is
theirs. `HW_RANDOM_AMD`, `MICROCODE_AMD`: early microcode loading and the
AMD RNG; keep both.

**Auditability.** `IKCONFIG` + `IKCONFIG_PROC` so the effective config can
be verified on the booted system (below). Trade-off accepted and stated in
the fragment: local users can read the config; secrecy of config is not a
security boundary.

## Conditional options (summary; details in `marock-conditional.txt`)

Module-signature enforcement (only with a tested Marock signing pipeline —
never on the remaster path), lockdown LSM (Secure Boot/MOK path; breaks
hibernation/kexec/MSR/debugfs writes by design), usercopy panic-on-violation,
removing debugfs/kprobes, removing `/dev/kfd` (HSA) and VFIO, removing the
LDT syscall (breaks Wine). Each needs a boot test on the target Lenovo.

## Compatibility: Ryzen 7 3700U / Vega 10 — do not prune

The fragment changes no driver selection. The following must remain as
upstream ships them (module or built-in); pruning "unused" drivers is the
fastest way to break this laptop and other x86_64 machines:

- Graphics: `DRM_AMDGPU` + AMD DC display, Picasso firmware from
  linux-firmware (loaded at runtime; do not embed via `EXTRA_FIRMWARE`).
  Vega 10 is GCN5: legacy `DRM_AMDGPU_SI/CIK` are irrelevant, leave as-is.
- CPU/platform: `MICROCODE_AMD`, ACPI cpufreq (Zen+ has no `X86_AMD_PSTATE`
  support — that is Zen 2+; do not force it), `SENSORS_K10TEMP`,
  `PINCTRL_AMD`, `GPIO_AMD_FCH`, `I2C_AMD_MP2` (touchpad path),
  `IDEAPAD_LAPTOP`, `CRYPTO_DEV_CCP`/`SP_PSP`, TPM (`TCG_TIS`/`TCG_CRB`)
  for any future measured-boot work.
- I/O: `USB_XHCI_HCD`, `NVME_CORE`, `SATA_AHCI`, `MMC_SDHCI_PCI`,
  `HID_MULTITOUCH`, HDA audio, Bluetooth, and **all** WLAN drivers
  (L340-15API units ship with different Wi-Fi cards — Realtek/Intel
  variants; check `lspci` on the actual unit before touching anything).

## What NOT to touch (breaks Tails or hardware)

- **`USER_NS` / unprivileged user namespaces:** Tor Browser's sandbox needs
  them. Disabling is a common hardening-guide step that would weaken the
  browser sandbox here. Same for `NAMESPACES`, `CGROUPS`, `BPF_SYSCALL`
  (systemd), `SECCOMP`.
- **Tor/network stack:** `NF_TABLES` and friends, IPv6, WireGuard if
  upstream ships it — network policy belongs to Agents 15–18; the kernel
  fragment must not pre-empt it.
- **Swap/zram:** do not compile out `SWAP`; memory policy is Agent 13's.
  `HIBERNATION` off is safe, `SWAP` off can break zram-based setups.
- **`IA32_EMULATION`:** keep; disabling breaks 32-bit binaries for a
  marginal gain. (x32 ABI off is different and safe.)
- **Entropy trust:** do not set `RANDOM_TRUST_CPU/BOOTLOADER=n` in the
  fragment. On a live USB first boot, starving the RNG delays or weakens
  exactly the moment LUKS keys/passphrase-derived material are generated.
  Keep the Debian default; revisit only with boot-entropy measurements.
- **Compiler/exotic hardening:** `CFI_CLANG`, `LTO_CLANG`, randstruct,
  `KASAN`/`UBSAN` in production, `TRIM_UNUSED_KSYMS` — incompatible with
  the Debian GCC module ecosystem or a performance/stability risk on Vega.
- **IMA/EVM appraisal, `FS_VERITY` enforcement:** integrity architecture is
  Agents 08/11/21; enabling appraisal blindly breaks module/firmware
  loading. dm-verity on the squashfs is the chosen mechanism (BASELINE).
- **`mitigations=off`, `pti=off`, `nosmap`, `nokaslr`** on the cmdline for
  performance: forbidden in both boot profiles.

## Runtime hardening (applies to BOTH paths, incl. remaster)

Kernel cmdline for Marock Secure Mode (Normal Mode keeps upstream cmdline
untouched): `mitigations=auto slab_nomerge init_on_alloc=1 init_on_free=1
page_alloc.shuffle=1 randomize_kstack_offset=on vsyscall=none
debugfs=off oops=panic panic=10`. Add `lockdown=confidentiality` and
`module.sig_enforce=1` only under the conditional preconditions above.
Never put secrets in the cmdline (visible in `/proc/cmdline`).

Sysctls to integrate via rootfs (Agent 03), values only:
`kernel.kptr_restrict=2`, `kernel.dmesg_restrict=1`,
`kernel.perf_event_paranoid=3`, `kernel.unprivileged_bpf_disabled=2`,
`net.core.bpf_jit_harden=2`, `kernel.yama.ptrace_scope=1` (2 breaks
crash-reporting/debugging attach — test before raising),
`kernel.sysrq=176` (sync/remount-ro/poweroff only; keeps emergency
shutdown), `fs.protected_hardlinks=1`, `fs.protected_symlinks=1`,
`fs.protected_fifos=2`, `fs.protected_regular=2`, `fs.suid_dumpable=0`,
`kernel.core_pattern=|/bin/false`, `vm.mmap_min_addr=65536`,
`vm.unprivileged_userfaultfd=0`. Optional, test first:
`kernel.io_uring_disabled=2` (apps must fall back cleanly).

## Verifying the effective config on a booted system

```sh
# 1. Extract the running kernel's config (IKCONFIG_PROC):
zcat /proc/config.gz > /tmp/effective.config   # fallback: /boot/config-$(uname -r)
# 2. Check it against BOTH fragments (hardening + marock-kernel) +
#    runtime state (read-only); conflicting duplicate options fail:
kernel/config/verify-effective-config.sh            # uses /proc/config.gz
kernel/config/verify-effective-config.sh --config /tmp/effective.config
# 3. Manual spot checks:
cat /proc/cmdline                 # mitigations=off must NOT appear
cat /sys/kernel/security/lockdown # [none] integrity confidentiality
dmesg | grep -iE 'iommu|microcode|amdgpu.*firmware'
grep -E 'CONFIG_(DM_VERITY|DM_CRYPT|SECURITY_APPARMOR)=' /tmp/effective.config
```

Exit code 0 = all checks pass; 1 = at least one FAIL (listed); 2 = usage
error. UNKNOWN means the option is absent from the config dump (often an
unmet dependency or a renamed option) and counts as a failure to explain,
not a pass.
