# Auditoría por subsistemas (no línea por línea literal)
Método: revisión config + superficie por subsistema crítico, oleadas de
subagentes. Subsistemas: memoria/corrupción, CPU/mitigaciones, lockdown/
módulos/BPF/io_uring, red/wireless/Bluetooth/WWAN, crypto/RNG/dm-*, USB/
filesystems/block, namespaces/seccomp/LSM, firmware/microcode.
Hallazgos se integran en config/marock-kernel.config; cada opción con
riesgo compatibilidad documentado en config/README.md y este pase.
Pendiente evidencia física Lenovo para iommu/lockdown.

## Hallazgos oleada 1 (red, lockdown, CPU)
- Red: doble pila nft+xt obligatoria (ferm owner-match/REDIRECT); WireGuard/TUN/flow-offload/XDP fuera; IPv6 compilado contenido por nft.
- Lockdown: FORCE_CONFIDENTIALITY y MODULE_SIG_FORCE solo Fase B con llave offline+MOK; hoy integrity cmdline. Firmware blobs no firmados por module-sig.
- CPU: mds=full,nosmt NO apaga SMT en AMD; iommu=force no resucita AMD-Vi sin IVRS; microcode early sin evidencia; sin CFI/LTO con GCC Debian; Zen+ sin CET.
- Deriva: grub.cfg.in Secure fallback y boot/uefi/cmdline.example con menos hardening — revisar antes de claims UKI.
- Memoria: swap race antes de multi-user (gate noswap/máscara temprana); Landlock sin código, no reclamar; ptrace_scope=2 probar crash handlers.
- Crypto: sin IKCONFIG en imagen real, dm/crypto =m Debian hoy (Fase A) vs =y Fase B; PERSIST sin integridad; FIPS no-claim; AES-NI sin verificar en Lenovo.
- USB/fs: USBGuard PresentDevicePolicy allow + sin authorized_default=0 cmdline; wizard sin gate removable; FAT32 techo 4GiB; sysctl dos fuentes.
