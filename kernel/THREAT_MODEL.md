# Marock Kernel — Threat Model
Activos: claves LUKS en RAM, keyfile SYSTEM, sesión Tor, persistencia.
Adversarios: malware userspace (browser exploit), evil-maid físico,
dispositivo USB/DMA malicioso, red local hostil, extracción forense apagado.
Defensas kernel: lockdown integrity, módulos firmados, KASLR/KPTI,
mitigaciones CPU auto, IOMMU strict, BPF sin privilegios off, io_uring
restringido sysctl, seccomp/Landlock/AppArmor, dm-crypt/dm-verity,
init_on_alloc/free, slab hardening, no kexec/hibernación, debugfs off.
Fuera de alcance: firmware/BIOS comprometido, CPU con backdoor, coerción,
RAM capture con sesión desbloqueada, side-channels físicos.
Límites: sin MOK, lockdown es cmdline-asserted; sin firma propia, módulos
Debian; CFI/LTO no disponibles con GCC Debian.
