# Agente 20 — Kernel Security Engineer

## Archivos cambiados (solo paths propios)
- `kernel/config/marock-hardening.config` — fragmento principal (61 opciones).
- `kernel/config/marock-conditional.txt` — 12 opciones condicionales (C1–C6), no fusionar en bloque.
- `kernel/config/README.md` — justificación por grupo, compatibilidad Ryzen 7 3700U/Vega 10, qué no tocar, cmdline/sysctl, verificación.
- `kernel/config/verify-effective-config.sh` — verificador read-only de la config efectiva.
- `audits/reports/agent-20.md` — este reporte.

## Implementación
- Fragmento para el kernel 6.12.x de Tails 7.19: mitigación de corrupción de
  memoria (stack protector, fortify, usercopy, init-on-alloc/free, slab
  freelist, etc.), RWX estricto + KASLR, mitigaciones CPU Zen+
  (PTI/retpoline/call-depth/SMAP/UMIP, vsyscall=none), reducción de superficie
  (sin kexec/hibernación/legacy PTYs/ACPI custom method, eBPF sin privilegios
  off), IOMMU AMD/Intel en modo DMA estricto, y pin de primitivas que Marock
  necesita (dm-crypt, dm-verity, XTS, AES-NI, squashfs+zstd, overlayfs,
  seccomp, AppArmor/Yama/Landlock, microcódigo AMD) + IKCONFIG para auditar.
- Condicionales con precondición y test en hardware: firma forzada de módulos
  (solo con pipeline de firma Marock; nunca en remaster), lockdown LSM,
  usercopy panic, quitar debugfs/kprobes, quitar HSA/VFIO, quitar LDT (Wine).
- Compatibilidad: el fragmento no toca selección de drivers; README lista lo
  que no se debe podar (amdgpu/DC + firmware Picasso, cpufreq ACPI — Zen+ no
  tiene amd-pstate —, pinctrl/GPIO/I2C AMD, ideapad-laptop, XHCI/NVMe/SATA/
  MMC, todos los WLAN por variantes de tarjeta Wi-Fi).
- Qué NO tocar: user namespaces (sandbox de Tor Browser), stack de red/Tor,
  swap/zram, IA32_EMULATION, RANDOM_TRUST_* (riesgo de entropía en primer
  arranque), CFI/LTO Clang, KASAN/UBSAN en producción, IMA/EVM a ciegas,
  `mitigations=off`.
- Runtime para ambas rutas (incl. remaster): cmdline Secure Mode y sysctls
  documentados en README (integración rootfs = Agente 03).

## Pruebas ejecutadas y resultados (salida real)
- `shellcheck verify-effective-config.sh` → limpio (`SHELLCHECK_OK`).
- Parseo Python de ambos fragmentos: 61 y 12 opciones, sin duplicados ni
  conflictos.
- Config sintética generada desde el fragmento → `RESULT: PASS`, exit 0.
- Config sintética con dm-verity off y kexec on → `RESULT: FAIL (2 check(s)
  failed)`, exit 1. Uso inválido → exit 2.
- Contra el kernel de esta VM (7.0.0-57-generic, no es Tails): 41 PASS,
  `RESULT: FAIL (21 check(s) failed)` — incluye opciones renombradas/ausentes
  en 7.0 marcadas UNKNOWN; demuestra que el verificador no da falsos PASS.

## Limitaciones
- Sin acceso aquí a la config real de Tails 7.19 (`/proc/config.gz` de una
  imagen arrancada) ni a host Debian+KVM: no afirmo qué opciones faltan hoy
  en upstream; el fragmento fija el estado deseado y su fusión
  (`merge_config.sh` + `olddefconfig` + diff) queda para la ruta source.
- En el prototipo remaster el kernel compilado es el de upstream: solo
  aplican cmdline/sysctl. Declarado en README, sin simular lo contrario.
- Sin la Lenovo física: IOMMU AMD (firmware puede exponerlo deshabilitado o
  con IVRS roto), coste de init-on-free/DMA estricto en Vega 10 y Wi-Fi sin
  medir. Tests exactos documentados (`dmesg | grep -i iommu`, benchmark,
  suspend/Wi-Fi/USB).

## Riesgos restantes
- Opción renombrada o dependencia no cumplida en 6.12.121 → el build source
  debe tratar cualquier opción no aplicada como fallo, no warning.
- `CONFIG_MODULE_SIG_FORCE`/lockdown mal aplicados rompen módulos/dispositivos:
  por eso son condicionales, no parte del fragmento principal.
- Endurecer de más (userns, debugfs, io_uring) puede romper Tor Browser o
  herramientas de soporte; mitigado dejándolos fuera o como opcionales con test.
