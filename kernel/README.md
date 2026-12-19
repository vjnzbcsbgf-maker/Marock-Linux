# Marock Kernel

Base: kernel Debian/Tails 6.12.122 (Tails 7.19.1), x86_64/UEFI,
Lenovo IdeaPad L340-15API (Ryzen 7 3700U, Vega 10, Wi-Fi ath10k QCA9377
o rtw88 RTL8821CE).

## Honestidad
- Hoy Marock NO compila kernel propio en la imagen: usa el kernel firmado
  upstream de Tails + cmdline/sysctl/modprobe. Este directorio es la ruta
  reproducible para compilar Marock Kernel desde fuentes Debian cuando exista
  host de build + llave de firma de módulos + MOK enrolado.
- "Analizado línea por línea" literal (~30M líneas) es imposible; la
  auditoría es por subsistemas críticos + config completa verificable.
  Ver docs/subsystem-audit.md.
- Sin claims: no stable, no FIPS, no CFI/LTO (Debian compila con GCC;
  CFI/LTO clang rompería compatibilidad de módulos Debian).

## Contenido
- config/marock-hardening.config — fragmento base (Agent 20)
- config/marock-kernel.config — fragmento extendido v2 (este pase)
- config/marock-conditional.txt — opciones con precondición
- config/cmdline-secure.txt / sysctl-marock.conf — runtime
- scripts/check-config.py — valida fragmento vs config efectivo
- scripts/build-kernel.sh — build reproducible (host Debian, no corre aquí)
- tests/test_kernel_config.py — tests de config
- THREAT_MODEL.md, docs/integration.md, docs/subsystem-audit.md
