# Agente 30 — Independent Final Auditor · Reporte fase 1

## Archivos cambiados
- `audits/final-audit.md` (nuevo): criterios go/no-go, procedimiento de
  procedencia, claims prohibidos, hallazgos iniciales, plan de segunda pasada.
- `audits/reports/agent-30.md` (este reporte).
- Ningún otro archivo tocado. Sin git commit/push, sin apt.

## Implementación
- Dos gates separados: **E** (prototipo experimental etiquetado) y **P**
  (production-ready). Cualquier criterio BLOCKER fallido/desconocido/sin
  evidencia ⇒ NO-GO para Gate P.
- Checklist auditable §2: ~35 criterios (A procedencia, B boot, C cifrado/
  rootfs, D red/Tor/Anti-Chupón, E privacidad, F kernel, G hardware,
  H reproducibilidad/release, I docs/claims), cada uno con severidad
  (B/M/m) y evidencia exigida concreta (comando, hash del artefacto, salida
  cruda, entorno, umbral definido antes de probar).
- Procedimiento de procedencia §3 para Tails 7.19: keyring GPG aislado,
  huella primaria fijada `A490 D0F4 D311 A415 3E2B B7CA DBB8 02B2 58AC D84F`,
  verificación con `--status-fd` exigiendo `VALIDSIG` de esa huella (no solo
  "Good signature"), SHA-256 como integridad (no autenticidad), commit/tag
  de fuente registrado, inputs congelados para el build. Advertencia:
  expiraciones de la clave difieren entre páginas de Tails; se lee de la
  clave descargada, no de la documentación.
- Tabla de claims prohibidos §4 (13 claims) con evidencia requerida y
  redacción permitida mientras tanto: «ISO cifrada», Secure Boot sin
  cualificar, «tan anónimo como Tails», «sin fugas», Anti-Chupón como ahorro/
  datos gratis, «reproducible» sin cualificar, «production-ready»,
  compatibilidad Lenovo sin prueba física, «auditado», etc.
- Hallazgos iniciales FA-01…FA-10 sobre el baseline (ver abajo).

## Pruebas ejecutadas y resultados (reales)
- Lectura de `docs/BASELINE.md` (55 líneas) y `AGENT_OWNERSHIP.md`
  (30 agentes confirmados por conteo).
- `ls audits/` → solo `reports/` vacío; no existía auditoría previa.
- `ls -d .git` → **no existe repo git** en el árbol (hallazgo FA-03).
- `ls /dev/kvm` → ausente, consistente con el baseline (sin build de fuente
  aquí). Herramientas presentes: gpg, curl, jq, sha256sum, shellcheck,
  qemu-system-x86_64, cryptsetup, xorriso.
- Web: la página oficial de descarga ISO de Tails presenta **7.19** como
  última estable (consistente con baseline); huella de la clave de firma
  confirmada en resultados de tails.net; detectada deriva de fechas de
  expiración entre páginas (FA-10).
- No se descargó la ISO ni se verificó firma alguna en esta fase: eso es
  evidencia A1 que debe producir quien construya, con transcript archivado;
  la segunda pasada lo re-ejecuta contra los inputs reales.

## Hallazgos iniciales (resumen; detalle en final-audit.md §5)
- **FA-01 (B)** ESP en claro = ancla de confianza: sin Secure Boot+MOK,
  evil-maid puede sustituir initramfs y capturar la passphrase LUKS.
- **FA-02 (B)** Ciclo de vida de la clave de firma del manifiesto sin definir
  (custodia, rotación, revocación, anti-rollback).
- **FA-03 (B)** Sin `.git`: trabajo de agentes sin procedencia por commit.
- **FA-04 (M)** Ambigüedad UKI vs GRUB+archivos separados.
- **FA-05 (M)** Parámetros Argon2id y política de passphrase/recovery sin fijar.
- **FA-06 (M)** Riesgo de downgrade/confusión Normal vs Secure.
- **FA-07 (M)** Layout LUKS delata «USB Marock» ante inspección física.
- **FA-08 (M)** `.gitignore` insuficiente (header backups, MOK .der/.p12…);
  hace falta escaneo de secretos.
- **FA-09 (M)** Hechos upstream del baseline aún sin archivos de evidencia.
- **FA-10 (m)** Deriva de expiración de clave en docs upstream.

## Limitaciones
- Fase 1 en paralelo: no hay sistema integrado que auditar; veredicto actual
  **NO-GO para cualquier claim de release** (no es un rechazo del diseño).
- Sin descarga/verificación de ISO, sin boot QEMU, sin hardware Lenovo en
  esta pasada. La huella fijada procede de páginas oficiales consultadas
  hoy; §3 exige cross-check independiente al ejecutar.

## Riesgos restantes
- Que los demás agentes citen este documento como «auditoría aprobada»:
  §4 lo prohíbe explícitamente hasta la segunda pasada.
- Que Gate E se comparta sin la lista de ítems Gate P incumplidos.
- ESP/evil-maid (FA-01) y clave de manifiesto (FA-02) son los bloqueantes
  de diseño más probables para Gate P si no se resuelven pronto.
