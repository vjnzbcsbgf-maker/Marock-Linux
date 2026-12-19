# Authenticated boot — diseño objetivo vs. estado real

Actualizado 2026-12-18. Marock Linux 0.3.0-experimental, derivado de
Tails 7.19.1, layout USB instalada (ESP + MAROCKLIVE + BOOT LUKS2 +
SYSTEM LUKS2 + PERSIST opcional). Detalle operativo y gates:
`docs/product/dm-verity.md`; registro: `docs/product/grietas.md`
(G-01, G-02, G-03, G-31).

Este documento separa dos cosas que antes se mezclaban: el **diseño
objetivo** (manifiesto de release firmado con clave offline, UKI +
MOK) y lo **implementado hoy** (manifiesto v2 por instalación
verificado en el initramfs). Afirmar el diseño como si fuera el
estado sería falso.

## 0. Cifrado ≠ integridad ≠ cadena de arranque

| Propiedad | Mecanismo | Estado real hoy |
|---|---|---|
| Confidencialidad en reposo | LUKS2/dm-crypt: BOOT con la única contraseña (PBKDF2 para GRUB + Argon2id), SYSTEM con keyfile aleatorio dentro de BOOT, nunca en cmdline | Implementado (wizard + cryptodisk). dm-crypt es maleable: no detecta modificaciones. |
| Integridad del sistema | Manifiesto v2 firmado Ed25519 + dm-verity (root hash, sin superblock, verificación completa, `--panic-on-corruption`) en `marock-secure-unlock`, fail-closed | Impuesto en código en Secure (2026-12-18) con clave **por instalación** en BOOT cifrado. No prueba origen oficial; sin evidencia física Lenovo aún. |
| Autenticidad de la cadena | Secure Boot + UKI firmado + MOK Marock enrolada | **No existe**: flujo MOK guiado con `protected=false` siempre; Secure Boot autentica solo shim/GRUB/kernel de Tails. ESP en claro editable (evil-maid, G-01). |

Ninguna sustituye a otra: «la partición está cifrada con LUKS» nunca
implica «el sistema dentro es el que Marock publicó». Hoy ni siquiera
el manifiesto lo implica: implica «es el que el wizard firmó al
provisionar, si nadie con la contraseña lo re-firmó».

## 1. Lo implementado hoy (ruta Secure real)

```
UEFI → GRUB (ESP, en claro, sin autenticar por Marock)
  └─ cryptodisk: contraseña única abre BOOT (LUKS2)
       └─ kernel + initrd + marock-key.cpio.gz desde BOOT
            (keyfile SYSTEM + pública Ed25519 por instalación)
            1. marock-secure-unlock exige mode=secure,
               require_verity=1, require_manifest=1 (sin duplicados)
            2. SYSTEM abierto con keyfile (borrado tras usarlo),
               montado ro; firma del manifiesto v2 verificada
               antes de confiar en cualquier campo
            3. veritysetup verify completo + open
               --panic-on-corruption contra el root hash firmado
            4. dm-linear remapea los bloques del squashfs a
               dm-verity; MAROCKLIVE marcada ya-probada (UUID FAT
               corto aceptado) para que live-boot nunca caiga al
               instalador sin verificar
            5. Cualquier fallo ⇒ poweroff en bucle; sin fallback a
               Normal, sin shell de rescate, sin flag de salto
```

Diferencias honestas frente al diseño objetivo (§2):

- La verificación ocurre **después** de teclear la contraseña (la
  pública viaja dentro de BOOT cifrado), no antes: un GRUB/initrd
  sustituido en la ESP puede capturar la contraseña antes de que
  verity opine. Solo la cadena firmada (§2) cierra eso.
- El manifiesto real es v2 `clave=valor` (14 claves exactas) dentro
  de SYSTEM, firmado por la clave por instalación; no hay copia en
  la ESP ni manifiesto JSON de release en la ruta de arranque.
- `SECURITY_VERSION` solo se exige ≥ 1: **no hay anti-rollback
  impuesto** (sin suelo autenticado). Reproducir un SYSTEM antiguo
  firmado con la misma clave pasaría.
- Kernel/initrd/cmdline y la capa de apps del overlay no están
  ligados por el manifiesto (solo el squashfs).

Normal Mode sigue el comportamiento upstream de Tails y no consulta
este manifiesto ni desbloquea las particiones cifradas.

### Frontera de confianza en el tiempo

El orden importa tanto como la criptografía:

1. **Antes de la contraseña** no hay nada autenticado por Marock:
   firmware → shim/GRUB de Tails (Secure Boot stock, si está
   activo) → `grub.cfg`/kernel/initrd de la ESP en claro. Un
   evil-maid actúa aquí y dm-verity aún no ha opinado.
2. **La contraseña** abre BOOT; de ahí salen kernel/initrd/key-cpio
   que el usuario *supone* legítimos porque estaban cifrados, pero
   LUKS2 sin integridad no prueba que nadie los modificara con la
   clave.
3. **Recién en el initramfs** el gate autentica el squashfs contra
   la pública por instalación. Protege SYSTEM de quien escribe sin
   la contraseña; no retro-protege los pasos 1–2.

Por eso «integridad del squashfs en Secure (en código)» es el claim
máximo hoy, y «arranque autenticado» exige mover la verificación
antes de la contraseña con cadena firmada (§2).

Nota de evidencia G-31 (2026-12-18): el bloqueo de fallback acepta
ya el serial FAT corto de MAROCKLIVE (`4D41-524C`) en código, pero
el test mockeado de secure-unlock aún usa un UUID largo para el
medio falso; el camino real sigue sin cobertura de suite y sin
arranque físico Lenovo. Detalle en `docs/product/dm-verity.md`.

## 2. Diseño objetivo (no implementado; no afirmar como estado)

- Manifiesto de release canónico (JSON, claves ordenadas) firmado
  con la clave **offline** de Mario: liga hashes de
  kernel/initramfs/squashfs, root hash y parámetros verity,
  `security_version` monotónica, versión Marock y base Tails.
  Herramientas existentes y testeadas con clave desechable en
  `encryption/authenticated-boot/` (`make-manifest.py`,
  `sign-manifest.sh`, `verify-manifest.sh`; OpenSSL Ed25519 probado,
  minisign implementado sin probar en este host). Ninguna release
  real está firmada: no existe clave real (G-03) y el tooling falla
  cerrado sin ella, correctamente.
- UKI firmado (kernel + initramfs + pública de release fijada)
  verificado por Secure Boot con MOK Marock enrolada; manifiesto
  verificado **antes** de pedir la contraseña, con copia dentro de
  LUKS que debe coincidir byte a byte con la de la ESP.
- Anti-rollback con suelo en la config firmada del UKI como mínimo
  y contador TPM 2.0 NV o variable UEFI autenticada como objetivo:
  un suelo en la ESP es escribible por el atacante y solo detiene
  rollback accidental. Compromiso de la clave de release se mitiga
  procedimentalmente (offline, rotación con doble pin en un UKI de
  transición), no con criptografía adicional.
- Gestión de clave: Ed25519 generada y guardada offline, nunca en
  repo/CI/VM de build; `sign-manifest.sh` rechaza claves dentro del
  árbol o legibles por grupo/otros. Crearla es decisión de Mario,
  no algo a improvisar en un workspace.

## 3. Fallo y recuperación

- Firma/manifiesto/verity inválidos ⇒ apagado fail-closed, sin
  «arrancar igualmente» y sin caer a Normal/MAROCKLIVE.
- Corrupción verity en runtime ⇒ pánico del kernel por diseño; la
  reparación es reprovisionar desde un instalador verificado, nunca
  desactivar verity.
- Contraseña perdida ⇒ BOOT/SYSTEM irrecuperables por diseño;
  persistencia tiene su propia frase y su propia historia.
- Reintento de instalación interrumpida: BORRAR en el wizard
  (probado en QEMU; pendiente en Lenovo físico).

## 4. Criterios de aceptación para subir el claim

| Claim deseado | Evidencia mínima exigida | Estado |
|---|---|---|
| «Squashfs verificado en Secure» | Gate fail-closed en código + tests + arranque Secure físico Lenovo con negativos de tamper | Código+tests sí; hardware no |
| «Arranque autenticado» | MOK enrolada + UKI/GRUB firmados verificando kernel/initrd/cmdline antes de la contraseña, probado en Lenovo | No (G-01, `protected=false`) |
| «Origen oficial Marock» | Clave offline de release, huella por canal independiente, release firmada verificada por el gate | No (G-03, sin clave real) |
| «Anti-rollback» | Suelo `SECURITY_VERSION` autenticado + prueba negativa con manifiesto antiguo firmado rechazado | No (solo `≥ 1`) |
| «Stable» / venta como producto | Todo lo anterior + auditoría externa + revisión legal (GPL permite vender sin cerrar código; no exime de probar lo afirmado) | NO-GO vigente |

## 5. No-claims explícitos

- Sin protección contra firmware/hardware comprometidos, DMA sobre
  el sistema desbloqueado, ni observador de la contraseña.
- El manifiesto autentica la imagen del sistema (hoy: contra la
  clave por instalación), no datos de usuario ni persistencia.
- Sin MOK + cadena firmada, no hay «arranque autenticado» ni
  «Secure Boot Marock»: hay cifrado + integridad local del squashfs
  en código, pendiente de evidencia física.
- Nada de «stable», «auditado externo» ni valoraciones de producto
  probadas: NO-GO de venta como producto real sigue vigente hasta
  cerrar P0 con evidencia (`docs/product/grietas.md`).
