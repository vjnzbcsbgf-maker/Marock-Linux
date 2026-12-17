# TPM2: sellado PCR opcional (recovery obligatorio)

Estado: **enrollment implementado y probado con mocks + LUKS2 real;
unseal en arranque todavía NO cableado.** No anunciar «protección TPM2
al arrancar» hasta que el initramfs deselle y se pruebe en la Lenovo.

## Qué hace

Añade un keyslot TPM2 **adicional** a la partición SYSTEM (LUKS2,
`marock-system`) con `systemd-cryptenroll`, sellado a una política PCR
(por defecto `0,2,4,7`). No sustituye ni borra el slot del keyfile
dentro de BOOT cifrado ni el slot de recuperación.

| PCR | Mide | Cambia cuando… |
|---|---|---|
| 0 | Código de firmware UEFI | Actualizas la BIOS/UEFI |
| 2 | Option ROMs / drivers UEFI | Cambia hardware/firmware de dispositivos |
| 4 | Boot manager (shim/GRUB) | Actualizas GRUB/shim o cambia la entrada de arranque |
| 7 | Estado de Secure Boot y claves | Activas/desactivas Secure Boot, enrolas MOK |

Efecto buscado (cuando el unseal esté cableado): una USB copiada en otra
máquina, o tras manipular firmware/bootloader, **no desella** aunque se
conozca la contraseña de arranque. Es la mitigación evil-maid que hoy
falta sin MOK enrolada — complementaria, no sustituta, de Secure Boot.

## Reglas duras (fail-closed)

Implementadas en `encryption/tpm2/marock-tpm2-enroll.sh`:

1. **Sin TPM2 no hay enrollment** (`/dev/tpmrm0`/`/dev/tpm0` ausentes →
   rechazo en dry-run y en execute; nada se modifica).
2. **Recovery obligatorio y verificado**: la frase de recuperación se
   pasa como key file `0600` y debe abrir de verdad el target
   (`cryptsetup open --test-passphrase`) antes de sellar. No existe flag
   para saltárselo. Además deben existir ≥2 keyslots previos
   (keyfile + recovery).
3. Target LUKS2 con label `marock-system` (anti partición equivocada).
4. Secure Boot explícitamente desactivado → rechazo (PCR 7 sellaría ese
   estado), salvo `--allow-secureboot-off` consciente.
5. Token TPM2 ya presente → rechazo salvo `--replace`, que borra
   **solo** el slot tpm2.
6. Dry-run por defecto; ejecutar exige `--execute` +
   `--confirm-enroll=<target exacto>`. Secretos nunca en argv.
7. Verificación posterior: el token `systemd-tpm2` debe estar en la
   cabecera LUKS o se reporta error.

`marock-tpm2-status.sh` (solo lectura): rc `0` enrolado, `2` TPM sin
enrolar, `3` sin TPM, `1` error.

## Integración en el wizard (spec para el integrador)

El wizard actual (`build/installer/initramfs-overlay/usr/bin/marock-wizard`)
pregunta recovery opcional y no pregunta TPM2. Orden requerido:

1. Preguntar TPM2 **después** de recovery, solo si hay `/dev/tpmrm0` o
   `/dev/tpm0`; si no hay TPM, no ofrecerlo (y decir por qué en una
   línea, sin bloquear la instalación).
2. Si el usuario acepta TPM2, recovery pasa a **obligatorio**: si lo
   había rechazado, volver a pedirlo; sin recovery no se puede aceptar
   TPM2 (explicarlo: «sin recuperación, un cambio de firmware te deja
   fuera para siempre»).
3. Texto de consentimiento (TTY, sin acentos como el resto del wizard):
   la USB dejará de desellar en otra máquina y tras cambios de
   firmware/GRUB/Secure Boot; la salida es recovery + re-enroll.
4. El enrollment corre en el **primer arranque Secure Mode en esa
   máquina** (los PCR deben ser los del arranque real, no los del
   entorno de instalación), invocando `marock-tpm2-enroll.sh` con el
   key file de recovery en tmpfs `0600`, borrado al terminar. Si falla:
   avisar, seguir con keyfile-en-BOOT, no bloquear el arranque
   (el slot TPM2 es adicional; su ausencia no debe dejar fuera).
5. Registrar en el log del wizard solo el resultado (enrolado/no/PCR
   policy), nunca secretos.

## Recuperación y re-enrollment

Tras actualizar BIOS, GRUB/shim, o cambiar Secure Boot/MOK, el slot
TPM2 dejará de desellar. Procedimiento: desbloquear con la frase de
recuperación, y re-enrolar con `--replace` (borra solo el slot tpm2
viejo). Si se pierde la frase de recuperación **y** cambian los PCR,
los datos son irrecuperables por diseño: no hay puerta trasera.

## Límites honestos

- **Unseal no cableado**: falta `systemd-cryptsetup` + plugin TPM2 en el
  initramfs de Marock; hoy el slot enrolado está dormido y el desbloqueo
  sigue siendo keyfile-en-BOOT. Enrollment ≠ protección activa.
- TPM2 no protege contra firmware ya comprometido en el momento de
  enrolar, ni contra coerción, ni contra un atacante con la máquina
  encendida y desbloqueada.
- PCR 4 es frágil: cualquier cambio de boot manager rompe el unseal
  (por diseño). Si en la práctica da demasiados falsos bloqueos, bajar
  a `0,7` es una decisión de producto a documentar, no un parche
  silencioso.
- La Lenovo L340-15API puede traer TPM 2.0 discreto o fTPM según
  variante; verificar en la unidad física (`marock-tpm2-status.sh`)
  antes de prometer la función.
- Probado: 32 tests mock (`encryption/tpm2/test-tpm2.sh`) + validación
  contra LUKS2 real de 2 slots sin TPM (rechazos correctos). Sin probar:
  enrollment real contra un TPM físico.
