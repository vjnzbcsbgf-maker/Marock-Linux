# TPM2: sellado PCR opcional (recovery obligatorio)

Estado: **enrollment implementado y probado con mocks + LUKS2 real;
unseal en arranque todavía NO cableado.** No anunciar «protección TPM2
al arrancar» hasta que el initramfs deselle y se pruebe en la Lenovo.

> **Corrección de modelo (auditoría 300, 2026-12-18): un slot TPM2
> *adicional* no ata la USB a la máquina.** Mientras existan el slot
> keyfile-en-BOOT (abierto con la única contraseña) y el slot de
> recuperación, SYSTEM se abre sin el TPM: una copia en otra máquina
> con la contraseña sigue arrancando, y un evil-maid que capture la
> contraseña en la ESP sin autenticar (G-01, `grietas.md`) no es
> detenido por este slot. Además el enrollment actual no usa PIN
> (`--tpm2-pin` ausente): si el unseal se cableara tal cual, en la
> máquina original con PCR intactos SYSTEM desellaría **sin pedir
> nada** — auto-desbloqueo, no protección. Hoy el slot está dormido,
> así que no debilita nada; cablearlo sin PIN y sin retirar/rotar
> las vías alternativas sí lo haría. Ver «Qué haría falta para que
> atara de verdad».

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

Efecto real del diseño actual, incluso con el unseal cableado: **una
vía de desbloqueo más**, no una atadura. Las vías a SYSTEM serían tres
y basta que una funcione:

| Vía | Qué exige | ¿La detiene el TPM? |
|---|---|---|
| Contraseña → BOOT cifrado → keyfile | Conocer/capturar la única contraseña | No |
| Frase de recuperación | Conocer la frase | No (bypass intencional) |
| Slot TPM2 (sin PIN hoy) | Misma máquina + PCR 0,2,4,7 intactos | Es la vía misma; sin PIN no pide secreto |

Por tanto **no** es hoy la mitigación evil-maid que falta sin MOK
enrolada (G-01 sigue abierta) ni hace que «una USB copiada en otra
máquina no arranque aunque se conozca la contraseña»: esa frase solo
sería cierta tras el rediseño siguiente.

## Qué haría falta para que atara de verdad (gates, en orden)

1. **PIN obligatorio** en el slot TPM2 (`systemd-cryptenroll
   --tpm2-pin=yes`) con anti-hammering del TPM verificado: desellar
   debe exigir un secreto tecleado, nunca ser automático al coincidir
   los PCR. Sin esto, no cablear el unseal. El PIN no sustituye a la
   contraseña larga: su fuerza viene del límite de intentos del TPM,
   y ese mismo límite es un vector de denegación (un tercero puede
   agotar intentos y forzar el camino de recovery) — documentarlo al
   usuario antes de enrolar, no descubrirlo tras el primer bloqueo.
2. **Retirar o rotar la vía que lo puentea**: tras enrolar, borrar el
   slot keyfile-en-BOOT (o re-cifrar SYSTEM con clave nueva sellada
   solo a TPM+PIN y recovery), de modo que contraseña→BOOT ya no
   baste para SYSTEM. Esto cambia el modelo «una sola clave» y exige
   decisión explícita de Mario + flujo de recuperación probado antes
   de borrar nada: un error aquí deja la USB irrecuperable.
3. **Política PCR con actualización firmada** (p. ej. política
   firmada/pcrlock de systemd) o procedimiento de re-enrollment
   guiado *antes* de actualizar BIOS/GRUB/shim: con PCR crudos
   0,2,4,7 cada actualización legítima rompe el unseal y empuja al
   usuario a vivir de la frase de recuperación, anulando el diseño.
4. **Unseal en initramfs fail-closed** con test negativo: PCR
   alterado / otra máquina / PIN erróneo ⇒ no desella y **no** cae a
   una vía más débil en silencio; solo recovery explícito.
5. **Evidencia en la Lenovo física** (¿TPM discreto o fTPM en esa
   unidad?, enrollment real, unseal, negativos, re-enrollment tras
   cambio de PCR) archivada; hasta entonces es diseño + mocks
   (G-06). Ningún claim comercial de TPM2 antes de 1–5.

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
   debe decir la verdad del modelo vigente en ese momento. Con el
   diseño actual (slot adicional, sin PIN, keyfile-en-BOOT vivo) el
   texto honesto es que el slot TPM2 **no** impide arrancar la copia
   en otra máquina con la contraseña y que aún no protege el
   arranque; no ofrecerlo en el wizard como función de seguridad
   hasta cerrar los gates 1–2 de arriba. Solo tras ese rediseño el
   texto podrá decir que la USB dejará de desellar en otra máquina
   y tras cambios de firmware/GRUB/Secure Boot, con salida por
   recovery + re-enroll.
4. El enrollment corre en el **primer arranque Secure Mode en esa
   máquina** (los PCR deben ser los del arranque real, no los del
   entorno de instalación), invocando `marock-tpm2-enroll.sh` con el
   key file de recovery en tmpfs `0600`, borrado al terminar. La frase
   de recuperación debe teclearla el usuario en ese momento: nunca
   persistirla en la USB (ni en BOOT ni en persistencia) para
   «automatizar» el enrollment, porque una copia guardada convierte
   el bypass de recovery en una segunda clave permanente al alcance
   de quien capture la contraseña. Si falla: avisar, seguir con
   keyfile-en-BOOT, no bloquear el arranque (el slot TPM2 es
   adicional; su ausencia no debe dejar fuera).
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
- **Slot adicional ≠ atadura, y sin PIN sería auto-desbloqueo** (ver
  corrección de modelo al principio): es el límite principal, no un
  detalle. La frase de recuperación, además, es un bypass permanente
  por diseño: quien la tenga abre SYSTEM en cualquier máquina; su
  custodia es parte del modelo de amenaza y debe decirse al vender
  soporte/instalación asistida, sin prometer lo contrario.
- Sin política PCR firmada, PCR 2/4 hacen el unseal frágil ante
  cambios legítimos de hardware/bootloader; y un fTPM comparte
  destino con el firmware de la placa: no equivale a un TPM discreto
  frente a firmware comprometido.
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
- Probado: 35 tests mock (`encryption/tpm2/test-tpm2.sh`, re-ejecutado
  2026-12-18: 35 ok, 0 fail) + validación contra LUKS2 real de 2 slots
  sin TPM (rechazos correctos). Sin probar: enrollment real contra un
  TPM físico. Los mocks prueban la lógica de rechazo/plan del script,
  no que un TPM real selle/deselle: no citarlos como evidencia de
  protección.
- Sin integración de producto hoy: el tooling vive en
  `encryption/tpm2/` del repo; no hay entrada en el wizard ni en el
  Control Center, y el unseal no está en el initramfs. Ofrecerlo a un
  cliente hoy sería un procedimiento manual asistido sobre una
  función dormida, y debe venderse —si acaso— como eso, con el precio
  justificado por el tiempo de soporte, no por protección TPM2.

## Qué se puede decir (y qué no)

- Permitido hoy: «enrollment TPM2 opcional implementado con recovery
  obligatorio y fail-closed, probado con mocks y LUKS2 real; el
  unseal en arranque y la atadura a la máquina están en diseño, con
  gates publicados». Es un argumento de roadmap/soporte, no de
  protección presente, y no justifica por sí solo un precio premium.
- Prohibido hoy: «protección TPM2», «la USB solo arranca en tu
  máquina», «anti evil-maid por TPM», «stable» o cualquier cifra de
  valor/auditoría externa: nada de eso está probado (G-01/G-06).
