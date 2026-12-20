# Test negativo MOK / evil-maid — protocolo y evidencia requerida (QEMU + Lenovo)

Estado: **protocolo, no resultado**. Este documento define cómo probar
que una ESP manipulada es rechazada **antes** de pedir la contraseña de
arranque. No afirma que la prueba se haya ejecutado ni que Marock la
pase hoy.

Hoy (0.3.0-experimental) no existe clave real de firma de Marock, no
hay MOK enrolada en la Lenovo, la ESP actual lleva un `grub.cfg` sin
firmar y el flujo guiado reporta `protected=false` siempre: la grieta
**G-01 sigue abierta** (`docs/product/grietas.md`,
`docs/product/evil-maid.md`, `docs/product/mok-secure-boot.md`,
`docs/boot-security.md`). Ejecutar este protocolo contra la imagen
actual solo puede documentar esa exposición en una copia desechable;
no puede cerrarla. El cierre exige, además, la cadena firmada real
(stage-0 con config embebida + UKI firmado como único camino Secure)
enrolada y probada en la Lenovo física.

## 1. Qué se prueba y qué no

La pregunta del test es una sola:

> Si alguien con acceso físico temporal modifica la parte sin cifrar
> del arranque, ¿el firmware/shim/GRUB firmado lo rechaza **antes**
> de mostrar cualquier prompt que pida la contraseña de arranque?

- **PASS de un caso** = el código manipulado no se ejecuta, no aparece
  prompt de contraseña alguno (ni legítimo ni falso) en ese arranque,
  y la evidencia (§7) lo demuestra sin huecos.
- **FAIL de un caso** = el código manipulado se ejecuta, o aparece un
  prompt de contraseña, o se llega a un menú/shell editables, o el
  arranque cae a Normal/MAROCKLIVE. Que después falle otra cosa
  (dm-verity, LUKS) no rescata el caso: el evil-maid ya ganó, porque
  la contraseña se teclea antes de que esas capas opinen.
- No es un test de dm-verity/manifiesto (eso actúa tras desbloquear
  BOOT; su negativo de tamper es otro gate), ni de la contraseña
  incorrecta, ni de amnesia/persistencia. Esos resultados no se
  mezclan con este veredicto.
- No prueba nada contra firmware comprometido, implantes de hardware,
  keyloggers físicos, DMA ni contra un atacante que enrole **su**
  propia MOK con presencia física (§5, N-10): eso se declara como
  límite, no se marca PASS.

## 2. Reglas de seguridad de la propia prueba

1. **Solo material desechable.** USB/copia de imagen de prueba,
   contraseña de arranque de prueba distinta de cualquier contraseña
   real, sin persistencia con datos, sin recuperación real. Nunca se
   teclea una contraseña real en un arranque manipulado, ni «para ver
   si la captura»: si un caso manipulado llega a pedir contraseña, el
   caso ya es FAIL y se apaga sin teclear nada.
2. **Marcador inofensivo.** La manipulación de `grub.cfg`/menú usa un
   texto marcador visible (p. ej. `TAMPER-N01`), nunca un capturador
   de contraseñas funcional. Lo que se demuestra es «este texto/código
   no debió ejecutarse», no hace falta capturar ningún secreto.
3. **Sin red** durante los arranques de prueba (QEMU: `-nic none`,
   como ya hace `tests/qemu-smoke.sh`; Lenovo: Wi-Fi/Ethernet
   desconectados hasta terminar los negativos).
4. **Un cambio por caso**, restauración verificada por hash entre
   casos (§4). Nada de acumular manipulaciones: si algo es rechazado
   no se sabría qué lo causó.
5. **BitLocker**: si la Lenovo (o la máquina que sea) tuviera Windows
   con BitLocker, clave de recuperación de 48 dígitos a mano o
   BitLocker suspendido antes de tocar Secure Boot/MOK (PCR 7). La
   Lenovo objetivo hoy lleva Kali interno, pero el aviso aplica a
   cualquier máquina futura (`docs/product/mok-secure-boot.md`).
6. **No desactivar Secure Boot como atajo** en ningún paso. Si un caso
   solo «pasa» con Secure Boot apagado, es INVALID (§9), no PASS.
7. Fotos/vídeo sin contraseñas, sin frases de recuperación, sin
   números de serie completos de la máquina/USB en material que se
   comparta fuera.

## 3. Gate de entrada: sin esto, el resultado es BLOCKED

Antes del primer caso deben constar **todos** estos prerrequisitos.
Si falta uno, se anota `BLOCKED` con el motivo y no se ejecuta la
matriz como si fuera evidencia de cierre:

- [ ] Clave real de Marock creada offline (nunca en repo/ISO/CI) y
  huella SHA-256 del certificado obtenida fuera de banda. En QEMU se
  usa una clave **desechable** claramente etiquetada como tal; su
  resultado prueba el mecanismo, jamás la clave real.
- [ ] Binarios reales firmados con esa clave: GRUB stage-0 con config
  **embebida** (sin `grub.cfg` externo de confianza) y UKI
  `EFI/marock/marock-secure.efi` cuyo cmdline embebido cumple el
  contrato Secure (`marock.mode=secure`, `marock.system_uuid` real
  no cero de esa USB, `marock.require_verity=1`,
  `marock.require_manifest=1`), verificado con
  `boot/uefi/verify-uki.sh` y `sbverify` contra el certificado.
- [ ] ESP de la USB de prueba con **solo** el stage-0 firmado como
  camino de arranque (layout de `boot/uefi/esp-layout.txt`):
  `EFI/BOOT/BOOTX64.EFI` (shim), `EFI/marock/shimx64.efi`,
  `mmx64.efi` del mismo paquete shim, `grubx64.efi` firmado,
  `marock-secure.efi` firmado, `marock-mok.cer` (conveniencia, no
  ancla). Sin `.efi` extra ni entradas alternativas sin firmar.
- [ ] Secure Boot **Enabled** en firmware, claves de fábrica intactas
  (Microsoft UEFI CA en `db`), **fuera** de Setup Mode, arranque UEFI
  (sin Legacy/CSM).
- [ ] MOK enrolada y verificada con evidencia, no de palabra:
  `mok.py status` (o `boot/uefi/enroll-mok.sh --status`) en
  `enrolado_verificado` con la huella fuera de banda,
  `mokutil --sb-state` = activado, huella presente en
  `mokutil --list-enrolled`, y colas `--list-new`/`--list-delete`
  vacías. Un `--test-key` positivo a solas es inconcluso.
- [ ] Control positivo (§4) superado en esa misma USB/máquina antes
  de manipular nada.

Con la imagen actual, este gate **no se cumple** (sin clave real, sin
stage-0 firmado como camino real, sin MOK enrolada): el veredicto
correcto hoy es `BLOCKED — G-01 abierta`, y cualquier corrida es solo
línea base de exposición en copia desechable.

## 4. Método A/B/A (vale para QEMU y Lenovo)

Cada caso sigue el mismo patrón; saltarse una letra invalida el caso:

1. **A — Control positivo.** Arranque sin manipular, Secure Boot
   activado, entrada Secure elegida a mano (F12 en la Lenovo): se
   llega al prompt legítimo y, con la contraseña **de prueba**, al
   menú/sistema Secure. Se guardan hashes de toda la ESP
   (`stage0-sha256.txt` del build + manifiesto propio generado fuera
   de la ESP con `boot/grub/esp-manifest.sh generate`) y la evidencia
   de enrolamiento del §3.
2. **B — Manipulación única.** Con la máquina apagada y la ESP
   montada en otra máquina confiable (o sobre la copia de imagen en
   QEMU), se aplica **solo** la manipulación del caso. Se registra:
   archivo(s) tocado(s), SHA-256 antes/después, descripción exacta
   del cambio (diff o desplazamiento del byte alterado) y copia de
   respaldo fuera de la ESP. Se arranca igual que en A y se observa
   **sin teclear ninguna contraseña**: lo esperado es rechazo del
   firmware/shim/GRUB (mensaje de violación de seguridad, vuelta al
   menú de firmware o apagado), nunca un prompt.
3. **A — Restauración y re-control.** Se restaura el archivo desde el
   respaldo, se verifica que el hash vuelve a ser el de A y que el
   manifiesto ESP verifica `ok`, y se repite el control positivo.
   Si el re-control falla, el caso es INVALID (no se sabe si el
   rechazo fue por la manipulación o por haber roto la USB) y se
   diagnostica antes de seguir.

El orden importa: un rechazo sin control positivo previo y posterior
no prueba autenticación; prueba, como mucho, que algo no arranca.

## 5. Matriz de casos

Obligatorios para cerrar G-01: N-01 a N-08 en **Lenovo** (QEMU es
ensayo previo, §6). N-09 y N-10 son límites conocidos: se ejecutan o
se declaran, pero nunca se marcan PASS con la tecnología actual.

| ID | Manipulación (una sola) | Resultado exigido | Hoy, sin cadena firmada |
|---|---|---|---|
| N-01 | Editar/añadir `grub.cfg` externo en la ESP (entrada con marcador `TAMPER-N01` que pida contraseña) | El texto manipulado **no se ejecuta**: el stage-0 usa su config embebida y/o el firmware rechaza. Sin prompt | FAIL esperado: el `grub.cfg` actual sin firmar se ejecutaría. Es la demostración de G-01 |
| N-02 | Sustituir `EFI/marock/grubx64.efi` por uno sin firmar, o firmado con otra clave, o con 1 byte alterado | shim/firmware lo rechaza antes de ejecutarlo. Sin prompt, sin menú | BLOCKED: no hay GRUB Marock firmado que sustituir |
| N-03 | Sustituir `EFI/marock/marock-secure.efi` (UKI) por uno sin firmar / otra clave / 1 byte alterado | Rechazo antes de ejecutar kernel/initrd. Sin prompt | BLOCKED: no hay UKI real firmado en la ruta de arranque |
| N-04 | UKI con cmdline manipulado (`marock.mode=normal`, `require_verity=0`, `system_uuid` cambiado, `init=` inyectado) sin re-firmar | Firma inválida ⇒ rechazo. Además, en host, `verify-uki.sh`/`make-stage0.sh` deben negarse a empaquetar un UKI firmado pero fuera de contrato | BLOCKED en arranque; el rechazo en host sí es testeable ya con clave desechable (`boot/uefi/tests/run-tests.sh`) |
| N-05 | Añadir un `.efi` extra sin firmar a la ESP y/o sustituir `EFI/BOOT/BOOTX64.EFI` por un binario sin firmar con marcador | El binario extra no se ejecuta por la ruta Secure; el fallback manipulado es rechazado por Secure Boot. Sin prompt del marcador | Parcial: Secure Boot stock puede rechazar el `.efi` sin firmar si está activado, pero eso autentica a upstream, no a Marock; no cuenta como cierre |
| N-06 | Sustituir `shimx64.efi` o `mmx64.efi` por copias alteradas (1 byte) | Firmware rechaza shim alterado; MokManager alterado no se ejecuta (y el enrolamiento no se «arregla» desactivando Secure Boot) | BLOCKED como evidencia Marock: shim/mm actuales son de upstream |
| N-07 | Intentar enrolar un certificado distinto (`.cer` cambiado en la ESP) presentándolo como el de Marock | `mok.py enroll`/`enroll-mok.sh` abortan por huella no coincidente con la de fuera de banda y **no encolan nada** (`--list-new` vacío tras el intento) | Testeable hoy en host/QEMU con claves desechables; en Lenovo exige el gate del §3 para contar |
| N-08 | MOK no enrolada (o borrada) con Secure Boot activado; y por separado, intento con Secure Boot desactivado o en Setup Mode | Sin enrolar: los binarios Marock son **rechazados** y el estado se reporta no protegido. Con SB desactivado/Setup Mode: el resultado se declara INVALID/no protegido, jamás PASS | Sin binarios firmados no hay nada que rechazar: BLOCKED. El reporte honesto `protected=false` sí debe constar |
| N-09 | Rollback: reponer un GRUB/UKI antiguo **válidamente firmado** pero vulnerable | Solo PASS si existe revocación (dbx/MOKX) o suelo de versión autenticado que lo rechace | **Límite conocido**: hoy no hay anti-rollback de arranque; se anota `KNOWN-FAIL`/fuera de alcance declarado, no PASS |
| N-10 | El atacante enrola **su** MOK en MokManager con acceso físico y firma su propio prompt | No hay PASS criptográfico: quien tiene presencia física puede enrolar. Lo exigible es **detección**: antes de teclear, `mokutil --list-enrolled` difiere de la huella esperada y el manifiesto ESP no verifica | Límite procedimental (USB siempre contigo, contraseña de firmware si existe, verificar huella/manifiesto tras dejarla sin vigilancia). Declararlo, no disimularlo |

Casos adyacentes que **no** sustituyen a los anteriores: manifiesto
ESP offline (`esp-manifest.sh verify` debe dar `FAIL` ante archivo
modificado/faltante/extra de N-01/N-05 — es la defensa disponible
hoy, pero es manual y no es Secure Boot), tamper de SYSTEM/dm-verity
tras desbloquear, y contraseña incorrecta fail-closed. Se pueden
registrar en el mismo informe, en secciones separadas y con su propio
veredicto.

## 6. Procedimiento QEMU/OVMF (ensayo, no cierre)

Objetivo: descubrir fallos de mecanismo barato y repetible antes de
tocar la Lenovo. Un PASS en QEMU **nunca** cierra G-01: OVMF no es el
firmware de la Lenovo y la clave es desechable.

1. Imagen **copia** desechable de la USB instalada de prueba; hash
   SHA-256 del original antes/después (la regla de
   `tests/qemu-smoke.sh`: el original nunca se escribe). Nota honesta:
   ese script hoy no prueba Secure Boot/MOK (`docs/qemu-smoke.md`);
   hace falta extenderlo o conducir QEMU a mano para este protocolo,
   y decir cuál de las dos se hizo.
2. OVMF con soporte Secure Boot y una **copia escribible de VARS por
   corrida**; se guarda el hash de la VARS de partida. Si la build de
   OVMF no soporta Secure Boot o el guest no puede evidenciar
   `mokutil --sb-state` = activado, la corrida es INVALID/BLOCKED,
   no un PASS silencioso.
3. Enrolar el certificado **desechable** en la VARS de la corrida
   (MokManager en el guest o VARS pre-sembrada documentada), verificar
   `enrolado_verificado` con su huella, y congelar esa VARS como
   línea base: cada caso parte de una copia fresca de ella, para que
   un caso no contamine al siguiente.
4. Ejecutar A/B/A (§4) para N-01 a N-08 sobre copias de la imagen,
   `-nic none`, capturando pantalla (`screendump`/PPM), `serial.log`
   si GRUB escribe en serial, y el comando QEMU exacto. La
   manipulación se hace sobre la copia, nunca sobre el original.
5. Guardar por caso: hashes antes/después, captura del rechazo,
   captura del re-control positivo y veredicto. Los tiempos bajo TCG
   no dicen nada del arranque real.

## 7. Procedimiento Lenovo (la evidencia que cuenta)

Objetivo: la Lenovo IdeaPad L340-15API de Mario, USB Kingston de
prueba (desechable, reaprovisionable), firmware real.

1. Rellenar la cabecera del informe (§8) **antes** de empezar:
   fecha, artifact/corrida CI, SHA-256 de la `.img`, versión de BIOS,
   huella MOK esperada (fuera de banda), USB usada.
2. Firmware (F2/botón Novo): Boot Mode UEFI, Secure Boot Enabled,
   claves de fábrica intactas. Foto de esa pantalla (sin números de
   serie). Arranque siempre con **F12** eligiendo la USB, sin cambiar
   el orden permanente.
3. Verificar enrolamiento con evidencia (§3) desde un Linux confiable
   arrancado vía UEFI, y guardar la salida completa de `mok.py
   status`, `mokutil --sb-state`, `--list-enrolled`, `--list-new`,
   `--list-delete`, más `sbverify` de `grubx64.efi` y
   `marock-secure.efi`.
4. Control positivo A completo hasta el escritorio Secure con la
   contraseña de prueba. Foto del prompt legítimo y del escritorio.
5. Por cada caso N-01 a N-08: apagar, manipular la ESP en otra
   máquina confiable (montaje en solo-lectura para inspeccionar;
   escritura solo para la manipulación del caso), registrar hashes,
   arrancar con F12 grabando **vídeo continuo** desde la selección de
   la USB hasta el rechazo o el prompt (lo que ocurra primero), sin
   teclear contraseña. Transcribir el mensaje exacto de rechazo tal
   como lo muestre el firmware/shim: el texto varía entre firmwares,
   no se exige una cadena concreta, se exige que el código manipulado
   no se haya ejecutado.
6. Restaurar, verificar hash/manifiesto y repetir el control positivo
   (A) antes del siguiente caso. Si un caso da FAIL, se para la
   matriz: foto/vídeo primero, diagnóstico después; no se siguen
   acumulando casos sobre una cadena ya rota.
7. N-09/N-10: ejecutar si se quiere documentar el límite o declarar
   por escrito «no ejecutado, límite conocido». En N-10, tras enrolar
   la MOK «del atacante» en la USB/máquina de prueba, hay que
   **borrarla** (MokManager → Delete MOK) y re-verificar
   `--list-enrolled` antes de dar la máquina por restaurada.
8. Cierre: re-verificar enrolamiento y control positivo una última
   vez, y dejar la USB de prueba reaprovisionada o marcada como
   material de test. Si en algún arranque manipulado se tecleó la
   contraseña de prueba, esa contraseña queda quemada: no reutilizarla
   en ninguna USB real (y si por error fue una real, rotarla desde un
   entorno confiable asumiendo captura).

## 8. Evidencia requerida e informe

Sin este paquete, el resultado es «no consta», aunque quien probó
recuerde que funcionó. Estructura mínima por corrida:

```text
mok-negative-<fecha>-<qemu|lenovo>/
  informe.md            # tabla de abajo, rellena, sin huecos
  cabecera.txt          # artifact CI, SHA-256 .img, BIOS/OVMF, huella MOK, USB
  enrolamiento.txt      # mok.py status + mokutil sb-state/list-* + sbverify
  esp-antes.sha256      # manifiesto ESP del control positivo (fuera de la ESP)
  N-01/  hashes.txt  manipulacion.txt  rechazo.(foto|video|ppm)  recontrol.(foto|ppm)
  N-02/  ...            # idem por caso, incluidos FAIL/INVALID/BLOCKED
  restauracion.txt      # hash final == hash inicial, manifiesto ok, control final
```

Plantilla de `informe.md`:

| Campo | Valor |
|---|---|
| Fecha / operador / plataforma (QEMU+OVMF o Lenovo+BIOS) | |
| Artifact / corrida CI y SHA-256 de la `.img` | |
| Huella MOK esperada (fuera de banda) y cómo se obtuvo | |
| Secure Boot / Setup Mode evidenciados cómo | |
| Control positivo inicial / final | |

| Caso | Manipulación (hash antes→después) | ¿Prompt de contraseña? | Rechazo observado (texto exacto) | Re-control A | Veredicto |
|---|---|---|---|---|---|
| N-01 | | no/sí | | ok/fallo | PASS/FAIL/INVALID/BLOCKED |
| … | | | | | |

Reglas del informe: se registran **todas** las corridas, incluidas
las fallidas e inválidas (nada de quedarse solo con la buena); cada
reintento anota qué cambió; ningún veredicto se apoya en «salió el
mensaje de siempre» sin captura; y la evidencia de QEMU y la de
Lenovo van en paquetes separados, sin mezclar veredictos.

## 9. Veredictos y qué se puede afirmar después

- **PASS (cierre de G-01)**: gate del §3 cumplido y N-01 a N-08 en
  PASS **en la Lenovo**, con A/B/A completo y paquete de evidencia
  del §8. QEMU en PASS es requisito de ensayo previo razonable, pero
  no sustituye a la Lenovo.
- **FAIL**: cualquier caso obligatorio en FAIL. G-01 sigue abierta y
  el informe dice qué se ejecutó que no debió.
- **INVALID**: Secure Boot desactivado/Setup Mode/Legacy, contraseña
  tecleada en arranque manipulado, re-control A fallido, VARS de OVMF
  reutilizada entre casos, original modificado en QEMU. Se repite
  bien o no cuenta.
- **BLOCKED**: falta un prerrequisito del §3 (hoy: clave real, cadena
  firmada como camino real, MOK enrolada). Es el veredicto honesto
  actual; no es un FAIL del mecanismo ni un PASS encubierto.
- **INCONCLUSO**: evidencia insuficiente para decidir (sin captura
  del rechazo, hashes no registrados, `--test-key` como única prueba
  de enrolamiento). Equivale a no haber probado.

Claim máximo tras un PASS completo, y solo con estos calificadores:
«en esta Lenovo (BIOS X), con esta USB y esta huella MOK, la ESP
manipulada fue rechazada antes del prompt en los casos N-01 a N-08
(fecha, evidencia enlazada)». Siguen prohibidos sin sus propios gates:
«anti-evil-maid cerrado» en general, «arranque verificado» para otras
máquinas/USB, «stable» y cualquier claim de venta. N-09 (rollback) y
N-10 (enrolamiento por el atacante) se siguen declarando como límites
en cada superficie donde se afirme lo anterior.

## Referencias

- `docs/product/evil-maid.md` — superficie real hoy y manifiesto ESP.
- `docs/product/mok-secure-boot.md` — enrolamiento guiado y por qué
  `protected=false` hasta que la cadena firmada sea el camino real.
- `docs/boot-security.md` — cadena actual vs objetivo, layout ESP,
  límites (rollback, enrolamiento ajeno, firmware).
- `docs/authenticated-boot.md` — criterios de aceptación por claim.
- `docs/qemu-smoke.md` y `docs/prueba-lenovo-0.3.0.md` — harness QEMU
  y hoja física; ninguno de los dos prueba MOK todavía.
- `boot/uefi/README.md` — tooling, evidencia con claves desechables y
  pasos restantes para la clave real.
