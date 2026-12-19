# MOK / Secure Boot — flujo guiado de enrolamiento y verificación

Estado: experimental. Hoy **no existe clave real de firma de Marock ni
ninguna MOK enrolada en la Lenovo**, así que hoy no hay protección
Secure Boot que reclamar (ver el aviso en `boot/uefi/README.md` y el
análisis en `docs/product/evil-maid.md`). Este documento describe el
flujo para cuando exista la clave: cómo enrolar el certificado en shim
y cómo verificarlo **con evidencia**, sin afirmar nada antes de tiempo.

La herramienta es el backend
`apps/rootfs/usr/local/lib/marock/mok.py` (CLI incluida; complementa
`boot/uefi/enroll-mok.sh`). A diferencia del script, aquí no hay opción
de saltarse la huella: sin huella esperada fuera de banda no se encola
nada.

## La regla: sin evidencia no se afirma nada

- «Enrolado» solo se afirma si la huella del certificado aparece en
  `mokutil --list-enrolled` (o el DER exacto dentro de la variable EFI
  `MokListRT` de shim) y `mokutil --test-key` no lo contradice. Un
  `--test-key` positivo a solas se reporta **inconcluso**.
- «Protegido» (`protected`) es **siempre False** hoy, incluso con
  `enrolado_verificado`: enrolar la MOK no autentica el `grub.cfg`,
  el cmdline, el initrd ni el squashfs que realmente arrancan, y la
  cadena firmada (GRUB standalone/UKI firmado como único camino de
  arranque) no existe todavía ni está probada en la Lenovo. Secure
  Boot activado según `mokutil --sb-state`, fuera de Setup Mode y con
  huella contrastada fuera de banda es necesario, pero no suficiente
  para afirmar protección anti-evil-maid (gate G-01 sigue abierto).
- Sin UEFI, sin mokutil o sin variables EFI legibles el estado es
  `sin_uefi` / `sin_evidencia`: no se afirma nada en ningún sentido.
  No poder leer algo jamás cuenta como «no enrolado» ni como
  «enrolado».
- Encolar (`mokutil --import`) **no** es enrolar: el cambio ocurre al
  reiniciar, en MokManager. Tras encolar, la herramienta vuelve a leer
  la cola (`--list-new`); si la huella no aparece, reporta que no
  consta encolado aunque mokutil saliera con código 0.

Estados que devuelve `status` (código de salida entre paréntesis):
`enrolado_verificado` (0; prueba enrolamiento + Secure Boot activado,
**no** una cadena de arranque protegida: `protected` sigue False),
`sb_activado_no_enrolado`, `enrolamiento_en_cola`,
`enrolado_sb_desactivado`, `enrolado_sin_huella_verificada`,
`enrolado_borrado_en_cola`, `borrado_en_cola`, `sb_desactivado*` (1) y
`sin_uefi`, `sin_evidencia`, `inconcluso`, `huella_no_coincide` (2).

## Antes de empezar (requisitos, en orden)

1. **Clave real creada offline** con `boot/uefi/generate-mok-key.sh`
   (nunca en el repo, la ISO ni CI) y su huella SHA-256 publicada por
   un canal fuera de banda: notas de release verificadas en otro
   dispositivo, tarjeta impresa, etc. El `.cer` del propio USB no
   prueba nada: quien cambie el USB puede cambiar el certificado.
2. **Binarios firmados con esa clave** (GRUB stage-0 y/o UKI, ver
   `boot/uefi/README.md`). Enrolar la MOK solo hace que shim acepte
   binarios firmados con ella; no firma nada por sí solo ni impone
   dm-verity. El UKI es por instalación: su cmdline embebido debe
   llevar `marock.mode=secure`, el `marock.system_uuid` real (no
   cero) de esa USB y `marock.require_verity=1` +
   `marock.require_manifest=1`, o el initramfs Secure muere cerrado;
   `build-uki.sh`/`verify-uki.sh` lo exigen y `cmdline.example` es
   una plantilla con marcador a sustituir, no un cmdline arrancable.
3. **BitLocker**: si Windows con BitLocker convive en el disco interno,
   ten a mano la clave de recuperación de 48 dígitos o suspende
   BitLocker en Windows antes de tocar Secure Boot o enrolar/borrar
   una MOK. El cambio de política de arranque (PCR 7) puede disparar
   la recuperación en el siguiente arranque de Windows. La herramienta
   exige aceptar este aviso (`--bitlocker-ack`); no puede comprobar el
   estado de BitLocker desde Linux.
4. **Vía alternativa de arranque** conocida (menú F12, USB confiable)
   por si Marock deja de arrancar tras el cambio.

## Paso 1 — Firmware de la Lenovo (IdeaPad L340-15API)

Los nombres exactos de menú pueden variar según la versión de
firmware; si tu pantalla difiere, manda lo que veas, no esta lista.

1. Apaga la Lenovo. Entra en la configuración del firmware con **F2**
   (pulsado repetidamente al encender) o con el **botón Novo**
   (orificio lateral) → BIOS Setup.
2. En **Boot**: Boot Mode = **UEFI** (nada de Legacy/CSM). Sin arranque
   UEFI no hay variables EFI que leer y el flujo se detiene.
3. En **Security**: Secure Boot = **Enabled**. Deja las claves de
   fábrica (Microsoft UEFI CA en `db`): **no** uses «Clear Secure Boot
   Keys» ni entres en Setup Mode; eso desactivaría la autenticación
   que se pretende ganar.
4. Guarda con **F10** y reinicia. Con **F12** eliges el USB sin cambiar
   el orden permanente.
5. Arranca un Linux confiable vía UEFI (el propio Marock Normal o un
   live confiable) y comprueba el punto de partida:

   ```sh
   python3 /usr/local/lib/marock/mok.py status \
     --cer marock-mok.cer \
     --expected-fingerprint <huella publicada fuera de banda>
   ```

   Lo esperado antes de enrolar: `sb_activado_no_enrolado`. Si sale
   `sb_desactivado*`, vuelve al firmware; si sale `sin_evidencia` o
   `inconcluso`, diagnostica (¿arrancó en Legacy? ¿falta mokutil?
   ¿shim presente?) antes de seguir. `plan` muestra el flujo completo
   con cada paso marcado según la evidencia actual.

## Paso 2 — Encolar el enrolamiento

Como root, en una terminal interactiva (mokutil pedirá la contraseña
de un solo uso por la terminal; la herramienta no la recibe ni la
guarda, y nunca va en argv):

```sh
sudo python3 /usr/local/lib/marock/mok.py enroll \
  --cer marock-mok.cer \
  --expected-fingerprint <huella publicada fuera de banda> \
  --confirm ENROLL --bitlocker-ack
```

Puertas fail-closed, todas antes de tocar variables EFI: confirmación
`ENROLL`, aviso BitLocker aceptado, huella presente y coincidente,
root, arranque UEFI, certificado X.509 DER legible y no caducado,
Secure Boot constando activado y evidencia no contradictoria. Si ya
consta enrolado o en cola, no re-encola.

La contraseña que pide mokutil es **de un solo uso**, solo para
MokManager en el siguiente reinicio: que no sea la contraseña de
arranque/LUKS ni ninguna reutilizada en otro sitio.

Al terminar debe decir que quedó **encolado y evidenciado en la cola**
— todavía no enrolado.

## Paso 3 — MokManager al reiniciar

1. Reinicia. Antes del sistema debe aparecer **MokManager** (pantalla
   azul de shim). Si no aparece, shim/`mmx64.efi` falta o el firmware
   arrancó otra entrada: para y diagnostica; **no desactives Secure
   Boot como atajo**. La petición sigue en cola
   (`mokutil --list-new`) y se puede cancelar antes de reiniciar con
   la acción `revoke-import` (confirmación `REVOKE`).
2. En MokManager: **Enroll MOK → Continue → Yes →** contraseña de un
   solo uso **→ Reboot**.

## Paso 4 — Verificar con evidencia

```sh
python3 /usr/local/lib/marock/mok.py status \
  --cer marock-mok.cer \
  --expected-fingerprint <huella publicada fuera de banda>
echo $?   # 0 solo si enrolado_verificado
```

Solo `enrolado_verificado` (salida 0) permite afirmar «MOK enrolada
con Secure Boot activado» en esa máquina — y nada más: ni «arranque
protegido» ni «anti-evil-maid cerrado», porque `protected` sigue
False hasta que la cadena firmada sea el camino real de arranque y
esté probada en hardware. Cualquier otro estado se reporta tal
cual, sin redondear a «casi». La misma regla aplica a
`boot/uefi/enroll-mok.sh --status`: su `--test-key` positivo se
reporta inconcluso a solas, el veredicto de evidencia sale de la
huella (SHA1 o SHA-256) presente en `--list-enrolled`, y el script se
niega a encolar en Setup Mode o con un certificado caducado o aún no
válido. Tras encolar import/delete, el script relee
`--list-new`/`--list-delete` y solo reporta éxito si la huella consta
en la cola; un `mokutil` con salida 0 sin esa evidencia es un fallo,
no un enrolamiento encolado. En el lado de construcción,
`make-stage0.sh` además exige que el UKI firmado pase
`verify-uki.sh` (secciones + contrato `marock.*` sin duplicados,
secretos ni overrides de debug): firma válida con cmdline
equivocado no entra en el stage-0, y el UKI se instala como
`EFI/marock/marock-secure.efi`, que es el nombre que chainloada la
entrada Secure de `boot/grub/grub.cfg`.

**Primera prueba real**: arranca Marock Secure Mode desde el menú F12
con Secure Boot aún activado y llega al prompt de contraseña de
arranque. Guarda foto/log en el reporte de hardware. Hasta esa
evidencia, y hasta que el stage-0 firmado sea el único contenido de la
ESP, siguen prohibidos los claims de «arranque verificado» /
«anti-evil-maid» cerrado (gates en `docs/product/evil-maid.md`).

## Rollback y revocación

- **Cancelar una cola** sin reiniciar: `revoke-import` /
  `revoke-delete` con `--confirm REVOKE` (root). Ojo: mokutil cancela
  **toda** la cola de ese tipo, no un certificado concreto; por eso,
  si pasas `--cer`, la herramienta exige que ese certificado conste en
  la cola antes de tocar nada, y verifica después que ya no consta.
- **Borrar una MOK enrolada**: acción `delete` con
  `--confirm DELETE --bitlocker-ack` y la huella fuera de banda;
  reinicia y en MokManager: **Delete MOK → Continue → Yes →**
  contraseña de un solo uso **→ Reboot**; verifica con `status`.
  Después, los binarios firmados con esa clave serán rechazados con
  Secure Boot activado: es el efecto buscado, no un fallo.
- **Clave comprometida o perdida**: borra el certificado viejo en cada
  máquina, genera una clave nueva offline, re-firma GRUB/UKI, publica
  la huella nueva fuera de banda y re-enrola. No hay arreglo silencioso
  ni lista de revocación que shim consulte más allá del borrado.

## Qué no hace esta herramienta

- No genera claves, no firma binarios y no construye el stage-0
  (`boot/uefi/` es ese pipeline, probado solo con claves desechables).
- No prueba que el GRUB/UKI instalados estén firmados con la MOK ni
  que dm-verity esté impuesto en la ruta Secure.
- No toca el wizard de primer arranque ni `marock-control`: es un
  backend/CLI aparte, para integrarlo en la GUI cuando Mario lo pida.
- No comprueba BitLocker, no cambia ajustes del firmware y no
  desactiva Secure Boot nunca como «solución».

Tests: `tests/apps/test_mok.py` (stubs de mokutil/openssl y variables
EFI en directorios temporales; ningún test toca EFI real).
