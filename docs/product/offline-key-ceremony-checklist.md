# Marock Linux — Checklist ejecutable: ceremonia de la clave offline

> **Para Mario, en papel.** Marca cada casilla en orden y no saltes
> ninguna puerta **PARA**. Esta checklist no genera ninguna clave por
> sí misma: la clave real solo la creas tú, offline, el día de la
> ceremonia.
>
> Estado según la ceremonia existente (2026-12-18): todavía no existe
> clave real de release y ninguna release está firmada. Hasta completar
> esta checklist y publicar la huella, todo sigue **unsigned / sin
> firmar**.
>
> Documento normativo y explicación completa:
> [`release-signing-ceremony.md`](release-signing-ceremony.md).
> Registro público posterior:
> [`../../releases/keys/README.md`](../../releases/keys/README.md).

## Alcance: qué clave es y cuál no

- [ ] Entiendo que crearé **una sola clave Ed25519 de release**
      (OpenSSL), para firmar `SHA256SUMS`, `release-metadata.json` y
      el manifiesto de actualización.
- [ ] Entiendo que **no** es la clave MOK/Secure Boot, ni la del
      manifiesto de arranque autenticado, ni una clave personal de
      GitHub/Matrix. No la reutilizaré para otra cosa.
- [ ] Entiendo que la privada nunca entrará en git, CI, GitHub
      Secrets, la máquina de desarrollo, un chat, una foto ni la nube.
- [ ] Entiendo que quien tenga esta clave puede firmar
      actualizaciones para todos los usuarios.

Datos que rellenaré a mano durante la ceremonia:

```text
Fecha:                         ____-____-________
key_id:                        marock-release-________
Huella (64 hex, en papel):     ________________________________________
                               ________________________________________
Máquina / sistema live:        ________________________________________
USB respaldo A (solo genérico):________________________________________
USB respaldo B (solo genérico):________________________________________
Rotación prevista (≈ +2 años): ____-____-________
```

Nunca escribas passphrases ni direcciones exactas en el acta ni en el
repo.

---

## Fase 0 — Ensayo previo (otro día, sin la clave real)

- [ ] Ensayé todo el procedimiento con una clave **dummy**, incluido
      firmar y verificar una release de prueba con
      `scripts/release/sign-release.sh` y
      `scripts/release/verify-release.sh`.
- [ ] Borré la clave dummy al terminar el ensayo.
- [ ] Verifiqué la imagen live que usaré (Tails/Marock live o Linux
      live confiable) por su procedimiento oficial de firma/hashes.
- [ ] Confirmé que el sistema live tiene `openssl`, `cryptsetup`,
      `lsblk`, `rfkill` y `sha256sum`.
- [ ] Tengo una copia del repo en USB para consultar esta checklist y
      el tooling sin red.

**PARA** si nunca has hecho el ensayo: el día de la ceremonia no se
aprende el procedimiento.

## Fase 1 — Materiales y passphrases (antes de arrancar el live)

- [ ] Máquina de ceremonia elegida, idealmente la Lenovo con
      Tails/Marock **live sin persistencia** (amnésico: al apagar no
      queda nada en la máquina).
- [ ] **Dos USB dedicados de respaldo**, nuevos si es posible. Se
      cifrarán con LUKS2 y se quedarán como respaldo.
  - `luksFormat` solo escribe la cabecera, **no** borra el resto del
    USB: si un USB fue usado antes, sobrescríbelo entero antes de la
    ceremonia o no lo uses.
- [ ] Un tercer USB normal, solo para sacar la clave **pública**.
- [ ] Sobres de papel separados y bolígrafo. Esta checklist impresa.
- [ ] Tres passphrases largas, únicas y distintas entre sí:
  1. la de la clave Ed25519;
  2. la del USB de respaldo A;
  3. la del USB de respaldo B.
- [ ] Ninguna passphrase se generó en una web ni está en un gestor de
      contraseñas en línea, un chat o una foto.
- [ ] Cada passphrase irá en un sobre separado, guardado lejos de los
      USB que abre: ningún lugar contendrá un USB junto a las
      passphrases que lo abren. Memorizar al menos una quita un sobre
      de la ecuación.
- [ ] Si pierdo la passphrase de la clave, la clave muere conmigo: no
      hay recuperación.

## Fase 2 — Air-gap (antes de generar nada)

- [ ] Cable Ethernet desconectado.
- [ ] Wi-Fi apagado físicamente si se puede (interruptor/BIOS) o, como
      mínimo, sin conectar a ninguna red. Bluetooth apagado.
- [ ] Arrancé el live **sin desbloquear persistencia**.
- [ ] En terminal, confirmé que no hay red ni radios encendidas:

```sh
ip -brief address
ip -brief link          # ninguna interfaz UP salvo loopback
rfkill list             # wifi/bluetooth: Soft/Hard blocked: yes
openssl version
```

- [ ] Sin IP de mi red, sin interfaces UP salvo loopback y radios
      bloqueadas.

**PARA** si ves una IP de tu red o una radio sin bloquear: desconecta,
bloquea y reinicia el live. Si la máquina toca red con la clave ya en
RAM, esa clave se descarta y la ceremonia se repite con una nueva.

## Fase 3 — Generar la clave (en RAM, ya cifrada)

```sh
umask 077
mkdir -m 700 -p ~/ceremonia && cd ~/ceremonia

# Sustituye el año por el de la ceremonia. Solo en rotación de
# emergencia tras compromiso se usa sufijo, ej. marock-release-2026-r2.
KEY_ID=marock-release-2026
printf '%s\n' "$KEY_ID" > "$KEY_ID.id"

# La privada nace cifrada con tu passphrase: nunca existe en claro.
openssl genpkey -algorithm ed25519 -aes256 -out "$KEY_ID.pem"
chmod 600 "$KEY_ID.pem"
stat -c '%a %n' "$KEY_ID.pem"        # debe decir: 600

# Pública (esta sí sale de la máquina).
openssl pkey -in "$KEY_ID.pem" -pubout -out "$KEY_ID.pub"

# Huella: SHA-256 de la pública en DER, 64 hex.
FP=$(openssl pkey -pubin -in "$KEY_ID.pub" -outform DER \
     | sha256sum | awk '{print $1}')
printf '%s  %s\n' "$FP" "$KEY_ID" | tee "$KEY_ID.fingerprint.txt"
test "${#FP}" -eq 64 && echo "huella OK: 64 hex"
```

- [ ] OpenSSL pidió la passphrase de la clave dos veces y coincidió.
- [ ] `stat` confirmó permisos `600` en el `.pem`.
- [ ] La huella tiene 64 caracteres hexadecimales.
- [ ] Anoté la huella completa en papel y la comparé **dos veces**,
      carácter a carácter, contra la pantalla.

## Fase 4 — Prueba de humo firmar/verificar

```sh
echo "prueba de ceremonia marock" > prueba.txt
openssl pkeyutl -sign -inkey "$KEY_ID.pem" -rawin \
    -in prueba.txt -out prueba.sig
openssl pkeyutl -verify -pubin -inkey "$KEY_ID.pub" \
    -rawin -sigfile prueba.sig -in prueba.txt
# Debe decir: Signature Verified Successfully
```

- [ ] La verificación dijo `Signature Verified Successfully`.

**PARA** si falla: apaga el live (en RAM/tmpfs apagar es el borrado
real; `shred` sobre tmpfs o flash no garantiza nada) y repite desde
cero otro día. Una clave dudosa no se arregla, se descarta.

## Fase 5 — Respaldo A y respaldo B (antes de apagar, sin falta)

Regla: **2 copias cifradas en 2 lugares físicos distintos +
passphrases separadas de ambas**. Haz el bloque completo con el USB A
y repítelo entero con el USB B, cambiando nombre, etiqueta y
passphrase LUKS.

- [ ] Desconecté cualquier otro almacenamiento externo que no sea el
      USB de respaldo que estoy preparando.
- [ ] Identifiqué el dispositivo por modelo, serie y tamaño, **no**
      solo por la letra:

```sh
lsblk -o NAME,SIZE,MODEL,SERIAL,TRAN,MOUNTPOINTS
```

```sh
# Sustituye /dev/sdX por el dispositivo verificado arriba.
# OJO: esto DESTRUYE el contenido de ese USB.
DEV=/dev/sdX
test -b "$DEV" && lsblk -o NAME,SIZE,MODEL,SERIAL,TRAN "$DEV"

# --- USB A (para el B: respaldo-b, MAROCK-KEY-B y su passphrase) ---
sudo cryptsetup luksFormat --type luks2 "$DEV"
sudo cryptsetup open "$DEV" respaldo-a
sudo mkfs.ext4 -L MAROCK-KEY-A /dev/mapper/respaldo-a
sudo mount /dev/mapper/respaldo-a /mnt
sudo cp "$KEY_ID.pem" "$KEY_ID.pub" "$KEY_ID.id" \
        "$KEY_ID.fingerprint.txt" prueba.txt prueba.sig /mnt/
sudo chmod 600 /mnt/"$KEY_ID.pem"

# La copia debe ser byte a byte la clave generada:
sha256sum "$KEY_ID.pem"
sudo sha256sum /mnt/"$KEY_ID.pem"

sync && sudo umount /mnt && sudo cryptsetup close respaldo-a
```

- [ ] USB A: LUKS2 creado con su passphrase, copia hecha y los dos
      hashes del `.pem` coinciden.
- [ ] USB B: repetí todo el bloque (`respaldo-b`, `MAROCK-KEY-B`,
      passphrase distinta) y los dos hashes del `.pem` coinciden.
- [ ] Etiqueté cada USB solo con el `key_id` y la fecha, sin anunciar
      «clave privada» si va a estar a la vista.

**PARA** ante cualquier duda sobre qué dispositivo es `/dev/sdX`, o si
un hash no coincide: no sigas hasta resolverlo. Equivocarte de disco
destruye el disco equivocado.

## Fase 6 — Prueba de restauración (en la misma ceremonia)

Un respaldo no probado no es un respaldo. Vuelve a identificar el
dispositivo con `lsblk` antes de cada apertura; no reutilices la letra
de memoria.

```sh
# --- Restauración desde el USB B ---
lsblk -o NAME,SIZE,MODEL,SERIAL,TRAN,MOUNTPOINTS
DEV=/dev/sdX        # el USB B, verificado por serie/tamaño
sudo cryptsetup open "$DEV" respaldo-b
sudo mount -o ro /dev/mapper/respaldo-b /mnt

# Verificar la prueba guardada con la pública de ese USB:
openssl pkeyutl -verify -pubin -inkey /mnt/"$KEY_ID.pub" \
    -rawin -sigfile /mnt/prueba.sig -in /mnt/prueba.txt

# Firmar un texto nuevo con la privada restaurada y verificarlo:
echo "prueba de restauracion marock" > prueba-restauracion.txt
openssl pkeyutl -sign -inkey /mnt/"$KEY_ID.pem" -rawin \
    -in prueba-restauracion.txt -out prueba-restauracion.sig
openssl pkeyutl -verify -pubin -inkey /mnt/"$KEY_ID.pub" \
    -rawin -sigfile prueba-restauracion.sig \
    -in prueba-restauracion.txt

sudo umount /mnt && sudo cryptsetup close respaldo-b
```

- [ ] USB B reabrió con su passphrase, verificó `prueba.sig` y firmó
      el texto nuevo correctamente.
- [ ] USB A también reabrió con su passphrase y verificó
      `prueba.sig` (repetir el bloque con `respaldo-a`).
- [ ] Ambos USB quedaron desmontados y cerrados (`cryptsetup close`).

**PARA** si un respaldo no abre o no verifica: todavía estás en la
sesión air-gapped y la clave sigue en RAM; rehace esa copia ahora.
Si ya apagaste y solo queda una copia válida, es una emergencia
silenciosa: haz copia nueva en la siguiente sesión air-gapped, sin
esperar a la rotación.

## Fase 7 — Sacar solo la pública y apagar

- [ ] Conecté el USB normal de transferencia e identifiqué su punto
      de montaje con `lsblk`.
- [ ] Copié **solo** lo público:

```sh
DEST=/media/<usuario>/<usb>   # punto de montaje verificado
cp "$KEY_ID.pub" "$KEY_ID.id" "$KEY_ID.fingerprint.txt" "$DEST"/
find "$DEST" -maxdepth 2 -name '*.pem' -print   # debe salir vacío
sync
```

- [ ] El `find` no imprimió ningún `.pem`: la privada no sale más que
      en los dos USB cifrados.
- [ ] Desmonté el USB de transferencia.
- [ ] Guardé USB A y USB B en lugares físicos distintos, y los sobres
      de passphrases en lugares distintos entre sí y de ambos USB.
- [ ] Apagué el live por completo y esperé a que la máquina se
      apagara. La RAM se limpia; lo único que queda son los USB.

## Fase 8 — Acta de ceremonia (sin secretos)

- [ ] Acta en papel completa: fecha, `key_id`, huella completa,
      máquina/sistema usado, número de copias (2) y ubicación
      genérica de cada una («casa», «oficina», nunca la dirección
      exacta), fecha de rotación prevista (≈ +2 años).
- [ ] El acta no contiene ninguna passphrase.

## Fase 9 — Publicación (ya con red, máquina normal)

- [ ] Copié la pública a `releases/keys/marock-release-<año>.pub`.
- [ ] Recalculé la huella desde esa copia y coincide carácter a
      carácter con el acta en papel:

```sh
openssl pkey -pubin -in releases/keys/marock-release-<año>.pub \
    -outform DER | sha256sum
```

- [ ] Rellené la tabla de `releases/keys/README.md`: `key_id`, huella,
      fichero público, fecha de creación, estado `activa`, rotación
      prevista y respaldos (solo número y ubicación genérica).
- [ ] Publiqué la huella en **al menos dos canales independientes**
      (repo + sitio/README del proyecto; idealmente también Matrix).
- [ ] El build fija la pública en la imagen como
      `/etc/marock/release-key.pub` + `/etc/marock/release-key.id`.
      Hasta que ese pin exista en una imagen publicada, las
      actualizaciones siguen fallando cerradas: correcto.
- [ ] Solo desde aquí una release puede decir «firmada». Las
      anteriores siguen unsigned para siempre; no se firman
      retroactivamente como si hubieran nacido firmadas.

**PARA** si la huella publicada no coincide con tu acta: alguien
alteró un canal o hubo un error al copiar. Ninguna release se firma
hasta que acta y canales coincidan carácter a carácter.

## Fase 10 — Primera release firmada (puerta final)

Procedimiento completo de firmado por release en
[`release-signing-ceremony.md`](release-signing-ceremony.md)
(«Firmar cada release»), incluida su checklist manual del manifiesto
(`security_version`, expiración ≤ 6 meses, URLs oficiales, hashes y
tamaños nombre a nombre, línea en `SHA256SUMS` para **cada** binario
publicado — ISO y `.img` — y nombre canónico de la ISO).

- [ ] Firmé offline con `scripts/release/sign-release.sh` usando la
      privada desde un USB de respaldo montado, nunca desde el repo.
- [ ] Verifiqué como lo haría un usuario, con huella confirmada fuera
      de banda y **sin** `--allow-unsigned`:

```sh
scripts/release/verify-release.sh --iso <iso> \
    --dir releases/v<X.Y.Z> \
    --pubkey releases/keys/marock-release-<año>.pub \
    --fingerprint <huella-del-acta> \
    --key-id marock-release-<año>
# Debe terminar: RESULT: verification passed — signed release...
```

- [ ] Solo salieron del air-gap los ficheros firmados (`.sig`,
      `update-manifest.json`, metadata); desmonté el respaldo y
      apagué el live.

## Si algo sale mal

| Situación | Qué hacer |
|---|---|
| La máquina tocó red con la clave en RAM, la prueba de humo falló, o hay duda de qué se copió | Descarta esa clave: apaga el live y repite la ceremonia otro día con clave nueva. No publiques su huella. |
| Sospecha de compromiso tras publicar (USB perdido/robado, passphrase vista) | Para de firmar, avisa por los dos canales + Matrix, marca la clave `revocada` en `releases/keys/README.md`, ceremonia nueva e imagen nueva con pin nuevo. Detalle en la sección «Revocación y emergencias» de la ceremonia. |
| Pérdida sin compromiso (USB destruidos, passphrase olvidada) | Las firmas pasadas siguen válidas; anuncia la pérdida, haz ceremonia nueva y rota. Marca la vieja `perdida/retirada`. |
| Un respaldo falla al probarlo después | Queda una copia: emergencia silenciosa. Copia nueva en la siguiente sesión air-gapped y prueba de restauración. |
| Rotación programada (≈ cada 2 años) | Ceremonia nueva completa, huella nueva publicada como «siguiente», imagen con pin nuevo y corte anunciado. Las imágenes viejas rechazarán manifiestos de la clave nueva: fallan cerradas, no aceptan a ciegas. |

No existe CRL ni «desfirmar» en Ed25519 crudo: revocar es avisar,
rotar y reinstalar. Por eso el respaldo y el cuidado importan más que
cualquier arreglo posterior.

## Cierre

- [ ] Todas las casillas anteriores están marcadas o el motivo de no
      marcarlas quedó anotado en el acta.
- [ ] Ningún secreto quedó en la máquina de ceremonia, el repo, un
      chat, una foto o la nube.

```text
Ejecutada por: Mario
Firma:         ________________________________________
Fecha:         ____-____-________
```
