# Marock Linux — Ceremonia de la llave de release (Mario, offline)

> **Estado honesto (2026-12-18): todavía NO existe llave de release y
> ninguna release está firmada.** Este documento es el procedimiento
> para crearla. Hasta que Mario lo ejecute y la huella quede registrada
> en `releases/keys/README.md`, toda release se etiqueta **unsigned /
> sin firmar** y la app de actualizaciones falla cerrada. Nadie más
> (ningún agente, ninguna CI) debe generar esta llave.

## Qué se firma y con qué (una sola llave)

Una única llave **Ed25519 (OpenSSL, firma cruda de 64 bytes)** firma:

| Artefacto | Firma | Quién verifica |
|---|---|---|
| `SHA256SUMS` | `SHA256SUMS.sig` | usuario con `scripts/release/verify-release.sh` |
| `release-metadata.json` | `release-metadata.json.sig` | idem |
| manifiesto de actualización | `signature_b64` dentro de `update-manifest.json` | `updates.py` en la imagen |

Decisión registrada: **no** GPG y **no** minisign para releases. Eran
propuestas en documentos viejos; `updates.py` ya verifica Ed25519 con
OpenSSL en la imagen, y una sola llave = una sola ceremonia, un solo
respaldo, una sola rotación que cuidar. Quien tenga esta llave puede
firmar actualizaciones para todos los usuarios: es la llave del
producto.

Esta llave **no** es: la llave MOK/Secure Boot, ni la del manifiesto
de arranque autenticado (`encryption/authenticated-boot/`), ni tu
llave personal de GitHub/Matrix. No reutilizarla para otra cosa.

Identidad de la llave:

- `key_id`: `marock-release-<año>` (ej. `marock-release-2026`). El
  tooling acepta sufijo de emergencia el mismo año
  (`marock-release-2026-r2`) para rotar tras un compromiso sin
  esperar al año siguiente; úsalo solo en ese caso y regístralo.
- Huella: SHA-256 de la pública en DER, 64 hex. Es el ancla de
  confianza: los usuarios la confirman por un canal independiente.
- La pública vive en `releases/keys/marock-release-<año>.pub` y se
  fija en la imagen como `/etc/marock/release-key.pub` +
  `/etc/marock/release-key.id` (el `key_id` en texto plano).
- La privada **nunca** entra a git, CI, GitHub Secrets, esta máquina
  de desarrollo, un chat, una foto ni la nube. Sin excepciones.

## Antes de empezar (preparación, con red si hace falta)

1. Elige la máquina de ceremonia: idealmente tu Lenovo arrancando
   Tails/Marock **live sin persistencia** (amnésico: al apagar, no
   queda nada), o cualquier Linux live verificado. La privada solo
   existirá en RAM y en los USB de respaldo.
2. Prepara **dos USB dedicados** que se quedarán como respaldo
   (se cifran con LUKS en la ceremonia) y un sobre de papel.
3. Prepara la passphrase de la llave: larga, única, memorizable o
   anotada **solo** en el sobre de papel. No la generes en una web ni
   la guardes en el gestor de contraseñas en línea. Si la pierdes, la
   llave muere contigo (ver «Pérdida» abajo).
4. Ten a mano este repo (copia en USB) para usar
   `scripts/release/sign-release.sh` en el ensayo final. Verifica que
   `openssl version` responde en el sistema live.
5. Apaga el Wi-Fi **físicamente** si puedes (interruptor/BIOS) o no
   conectes red alguna; desconecta el cable Ethernet. La ceremonia es
   air-gapped: si la máquina tocó red con la llave en RAM, repite la
   ceremonia con llave nueva.
6. **Ensaya antes con una llave dummy** en tu máquina normal (nunca
   la de verdad): genera una Ed25519 de juguete, corre
   `sign-release.sh --dry-run` y un firmado/verificado completo
   sobre una copia de release de prueba, y bórrala. El día de la
   ceremonia no se aprende el procedimiento; un error de tecleo con
   la llave real no tiene «deshacer».
7. Verifica la imagen live que usarás (firma/hashes de Tails por su
   procedimiento oficial) **antes** de la ceremonia: una máquina de
   ceremonia comprometida captura passphrase y llave sin dejar
   rastro, y ningún paso posterior lo detecta.

## Ceremonia paso a paso (air-gapped, ~30 min)

En el sistema live, sin red, terminal:

```sh
# 0. Confirmar que no hay red: sin IP no basta (Wi-Fi asociado sin
#    DHCP o Bluetooth activo también son radios encendidas)
ip -brief address
ip -brief link          # ninguna interfaz UP salvo loopback
rfkill list             # wifi/bluetooth: Soft/Hard blocked: yes
#    Si ves una IP de tu red o una radio sin bloquear: PARA.
#    Desconecta/bloquea y reinicia el live.

# 1. Directorio de trabajo en RAM, permisos cerrados
umask 077
mkdir -p ~/ceremonia && cd ~/ceremonia

# 2. Generar la llave Ed25519 YA cifrada con tu passphrase.
#    Nunca existe un archivo con la privada en claro.
openssl genpkey -algorithm ed25519 -aes256 \
    -out marock-release-2026.pem
chmod 600 marock-release-2026.pem
#    Te pedirá la passphrase dos veces. Es la del sobre de papel.

# 3. Exportar la pública (esta sí sale de la máquina)
openssl pkey -in marock-release-2026.pem -pubout \
    -out marock-release-2026.pub

# 4. Huella: anótala en papel y compárala dos veces
openssl pkey -pubin -in marock-release-2026.pub -outform DER \
    | sha256sum
#    64 hex. Esta es LA huella que se publica.

# 5. Prueba de humo: firmar y verificar un texto de prueba
echo "prueba de ceremonia marock" > prueba.txt
openssl pkeyutl -sign -inkey marock-release-2026.pem -rawin \
    -in prueba.txt -out prueba.sig
openssl pkeyutl -verify -pubin -inkey marock-release-2026.pub \
    -rawin -sigfile prueba.sig -in prueba.txt
#    Debe decir: Signature Verified Successfully
```

Si el paso 5 falla, no sigas: apaga el live (en RAM/tmpfs apagar es
el borrado real; `shred` sobre tmpfs o flash no garantiza nada) y
repite desde cero otro día. Una llave dudosa no se arregla, se
descarta.

### Respaldo (antes de apagar, sin falta)

La regla: **2 copias cifradas en 2 lugares físicos distintos +
passphrase separada de ambas**. Una sola copia es perder la llave el
día que ese USB muera.

```sh
# Para cada USB de respaldo (repetir con el segundo):
#   0. Identifica el dispositivo por modelo/serie/tamaño, no por
#      letra: equivocarte aquí destruye el disco equivocado.
lsblk -o NAME,SIZE,MODEL,SERIAL,TRAN,MOUNTPOINTS
#   1. Cifrarlo con LUKS2 (passphrase distinta a la de la llave y
#      distinta entre los dos USB; van a sobres separados, abajo).
#      OJO: luksFormat solo escribe la cabecera, NO borra el resto
#      del USB. Usa USB nuevos, o sobrescribe el dispositivo entero
#      antes (en la preparación, con red si hace falta) si fue usado.
sudo cryptsetup luksFormat --type luks2 /dev/sdX
sudo cryptsetup open /dev/sdX respaldo
sudo mkfs.ext4 -L MAROCK-KEY-BACKUP /dev/mapper/respaldo
sudo mount /dev/mapper/respaldo /mnt
sudo cp marock-release-2026.pem marock-release-2026.pub /mnt/
sudo cp prueba.txt prueba.sig /mnt/        # para probar restauración
echo "marock-release-2026" | sudo tee /mnt/marock-release-2026.id
sudo chmod 600 /mnt/marock-release-2026.pem
#   2. Verifica que la copia es byte a byte la llave generada:
sudo sha256sum marock-release-2026.pem /mnt/marock-release-2026.pem
#      (los dos hashes deben coincidir; si no, PARA y repite)
sync && sudo umount /mnt && sudo cryptsetup close respaldo
```

- Etiqueta cada USB solo con el `key_id` y la fecha (nada de
  «llave privada Marock» en letras grandes si va a estar a la vista).
- Guarda los USB en lugares distintos (ej. casa y otro sitio seguro).
  Passphrases en **sobres separados en lugares distintos entre sí y
  de los USB**: ningún lugar debe contener un USB junto a las
  passphrases que lo abren (un solo robo no debe bastar). Memorizar
  al menos una passphrase quita un sobre de la ecuación.
- **Prueba de restauración obligatoria en la misma ceremonia**: monta
  el segundo USB, verifica `prueba.sig` con la pública de ese USB y
  firma un texto nuevo con la privada restaurada. Un respaldo no
  probado no es un respaldo.
- Copia **solo la pública** (`.pub` + huella en papel) a un USB normal
  para sacarla de la máquina air-gapped. La privada no sale más que
  en los USB cifrados.
- Apaga el live. La RAM se limpia; lo único que queda son los USB.

### Acta de ceremonia (sin secretos)

Anota en papel y luego en `releases/keys/README.md`: fecha, `key_id`,
huella completa, máquina/sistema usado, número de copias de respaldo
y su ubicación genérica («casa», «oficina» — no la dirección exacta en
el repo), y fecha de rotación prevista (ver abajo). Nada de
passphrases en el acta.

## Publicación de la pública (ya con red, en tu máquina normal)

1. Copia `marock-release-2026.pub` a `releases/keys/` en el repo.
2. Rellena la tabla de `releases/keys/README.md` (key_id, huella,
   fechas, estado `activa`).
3. Publica la huella en **al menos dos canales independientes**
   (repo + sitio/README del proyecto; idealmente también tu Matrix).
   Si un canal cae o es comprometido, el otro delata la huella falsa.
4. Fija la pública en la imagen: el build debe instalar
   `/etc/marock/release-key.pub` y `/etc/marock/release-key.id`.
   Hasta que ese pin exista en una imagen publicada, las
   actualizaciones siguen fallando cerradas — correcto.
5. A partir de aquí, y solo desde aquí, una release puede decir
   «firmada». Las anteriores siguen siendo unsigned para siempre;
   no se firman retroactivamente como si hubieran nacido firmadas
   (si se firman los hashes viejos, se dice la fecha real de firma).

## Firmar cada release (Mario, offline, ~10 min)

1. CI construye los artefactos y `SHA256SUMS` +
   `release-metadata.json` (sin firmar; CI nunca firma).
2. Revisa en tu máquina normal: versión, hashes contra el log de CI,
   notas de release honestas. Prepara el manifiesto de actualización
   (`docs/product/updates.md`) y pasa esta checklist manual: el
   tooling **no** valida estos puntos y tu firma los avalaría igual.
   - [ ] `security_version` mayor que el de la release firmada
         anterior (el código acepta igual al suelo; la política es
         subir siempre, nunca reutilizar para artefactos distintos)
   - [ ] `expires_utc` ≤ 6 meses desde `released_utc`, y
         `released_utc` no está en el futuro
   - [ ] URL de artefactos y `notes_url` apuntan al repo oficial
         (cualquier `https://` pasa el validador)
   - [ ] `sha256` y `size` de cada artefacto del manifiesto
         coinciden con `SHA256SUMS` y con el fichero real
         (`sha256sum` + `stat -c %s`), nombre a nombre
   - [ ] canal correcto (`stable` sin versión prerelease) y
         `tails_base` real de la imagen
   - [ ] `SHA256SUMS` contiene una línea por **cada binario
         publicado** (ISO **y** `.img` instalador, el artefacto que
         el usuario flashea). `make-release.sh` solo escribe la
         línea de la ISO: la del `.img` se añade a mano
         (`sha256sum <img> >> SHA256SUMS`) y se re-verifica contra
         el fichero real antes de firmar. Un `.img` sin línea queda
         sin autenticar aunque la release lleve firma válida, y
         ningún paso del tooling lo detecta por ti
   - [ ] la ISO lleva el nombre canónico
         (`marock-linux-<versión>-tails<upstream>-x86_64.iso`)
         desde antes de `make-release.sh`; con el nombre de build
         el cruce nombre↔versión/upstream de sign/verify no aplica
3. Lleva en USB a la máquina air-gapped: el directorio de release,
   el manifiesto y este repo. Monta el USB de respaldo de la llave.
4. Firma (OpenSSL pedirá la passphrase por cada firma):

   ```sh
   scripts/release/sign-release.sh \
       --dir releases/v<X.Y.Z> \
       --key /mnt/respaldo/marock-release-2026.pem \
       --key-id marock-release-2026 \
       --pubkey releases/keys/marock-release-2026.pub \
       --update-manifest manifest.json
   ```

   El script se niega si la llave está dentro del repo, con permisos
   abiertos, si no es Ed25519, si la pública no coincide, o si el
   directorio ya estaba firmado. Si algo falla a mitad, no publica
   nada: los originales quedan intactos.
5. Verifica como lo haría un usuario, en la misma sesión:

   ```sh
   scripts/release/verify-release.sh --iso <iso> \
       --dir releases/v<X.Y.Z> \
       --pubkey releases/keys/marock-release-2026.pub \
       --fingerprint <huella-del-acta> \
       --key-id marock-release-2026
   # Debe terminar: RESULT: verification passed — signed release...
   ```

6. Saca en USB solo lo firmado (`.sig`, `update-manifest.json`,
   metadata) y publícalo junto a los artefactos. Desmonta el respaldo
   y apaga el live.

> `--allow-unsigned` en `verify-release.sh` existe solo para las
> builds experimentales previas a esta ceremonia: comprueba hashes y
> consistencia de metadata, **no** autenticidad (quien reemplace la
> descarga reemplaza también los hashes). Nunca lo uses ni lo
> recomiendes para una release que se anuncie firmada; sin
> `--pubkey` + `--fingerprint` confirmados fuera de banda no hay
> verificación de origen, diga lo que diga el hash.

## Rotación (programada, sin emergencia)

Ed25519 crudo no tiene fecha de caducidad interna: la rotación es por
calendario y disciplina. **Cada ~2 años**, o antes si cambia quién
custodia la llave:

1. Ceremonia nueva completa → `marock-release-<año-nuevo>`, huella y
   respaldos nuevos. La vieja no se borra todavía.
2. Publica la huella nueva por los dos canales, marcada «siguiente»,
   y anuncia la fecha de corte en las notas de release.
3. Imagen nueva con el pin nuevo (`release-key.pub` + `.id` nuevos).
   El último manifiesto firmado con la llave vieja anuncia la
   transición (key_id + huella nuevos en las notas enlazadas).
4. Desde el corte, todo se firma con la nueva. La vieja pasa a estado
   `retirada` en `releases/keys/README.md`; su pública se queda en el
   repo para verificar releases históricas.
5. Límite honesto: las imágenes viejas solo confían en el pin viejo y
   rechazarán manifiestos de la llave nueva (fallan cerradas, no
   aceptan a ciegas). Esos usuarios actualizan reinstalando desde una
   imagen nueva verificada por huella. No hay rotación silenciosa.

## Revocación y emergencias

No existe CRL ni «desfirmar» en Ed25519 crudo: revocar es **avisar,
rotar y reinstalar**. El aviso no llega a imágenes viejas sin red ni
desactiva manifiestos ya firmados: para un equipo con el pin viejo,
un manifiesto del atacante con la llave comprometida verifica hasta
su `expires_utc`. Esa es la razón práctica del tope manual de 6
meses de expiración y de subir `security_version` siempre. Por eso
el respaldo y el cuidado importan más que cualquier arreglo
posterior.

| Escenario | Qué hacer |
|---|---|
| **Sospecha de compromiso** (USB perdido/robado, passphrase vista, máquina de ceremonia tocó red) | Trátala como comprometida. 1) Para de firmar y de publicar releases. 2) Aviso inmediato por los dos canales independientes + Matrix: «key_id X comprometida desde <fecha>, no confíes en firmas nuevas de esa llave». 3) Marca `revocada` en `releases/keys/README.md` con fecha. 4) Ceremonia nueva + imagen nueva con pin nuevo. 5) Los usuarios reinstalan desde imagen verificada por la huella **nueva** confirmada fuera de banda; los manifiestos viejos no se aceptan aunque la firma «verifique». 6) Sube `security_version` y publica postmortem honesto. |
| **Pérdida sin compromiso** (USBs destruidos, passphrase olvidada, sin sospecha de robo) | No puedes firmar más con esa llave, pero las firmas pasadas siguen siendo válidas. Anuncia la pérdida, haz ceremonia nueva, rota como en la sección anterior (sin la urgencia del aviso de compromiso) y marca la vieja `perdida/retirada`. |
| **Un respaldo falla** al probarlo | Queda una copia: es emergencia silenciosa. Haz copia nueva en la siguiente sesión air-gapped y prueba restauración. No esperes a la rotación. |
| **Huella publicada no coincide** con tu acta | Para todo. Alguien alteró un canal o cometiste un error al copiar. Corrige por el canal que sí controlas y avisa; ninguna release se firma hasta que acta y canales coincidan carácter a carácter. |

## Checklist imprimible

- [ ] Ensayo dummy hecho otro día; imagen live verificada
- [ ] Live sin persistencia, sin red ni radios (`ip -brief link`,
      `rfkill list` bloqueado)
- [ ] `umask 077`, llave generada con `-aes256`, `chmod 600`
- [ ] Huella anotada en papel y comparada dos veces
- [ ] Prueba firmar/verificar OK
- [ ] 2 USB LUKS2 con la llave (hash de copia verificado), en
      lugares distintos
- [ ] Passphrases en sobres separados, lejos de ambos USB
- [ ] Restauración probada desde el segundo USB
- [ ] Solo la pública salió en USB normal
- [ ] Live apagado; acta escrita (sin secretos)
- [ ] Pública + huella publicadas en repo y segundo canal
- [ ] Pin en imagen (`release-key.pub` + `.id`) antes de anunciar
      actualizaciones firmadas
