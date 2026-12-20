# Marock Linux — Diseño de sincronización BOOT/SYSTEM sin BORRAR

> Estado honesto: **diseño, no implementación.** Marock sigue siendo
> `0.3.0-experimental`, sin release firmada y sin etiqueta «stable».
> Hoy no existe ningún mecanismo de sync: tras reflashear una imagen
> nueva, Secure Mode sigue arrancando el kernel/initrd/squashfs
> copiados en el aprovisionamiento original, y la única vía en código
> para actualizarlos es reaprovisionar con `BORRAR` + `CREATE`,
> destruyendo BOOT/SYSTEM (y PERSIST si existía como partición
> interrumpida). Este documento audita ese flujo y especifica un sync
> seguro que preserve contraseña de arranque, keyfile de SYSTEM,
> clave de firma por instalación, slots de recuperación y
> persistencia. Nada de lo aquí descrito debe anunciarse como
> existente hasta pasar los gates de la §9.

## 1. Auditoría del flujo actual

### 1.1 Layout y origen de cada pieza

La imagen instaladora (`build/scripts/make-installer-image.sh`) lleva
p1 `MAROCK-ESP` (FAT32, shim/GRUB upstream + `grub.cfg` de Marock sin
firmar) y p2 `MAROCKLIVE` (FAT32, `live/vmlinuz`, `live/initrd.img`
con el overlay Marock —wizard, secure-unlock, cryptsetup/
veritysetup/openssl, módulos dm-crypt/dm-verity y el rootfs de apps—,
`live/filesystem.squashfs` y `marock/manifest.json`). El resto del
stick queda libre.

El wizard TTY (`build/installer/initramfs-overlay/usr/bin/marock-wizard`,
invocado desde `scripts/init-premount/0050-marock` solo con
`marock.mode=setup`) crea en ese espacio libre:

| Partición | Contenido | Origen |
|---|---|---|
| p3 `MAROCK-BOOT` LUKS2, 512 MiB, ext2 | `vmlinuz`, `initrd.img`, `marock-key.cpio.gz` (keyfile aleatorio de SYSTEM de 64 B + pubkey Ed25519 por instalación), `grub/grub.cfg` bloqueado, `marock-verity-signing.key` (0600, solo aquí), `marock-verity.pubkey.pem`, `security-policy.json` | Copia verificada por tamaño+SHA-256 desde MAROCKLIVE (`copy_verified`, wizard:1211-1214); clave generada en el acto sobre BOOT |
| p4 `MAROCK-SYSTEM` LUKS2, 4096 MiB, ext2 | `live/filesystem.squashfs` (con padding a bloques de 4096), `live/filesystem.verity`, `manifest` + `manifest.sig` (manifiesto v2) | Copia desde MAROCKLIVE; árbol dm-verity y firma generados en el acto (`verity_provision`, wizard:699-850) |
| p5 `MAROCK-PERSIST` LUKS2 (opcional, off por defecto) | Persistencia con frase propia | Creada vacía; el wizard no la vuelve a tocar |

Al final, el wizard reescribe en la ESP el placeholder
`MAROCK_BOOT_UUID` por el UUID LUKS de BOOT y escribe el marcador
`marock-provisioned.txt` con `boot_uuid`/`system_uuid`
(wizard:1294-1327). La entrada Secure de la ESP hace
`cryptomount -u <UUID-BOOT>` y `configfile /grub/grub.cfg` dentro de
BOOT; ese menú interno carga `/vmlinuz` + `/initrd.img` +
`/marock-key.cpio.gz` **desde BOOT**, nunca desde MAROCKLIVE
(`write_boot_grub_cfg`, wizard:1419-1444). El gate
`marock-secure-unlock` verifica firma Ed25519 del manifiesto v2
contra la pubkey que viaja en el key-cpio, verifica el árbol
dm-verity completo y solo entonces expone el squashfs; cualquier
fallo apaga sin fallback a Normal.

### 1.2 Qué pasa hoy al reflashear una imagen nueva

Reflashear (Rufus DD / balenaEtcher) reescribe p1+p2 y la tabla GPT
de la imagen; p3/p4/p5 sobreviven intactas más allá del final de la
imagen. Consecuencias exactas en el código actual:

1. **Normal Mode arranca lo nuevo** (kernel/initrd/squashfs de
   MAROCKLIVE). **Secure Mode no puede ni intentarlo**: la ESP nueva
   trae otra vez el placeholder `MAROCK_BOOT_UUID`, así que
   `cryptomount` falla y GRUB vuelve al menú. Si el usuario
   reapunta el UUID a mano, Secure arranca el BOOT/SYSTEM **viejos**
   completos: initrd viejo (con sus bugs, p. ej. los de CI #26/#27),
   squashfs viejo, manifiesto viejo. Normal y Secure quedan en
   versiones distintas sin ningún aviso en pantalla.
2. **Setup detecta p3-p5 sin marcador** (el marcador vivía en la ESP
   reescrita) y lo interpreta como «instalación interrumpida»:
   ofrece `BORRAR` para retirar BOOT/SYSTEM/PERSIST y reaprovisionar
   desde cero (`offer_interrupted_cleanup`, wizard:446-512). Es
   decir: actualizar Secure cuesta hoy la contraseña, el keyfile, la
   clave de firma, los slots de recuperación y —si se borra p5— la
   persistencia. El propio wizard lo advierte cuando el marcador sí
   existe (wizard:463), pero tras reflashear el marcador no existe.
3. **No hay detección de «ya aprovisionado y completo» sin marcador.**
   El wizard no sabe distinguir una instalación completa de una
   interrumpida salvo por el marcador en claro de la ESP. Esa
   distinción es el primer problema que el sync debe resolver sin
   confiar en la ESP (§4.2).

### 1.3 Huecos que condicionan el diseño

- **El payload de MAROCKLIVE no está autenticado.**
  `marock/manifest.json` (make-installer-image.sh:406-416) declara
  versión, base Tails y su SHA-256, pero **no lleva hashes por
  fichero ni firma**. `copy_verified` solo prueba que la copia en
  BOOT/SYSTEM es byte-idéntica a lo que había en MAROCKLIVE, no que
  eso sea una release de Marock. Hoy el wizard firma con la clave
  por instalación «lo que el instalador le entregue» (comentario en
  wizard:699-713): el sync no debe empeorar eso, pero tampoco debe
  disfrazarlo de actualización firmada.
- **No hay clave de release.** La ceremonia offline
  (`docs/product/release-signing-ceremony.md`) no se ha hecho; no hay
  pubkey fijada en la imagen ni en BOOT, y `updates.md` ya documenta
  que el chequeo de actualizaciones falla cerrado por eso. Un sync
  «verificado por firma» es imposible hoy; el diseño separa el
  bootstrap experimental de la fase anclada (§3).
- **`verity_provision` no es reutilizable tal cual para sync:**
  rechaza cualquier salida preexistente y **genera un par de claves
  nuevo** en BOOT. El sync debe firmar con la clave por instalación
  **existente** (si rotara en silencio, la pubkey del key-cpio y
  cualquier huella anotada por el usuario dejarían de cuadrar) y
  escribir salidas staged junto a las canónicas.
- **Manifiesto v2 rígido:** `marock-secure-unlock` exige exactamente
  14 claves, rutas fijas `live/filesystem.squashfs` /
  `live/filesystem.verity`, `RELEASE=per-install-1` en la práctica y
  `SECURITY_VERSION >= 1` sin suelo autenticado (anti-rollback
  pendiente, ver `docs/product/dm-verity.md`). El sync necesita
  registrar generación y suelo sin romper el gate de initrds ya
  desplegados (§6.3).
- **BOOT y SYSTEM son ext2 sin journal** (`mke2fs -F -b 4096`, para
  que GRUB lo lea sin sorpresas). No hay atomicidad multi-fichero ni
  recuperación de journal: la atomicidad debe construirse con
  ficheros staged + rename + `sync`/fsync y un estado recuperable,
  asumiendo que un corte puede dejar Secure inarrancable
  temporalmente (fail-closed) pero nunca inseguro ni obligando a
  BORRAR (§7).
- **Espacio A/B no garantizado:** BOOT son 512 MiB y SYSTEM 4096 MiB
  fijos en el aprovisionamiento; el squashfs ronda 1,8 GiB. Guardar
  generación vieja + nueva cabe probablemente en SYSTEM y quizá en
  BOOT según el tamaño real del initrd con el overlay de apps, pero
  **no está medido ni gateado en CI**. El sync debe medir espacio
  libre real y abortar antes de escribir si no cabe la generación
  nueva completa junto a la vieja; nunca borrar la vieja para hacer
  sitio en la v1 del sync.
- **`copy_verified` hashea solo si `sha256sum` existe.** Para sync,
  la ausencia de la herramienta es fallo cerrado (ya lo exige
  `verity_preflight`), no copia sin verificar.

## 2. Principios y no-objetivos

1. **Sin BORRAR, sin reaprovisionar.** El sync no crea ni borra
   particiones, no reformatea, no cambia UUIDs LUKS, no toca slots
   (contraseña, recuperación), no rota el keyfile de SYSTEM ni la
   clave de firma por instalación, y **no abre ni pide la frase de
   PERSIST**: p5 se comprueba por partlabel y no se toca.
2. **Pre-OS, en TTY, con confirmación explícita.** Nada de sync desde
   la sesión GNOME/Normal (una sesión comprometida no debe capturar
   la contraseña de arranque ni escribir BOOT) ni auto-sync al
   arrancar. La palabra de confirmación es `SINCRONIZAR`, distinta
   de `BORRAR`/`CREATE`, tras mostrar versión y hashes (§5).
3. **Fail-closed y recuperable.** Todo fallo antes del commit deja
   la generación vieja arrancable. Todo fallo durante el commit deja
   Secure apagando (nunca arrancando a medias ni cayendo a Normal
   como si fuera Secure) y el sync reanudable/revertible desde
   Setup sin perder persistencia.
4. **Honestidad de confianza.** Hash ≠ origen. Sin firma de release
   verificable contra un ancla que el payload no controle, la UI dice
   «origen NO verificado» con esas palabras (§3).
5. **No-objetivos:** actualizar la ESP más allá de reapuntar el UUID
   de BOOT y restaurar el marcador; cambiar tamaños de partición;
   migrar a UKI/MOK (gates separados); descargar nada por red (la
   fuente es el MAROCKLIVE ya flasheado en el mismo stick).

## 3. Modelo de confianza: dos fases, sin teatro

El problema de fondo: el código que verificaría el payload nuevo
vive en el propio payload nuevo (initrd de MAROCKLIVE, en claro, con
`grub.cfg` de ESP sin firmar). Quien sustituya MAROCKLIVE sustituye
también al verificador y puede capturar la contraseña que el sync
pida. Ningún hash calculado por ese código arregla eso. Por tanto:

### Fase A — Bootstrap (lo único posible para sticks ya aprovisionados)

El sync se ejecuta desde la entrada Setup del MAROCKLIVE nuevo, con
el mismo nivel de confianza que el aprovisionamiento inicial de hoy
(el wizard firma lo que el instalador trae). Para no empeorarlo:

- Se muestran en TTY versión declarada, `security_version` y
  SHA-256 completos de `vmlinuz`, `initrd.img` y
  `filesystem.squashfs` de la fuente, junto al aviso literal de que
  el origen no está verificado por firma y de que debe compararlos
  con los hashes del artefacto que flasheó (CI/release) por un canal
  independiente antes de escribir `SINCRONIZAR`.
- Si existe manifiesto de payload firmado (§6.1) pero la firma no
  verifica, se aborta: **nunca** se degrada de «firmado inválido» a
  «sin firma, adelante» (eso sería un downgrade regalado).
- El resultado se registra como generación `unsigned-bootstrap` en
  el estado de sync dentro de BOOT, para que ninguna superficie lo
  presente después como actualización firmada.

### Fase B — Anclada en BOOT (diseño objetivo)

Una vez que un initrd con agente de sync vive **dentro de BOOT**
cifrado, el sync se lanza desde el menú interno de BOOT
(`marock.mode=sync`, despachado en init-premount igual que
setup/secure, con la misma prohibición de `break=` y de tokens
duplicados). Ese código viejo —autenticado en la práctica por estar
tras el `cryptomount` con la contraseña del usuario— trata
MAROCKLIVE como datos no confiables: monta en solo lectura, **no
ejecuta nada de ahí**, verifica el manifiesto de payload firmado con
la clave offline de release contra la pubkey fijada **en BOOT** en
el aprovisionamiento (o fijada en un bootstrap con huella confirmada
fuera de banda), y solo entonces pide la contraseña de arranque otra
vez para montar BOOT en escritura (GRUB la desbloqueó para cargar el
kernel, pero el initramfs no la conoce; no hay slot keyfile de BOOT
y no se crea uno: sería una copia más del secreto).

La Fase B exige dos cosas que hoy no existen: la ceremonia de clave
offline y fijar su pubkey en BOOT al aprovisionar. Hasta entonces,
solo Fase A, etiquetada como experimental. El primer sync de cada
stick existente será siempre Fase A: es el coste honesto de que el
código viejo no trae agente.

## 4. Detección y verificación previa (sin escribir nada)

### 4.1 Identidad del disco

Reutilizar las defensas del wizard, extendidas a «ya aprovisionado»:
exactamente un MAROCKLIVE y un MAROCKESP (duplicados = abortar),
p1=`MAROCK-ESP`/`MAROCKESP`/vfat, p2=`MAROCK-LIVE`/`MAROCKLIVE`/vfat
del mismo disco, p3=`MAROCK-BOOT`, p4=`MAROCK-SYSTEM`, p5 opcional
=`MAROCK-PERSIST`, **ninguna p6+**, nada del disco montado, identidad
del disco (sectores/modelo/serie/extraíble/UUIDs FAT) registrada y
revalidada inmediatamente antes del commit, como hace
`revalidate_installer`. Cualquier desviación: abortar sin ofrecer
BORRAR en el mismo flujo (mezclar «actualizar» con «destruir» en la
misma pantalla invita al error y a la coacción; BORRAR sigue siendo
el camino separado de instalación interrumpida).

### 4.2 Probar que es una instalación completa, sin confiar en la ESP

El marcador de la ESP puede faltar (reflasheo), sobrar o mentir; no
es ancla de nada. La prueba es criptográfica y en solo lectura:

1. Pedir la contraseña de arranque (sin eco, nunca en argv/cmdline/
   log; fichero temporal en tmpfs 0600, shred al salir, como el
   wizard). Abrir BOOT con ella; si falla, abortar (sin reintentos
   ilimitados ni oferta de BORRAR).
2. Montar BOOT en solo lectura. Inventario por allowlist exacta
   (`vmlinuz`, `initrd.img`, `marock-key.cpio.gz`, `grub/grub.cfg`,
   `marock-verity-signing.key` 0600, `marock-verity.pubkey.pem`,
   `security-policy.json` opcional, más los ficheros de estado/
   generación de §6 si existen): ficheros regulares, sin symlinks,
   tamaños acotados. Extraer de `grub/grub.cfg` el
   `marock.system_uuid` con parseo estricto y comprobar que coincide
   con el UUID LUKS real de p4; preservar literal la línea
   `password_pbkdf2` existente si la hay (el sync no conoce por qué
   regenerarla y en Fase B ni siquiera tiene la contraseña al
   generar el menú).
3. Listar `marock-key.cpio.gz` sin extraer a disco: exactamente
   `marock/system.keyfile` (64 B) y `marock/verity.pubkey.pem`, y la
   pubkey debe ser byte-idéntica a `marock-verity.pubkey.pem` de
   BOOT. Derivar la pubkey desde `marock-verity-signing.key` y
   comprobar que coincide: si la privada no corresponde, firmar el
   manifiesto nuevo produciría un SYSTEM que el gate rechaza; se
   aborta antes de tocar nada.
4. Extraer el keyfile solo a tmpfs 0600, abrir SYSTEM, montar en
   solo lectura y verificar el estado viejo completo: firma del
   manifiesto v2 con la pubkey de BOOT, tamaños exactos y
   `veritysetup verify` completo del squashfs viejo. Esto distingue
   «instalación completa» de «interrumpida a medias» mejor que
   cualquier marcador. Si la verificación vieja falla: abortar sin
   escribir; el diagnóstico dice qué falló y que el camino es
   revisar/BORRAR por separado, no sincronizar encima de un estado
   roto.

Solo tras 1-4 se conoce la generación actual (hashes de
kernel/initrd/squashfs canónicos) y se puede ofrecer sync. Si los
hashes de la fuente ya coinciden con los canónicos, el sync es
idempotente: no reescribe BOOT/SYSTEM y se limita a reparar la ESP
(§5.6) si hace falta.

## 5. Algoritmo de sync (fail-closed por fases)

### 5.1 Preflight de la fuente (solo lectura)

- Montar MAROCKLIVE `ro,nosuid,nodev,noexec`. Allowlist:
  `live/vmlinuz`, `live/initrd.img`, `live/filesystem.squashfs`,
  `marock/manifest.json`, `marock/security-policy.json` y, cuando
  exista, `marock/payload-manifest.txt` + `.sig` (§6.1). Ficheros
  regulares, sin symlinks, tamaños > 0 y acotados por el presupuesto
  de su partición destino.
- Herramientas obligatorias antes de cualquier escritura:
  `cryptsetup`, `veritysetup`, `openssl` con Ed25519, `sha256sum`,
  `od`, `cpio`, `gzip` (extender `verity_preflight`; sin alguna, no
  se sincroniza).
- Calcular SHA-256 y tamaño de los tres ficheros de payload.
  Coherencia kernel/initrd/squashfs: los módulos dm-* del initrd se
  extraen del squashfs en build y deben casar con `vmlinuz`; esa
  coherencia la garantiza el manifiesto de payload firmado
  (`kernel_release` + hashes) en Fase B. En Fase A sin firma, el
  sync no puede probarla y lo dice; no inventa un chequeo parcial
  que parezca prueba.
- Anti-rollback: `security_version` de la fuente < suelo registrado
  en BOOT (§6.3) = abortar aunque la firma sea válida. Igual al
  suelo con hashes distintos = permitido solo con confirmación
  explícita reforzada (es el caso real de iterar CI sobre la misma
  `0.3.0-experimental`), mostrando que no hay protección
  anti-rollback entre builds de igual `security_version`. Nunca se
  baja el suelo.
- Espacio: libre real en BOOT ≥ kernel+initrd+policy nuevos +
  margen, y en SYSTEM ≥ squashfs nuevo (con padding) + árbol
  verity + margen, **conviviendo con la generación vieja**. Si no
  cabe: abortar antes de escribir, con cifras. (Gate de build
  asociado: CI debe publicar tamaños de initrd/squashfs y fallar si
  dos generaciones dejan de caber en 512/4096 MiB; si eso ocurre, la
  salida es aprovisionamientos futuros con particiones mayores, no
  borrar la generación vieja en caliente.)

### 5.2 Confirmación

Pantalla TTY con: identidad del disco, UUIDs de BOOT/SYSTEM,
versión/hash de la generación actual y de la fuente,
`security_version` y suelo, estado de firma (`firmado y verificado
contra la clave fijada en BOOT` o `SIN FIRMA DE RELEASE: origen no
verificado`), qué se preserva (contraseña, recuperación,
persistencia intacta, clave de firma) y qué pasa si se corta la
luz (§7). Confirmación escribiendo `SINCRONIZAR`; cualquier otra
cosa cancela sin haber escrito nada.

### 5.3 Staging (escribir sin comprometer)

Remontar BOOT y SYSTEM en escritura solo ahora. Todo lo nuevo entra
con nombres staged (`.new`), nunca truncando los canónicos:

- SYSTEM: `live/filesystem.squashfs.new` copiado con verificación
  tamaño+SHA-256 contra la fuente (y contra el manifiesto firmado
  si lo hay), padding a 4096, `live/filesystem.verity.new` generado
  con sal nueva, `veritysetup verify` completo **antes de firmar**,
  `manifest.new` (v2, §6.3) firmado con la clave por instalación
  existente y re-verificado con la pubkey, firma de 64 B exactos.
  Requiere refactorizar `verity_provision` para aceptar clave
  existente y rutas staged; la variante actual que genera clave
  nueva queda solo para aprovisionamiento.
- BOOT: `vmlinuz.new`, `initrd.img.new`, `security-policy.json.new`
  copiados y re-hasheados en destino. `marock-key.cpio.gz`,
  `marock-verity-signing.key` y `marock-verity.pubkey.pem` **no se
  tocan ni se regeneran**: el keyfile y la pubkey siguen siendo los
  mismos bytes, así que el gate nuevo y el viejo aceptan el mismo
  ancla. `grub/grub.cfg.new` generado con el mismo `system_uuid`,
  la misma línea `password_pbkdf2` preservada, timeout 10 y
  `marock.require_verity=1 marock.require_manifest=1` intactos.
- Estado de sync (§6.2) actualizado a `staging` con hashes destino,
  vía fichero temporal + rename + fsync de fichero y directorio.
- fsync de cada fichero staged y de sus directorios; `sync` global
  antes del commit. En ext2 sin journal esto no da atomicidad, pero
  acota la ventana a los renames del commit.

### 5.4 Commit (ventana mínima, orden fijo)

Revalidar identidad del disco y partlabels/UUIDs justo antes.
Secuencia de renames dentro de cada filesystem, con fsync de
directorios entre grupos:

1. SYSTEM: canónicos → `.old` (squashfs, verity, manifest, sig),
   después `.new` → canónicos dejando `manifest.sig` para el
   último rename del grupo. Un corte aquí deja el conjunto canónico
   incompleto o mezclado: el gate de Secure lo detecta (firma/
   tamaños/root hash) y apaga. Nunca arranca un squashfs sin
   verificar, porque el gate verifica contra la pubkey de BOOT sea
   cual sea la mezcla.
2. BOOT: `vmlinuz`/`initrd.img`/`security-policy.json` → `.old`,
   `.new` → canónicos, y **`grub/grub.cfg.new` → `grub/grub.cfg`
   como último rename**: es el punto de commit visible para GRUB.
3. Estado de sync → `committed-unconfirmed` con generación y suelo
   actualizados (el suelo solo sube aquí, nunca en staging).
4. Desmontar limpio SYSTEM y BOOT, cerrar mappers, shred de
   temporales (keyfile extraído, contraseña).

Mezclas transitorias kernel/initrd viejos con squashfs nuevo (o al
revés) son un riesgo de **disponibilidad/coherencia** (módulos,
overlay de apps), no de autenticidad: el squashfs nuevo está firmado
por la misma clave por instalación y el gate viejo lo verifica
igual. Aun así el diseño no las presenta como estado válido: el
estado de sync marca la operación en curso y la recuperación (§7)
la completa o la revierte antes de darla por buena.

### 5.5 Confirmación y liberación de la generación vieja

El primer arranque Secure de la generación nueva no puede marcar
éxito dentro de BOOT (el initramfs no tiene la contraseña de BOOT;
solo el keyfile de SYSTEM). Por tanto no hay auto-confirmación ni
auto-rollback fingidos:

- La generación `.old` se conserva. En la siguiente entrada a
  Setup/Sync, si el estado es `committed-unconfirmed`, se ofrece
  `CONFIRMAR` (el usuario afirma que Secure arrancó bien; se borran
  los `.old` y el estado pasa a `confirmed`) o `VOLVER` (swap de
  renames inverso restaurando `.old` como canónica, suelo intacto).
- Sin esa visita, `.old` sigue ocupando espacio y el siguiente sync
  lo detecta y exige resolverlo antes de staged otro. Borrar `.old`
  sin confirmación del usuario está prohibido en este diseño.

### 5.6 ESP al final, idempotente

Con BOOT/SYSTEM ya comprometidos: montar la ESP validada (p1 del
mismo disco), reapuntar `cryptomount -u` al UUID de BOOT (que no ha
cambiado) en ambos `grub.cfg` como hace el wizard, y restaurar
`marock-provisioned.txt` con `boot_uuid`, `system_uuid`, generación
y hashes del payload. El marcador es informativo para humanos y
para el aviso del wizard; **ningún gate de seguridad lo lee**.
Si la ESP falla tras el commit, el sync se declara incompleto pero
reanudable: reejecutarlo detecta hashes ya sincronizados (§4.2) y
solo repara la ESP. Si se corta la luz antes de este paso, Secure
sigue sin entrada válida en la ESP nueva, pero nada se ha perdido:
Setup → sync idempotente → ESP reparada.

## 6. Formatos nuevos propuestos

### 6.1 Manifiesto de payload (fuente, firmado offline)

Fichero canónico `clave=valor` (parseable en shell POSIX estricto
como el manifiesto v2, sin depender de `jq` en el initramfs) en
`marock/payload-manifest.txt`, con firma Ed25519 cruda desprendida
`payload-manifest.sig` de la clave offline de release:

```text
MAROCK_PAYLOAD_VERSION=1
PRODUCT=marock-linux
CHANNEL=experimental
VERSION=0.3.0-experimental
SECURITY_VERSION=3
BUILD_ID=<id de build/CI>
TAILS_BASE=7.19.1
KERNEL_RELEASE=<uname -r del vmlinuz>
VMLINUZ_SIZE=...  VMLINUZ_SHA256=...
INITRD_SIZE=...   INITRD_SHA256=...
SQUASHFS_SIZE=... SQUASHFS_SHA256=...   (sin padding; el padding es local)
POLICY_SHA256=...
EXPIRES_UTC=...
KEY_ID=...
```

Reglas: conjunto exacto de claves, sin duplicados ni desconocidas,
hashes hex64, tamaños acotados, `KEY_ID` igual al fijado en BOOT,
expiración comprobada con la salvedad ya documentada en `updates.md`
(reloj pre-Tor poco fiable: defensa en profundidad, el anti-rollback
manda). CI genera el manifiesto sin firmar; firmar es acto offline
de Mario tras revisar hashes, igual que en `updates.md`. Los
artefactos CI sin firmar solo entran por Fase A etiquetada.

### 6.2 Estado de sync (dentro de BOOT)

`marock-sync-state` en la raíz de BOOT, `clave=valor` estricto,
escrito siempre por temporal+rename+fsync: `STATE`
(`staging|committed-unconfirmed|confirmed`), `GENERATION`
(hash del manifiesto de payload o, en Fase A, hash compuesto de los
tres SHA-256), `SECURITY_FLOOR`, hashes canónicos y `.old`,
`SOURCE_TRUST` (`release-signed|unsigned-bootstrap`), `KEY_ID` si
aplica. No contiene secretos. No se confía en él a ciegas: al
recuperar, los hashes reales de los ficheros mandan y el estado solo
dice qué se intentaba; discrepancia = abortar y diagnosticar, no
«arreglar» borrando.

### 6.3 Manifiesto v2 de SYSTEM tras sync

Se mantiene el formato v2 que el gate actual ya verifica (14 claves,
rutas fijas) para que initrds viejos sigan pudiendo verificar el
SYSTEM nuevo durante la ventana de commit y en un `VOLVER`. Cambios
de contenido: `RELEASE` pasa a identificar la generación
(p. ej. `sync-<build_id>` dentro del charset que el gate acepta) y
`SECURITY_VERSION` refleja el del payload, no el `1` fijo del
aprovisionamiento. El suelo anti-rollback vive en el estado de sync
de BOOT (§6.2) y lo impone el agente de sync; imponerlo también en
`marock-secure-unlock` (comparando contra un valor que el menú de
BOOT pase por cmdline) es mejora posterior, porque el cmdline lo
escribe quien ya desbloqueó BOOT y un rollback completo de la
partición BOOT seguiría sin detectarse sin TPM/contador autenticado.
Eso se documenta como límite, no se simula.

## 7. Interrupciones: qué queda y cómo se sale

| Corte en… | Estado resultante | Salida sin BORRAR |
|---|---|---|
| Preflight/confirmación | Nada escrito | Reintentar; Secure viejo intacto (salvo ESP aún sin reapuntar tras reflasheo) |
| Staging | Canónicos viejos intactos; `.new` parciales | Reejecutar sync: descarta/reutiliza `.new` solo si sus hashes cuadran con el estado; si no, los borra (allowlist exacta) y repite |
| Commit SYSTEM | Canónico incompleto/mezclado; Secure apaga fail-closed | Setup/Sync detecta estado `staging`/hashes y completa el commit o restaura `.old`; PERSIST intacta |
| Commit BOOT | Ídem; `grub.cfg` viejo o nuevo, nunca medio fichero si el rename es el último paso | Ídem; el menú nunca apunta a un initrd `.new` |
| Tras commit, antes de ESP | BOOT/SYSTEM nuevos; entrada Secure de ESP aún con placeholder | Sync idempotente que solo repara ESP y marcador |
| Tras todo, sin confirmar | Generación nueva canónica + `.old` retenida | `CONFIRMAR` o `VOLVER` en la próxima visita a Setup/Sync (§5.5) |

En todos los casos: la contraseña, los slots de recuperación, el
keyfile, la clave de firma y PERSIST sobreviven, porque el sync
nunca los reescribe. La única pérdida posible es disponibilidad de
Secure hasta completar la recuperación, y se dice así en la pantalla
de confirmación.

## 8. Alternativas rechazadas

- **Copiar solo el initrd a BOOT** (arreglo rápido de los bugs de
  overlay): deja kernel/squashfs/apps en versiones mezcladas sin
  manifiesto que lo declare; la coherencia módulos↔kernel↔squashfs
  quedaría a la suerte. El sync es del conjunto
  kernel+initrd+squashfs+policy o no es.
- **rsync/sobrescritura in situ:** truncar canónicos destruye la
  generación vieja antes de verificar la nueva; un corte deja Secure
  roto sin `.old` al que volver.
- **Sync desde Normal/GNOME o vía agentd:** expone la contraseña de
  arranque y el keyfile a la sesión y a su bus; contradice el modelo
  pre-OS del wizard. La GUI puede *avisar* de que hay sync pendiente
  comparando hashes públicos, nunca ejecutarlo.
- **Auto-sync al detectar MAROCKLIVE nuevo:** sin confirmación, un
  stick prestado o una imagen equivocada reescribiría BOOT/SYSTEM.
  La confirmación con hashes es parte del mecanismo, no fricción.
- **Rotar clave de firma/keyfile «ya que estamos»:** rompe huellas
  anotadas y mezcla actualización con re-claveo; si algún día se
  rota, será operación separada con su propio diseño.

## 9. Implementación y gates (trabajo futuro, no hecho)

Cambios de código que este diseño exigiría, ninguno realizado aquí:
agente `marock-sync` en el overlay del initramfs + despacho
`marock.mode=sync` en `0050-marock` (Fase B) y detección en el wizard
de Setup (Fase A); refactor de `verity_provision` (clave existente,
rutas staged); generación del manifiesto de payload en
`make-installer-image.sh` y firma offline en el flujo de release;
fijado de la pubkey de release en BOOT al aprovisionar; tamaños de
payload gateados en CI contra el presupuesto A/B.

Gates antes de anunciarlo, en orden:

1. Unit/host: parseo estricto de manifiesto de payload y estado,
   anti-rollback (menor/equal-distinto/igual-idéntico), firma
   inválida sin degradación a unsigned, allowlists y symlinks.
2. QEMU E2E: aprovisionar con imagen A → reflashear solo p1/p2 con
   imagen B (simulando el reflasheo real) → sync → Secure arranca B,
   Normal arranca B, PERSIST con datos previos intacta, contraseña y
   recuperación originales funcionan, pubkey de verity sin cambios.
3. QEMU de interrupción: matar en cada fase de la tabla §7 y
   recuperar sin BORRAR; corrupción de un byte en fuente, en staged
   y en canónico detectada fail-closed.
4. Lenovo física: el ciclo completo con la USB real, incluyendo
   tiempos de verificación completa y el `VOLVER`. Sin esto, el sync
   se queda en «diseñado y probado en QEMU», como el resto de Marock
   0.3.0-experimental.

## 10. Decisiones abiertas para Mario

1. **Ceremonia de clave offline** (ya pendiente por G-03): sin ella
   solo existe Fase A etiquetada sin firma. ¿Se hace antes de
   implementar el sync o se acepta Fase A para iterar CI?
2. **Presupuesto A/B:** medir initrd/squashfs actuales; si dos
   generaciones no caben en 512/4096 MiB, ¿particiones mayores en
   aprovisionamientos futuros (los sticks actuales quedarían en sync
   sin `.old`, con ventana de riesgo mayor declarada) o se exige
   `.old` siempre y esos sticks siguen con BORRAR?
3. **Igual `security_version`, build distinto:** permitirlo con
   confirmación reforzada (necesario para iterar CI sin subir
   versión) implica no tener anti-rollback entre builds experimentales.
   ¿Aceptado para el canal experimental y prohibido en un futuro
   canal firmado?
4. **Liberación de `.old`:** confirmación manual en Setup (§5.5) es
   lo honesto sin contador de arranque autenticado; ¿vale esa visita
   extra o se prefiere menú de BOOT con entrada «generación anterior»
   aunque el rollback de SYSTEM siga requiriendo pasar por Sync?
