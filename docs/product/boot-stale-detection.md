# Detección de BOOT obsoleto — initrd/kernel/SYSTEM de una generación anterior

> Estado honesto: **esto es un diseño, no código.** Hoy no existe ningún
> mecanismo que detecte que el BOOT cifrado quedó de una imagen anterior:
> ni identidad de versión dentro del initrd, ni registro de versión en
> BOOT, ni comparación en el wizard o en `marock-secure-unlock`. Lo único
> que hay es un aviso de texto en un camino del wizard (ver auditoría).
> Nada de lo aquí descrito debe anunciarse como implementado hasta que
> exista en código, pase unit tests + QEMU (reprovisión sobre p3/p4/p5
> preexistentes) y se verifique en la Lenovo física. No es «stable»,
> no cierra G-01 (evil-maid) ni G-03 (llave de release offline).

## El problema, exacto

Reflashear la imagen del instalador reescribe solo p1 (`MAROCKESP`) y
p2 (`MAROCKLIVE`). Las particiones que creó el wizard — p3
`MAROCK-BOOT`, p4 `MAROCK-SYSTEM`, p5 `MAROCK-PERSIST` — sobreviven
intactas en el resto del stick. Pero Secure Mode **no** arranca desde
MAROCKLIVE: GRUB hace `cryptomount` de BOOT y carga de dentro del
cifrado `vmlinuz`, `initrd.img`, `grub/grub.cfg` y `marock-key.cpio.gz`
(copiados por el wizard en el aprovisionamiento), y el squashfs que
verifica dm-verity vive en SYSTEM. Es decir, Secure es una **foto
congelada de la imagen que aprovisionó**, mientras Normal/Setup
arrancan la imagen recién flasheada.

Consecuencias reales, ya observadas en las pruebas CI #27/#29:

- Reflashear una imagen con correcciones **no actualiza Secure**: sigue
  ejecutando el initrd viejo (con él, el overlay `/marock-rootfs` de
  apps/agentd/firewall/Identities de esa generación) y el squashfs
  viejo de SYSTEM, con los errores de la versión anterior, sin ningún
  aviso. Normal y Secure divergen en silencio.
- La única salida hoy es reaprovisionar entero (Setup → `BORRAR` →
  `CREATE`), que destruye también PERSIST si existía.
- Como todas las imágenes experimentales comparten
  `MAROCK_VERSION="0.3.0-experimental"` (`build/config.env`), ni
  siquiera el string de versión distingue una generación de otra.

Hay dos sub-casos según qué sobreviva al reflasheo, y el diseño debe
cubrir ambos:

| Caso | Qué pasa hoy |
|---|---|
| Reflasheo completo (ESP nueva) | El `grub.cfg` de la ESP vuelve con el placeholder `MAROCK_BOOT_UUID` y desaparece `marock-provisioned.txt`: la entrada Secure queda muerta y p3/p4/p5 quedan huérfanas. Setup las ve sin marcador y las clasifica como «instalación interrumpida», ofreciendo `BORRAR` — aunque sea una instalación completa y válida, solo que vieja. |
| ESP/UUID conservados (copia parcial, restauración, futuro actualizador in-place) | Secure arranca la generación vieja de BOOT+SYSTEM sin decir nada, mientras Normal arranca la nueva. Divergencia invisible. |

## Auditoría del código actual (2026-12-19)

### `marock-wizard` (`build/installer/initramfs-overlay/usr/bin/marock-wizard`)

- Copia `vmlinuz` e `initrd.img` de MAROCKLIVE a BOOT con
  `copy_verified` (tamaño + SHA-256 de la copia, líneas ~1211-1214),
  pero **no registra** qué copió: ningún hash, versión ni fecha queda
  guardado en BOOT.
- El manifiesto dm-verity que firma lleva constantes, no identidad:
  `RELEASE=per-install-1`, `SECURITY_VERSION=1` (líneas ~805-807),
  sea cual sea la imagen. No hay forma de saber de qué generación es
  un SYSTEM mirando su manifiesto.
- El marcador de la ESP, `marock-provisioned.txt`, contiene solo
  `boot_uuid=` y `system_uuid=` (línea ~1324). Sin versión ni hashes.
- `esp_has_marker()` solo comprueba existencia del marcador. Si existe,
  el wizard muere con un texto que avisa del initrd viejo (línea ~463)
  — es el único «mecanismo» actual, y solo se ve si el usuario entra a
  Setup pudiendo leerlo; no compara nada y no ofrece remedio salvo
  reaprovisionar. Si no existe pero hay p3/p4/p5, se asume instalación
  interrumpida y se ofrece `BORRAR` (ver caso 1 arriba): una
  instalación completa pre-reflasheo es indistinguible de una
  interrumpida.
- El wizard nunca desbloquea un BOOT existente: no hay camino de
  inspección ni de sincronización, solo crear o borrar.

### `marock-secure-unlock` (`.../usr/bin/marock-secure-unlock`)

- Verifica firma del manifiesto y dm-verity fail-closed, pero del
  manifiesto solo exige `MAROCK_MANIFEST_VERSION=2` y
  `SECURITY_VERSION >= 1` (líneas ~231-234): sin suelo real, sin
  anti-rollback, sin comparar contra la generación del initrd que se
  está ejecutando.
- No puede detectar mezcla de generaciones: si alguien actualiza solo
  el initrd de BOOT (o solo el squashfs de SYSTEM), nada lo nota; los
  módulos del kernel empaquetados en el overlay deben casar con el
  `vmlinuz` y el squashfs, y un desajuste se manifestaría como errores
  crípticos, no como «generaciones mezcladas».
- Escribe `release`/`security_version` en `/run/marock-secure/state`
  (RAM, líneas ~800-807), pero son las constantes del manifiesto: no
  informan de nada y nadie los contrasta.
- Correctamente, no lee MAROCKLIVE para decidir (solo bloquea su uso
  como fallback de live-boot). El diseño mantiene eso: **Secure no
  debe confiar en la partición en claro para saber si está obsoleto.**

### Build (`build/scripts/make-installer-image.sh`, `build/config.env`)

- El initrd final es el de Tails con el overlay Marock **anexado**
  (`cat initrd.img overlay.cpio.gz`, líneas ~286-288). El overlay no
  lleva ningún archivo de identidad: no hay `/etc/marock/version.json`
  en la imagen (el daemon usa constantes por defecto,
  `CURRENT_SECURITY_VERSION = 3` en
  `apps/rootfs/usr/local/lib/marock/updates.py:70` — que además no
  coincide con el `SECURITY_VERSION=1` del manifiesto: tres fuentes,
  tres valores).
- La versión solo aparece fuera del initrd: comentario en el
  `grub.cfg` de la ESP, `marock/manifest.json` y README en MAROCKLIVE.
  Nada de eso viaja dentro de BOOT ni es legible por el initrd en
  ejecución sin montar particiones en claro.
- `MAROCK_VERSION` no cambia entre imágenes experimentales que se
  entregan para probar (CI #27 vs #29): el string no sirve como
  identidad de generación ni aunque se registrara.

## Principios del diseño

1. **Identidad exacta = hashes; dirección = contador monótono.** «Es
   otra generación» se decide por SHA-256 del payload; «es más nueva»
   solo por un entero monótono (`security_version`), nunca comparando
   strings semver. Misma regla que `docs/product/updates.md`: el
   contador sube en cada imagen que supersede a otra — incluidas las
   experimentales que se entregan para probar — y nunca se reutiliza
   para payloads distintos.
2. **Dos objetivos distintos, no confundirlos.** (a) *Detección de
   obsolescencia* para el usuario honesto que reflasheó: basta
   comparación de identidad registrada; no necesita firma oficial.
   (b) *Anti-rollback* contra un atacante que restaura un par
   BOOT+SYSTEM viejo: exige manifiesto firmado con la llave offline
   de release (G-03, pendiente) y un suelo autenticado (TPM o
   equivalente). Este diseño entrega (a) y deja (b) preparado, sin
   reclamarlo.
3. **La verdad vive dentro del cifrado.** El registro de generación de
   BOOT se guarda dentro de BOOT y se lee solo tras desbloquear con la
   contraseña. Lo que haya en la ESP/MAROCKLIVE (en claro) es como
   mucho una pista de UX, jamás base de una decisión de seguridad:
   quien edita la ESP puede falsificarla (G-01 sigue abierto).
4. **Fail-closed ante mezcla, nunca ante vejez.** Un Secure viejo pero
   coherente debe seguir arrancando (es la única copia del usuario);
   lo que debe morir apagando es una mezcla de generaciones
   (initrd de una, SYSTEM de otra) o una sincronización a medias,
   porque ahí el comportamiento es impredecible. La vejez se avisa
   donde se puede remediar: Setup y Normal.
5. **Remedio sin destruir.** Detectar sin ofrecer sincronización
   in-place solo convierte un fallo silencioso en uno ruidoso; el
   remedio diseñado es actualizar BOOT+SYSTEM conservando contraseña,
   keyfile, llave de firma por instalación y PERSIST intacta.
   `BORRAR`+`CREATE` queda como último recurso explícito.

## Mecanismo

### 1. Identidad de build (en la imagen, desde `build/config.env`)

Fuente única en `config.env`: `MAROCK_VERSION` (ya existe) +
`MAROCK_SECURITY_VERSION` (nuevo, entero monótono; arranca por encima
del 3 que hoy asume `updates.py` y del 1 del manifiesto, y un test de
contrato CI exige que `updates.py`, `version.json` y el manifiesto del
wizard deriven de él). El build genera además el manifiesto de payload
con los SHA-256 de `vmlinuz`, `initrd.img` y `filesystem.squashfs`
finales.

Dónde viaja la identidad, y el problema de autorreferencia (el hash del
initrd no puede ir dentro del propio initrd):

- **`/marock/build-id` dentro del overlay del initrd** (viaja solo a
  BOOT cuando el wizard copia el initrd, y el initrd en ejecución lo
  lee de su propia RAM sin montar nada): `schema`, `marock_version`,
  `security_version`, `tails_version`, `kernel_version`,
  `vmlinuz_sha256`, `squashfs_sha256` y `overlay_id` = SHA-256 de la
  lista canónica de archivos del overlay excluyendo el propio
  `build-id` (lo calcula `make-overlay-cpio.py`, que ya canonicaliza
  modos/mtimes/orden). No lleva el hash del initrd completo: para eso
  está el manifiesto de payload externo y el registro en BOOT.
- **`marock/payload-manifest`** en MAROCKLIVE (en claro): los tres
  hashes + versión + `security_version`. Cuando exista la llave de
  release (G-03) irá firmado con ella y la pública fijada en el
  initrd; hasta entonces es una afirmación sin firmar del instalador,
  útil contra el error honesto, no contra un instalador manipulado —
  el wizard ya firma hoy «lo que el instalador le entregue», y la
  sincronización no debe empeorar ese límite sin decirlo.
- **`/etc/marock/version.json`** en el squashfs (el que `updates.py`
  ya espera), generado desde la misma fuente, para que Normal y el
  daemon digan la misma versión que el initrd.

### 2. Registro de generación en BOOT (`boot-state`)

Al aprovisionar (y al sincronizar), el wizard escribe dentro de BOOT,
tras copiar y verificar, un `marock-boot-state` con allowlist estricta
de claves como la del manifiesto v2 (parseo estricto, duplicados y
claves desconocidas rechazados, tamaños acotados):

```
SCHEMA=1
MAROCK_VERSION=0.3.0-experimental
SECURITY_VERSION=<entero>
TAILS_VERSION=7.19.1
KERNEL_VERSION=<uname -r esperado>
VMLINUZ_SHA256=<hex64>
INITRD_SHA256=<hex64>          # calculado por el wizard sobre lo copiado
SQUASHFS_SHA256=<hex64>
OVERLAY_ID=<hex64>
VERITY_ROOT_HASH=<hex64>
BOOT_UUID=<uuid>
SYSTEM_UUID=<uuid>
STATE=complete                 # o syncing durante una sincronización
```

Los hashes los calcula el wizard sobre los archivos ya copiados a
BOOT/SYSTEM (no copia los del manifiesto del instalador a ciegas:
`copy_verified` ya compara origen/destino; el registro refleja lo que
quedó en disco). Sin secretos: ningún campo es sensible, pero vive
dentro del cifrado igualmente, para que la versión de Secure no sea
legible sin contraseña (la ESP ya revela la del instalador en un
comentario; no hace falta revelar también la de Secure a un evil-maid).

El marcador de la ESP pasa a v2 con lo mínimo para la pista de UX en
Normal: `schema=2`, `boot_uuid`, `system_uuid`, `security_version`
(solo el entero). Falsificable por quien edite la ESP: solo produce
avisos de más o de menos en Normal, nunca decisiones.

### 3. Manifiesto dm-verity v3: atar SYSTEM a su generación

El manifiesto firmado de SYSTEM gana los campos que atan el squashfs
al initrd/kernel con los que fue aprovisionado, y valores reales en
vez de constantes: `RELEASE=<marock_version>`,
`SECURITY_VERSION=<entero real>`, `OVERLAY_ID`, `KERNEL_VERSION`,
`INITRD_SHA256` (informativo: el initrd en ejecución no puede
hashearse a sí mismo desde RAM, por eso la comparación en caliente es
por `OVERLAY_ID`). `marock-secure-unlock` pasa a exigir:

- `build-id` presente y parseable en el propio initrd; ausente =
  generación legacy o initrd ajeno → muerte fail-closed con mensaje
  claro (nunca degradar a «sin comprobar»).
- `OVERLAY_ID` del manifiesto == `overlay_id` del `build-id` en RAM,
  `KERNEL_VERSION` == `uname -r`, y `SECURITY_VERSION` del manifiesto
  == `security_version` del `build-id`. Cualquier desajuste =
  generaciones mezcladas o sincronización interrumpida → apagado con
  instrucción de arrancar Setup para sincronizar. Esto es lo que
  convierte una actualización a medias en un fallo ruidoso y
  recuperable en vez de errores aleatorios en sesión.
- Banner en consola con versión/`security_version` reales, y el
  `state` en `/run` con esos valores (hoy escribe constantes).

Lo que Secure **no** hace: mirar MAROCKLIVE para saber si existe algo
más nuevo. Esa partición está en claro y es editable; usarla para
decidir dentro de Secure abriría superficie de parseo y una vía de
engaño. La detección de «hay algo más nuevo» ocurre en Setup/Normal.

### 4. Detección en Setup (punto principal, tras reflashear)

El wizard, antes de ofrecer `BORRAR`, clasifica lo que hay en el disco
validado (misma defensa anti-disco-equivocado actual: p3/p4/p5
derivadas del disco, partlabels exactas, identidad revalidada):

| Situación | Clasificación | Acción ofrecida |
|---|---|---|
| Sin p3/p4 | Sin aprovisionar | Flujo actual de creación |
| p3/p4 + marcador + `boot-state` legible tras contraseña, `security_version` == instalador y hashes == payload | Al día | Salir informando; nada que hacer |
| Ídem, instalador con `security_version` mayor | **BOOT obsoleto** | Sincronizar (abajo) o salir sin tocar |
| Ídem, instalador con `security_version` menor | Instalador más viejo que Secure | Avisar y **rechazar** sincronizar (anti-rollback de UX); salir |
| Ídem, mismo `security_version`, hashes distintos | Rebuild de la misma versión (caso CI) | Avisar de que no es la misma imagen pese al mismo número; sincronizar solo con confirmación tecleada explícita |
| p3/p4 sin marcador (reflasheo completo) pero BOOT desbloquea y `boot-state` es coherente | Instalación completa huérfana, no interrumpida | Restaurar marcador/UUID en ESP + clasificar por versión como arriba; **no** ofrecer `BORRAR` como primera opción |
| BOOT desbloquea pero no hay `boot-state` (instalación legacy pre-mecanismo, p. ej. CI #27/#29) | Generación desconocida | Calcular hashes de BOOT/SYSTEM y compararlos con el payload: iguales → adoptar (escribir `boot-state`, sin copiar); distintos → tratar como obsoleto-desconocido y ofrecer sincronizar o reaprovisionar. Nunca declarar «al día» sin hashes que lo prueben |
| BOOT no desbloquea / sin manifiesto válido / `STATE=syncing` | Interrumpida, contraseña errónea u olvidada, o sync a medias | Reintentos acotados de contraseña; `STATE=syncing` → reanudar/rollback de la sync; `BORRAR` solo como opción separada y explícita, con el aviso de que destruye PERSIST |

La contraseña se pide solo para inspeccionar (desbloqueo de BOOT en
solo lectura, montaje `ro,nosuid,nodev,noexec`, sin tocar SYSTEM salvo
lectura del manifiesto). Fallo de contraseña no debe degradar
automáticamente a oferta de `BORRAR`: son decisiones distintas y el
texto debe separarlas.

### 5. Detección en Normal (pista, sin desbloquear nada)

Normal nunca desbloquea BOOT/SYSTEM (promesa de sellado intacta). El
daemon/GUI compara su propio `version.json` con el
`security_version` del marcador ESP v2: si el marcador es menor,
banner «Secure Mode parece desactualizado (generación N, esta imagen
es M): arranca First-Boot Setup para sincronizarlo; reflashear no lo
actualiza». Redacción con «parece» a propósito: el marcador es en
claro y falsificable; la comprobación de verdad es la de Setup tras
contraseña. Sin marcador v2 (legacy), el banner dice que no se puede
saber y sugiere pasar por Setup una vez.

### 6. Sincronización in-place (el remedio)

Transacción del wizard, conservando contraseña, slots LUKS, keyfile,
llave de firma por instalación y PERSIST (ni se monta):

1. Desbloquear BOOT y SYSTEM con la contraseña + keyfile existente;
   verificar manifiesto actual con la pública existente y coherencia
   `boot-state` ↔ manifiesto. Si la instalación actual no verifica,
   no se sincroniza encima: se informa y se ofrece reaprovisionar.
2. Verificar el payload nuevo contra `payload-manifest` (y su firma
   cuando exista llave de release) **antes** de escribir nada.
3. Presupuesto de espacio comprobado antes de empezar: BOOT son
   512 MiB y SYSTEM 4096 MiB; guardar copia `.prev` de initrd+kernel
   puede no caber junto al nuevo, y del squashfs+árbol casi seguro
   que no. Si no cabe con rollback, la sync se rechaza con el motivo
   y se ofrece reaprovisionar — nunca se improvisa un swap sin red.
4. Marcar `STATE=syncing` en `boot-state` (fsync) antes de tocar
   payload: desde ese momento Secure muere fail-closed por mezcla/
   estado, y Setup sabe reanudar o revertir. Nunca debe existir un
   estado intermedio que Secure intente arrancar «a ver si va».
5. Copiar `vmlinuz`/`initrd.img` nuevos a nombres temporales en BOOT,
   verificar hash, renombrar atómicamente; copiar squashfs nuevo a
   SYSTEM, regenerar árbol dm-verity y manifiesto v3 firmando con la
   privada por instalación que ya vive en BOOT, verificación completa
   (`veritysetup verify` + firma) antes de darlo por bueno — mismo
   listón fail-closed que `verity_provision` hoy.
6. Actualizar `boot-state` (`STATE=complete`, hashes/versión nuevos) y
   el marcador ESP v2 **al final**, fsync, y solo entonces retirar
   los `.prev`. El `grub.cfg` interno solo se regenera si cambia el
   contrato de cmdline (versionado aparte); los UUID no cambian, así
   que la ESP no necesita más que el marcador.
7. Interrupción en cualquier punto (corte de luz, retirar el stick):
   el siguiente Setup ve `STATE=syncing` y ofrece reanudar o revertir
   a `.prev`; Secure no arranca hasta que el estado vuelva a
   `complete` y las generaciones casen.

Mientras la sincronización no exista en código, el remedio sigue
siendo reaprovisionar (`BORRAR`+`CREATE`), pero ya con diagnóstico
correcto: el wizard diría «Secure es la generación N y esta imagen la
M; reflashear no lo actualizó» en vez de «instalación interrumpida», y
avisaría de respaldar PERSIST antes de `BORRAR`.

## Versionado seguro (reglas)

- `MAROCK_SECURITY_VERSION` en `build/config.env` es la única fuente;
  sube en **cada** imagen que se entregue para usar/probar y superseda
  a la anterior, aunque `MAROCK_VERSION` no cambie. Nunca se reutiliza
  para un payload distinto (si los hashes cambian, el entero sube).
- Tres esquemas versionados por separado y sin mezclar: manifiesto
  dm-verity (v2 hoy → v3 con este diseño), `boot-state` (v1) y
  marcador ESP (v2); más el contrato de cmdline si cambia. Un lector
  que no entiende el esquema muere fail-closed con mensaje, no adivina.
- Compatibilidad: un initrd nuevo debe seguir pudiendo **inspeccionar**
  instalaciones legacy sin `boot-state`/manifiesto v2 (adopción, §4),
  pero un Secure viejo no tiene por qué entender un SYSTEM v3: por eso
  la sync actualiza BOOT y SYSTEM como una sola generación y la mezcla
  muere en el gate (§3).
- Test de contrato en CI: `config.env`, `version.json`,
  `updates.py` (constantes eliminadas o derivadas), manifiesto del
  wizard y `build-id` generado coinciden en versión y
  `security_version`; el build falla si el overlay no lleva
  `build-id` o si `overlay_id` no reproduce.

## Límites honestos

- Esto detecta obsolescencia y mezcla; **no** autentica origen. Sin la
  llave offline de release (G-03), un instalador manipulado puede
  declarar cualquier `security_version` y la sync firmaría su payload
  con la llave por instalación, igual que hoy el aprovisionamiento
  firma lo que el instalador entregue. Sincronizar solo desde imágenes
  cuyo hash se verificó por un canal independiente, hasta que el
  manifiesto de payload vaya firmado.
- No es anti-rollback contra atacante: quien tenga la contraseña y una
  copia vieja del par BOOT+SYSTEM puede restaurarla y arrancará
  coherente (LUKS2 no da integridad; el suelo autenticado necesita
  TPM/firma de release, ver `docs/boot-security.md`). El rechazo a
  sincronizar hacia atrás es protección contra el error del usuario,
  no contra ese atacante.
- G-01 intacto: la ESP sigue en claro y el prompt de contraseña sigue
  viviendo fuera del cifrado; el marcador v2 añade solo un entero a lo
  que un evil-maid puede ver/falsificar, y ninguna decisión de
  seguridad cuelga de él.
- El reloj no se usa para decidir (sin sincronizar antes de Tor no es
  fiable): ninguna fecha entra en la clasificación, solo contador y
  hashes. Si se registra fecha de aprovisionamiento es informativa.
- Detección ≠ evidencia: hasta que el flujo completo (aprovisionar
  generación N → reflashear N+1 conservando p3/p4/p5 → Setup detecta
  obsoleto → sincroniza → Secure arranca N+1 con PERSIST intacta) pase
  en QEMU y en la Lenovo física, esto es papel. Los negativos también:
  mezcla de generaciones muere, downgrade rechazado, legacy sin
  `boot-state` adoptado o marcado desconocido, sync interrumpida
  recuperable, marcador ESP falsificado no cambia la decisión de
  Setup.

## Plan de implementación (orden sugerido)

1. Identidad en el build: `MAROCK_SECURITY_VERSION` en `config.env`,
   `build-id` en el overlay, `version.json` en el squashfs,
   `payload-manifest` en MAROCKLIVE, test de contrato CI.
2. `boot-state` + marcador ESP v2 escritos por el wizard al
   aprovisionar; manifiesto v3 con identidad real.
3. Gate en `marock-secure-unlock`: `build-id` obligatorio, igualdad
   `OVERLAY_ID`/kernel/`SECURITY_VERSION`, banner con versión real.
4. Clasificación en Setup (§4) con inspección tras contraseña y
   adopción legacy; mensajes que nombran generaciones.
5. Banner en Normal desde el marcador v2.
6. Sincronización in-place transaccional (§6) con presupuesto de
   espacio y recuperación de `STATE=syncing`.
7. QEMU E2E de los caminos de §4/§6 + negativos, y verificación en
   Lenovo antes de anunciar nada.
