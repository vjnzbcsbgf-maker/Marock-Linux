# Backup: auditoría de honestidad (confirmación, errores, restore/symlink)

Estado: auditoría de código del frente 6.1, 2026-12-19, sobre
`apps/rootfs/usr/local/lib/marock/backup.py`, su cableado en
`marock-agentd`/`marock-control`/`marock/confirm.py` y los tests
`tests/apps/test_backup.py` + `test_backup_wiring.py`. Complementa
`backup.md`; no lo sustituye. **Sin evidencia en Lenovo real, GNOME
real ni AppArmor en enforce**: todo lo de abajo es «en código+tests»,
nunca «probado en hardware» ni «stable».

Veredicto corto: la defensa anti-symlink del restore es sólida en
código y está bien testeada; la confirmación en dos capas existe pero
**G-04 sigue abierta** y la palabra tecleada no autoriza nada por sí
sola; y hay errores que hoy se cuentan mal al usuario (ver P1/P2),
incluido un «no se tocó nada» que no siempre es verdad. Hasta cerrar
los P1, no vender esta función como recuperación garantizada ni como
protegida por presencia probada.

## 1. Confirmación: qué hay de verdad

Capas reales hoy, en orden:

1. **GUI** (`marock-control` `on_backup_restore`/`on_backup_prune`):
   exige teclear exactamente `RESTAURAR`/`PODAR`, limpia el entry
   antes de llamar y no llama si no coincide. Es guarda anti-clic.
2. **Daemon** (`marock-agentd` `CONFIRMABLE_ACTIONS`,
   `_confirmation_reason`): `backup_restore`/`backup_prune` exigen
   además reto de presencia — código de un solo uso, 90 s, 3
   intentos, atado a acción+params+uid+pid+starttime, entregado por
   GUI Marock verificada o tty, **nunca** con el código en la
   notificación D-Bus (esa va sin código). Sin código tecleado por la
   persona no hay ejecución; el cliente (`marock/confirm.py`) no
   auto-responde aunque la entrega `gui` le enseñe el código.
3. **`backup.handle()`** revalida la palabra tecleada y todo lo demás
   (allowlist de params, rutas confinadas a
   `/media/amnesia/<volumen>[/<archivo>]`, credencial única según
   extensión, target de restore siempre la persistencia). La función
   de librería `restore()` solo exige `RESTAURAR` si hay colisiones;
   vía daemon la palabra se exige siempre, haya o no colisiones.

Límites que hay que decir tal cual:

- `RESTAURAR`/`PODAR` son **strings públicos** en el código: evitan
  accidentes, no distinguen a la persona de un proceso uid 1000. La
  única capa que pretende hacerlo es el reto de presencia, y **G-04
  sigue abierta** (`grietas.md`): faltan test con bus de sesión real
  intentando `BecomeMonitor` y evidencia en GNOME/Lenovo. Prohibido
  anunciar «presencia probada».
- **Root no recibe reto** (`caller_uid != 0` en `handle_request`):
  por diseño, root ya es privilegiado, pero cualquier claim de
  «siempre pide presencia» es falso.
- Crear/verificar/listar/status **no** llevan presencia: los cubre el
  rate-limit de secretos o son de solo lectura. Un proceso uid 1000
  puede crear copias (cifradas a su propio destinatario age) y llenar
  el segundo USB dentro de esos límites; como ese uid ya lee la
  persistencia desbloqueada, no es escalada, pero tampoco es «solo la
  persona puede tocar el backup».
- El reto se emite **antes** de validar que la ruta exista, esté
  confinada, la credencial sea la correcta o el archivo sea un backup
  válido: `_confirmation_reason` solo mira palabra + forma de
  `path`/`dest_dir`/`keep`. La persona puede teclear el código, quemar
  el reto de un solo uso y recibir después `path_not_allowed` o
  `credential_required`. Confirmación gastada en una petición inválida.
- La confirmación **no enseña qué se va a restaurar**: ni fecha, ni
  nº de archivos, ni colisiones, ni hash del archivo. Y ata los
  *params* (la ruta como string), no el contenido: si el archivo en
  esa ruta se sustituye entre el reto y el reintento (90 s, USB
  escribible por uid 1000), se restaura el sustituto. Ver P1-2.
- El presupuesto de secretos se gasta **antes** de validar, no
  después: `delegate()` llama `_secret_budget()` y luego
  `backup.handle()` valida. Un `RESTAURAR` mal tecleado o un param
  inválido en una acción secreta quema intento (10/5 min compartidos).
  El patrón que `backup.md` muestra como «gasta tras validar» no es
  el `_backup_action` real de hoy. Corregir código o doc; no afirmar
  lo contrario.

## 2. Errores: qué se cuenta bien y qué mal

Bien, en código: `handle()` devuelve códigos estables
(`confirm_required`, `decrypt_failed`, `invalid_archive`,
`restore_collision`, `backup_busy`, …) con mensaje mostrable y **sin**
rutas, nombres de miembro, stderr de gpg/age ni secretos; los errores
del núcleo, que sí llevan rutas, nunca se ecoan (testeado en
`test_core_errors_never_echoed`). `decrypt_failed` dice honestamente
«frase o identidad incorrecta, **o** archivo corrupto»: no distingue,
y no debe fingir que distingue. El timeout de socket de la GUI no
cancela la operación en el daemon; `backup.md` ya lo advierte.

Mal o engañoso hoy (sondeado ejecutando `_safe_error` y el núcleo):

| Caso real | Lo que oye el usuario | Problema |
|---|---|---|
| Crear: manifiesto >32 MiB (demasiadas rutas) | `invalid_archive`: «archivo inválido o manipulado» | No hay archivo inválido; es un límite de creación. El substring `manifest` cae en la tabla de archivo hostil. |
| Crear: persistencia >200 000 miembros o >256 GiB | `no_space`: «no hay espacio libre suficiente» | Puede sobrar espacio; es el tope de formato. |
| Restore: un archivo choca con un directorio existente | `restore_collision`: «confirma RESTAURAR para sobrescribirlos» | Ya confirmó (vía daemon siempre) y un directorio **nunca** se sobrescribe así: mensaje en bucle, sin salida accionable. |
| Restore: fallo en la fase de movimiento (componente cambiado, staged vanished, error de E/S a mitad) | `invalid_archive`/`backup_failed`, a veces con «no se tocó nada» | Falso en general: ver P1-3. |
| GUI estado | «Persistencia montada: sí/no · age: no · gpg: no» | La GUI lee `st["tools"]` pero `handle()` devuelve `backends`: age/gpg salen siempre «no». Y «montada» es en realidad `source_nonempty` (directorio no vacío), no un montaje comprobado. |

Además: el mapeo `_safe_error` es por *substring* del mensaje del
núcleo, que incluye nombres de miembro/ruta entre comillas; un nombre
que contenga p. ej. «decryption failed» puede clasificar mal el error
(no filtra datos, pero el código deja de ser fiable al 100 %). Y la
lista de códigos de `backup.md` es solo la de `handle()`: el daemon
añade `confirmation_required/invalid/expired/unavailable`, rate-limits
e `internal error`, que la GUI muestra en crudo.

## 3. Restore y symlinks: lo sólido

En código+tests, esto sí se puede afirmar con el matiz experimental:

- Solo miembros regulares/directorio/symlink; hardlink, device, fifo,
  sparse/contiguo y pax global rechazados; duplicados y confusión de
  tipos (archivo tras symlink, miembro bajo un leaf) rechazados;
  manifiesto primero, con topes (32 MiB, 200 000 miembros, 256 GiB,
  ruta 4096 B/profundidad 2048, headers pax/gnu acotados antes de
  leerlos a RAM) y conjunto exacto de archivos+symlinks con SHA-256.
- Un symlink solo puede subir con `../` **iniciales** y sin pasar de
  la profundidad de su padre (`_safe_link_target`); `..` tras un
  componente nombrado se rechaza, que es la cadena clásica
  `escape -> d/e/../../outside`. Absolutos y `..\` tras backslash,
  fuera.
- Extracción a staging aleatorio 0700 **dentro** del destino, anclado
  por `dir_fd`; cada componente padre se abre `O_NOFOLLOW`, así que
  ningún symlink —del archivo, preexistente o plantado— se sigue al
  escribir ni al mover. Los symlinks se materializan **al final**, tras
  verificar hashes, y se mueven los últimos; el `rename` final
  sustituye el symlink preexistente en sí, nunca su destino.
- Antes de mover nada: preflight de colisiones y
  `_check_link_targets`, que resuelve cada enlace restaurado contra
  el árbol real (enlaces del archivo overlayando lo preexistente):
  `enlace -> puente/x` con `puente -> /etc` ya en destino se rechaza;
  bucles se rechazan (tope 40 expansiones). Frase incorrecta o hash
  que no cuadra ⇒ destino intacto y staging borrado, **siempre que el
  fallo sea antes de la fase de movimiento** (ver P1-3).
- Al crear, el `.part` se abre `O_EXCL|O_NOFOLLOW` 0600: un `.part`
  symlink plantado no se trunca a través de él, y un `.part` ajeno no
  se borra al fallar.

Residuos honestos de esta parte:

- La comprobación de enlaces es **foto en un instante**, sin lock
  sobre la persistencia: un escritor concurrente en el destino puede
  cambiar un componente entre el chequeo y el movimiento. El
  movimiento `O_NOFOLLOW` impide que root *siga* el symlink plantado
  (no hay ganancia de privilegio), pero el enlace restaurado puede
  acabar apuntando a través de algo cambiado después. No afirmar
  «a prueba de TOCTOU» en general: el lado origen/destino
  (`_confined` + abrir por ruta en gpg/age/prune/create) tampoco está
  anclado por fd; el confinamiento se comprueba y luego se opera por
  nombre. AppArmor name-pinned acota el daño, sin probar en enforce.
- `restore()` de librería sigue una vez el symlink de la raíz destino
  (decisión del operador); vía daemon el destino es fijo. No cablear
  la librería directa, como ya dice `backup.md`.
- Un symlink restaurado puede apuntar a cualquier cosa **dentro** de
  la persistencia (config, dotfiles ejecutables) y quedar colgante:
  es semántica de restore, no un escape, pero restaurar una copia
  ajena sigue siendo ejecutar su contenido en tu sesión.

## 4. Hallazgos por severidad

### P1 — corregir antes de anunciar/vender la función

1. **«Persistencia desbloqueada» no se comprueba como montaje.**
   `handle()` restore y `create()` solo exigen `os.path.isdir(source)`;
   el mountpoint `/live/persistence/marock` se crea con
   `makedirs(exist_ok=True)` al desbloquear y sigue existiendo tras
   bloquear. Con la persistencia bloqueada y el mountpoint vacío
   presente: crear produce una copia válida de **0 archivos** con
   éxito (sondeado), y restaurar escribe el texto plano en el
   directorio subyacente (no en el volumen cifrado), donde quedará
   oculto al montar o se perderá. `persistence_locked` no salta y la
   GUI puede decir «montada: no» y aun así dejar restaurar. Arreglo:
   exigir montaje real del mapper (como `persistence.status`) en
   create/restore, no `isdir`/`source_nonempty`.
2. **Cifrado ≠ autenticidad, sobre todo en age.** Cualquiera que
   conozca el destinatario público `age1…` puede fabricar una copia
   «válida» (manifiesto y hashes autoconsistentes) que la identidad
   descifra sin protestar; en GPG simétrico, quien sepa la frase
   también. El manifiesto detecta manipulación *relativa a sí mismo*,
   no que la copia sea tuya. Sumado a §1 (confirmación sin preview ni
   hash atado), «archivo manipulado ⇒ rechazado» solo es verdad para
   quien no puede cifrar de nuevo. Decirlo en GUI/docs; a futuro,
   firma o hash esperado fuera de banda antes de restaurar.
3. **Restore no es atómico y «no se tocó nada» no siempre es verdad.**
   Staging+hash protegen hasta el movimiento; después los archivos se
   mueven uno a uno sin journal ni rollback. Un error, corte de luz o
   kill a mitad deja una mezcla de viejo/nuevo, y algunos de esos
   errores se reportan como `invalid_archive: … no se tocó nada`.
   Igual, en menor: `prune` borra secuencialmente y puede podar a
   medias. Claims prohibidos: «restore atómico», «si falla, tu
   persistencia queda como estaba» sin el matiz «si falla antes de
   mover». Arreglo mínimo: mensaje sin «no se tocó nada» en fallos de
   la fase de movimiento y aviso de estado parcial.
4. **Crear omite en silencio.** `_walk_source` salta sin contar ni
   avisar: symlinks absolutos/que escapan/con `..` no inicial,
   directorios symlink enteros (no se sigue ni se copia su contenido),
   cachés/papelera, sockets/fifos/devices y nombres que restore
   rechazaría. El resultado de éxito no trae `skipped`. «Copia de la
   persistencia» puede ser incompleta sin que nadie lo sepa hasta
   restaurar. Arreglo: contar y mostrar omitidos (al menos symlinks y
   dirs symlink) en create/status.

### P2 — corregir antes de beta pública

5. **`verify` no prueba que `restore` vaya a aceptar.** Verificar no
   materializa enlaces ni mira el destino: un bucle `a->b, b->a`
   verifica OK y restore lo rechaza (sondeado); igual con enlace a
   través de symlink preexistente, colisión con directorio o falta de
   espacio de staging. La GUI no debe presentar «verificada» como
   «restaurable»; el ensayo honesto sigue siendo restaurar de prueba.
6. **Segundo dispositivo no comprobado.** El confinamiento es por
   prefijo de ruta `/media/amnesia/<volumen>`, no por dispositivo: un
   directorio creado ahí en el propio sistema pasa el chequeo y la
   «copia fuera de la USB» muere con la USB/reinicio. No afirmar «el
   daemon garantiza otro dispositivo»; como mucho, «exige esa ruta».
7. **Confirmación y presupuesto gastados antes de validar** (§1) y
   **estado GUI roto** (`tools` vs `backends`, «montada» heurística,
   §2). Son errores de honestidad visibles cada día, no solo en
   ataque.
8. **Semántica de mezcla, no de snapshot.** Restore sustituye
   same-name y **no borra** lo que no está en la copia; directorios
   vacíos no se recrean (solo viajan archivos/enlaces y padres
   implícitos); modos de directorio salen 0755, mtime/xattrs/ACL/
   dueño no se restauran, setuid/setgid se descartan, hardlinks
   vuelven como archivos separados. «Volver al estado de la copia» es
   falso; es «superponer la copia».

### P3 — deuda menor / doc

9. Mapeo de errores por substring (§2); cabecera de
   `marock/confirm.py` desactualizada (dice que backup no está en la
   allowlist del daemon y por eso no está en `DESTRUCTIVE_ACTIONS`,
   pero sí está); `create` hace fsync del archivo pero no del
   directorio tras el rename (durabilidad ante corte no garantizada);
   si el rename triunfa y luego falla el hash de retorno, se reporta
   error con la copia ya creada.

## 5. Claims permitidos / prohibidos hoy

| Permitido (con matiz experimental) | Prohibido hasta evidencia/arreglo |
|---|---|
| «Restore con staging, manifiesto SHA-256, anti-cadena-de-symlinks y topes, en código+tests» | «Presencia probada» (G-04), «siempre pide confirmación» (root no) |
| «La palabra tecleada evita accidentes; el reto de presencia es la capa de autorización, en código» | «RESTAURAR/PODAR protegen la copia» como si fueran secreto |
| «Frase incorrecta o hash roto antes de mover ⇒ destino intacto» | «Restore atómico / si falla no se tocó nada» en general |
| «Copia cifrada age/GPG en streaming, formato estándar» | «Copia auténtica / imposible de manipular» (age: cualquiera cifra al destinatario) |
| «Verificar prueba descifrado e integridad interna» | «Verificada ⇒ restaurable / recuperación garantizada» |
| «Exige destino en `/media/amnesia/<volumen>`» | «Garantiza un segundo dispositivo físico» |
| «Superpone la copia sobre la persistencia» | «Vuelve la persistencia al estado de la copia» |

## 6. Evidencia de esta auditoría

- `python3 -m unittest tests.apps.test_backup_wiring`: **13 tests OK**
  (contrato de acciones, confirmación antes de destruir, errores del
  núcleo nunca ecoados, confinamiento, roundtrip vía `handle()`).
- Subconjunto symlink/colisión de `test_backup.py` (cadena que escapa,
  destinos inseguros, padre symlink preexistente, final symlink
  sustituido sin seguir, enlace a través de enlace plantado, bucle,
  `../` inicial legítimo, colisión sin confirmación): **8 tests OK**.
- Sondeos ad hoc en `/tmp` (sin tocar el repo): mapeos de
  `_safe_error` de la tabla §2; crear desde directorio vacío con éxito
  0 archivos (P1-1); bucle de symlinks que `verify` acepta y
  `restore` rechaza (P2-5).
- No ejecutado: suite completa de `test_backup.py`, GNOME real,
  Lenovo real, AppArmor enforce, bus de sesión real (G-04). Nada de
  lo anterior cierra esos gates.

## 7. Checklist de cierre (fuera de este frente)

- [ ] P1-1: montaje real exigido en create/restore + test con
  mountpoint presente y persistencia bloqueada.
- [ ] P1-2/P1-4: aviso de autenticidad age y contador de omitidos en
  GUI/docs; preview (fecha/archivos/hash) antes del reto o hash atado.
- [ ] P1-3: errores de fase de movimiento sin «no se tocó nada» y con
  aviso de estado parcial; test de fallo a mitad de movimiento.
- [ ] P2: estado GUI (`backends`, montaje real), validar antes de
  emitir reto/gastar presupuesto o documentar el gasto, y texto
  «verificada ≠ restaurable» + «superpone, no revierte» en la GUI.
- [ ] G-04 y Lenovo/AppArmor/GNOME según `backup.md`/`grietas.md`;
  mientras tanto, claims solo de la columna permitida.
