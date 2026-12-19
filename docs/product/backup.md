# Copia de seguridad cifrada de la persistencia

Estado (2026-12-18, 0.3.0-experimental): backend implementado
(`apps/rootfs/usr/local/lib/marock/backup.py`), cableado en
`marock-agentd` (6 acciones `backup_*`, `backup_restore`/
`backup_prune` confirmables con palabra tecleada + presencia),
página «Backup cifrado» en Marock Control Center y grants AppArmor
(identidad age name-pinned, `gpg-agent`, GNUPGHOME efímero 0700).
**No** es «stable» ni está probado en la Lenovo real: falta evidencia
en hardware (crear/verificar/restaurar en sesión GNOME, AppArmor en
enforce) y la confirmación de presencia sigue con la grieta **G-04
abierta** (ver `grietas.md`): el código ya no viaja por el bus de
sesión —la notificación es aviso sin código, GUI verificada → tty—,
pero faltan test con bus real y prueba en GNOME/Lenovo. Hasta esa
evidencia, no anunciar restore/prune como protegidos por presencia
probada ni vender la función como producto terminado.

## Por qué

La persistencia de Marock vive en una sola USB cifrada. Si la USB se
pierde, se rompe o la contraseña se olvida, los datos se pierden: no
hay puerta trasera ni recuperación. Una copia cifrada en un **segundo
dispositivo** es la única red de seguridad real. Regla práctica:
**3-2-1** — 3 copias, 2 dispositivos distintos, 1 fuera de casa
(p. ej. otra USB en un cajón distinto o con una persona de confianza;
el cifrado hace seguro entregarla a terceros).

## Diseño

Pipeline en streaming, **sin archivo temporal en claro en ningún
momento**:

```
persistencia desbloqueada → tar (en proceso) → cifrador → USB destino
```

Dos cifradores, elección explícita, nunca degradación silenciosa:

| Backend | Cuándo | Clave |
|---|---|---|
| **age** (preferido si está instalado) | `age -r age1…` a clave pública | La identidad privada **no** necesita estar en la USB de Marock; se guarda aparte. Restaurar exige el archivo de identidad. |
| **GPG simétrico** (siempre: Tails trae GnuPG) | AES-256, S2K modo 3, SHA-512, conteo S2K máximo, sin compresión, sin caché de clave | Frase de paso **distinta** de la de arranque y de la de persistencia, ≥14 caracteres con la misma política de fuerza del resto de Marock. Viaja por keyfile temporal 0600 borrado con ceros; nunca en argv ni en logs. |

El modo `age -p` (frase por tty) no se usa a propósito: el daemon no
puede conducirlo de forma segura.

Cada archivo `marock-backup-AAAAMMDD-HHMMSS.tar.age|.gpg` lleva dentro,
como primer miembro, `marock-backup-manifest.json`: SHA-256 y tamaño
por archivo, fecha UTC, versión de formato. **Sin hostname, sin
usuario, sin identificadores de máquina**: el manifiesto no debe
desanonimizar a nadie.

### Qué se incluye y qué no

- Se incluye todo el volumen de persistencia desbloqueado
  (`Persistent/`, `dotfiles/`, `marock/` y cualquier otra carpeta),
  incluidos symlinks relativos seguros.
- Se excluyen cachés y papelera (`.cache`, `Trash`, …), sockets,
  FIFOs, dispositivos y symlinks absolutos.
- Los nombres de archivo van **dentro** del cifrado: quien tenga el
  archivo solo ve tamaño total y fecha de modificación.

### Seguridad de la restauración

Restaurar es la operación peligrosa (un archivo manipulado no debe
escribir fuera ni pisar datos buenos):

1. Miembros con rutas absolutas, `..`, tipos device/fifo/hardlink o
   symlinks que escapan del destino → **rechazados**. Incluye la
   **cadena** de symlinks (`a -> b`, `b -> ..`, luego `a/evil`): un
   destino de symlink solo puede subir con `../` iniciales y luego
   bajar por nombres reales, nunca `..` tras un componente nombrado
   (que el kernel resolvería desde otro sitio).
2. Extracción y movimiento final recorren cada componente padre con
   `dir_fd` + `O_NOFOLLOW`: un symlink plantado —en el archivo o ya
   existente en el destino— nunca se sigue; los symlinks se crean
   **al final**, tras todos los archivos, y los bits setuid/setgid
   se descartan. (Esto cierra en código la antigua G-07 de
   `grietas.md`; sigue sin evidencia en Lenovo/AppArmor enforce.)
3. Topes anti-DoS antes de escribir: manifiesto ≤32 MiB, ≤200 000
   miembros, ≤256 GiB totales, rutas ≤4096 bytes/profundidad ≤2048;
   un backup hostil no puede llenar la persistencia ni la RAM por
   esta vía.
4. Se extrae a un directorio staging dentro del destino; solo se
   mueve a su sitio cuando el descifrador termina con éxito **y**
   todos los SHA-256 del manifiesto coinciden.
5. Frase incorrecta o archivo corrupto/manipulado → el destino queda
   intacto (staging se borra).
6. Si ya existen archivos, exige confirmación explícita
   `confirm="RESTAURAR"`.

### Seguridad de la creación

- El destino **no** puede estar dentro del propio volumen de
  persistencia (respaldar dentro de lo respaldado no protege de nada):
  debe ser un segundo dispositivo.
- Nunca sobrescribe un backup existente; escribe a `.part`, fsync,
  renombrado atómico, modo `0600`.
- Comprueba espacio libre antes de empezar.
- Rotación `prune(keep=N, confirm="PODAR")`: borra solo archivos que
  cumplen el patrón estricto de nombre Marock, conserva los N más
  recientes.

## Cableado (daemon + GUI) — implementado, contrato vigente

El único punto de entrada para el daemon es
`backup.handle(action, params)`; las funciones de librería
(`create`/`verify`/`restore`…) **no** se cablean directas: sus errores
llevan rutas y stderr de las herramientas, y aceptan rutas arbitrarias
como root. `handle()` valida tipos y parámetros desconocidos, confina
toda ruta a `/media/amnesia/<volumen>` (destino) o
`/media/amnesia/<volumen>/<archivo>` (copia/identidad), sin symlinks,
exige exactamente una credencial (frase XOR destinatario al crear;
frase para `.gpg`, identidad `marock-*.txt` para `.age`), serializa
las operaciones pesadas (`backup_busy`) y devuelve
`{"ok": true, "data": {...}}` o
`{"ok": false, "code": ..., "error": "<code>: <mensaje>"}` sin rutas,
nombres de miembros, stderr ni secretos. Restaurar siempre escribe en
la persistencia (`/live/persistence/marock`): el llamante **nunca**
elige `target_dir`.

### Acciones registradas en marock-agentd

La tabla canónica es `backup.DAEMON_ACTIONS`; el daemon registra:

| Acción | Parámetros (allowlist) | Confirm | Conjuntos del daemon |
|---|---|---|---|
| `backup_status` | — | — | `READONLY_ACTIONS` |
| `backup_create` | `dest_dir`, `passphrase`, `recipient` | — | `SECRET_ACTIONS`, mutación |
| `backup_verify` | `path`, `passphrase`, `identity_path` | — | `SECRET_ACTIONS`, `READONLY_ACTIONS` |
| `backup_list` | `path`, `passphrase`, `identity_path` | — | `SECRET_ACTIONS`, `READONLY_ACTIONS` |
| `backup_restore` | `path`, `passphrase`, `identity_path`, `confirm` | `RESTAURAR` | `SECRET_ACTIONS`, mutación |
| `backup_prune` | `dest_dir`, `keep`, `confirm` | `PODAR` | mutación |

`verify`/`list` van en `READONLY_ACTIONS` para no retener
`MUTATION_LOCK` durante un descifrado largo (bloquearía otras
mutaciones); el lock interno de `backup.py` ya los serializa contra
crear/restaurar/podar. `backup_status` no lleva lock, pero su
`estimate` recorre la persistencia: la GUI debe pedirlo al abrir la
página, no en un refresco periódico.

Patrón de registro usado (gasta el presupuesto de secretos tras
validar la confirmación, para que un confirm olvidado no queme
intentos):

```python
def _backup_action(action, params):
    module = _module_or_error("backup")
    if not callable(getattr(module, "handle", None)):
        raise ActionError(f"module backup does not implement {action}")
    confirm = module.DAEMON_ACTIONS[action]["confirm"]
    if confirm and params.get("confirm") != confirm:
        raise ActionError(f'{action} requires confirm="{confirm}"')
    _secret_budget(action)          # no-op fuera de SECRET_ACTIONS
    return _normalize_module_result(
        action, module.handle(action, params), params)

def act_backup_status(params):  return _backup_action("backup_status", {})
def act_backup_create(params):  return _backup_action("backup_create", params)
# … verify/list/restore/prune idénticos, con sus params tal cual:
# handle() revalida todo; PARAM_ALLOWLIST sale de DAEMON_ACTIONS.
```

**Confirmación requerida, dos capas.** La palabra tecleada
(`RESTAURAR`/`PODAR`) es solo guarda anti-error: es pública y la
revalida `handle()`. La autorización real debe ser la confirmación de
presencia del daemon (challenge de un solo uso, 90 s, 3 intentos,
entregado por GUI Marock verificada o tty — **nunca** por
notificación D-Bus: el bus de sesión es monitorizable por el mismo
uid vía BecomeMonitor/eavesdrop, grieta G-04 abierta —), igual que
`persistence_erase`: `backup_restore` y `backup_prune` están en
`CONFIRMABLE_ACTIONS` con motivos «restaurar la copia sobre la
persistencia» / «podar copias de seguridad antiguas», y que
`_confirmation_reason` devuelva el motivo solo cuando
`params["confirm"]` ya es la palabra correcta (patrón `BORRAR`).
Imprescindible en prune (sin secreto: un proceso uid 1000
comprometido podría borrar las copias con solo `PODAR`) y en restore
(sobrescribe la persistencia; llevar frase no basta, como en erase).
`PARAM_ALLOWLIST` les añade `challenge_id`/`confirm_code`
automáticamente y `handle_request` retira esos campos antes de
despachar, así que `handle()` nunca los ve. Create/verify/list/
status no llevan challenge: los cubre el rate-limit de secreto o son
de solo lectura. Nota: create/restore/prune corren bajo
`MUTATION_LOCK`, así que una copia grande bloquea otras mutaciones
minutos (no las emergencias duress/killswitch, que van por
`EMERGENCY_LOCK`); comportamiento aceptado, no bug.

Códigos de error estables para la GUI (prefijo de `error`, antes de
`:`): `unknown_action`, `invalid_params`, `path_not_allowed`,
`not_found`, `invalid_backup_file`, `invalid_identity`,
`invalid_recipient`, `credential_required`, `weak_passphrase`,
`confirm_required`, `backup_busy`, `persistence_locked`,
`dest_inside_source`, `no_space`, `backup_exists`, `encrypt_failed`,
`decrypt_failed`, `invalid_archive`, `restore_collision`,
`backend_unavailable`, `permission_denied`, `backup_failed`. El
mensaje tras el código ya es mostrable tal cual; la GUI no debe
añadir rutas ni la frase a ningún diálogo o log.

### Página GUI «Backup cifrado» (marock-control)

Alta realizada: `"backup"` en `PAGES` (tras `persistence`), entrada en
`builders` con mnemónico libre (p. ej. `_("Co_pia de seguridad")`),
`refresh_backup` en la tupla `refreshers` de F5 en la misma posición
y comentario Ctrl+1..8 → 1..9. Toda cadena nueva en `_()`; limpiar
las entradas de frase tras cada llamada, éxito o error.

1. Al abrir: `backup_status` → persistencia desbloqueada o no,
   tamaño estimado, backends disponibles (`backends.age/gpg`,
   `preferred_backend`). Sin persistencia, deshabilitar crear y
   restaurar (verificar/listar sí pueden funcionar).
2. Destino: selector de carpeta restringido a un volumen montado
   `/media/amnesia/<volumen>` (sin subcarpetas: es lo que permite
   AppArmor). Frase de respaldo ×2 comparada **en local** (la
   confirmación nunca viaja al daemon) **o** destinatario `age1…`;
   nunca ambos campos a la vez.
3. Crear/verificar/listar/restaurar con `agent_call(..., timeout=…)`
   largo (p. ej. 3600; prune 60 s, status 30 s): el timeout por
   defecto de 30 s de la GUI abortaría cualquier copia real.
   Deshabilitar el botón mientras corre; `backup_busy` se muestra
   como «ya hay una operación en curso», no como fallo. Ojo: el
   timeout de socket **no cancela** la operación en el daemon; si
   salta, no reintentar a ciegas (dará `backup_busy` hasta que
   acabe) y comprobar el archivo resultante antes de repetir.
4. Restaurar y podar: diálogo de confirmación **tecleada**
   (`RESTAURAR` / `PODAR`, las palabras que devuelve
   `backup_status.confirm_words`), no un sí/no. Podar pide además
   cuántas conservar (`keep` 1–100). Después, flujo de presencia
   (implementado en código, sin evidencia GNOME/Lenovo):
   `marock.confirm.agent_call` conserva el `data` de
   `confirmation_required`, `marock-control` registra el prompt GTK
   (`gtk_confirmation_prompt`) y la llamada se repite con los mismos
   params + `challenge_id` + código **tecleado** por la persona
   antes de 90 s; si `delivery="gui"`, el código se muestra para
   teclearlo y **nunca** se reenvía automáticamente. Esto no cierra
   G-04: falta el test con bus real y la prueba en sesión GNOME
   real (ver cabecera y `grietas.md`).
5. Tras crear: mostrar nombre, tamaño y SHA-256 del archivo
   (`name`, `archive_bytes`, `archive_sha256`) y ofrecer verificar
   en el acto. `backup_list` viene capado a 500 entradas
   (`files_total`/`truncated`); no pedir hashes, no se devuelven.
6. Advertencias verbatim de «Límites honestos»: frase distinta de
   arranque/persistencia, un backup no probado no es un backup,
   guardar la frase/identidad separada de ambas USB.

### AppArmor/systemd — grants presentes, enforce sin probar

El perfil permite el cifrado en
`/media/amnesia/*/marock-backup-*.tar.{gpg,age}`, ejecutar
`gpg`/`age`/`gpg-agent` y lectura name-pinned de la identidad
`/media/amnesia/*/marock-*.txt r,`; `backup.py` da a gpg un
GNUPGHOME efímero 0700 (no `$HOME/.gnupg` de root). Pendiente de
evidencia: que todo ello funcione con AppArmor en **enforce** en la
imagen/Lenovo real (`--no-autostart` no sirve: rompe el cifrado
simétrico; el agente debe poder arrancar).
- Subcarpetas del volumen y `/run/media/...` quedan fuera a
  propósito (sin grant y rechazadas por `handle()`); si la GUI
  necesita otro montaje, ampliar perfil y `ALLOWED_ROOT` a la vez.

Equivalente manual de emergencia (sin Marock, en cualquier Linux):

```sh
# GPG
gpg --decrypt marock-backup-*.tar.gpg | tar -tvf -   # listar
gpg --decrypt marock-backup-*.tar.gpg | tar -xvf -   # extraer
# age
age -d -i identidad.txt marock-backup-*.tar.age | tar -xvf -
```

El formato es tar estándar cifrado con herramientas estándar: el
respaldo **no** depende de que Marock siga existiendo.

## Límites honestos

- **Copia completa siempre**: sin incremental ni deduplicación. Con
  persistencias grandes tarda y ocupa lo que ocupa; la rotación con
  `prune` controla el crecimiento.
- **Un backup no probado no es un backup**: verificar con
  `backup_verify` tras crear y hacer una restauración de prueba de
  vez en cuando. La GUI debe decirlo así.
- Si se pierden la USB **y** la frase/identidad del respaldo, los
  datos son irrecuperables por diseño. Guardar la frase en papel,
  separada de ambas USB.
- El backend no puede detectar que reutilizaste la frase de arranque
  o de persistencia (no las almacena): la separación de frases es
  responsabilidad del usuario; la GUI debe advertirlo.
- `age` puede no venir en la imagen base de Tails; si no está, el
  backend lo dice y ofrece GPG, nunca finge. Empaquetarlo es
  decisión pendiente (tamaño/procedencia), no un hecho.
- El texto plano existe en RAM (pipes) y en el volumen ya
  desbloqueado durante la operación; un equipo comprometido en ese
  momento está fuera del alcance, como en el resto de Marock.
- La fecha del nombre de archivo usa el reloj del sistema (en Tails,
  UTC y puede estar desplazado antes de sincronizar Tor): es una
  etiqueta, no una prueba de tiempo.

## Qué NO cubre (decirlo antes de vender, no después)

- **Solo la persistencia desbloqueada.** No respalda la contraseña
  de arranque, el keyfile de SYSTEM dentro de BOOT, la identidad
  privada `age`, la frase GPG ni el layout de la USB: restaurar en
  una USB nueva exige provisionarla primero (wizard) y desbloquear
  su persistencia; el backup no resucita una instalación Secure.
- **No es sincronización ni historial**: copia completa manual, sin
  incremental; entre copias, lo nuevo se pierde si la USB muere.
- **No protege contra un equipo ya comprometido** durante
  crear/restaurar (texto plano en RAM y en el volumen desbloqueado),
  ni contra perder a la vez USB + frase/identidad (irrecuperable
  por diseño, sin puerta trasera que vender como «recuperación»).
- **No sustituye probar la restauración**: `backup_verify` prueba
  integridad y descifrado, no que el contenido restaurado arranque
  tu flujo de trabajo. Ensayo mínimo honesto: crear → verificar →
  restaurar de prueba en persistencia desechable → abrir los
  archivos críticos; repetir tras cada cambio de frase/identidad y
  periódicamente (p. ej. mensual), anotando fecha fuera de la USB.

## Claims permitidos / prohibidos hoy

| Permitido (con el matiz experimental) | Prohibido hasta evidencia |
|---|---|
| «Copia cifrada age/GPG en streaming, sin temporal en claro, formato estándar recuperable sin Marock» | «Backup probado / a prueba de ransomware / recuperación garantizada» |
| «Restore con staging, manifiesto SHA-256, anti-symlink-chain y topes, en código+tests» | «Presencia probada» para restore/prune (G-04 abierta) |
| «Se vende hardware/soporte bajo GPL sin cerrar el código» | «Stable», «auditado externo», cualquier valoración monetaria probada |

## Checklist antes de anunciar/vender esta función

- [ ] Lenovo real: crear → verificar → listar → restaurar de prueba
  → podar, con fotos/log; AppArmor en enforce sin denegaciones.
- [ ] G-04 cerrada con evidencia (bus real + GNOME) para
  restore/prune; mientras tanto, texto de venta sin «presencia
  probada».
- [ ] Restauración de emergencia manual (gpg/age + tar) probada
  fuera de Marock con una copia real.
- [ ] Sin claims «stable»/auditado; GPL permite vender soporte/
  hardware sin cerrar el código, no prometer lo no probado.

## Tests

`tests/apps/test_backup.py`: roundtrip real con GPG
(crear/verificar/listar/restaurar, nombres y contenido no visibles en
el cifrado, modo 0600, exclusión de cachés), frase incorrecta sin
tocar destino, colisión sin confirmación, destino dentro de la
fuente rechazado, frases débiles rechazadas, age simulado que
registra argv (verifica `-r` y que ninguna frase viaja en argv),
archivo malicioso con path traversal y rutas absolutas rechazado,
**cadena de symlinks** que escapa rechazada
(`test_symlink_chain_escape_rejected`), cadena legítima que sí
restaura con setuid descartado, topes de manifiesto/miembros/tamaño
(`test_caps_reject_oversized_archives`), hash de manifiesto
manipulado rechazado, y poda solo por patrón.
Nota: en la VM de desarrollo cada invocación `gpg` tarda ~1,5 s
(arranque de agente), la suite completa tarda ~45 s ahí; en CI
debería ser mucho más rápida.

`tests/apps/test_backup_wiring.py` (13 tests): la tabla
`DAEMON_ACTIONS` como contrato (confirmación solo donde destruye,
secreto/solo-lectura, sin `target_dir`/`source` del llamante),
parámetros desconocidos/tipos, rutas confinadas al volumen
(fuera, subcarpeta, symlink, `..`), nombre de copia fijado por
patrón, credencial única y acorde a la extensión, confirmación
exigida antes de borrar/restaurar, lock `backup_busy`, errores del
núcleo nunca ecoados (sin ruta/frase/nombre de miembro), y roundtrip
completo crear→verificar→listar→restaurar→podar vía `handle()` con
resultados saneados y lista capada a 500.
