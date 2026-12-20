# Inventario de acciones destructivas del daemon — Marock Linux

**Frente 5.4/60.** Estado auditado en código el 2026-12-19
(0.3.0-experimental, sin evidencia nueva en la Lenovo real): qué puede
pedir un proceso al daemon `marock-agentd`, qué nivel de confirmación
exige cada acción y dónde el nivel real no coincide con el declarado.

> **Hallazgo principal (P0):** `identity_delete` está declarada en
> `CONFIRMABLE_ACTIONS` y en `_CONFIRM_REASONS`, pero
> `_confirmation_reason()` no tiene rama para ella y devuelve `None`
> siempre. En la práctica **no exige código de presencia**: cualquier
> proceso uid 1000 que envíe `{"name": ..., "confirm": "BORRAR"}`
> borra la identidad, sobrescribe su vault y elimina su home aislado
> (`identities.delete()`), porque `BORRAR` es una cadena pública, no
> un secreto. Tampoco pasa por el presupuesto de secretos (ver §6).
> Hasta corregirlo, no afirmar que borrar una identidad exige
> presencia humana.

## 1. Alcance y fuentes

- **Dentro:** las 77 acciones de la allowlist `ACTIONS` de
  `apps/rootfs/usr/local/sbin/marock-agentd` (socket Unix
  `/run/marock/agent.sock`, JSON por línea, una petición por conexión).
  Solo uid 0 (root) y uid 1000 (`amnesia`) pueden conectar
  (`SO_PEERCRED`); el resto recibe `forbidden`. Parámetros con
  allowlist estricta por acción (`PARAM_ALLOWLIST`); acción o
  parámetro desconocido = rechazo, nunca despacho.
- **Fuera:** acciones destructivas que no pasan por el daemon
  (instalador/wizard de primer arranque y su `BORRAR`+CREATE,
  `mok.py` con ENROLL/DELETE/REVOKE, `marock-wipe`, herramientas
  upstream de Tails). Que no estén aquí no significa que no existan
  ni que estén confirmadas; merecen su propio inventario.
- **Fuentes:** `marock-agentd` (allowlist, `READONLY_ACTIONS`,
  `SECRET_ACTIONS`, `CONFIRMABLE_ACTIONS`, `_confirmation_reason()`,
  `handle_request()`), `apps/rootfs/usr/local/lib/marock/confirm.py`
  (lado GUI) y los módulos delegados (`persistence.py`, `backup.py`,
  `identities.py`, `profiles.py`, `stingray.py`, `appnet.py`).
  Tests: `tests/apps/test_agentd_confirmation.py`,
  `tests/apps/test_confirm.py`. Contexto: G-04 en `grietas.md`.

## 2. Niveles de confirmación

| Nivel | Nombre | Qué prueba | Límite honesto |
|---|---|---|---|
| N0 | Lectura | Nada; solo uid 0/1000 en el socket | Un proceso uid 1000 comprometido puede leer estado (modo firewall, circuitos Tor, nombres de identidades…) |
| N1 | Sin confirmación | Solo uid 1000 | Dirección protectora, emergencia o mutación acotada: el abuso máximo es denegación de servicio local, no desprotección (con las excepciones de §6) |
| N2 | Secreto actual | Conocer passphrase/PIN vigente | Autentica conocimiento, no presencia; sujeto a rate-limit de secretos salvo excepciones de §6 |
| N3 | Palabra pública exacta | Teclear `BORRAR`/`RESTAURAR`/`PODAR` | Solo anti-clic-accidental: la palabra es pública y un proceso la puede enviar sola. Nunca basta por sí misma |
| N4 | Presencia (reto del daemon) | Teclear un código de un solo uso que el proceso solicitante no puede leer | Ver §3. Es el único nivel que distingue a la persona de un proceso uid 1000 |

Las acciones pueden combinar niveles (p. ej. N3+N4, N2+N4).
**Root (uid 0) nunca recibe reto N4** — ya es privilegiado total —
pero N2/N3 siguen aplicándose en los módulos. Los diálogos de la GUI
(`confirm_dialog`, entries con la palabra) son UX: la imposición real
es siempre del daemon/módulo, nunca del cliente.

## 3. Cómo funciona el nivel N4 (presencia)

Implementado en `marock-agentd` (`_issue_challenge` /
`_verify_challenge` / `_deliver_confirmation`), cliente en
`confirm.py:agent_call`:

1. Primera petición (uid 1000, parámetros válidos y dirección
   desprotectora/destructiva según `_confirmation_reason()`): el
   daemon **no ejecuta**; responde `confirmation_required` con
   `challenge_id`, motivo y caducidad. Parámetros inválidos no emiten
   reto (error de validación, sin spam de notificaciones).
2. Código de 8 símbolos de alfabeto de 31 (≈39,6 bits), un solo uso,
   **90 s** de vida, **3 intentos** (fallar la vinculación lo quema),
   atado por HMAC a acción + parámetros exactos + uid + pid +
   starttime del proceso. Cambiar cualquier parámetro invalida el reto.
3. Entrega solo por canal que un proceso uid 1000 no puede leer:
   primero, si el peer se verifica como GUI Marock root-owned, el
   código viaja en la respuesta del socket para que la GUI lo
   **muestre** (la persona lo teclea; nunca auto-respuesta); si no,
   la tty de consola. **Nunca por el bus de sesión** (cualquier
   proceso uid 1000 puede hacer BecomeMonitor): la notificación
   desktop es solo aviso sin código. Sin canal o sin pid del peer =
   `confirmation_unavailable`, fail-closed.
4. Segunda petición con los mismos parámetros +
   `challenge_id`/`confirm_code`: si verifica, ejecuta una vez y
   retira los campos de confirmación antes de delegar.
5. Rate-limits: emisión de retos 3/acción/5 min y 10 globales/5 min;
   mutaciones 90/min; secretos 10/5 min (`SECRET_LIMITER`, vía
   `delegate()`); `duress_trigger` 5/5 min con limitador propio para
   que quemar el presupuesto de secretos no bloquee el Duress.
   Las mutaciones se serializan (`MUTATION_LOCK`); las de emergencia
   (`duress_trigger`, `killswitch_panic`, `network_kill_set` con
   `killed=true`) no esperan detrás de una mutación larga.

## 4. Acciones con presencia N4 (27 efectivas de 28 declaradas)

`CONFIRMABLE_ACTIONS` declara 28; `_confirmation_reason()` activa el
reto en 27. La dirección protectora de la misma acción no pide reto
(columna «sin reto»).

### 4.1 Destructivas / irreversibles

| Acción | Dispara N4 cuando | Además | Sin reto | Impacto |
|---|---|---|---|---|
| `persistence_erase` | `confirm="BORRAR"` exacto | N3; `persistence.erase()` reexige la palabra | Palabra incorrecta = error, sin reto | Borrado criptográfico de la persistencia; irrecuperable ni con passphrase |
| `backup_restore` | `confirm="RESTAURAR"` + `path` válido | N3 en `backup.handle()`; passphrase/identity si la copia lo exige (N2 de la copia) | Palabra incorrecta = error | Sobrescribe archivos de la persistencia con los de la copia |
| `backup_prune` | `confirm="PODAR"` + `dest_dir` + `keep` 1–100 | N3 en `backup.handle()` | Palabra incorrecta = error | Borra copias antiguas del volumen; sin deshacer |
| `profile_delete` | Nombre de perfil válido | — (integrados no borrables, en el módulo) | Nombre inválido = error | Borra un perfil personalizado |
| `identity_delete` | **Nunca (bug, ver cabecera)** | Solo N3 `BORRAR` en `identities.delete()` | — | Sobrescribe la vault y `rmtree` del home aislado. **Nivel real: N3, no N4** |

### 4.2 Desprotección (dirección insegura de un interruptor)

| Acción | Dispara N4 cuando | Sin reto (dirección protectora) |
|---|---|---|
| `firewall_set` | El modo pedido es **inferior** al actual (`lockdown`>`secure`>`normal`) | Subir o mantener el modo |
| `camera_set` / `mic_set` / `gps_set` / `bluetooth_set` | `enabled=true` | `enabled=false` |
| `network_kill_set` | `killed=false` (restaurar la red) | `killed=true` (emergencia, sin esperar lock) |
| `killswitch_set` | `enabled=false` (desarmar) | `enabled=true` |
| `killswitch_restore` | Siempre | — (restaurar tras pánico; se serializa también contra pánico) |
| `killswitch_apply_boot_decision` | Siempre | — |
| `stingray_guard_set` | `enabled=false` **o** `autodisconnect=false` | Activar guardia/autodesconexión |
| `tor_set_rotation` | `minutes=0` (rotación apagada) | `minutes` 1–1440 |
| `update_set_channel` | `channel="experimental"` | `channel="stable"` |

### 4.3 Fijar nodos/bridges Tor (riesgo de anonimato, no de borrado)

Siempre N4 con parámetros válidos: `tor_set_exit_relay` y
`tor_set_entry_relay` (fingerprint de 40 hex), `tor_random_relay`
(rol exit/entry/both), `tor_set_exit_country` y
`tor_set_entry_country` (código de país; limpiar con `null` es
dirección protectora y no pide reto), `tor_exclude_country` (código
de país) y `tor_set_bridges` (**cualquier** modo válido, incluido
`off`: cambiar bridges siempre pide presencia).

### 4.4 Configuración sensible (N4 + secreto nuevo)

| Acción | Dispara N4 cuando | Además |
|---|---|---|
| `duress_setup` | PIN válido (6–12 dígitos), `erase_persistence` bool; `current_pin` válido si se reemplaza un PIN existente | N2 solo al reemplazar: el módulo exige el PIN actual. Primera configuración: N4 es la única barrera |
| `persistence_create` | Passphrase ≥14 y `size_gib` 1–64 | La passphrase es nueva (no autentica nada previo) |
| `killswitch_log_setup` | Passphrase ≥12 | Ídem: clave nueva |
| `profile_apply` | Nombre válido | Aplica el perfil vía contexto interno que llama a las acciones subyacentes **sin** reto individual (firewall, cámara/mic/GPS/BT, rotación, bridges, países, relay): el N4 de `profile_apply` es la única confirmación del conjunto, y el motivo mostrado («aplicar un perfil») no detalla qué desprotege el perfil |

## 5. Acciones sin N4

### 5.1 N2 — secreto actual, sin presencia (por diseño)

Conocer el secreto vigente ya autentica; pedir además presencia
bloquearía flujos legítimos. Todas pasan por `delegate()` y el
rate-limit de secretos 10/5 min, salvo las marcadas † (§6).

| Acción | Secreto exigido | Nota |
|---|---|---|
| `boot_password_change` | Contraseña de arranque actual (`old`) + nueva ≥14, distinta | Cambia la clave LUKS de BOOT |
| `recovery_add` | Passphrase actual + recovery nueva ≥14, distinta | Añade un slot LUKS: quien tenga la actual puede crear otra llave, sin N4 |
| `persistence_unlock` | Passphrase de persistencia | Desbloquea/monta |
| `persistence_change_passphrase` | Actual + nueva ≥14, distinta | — |
| `duress_trigger` | PIN de duress | Emergencia: limitador propio 5/5 min, sin N4 a propósito (confirmación deliberada = el PIN). Si se configuró `erase_persistence`, dispara el borrado |
| `killswitch_log_unlock` | Passphrase del registro | — |
| `identity_unlock` † | Passphrase de la identidad | † Sin rate-limit de secretos efectivo (§6) |
| `backup_create` | Passphrase nueva o recipient age (no autentica) | Escribe copia cifrada de la persistencia desbloqueada en destino confinado a `/media/amnesia/<volumen>`; cifrada a la clave que pida el llamante. Acotado porque uid 1000 ya lee la persistencia montada, pero no hay N4 |
| `identity_create` † | Passphrase nueva ≥10 (no autentica) | Falla si la identidad ya existe (no sobrescribe) |

### 5.2 N1 — mutación sin confirmación ni secreto

Dirección protectora, emergencia o daño acotado a DoS local:

| Acción | Efecto | Por qué no pide N4 / riesgo residual |
|---|---|---|
| `killswitch_panic` | Corte total de red (nft drop-all, rfkill, NM off) | Emergencia; abuso = quedarse sin red hasta restaurar con N4 |
| `cellular_kill` | Mata el módem celular | Dirección protectora |
| `persistence_lock` | Cierra la persistencia | Dirección protectora; abuso = DoS de datos en uso |
| `tor_new_identity` | Circuitos nuevos | Benigna; abuso = romper sesiones Tor |
| `tor_restart` | Reinicia Tor | Ídem |
| `tor_clear_node_prefs` | Limpia preferencias de nodos | Dirección protectora (desfija relays/países sin N4) |
| `appnet_set` | Modo por app: `tor` o `nonet` | No hay modo clearnet; volver a `tor` quita el override `nonet` (reactiva red vía Tor) sin N4 |
| `stingray_guard_check` | Comprobación anti-stingray | No está en `READONLY_ACTIONS` (cuenta como mutación y consume rate-limit), pero no cambia estado de protección |
| `stingray_pin` | Fija SSID→BSSID/seguridad actuales | ⚠ Sin N4: fijar con un evil twin presente puede bendecir al atacante; el módulo avisa si hay varios BSSID con distinta seguridad, pero el daemon no pide presencia |
| `stingray_unpin` | Quita el pin de un SSID | ⚠ Sin N4: retirar un pin es desproteger, a diferencia de `stingray_guard_set` que sí pide N4 al desactivar |
| `profile_save` / `profile_save_current` | Crea **o sobrescribe** un perfil personalizado | ⚠ Sin N4: un proceso uid 1000 puede plantar/sobrescribir un perfil débil; no puede aplicarlo sin N4 (`profile_apply`), pero el perfil guardado ya no es de fiar |

### 5.3 N0 — solo lectura (28)

`status`, `antichupon_stats`, `appnet_list`, `tracking_status`,
`encryption_status`, `boot_slots`, `duress_status`,
`persistence_status`, `backup_status`, `tor_status`, `tor_circuits`,
`tor_relays`, `tor_location`, `tor_isp_status`, `profile_list`,
`identity_list`, `stingray_scan`, `stingray_status`,
`cellular_status`, `killswitch_status`, `killswitch_log_status`,
`network_kill_status`, `update_status`.

Con matices, aunque el daemon las clasifica de solo lectura:

- `backup_verify` y `backup_list`: leen una copia y pueden exigir su
  passphrase/identity; están en `SECRET_ACTIONS` y consumen
  rate-limit de secretos.
- `killswitch_test`: dry-check (salud Tor + sintaxis nft con `-c`),
  sin cambio de estado.
- `update_check`: descarga vía Tor y escribe el fichero de estado de
  updates (serializado con `UPDATE_LOCK`, anti-rollback); no instala,
  no flashea, no reinicia.
- `update_verify_artifact`: hashea un artefacto local (máx. 16 GiB,
  uno cada vez); no instala nada.

## 6. Grietas y divergencias (a corregir, no a documentar como diseño)

1. **P0 — `identity_delete` sin N4 efectivo** (cabecera). Arreglo:
   rama en `_confirmation_reason()` (p. ej. exigir `confirm="BORRAR"`
   + nombre válido, como `persistence_erase`), test en
   `test_agentd_confirmation.py` (hoy `PROTECTED` no la incluye, por
   eso el bug no saltó) y entrada en `confirm.py:DESTRUCTIVE_ACTIONS`
   (hoy solo registra `persistence_erase`, `backup_restore`,
   `backup_prune`; el docstring de `confirm.py` además sigue diciendo
   que backup no está en la allowlist del daemon, ya desactualizado).
2. **Presupuesto de secretos inefectivo en identidades:**
   `identity_create`, `identity_unlock` e `identity_delete` figuran
   en `SECRET_ACTIONS`, pero sus `act_*` llaman al módulo
   directamente sin pasar por `delegate()` ni `_secret_budget()`.
   Solo les aplica el rate-limit genérico de mutaciones (90/min), no
   el de secretos (10/5 min): el límite de intentos por el socket es
   ~45× el declarado (el coste scrypt de la vault, N=2¹⁵, mitiga la
   velocidad real de adivinación, pero el presupuesto prometido no se
   aplica).
3. **Desprotecciones sin N4** (§5.2): `stingray_pin`/`stingray_unpin`
   y sobrescritura de perfiles con `profile_save`/
   `profile_save_current`. Decidir si suben a N4 o se acepta el
   riesgo por escrito; hoy es inconsistente con `stingray_guard_set`
   y `profile_delete`, que sí piden presencia.
4. **`profile_apply` confirma en bloque sin detalle** (§4.4): el
   motivo del reto no enumera qué interruptores desprotege el perfil.
   La GUI debería mostrar el contenido del perfil antes de pedir el
   código.
5. **Sin evidencia en hardware:** el flujo N4 está probado en tests
   (canal GUI verificado, tty, BecomeMonitor, caducidad, vinculación)
   pero no consta probado de punta a punta en GNOME real en la Lenovo
   (G-04 sigue abierta en `grietas.md` hasta esa prueba). No afirmar
   «confirmación de presencia funcionando» en producto hasta entonces.

## 7. Regla para acciones nuevas

Toda acción nueva en `ACTIONS` debe clasificarse aquí antes de
mergear, con este criterio:

- Borra/sobrescribe datos, desprotege, fija nodos Tor o crea una
  llave/PIN nuevo ⇒ **N4** (rama en `_confirmation_reason()` + test en
  `PROTECTED` + motivo legible). Declararla en `CONFIRMABLE_ACTIONS`
  sin rama es el bug de `identity_delete`: no protege nada.
- Exige un secreto vigente ⇒ N2 y paso obligado por `delegate()` (o
  llamada explícita a `_secret_budget()`) para que el rate-limit sea
  real, no declarativo.
- Palabra pública (N3) solo como anti-clic **encima** de N4, nunca
  como única barrera; registrarla también en
  `confirm.py:DESTRUCTIVE_ACTIONS`.
- Dirección protectora/emergencia ⇒ N1, justificando en la tabla que
  el abuso máximo es DoS local.
- Solo lectura ⇒ N0, declarando cualquier escritura lateral o
  consumo de presupuesto de secretos.
