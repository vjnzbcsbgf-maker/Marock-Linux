# Notificaciones y alertas de las guardias

Las dos guardias de Marock (Anti-Stingray y Killswitch) alertan por
un único camino: el módulo `notify.py`
(`apps/rootfs/usr/local/lib/marock/notify.py`). Antes cada guardia
improvisaba: escribían el mismo `/run/marock/alerts.json` con
formatos incompatibles y se borraban las alertas entre sí, el aviso
de auto-desconexión Wi-Fi se repetía cada ciclo de 60 s, y el
killswitch cortaba la red sin ningún aviso en el escritorio.

## Qué ve el usuario

| Evento | Aviso en escritorio | Clave anti-spam | Cooldown |
|---|---|---|---|
| Red sospechosa (evil twin, pin BSSID, DHCP/DNS rogue, ARP) | «Marock Anti-Stingray: red sospechosa» + detalle | `stingray:findings:<firma>` | 10 min por firma |
| Auto-desconexión Wi-Fi por AP sospechoso | «Marock Anti-Stingray: Wi-Fi desconectado» | `stingray:disconnected:<tipo>` | 10 min |
| Killswitch activado (Tor caído, red cortada) | «Marock Killswitch: red cortada» | `killswitch:triggered` | 60 s |
| Corte del killswitch incompleto (reintentando) | «Marock Killswitch: corte incompleto» | `killswitch:panic-retry` | 10 min |

Todas las notificaciones son locales (`notify-send` a la sesión
`amnesia` vía `runuser`), con urgencia crítica, app «Marock» e
icono `security-high`. Nada sale de la máquina: sin telemetría,
sin red, sin cuentas.

## Anti-spam

- **Cooldown por clave**: la misma alerta no se repite dentro de su
  ventana. Los repetidos se cuentan y el siguiente aviso entregado
  lo dice: «(+N aviso(s) repetido(s) omitido(s))». Una firma de
  hallazgos *nueva* avisa de inmediato, no espera al cooldown.
- **Tope global entre guardias**: máximo 8 avisos entregados por
  ventana de 10 minutos sumando ambas guardias (estado compartido
  en `/run/marock/notify-state.json`, protegido con `flock`). Una
  red que parpadea no puede inundar el escritorio ni con claves
  distintas.
- **Sin sesión no se pierde el aviso**: si aún no hay sesión de
  escritorio (antes del login) o `notify-send` falla, el cooldown
  *no* empieza; el siguiente ciclo de la guardia reintenta.
- La acción de seguridad nunca se frena por anti-spam: la
  auto-desconexión y el corte del killswitch ocurren igual cada
  ciclo; lo que se limita es solo el aviso.

## `alerts.json` unificado

`/run/marock/alerts.json` (0600, escritura atómica con `mkstemp`
O_EXCL + `os.replace`; contiene SSID/BSSID, datos de ubicación):

```json
{"at": 1766000000,
 "alerts": [{"ts": 0, "source": "killswitch", "severity": "critical",
             "key": "killswitch:triggered", "title": "…",
             "message": "…"}],
 "findings": [{"type": "connected_evil_twin", "severity": "critical",
               "detail_es": "…"}]}
```

Registrar una alerta nunca borra los hallazgos y reemplazar los
hallazgos nunca borra las alertas. Se conservan las últimas 50
alertas y 64 hallazgos. Los formatos históricos (lista pelada del
killswitch, dict solo-findings del stingray) se leen y migran.

## Seguridad del aviso

- Título y cuerpo se limpian de caracteres de control (ESC, etc.) y
  se escapan como HTML: los daemons de notificación renderizan
  markup Pango y el cuerpo incrusta SSID controlados por el
  atacante. `--` corta el parseo de opciones de `notify-send`.
- La urgencia pasa por lista blanca (`low`/`normal`/`critical`).
- Las guardias corren como root; `runuser` baja a `amnesia` solo
  para entregar el aviso. Por eso ambas unidades systemd llevan
  `CAP_SETUID CAP_SETGID` y no restan `@privileged` del filtro
  seccomp (mismo criterio en las dos guardias).
- Todo es fail-soft: un error de notificación jamás tumba una
  guardia ni bloquea el corte de red.

## Límites honestos

- Si el usuario está en otra sesión/TTY o el daemon de
  notificaciones está caído, el aviso de escritorio puede no
  verse; la alerta queda en `alerts.json` y en el journal.
- El tope global puede retrasar un aviso legítimo si ya hubo 8 en
  10 minutos; la acción de seguridad y el registro no se retrasan.
- `notify-state.json` vive en `/run` (tmpfs): los cooldowns se
  reinician en cada arranque, coherente con la amnesia de Marock.

## Tests

`tests/apps/test_notify.py`: no-clobber entre guardias, migración
de formatos legacy, 0600 y topes, cooldown por clave, tope global,
sin-sesión/fallo sin quemar cooldown, escape de markup, y cableado
de ambas guardias + unidad systemd del killswitch.
