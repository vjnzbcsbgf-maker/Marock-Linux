# Atajo de pánico por teclado — Marock Linux

**Ctrl+Alt+P**: bloquea la pantalla al instante y corta toda la red.
Pensado para el momento en que alguien se acerca, te quitan el equipo
de las manos o la red deja de ser de fiar y no hay tiempo de abrir apps.

## Qué hace exactamente (en este orden)

1. **Bloquea la sesión** (`loginctl lock-session`, como usuario, sin
   root): la pantalla pasa al lock screen de GNOME de inmediato. Esto
   va primero a propósito: aunque lo demás tardara o fallara, el
   contenido ya no es visible.
2. **Pide `killswitch_panic` al daemon** (`marock-agentd`, socket
   `/run/marock/agent.sock`, acción ya existente en la allowlist): el
   daemon, como root, aplica la secuencia de pánico del killswitch:
   - tabla nftables drop-all (salvo loopback),
   - `rfkill block` de **wlan, wwan y bluetooth**,
   - NetworkManager networking off (si `autodisconnect_wifi` está
     activo en la config del killswitch, que es el default).

   El pánico manual **no depende de que el killswitch automático esté
   armado**: `panic()` en `killswitch.py` no está gated por `enabled`
   (verificado en código). El atajo funciona con el killswitch
   opcional apagado, que es su estado por defecto.

## Qué NO hace (a propósito)

- **No apaga el equipo.** Apagar destruye el estado y, en Secure Mode,
  exige la contraseña de arranque para volver; además un apagado
  brusco es más visible que una pantalla bloqueada.
- **No borra nada ni dispara el Duress.** El borrado de persistencia y
  el apagado son del Duress PIN, que exige teclear el PIN — una
  confirmación deliberada que un atajo de una pulsación no debe saltar.
  Un Ctrl+Alt+P accidental (o pulsado por un tercero) no debe poder
  destruir datos.
- **No desbloquea ni restaura solo.** Tras el pánico, la red sigue
  cortada hasta que la restaures a mano: desbloquea la sesión y usa
  **Restaurar** en la app Marock Killswitch (restauración manual por
  diseño; Bluetooth/WWAN quedan bloqueados hasta reactivarlos desde
  Privacidad). Si el log cifrado del killswitch está configurado, el
  evento de pánico queda registrado como los demás.
- **No protege contra quien ya tiene tu contraseña** ni contra
  hardware/firmware comprometido: es un corte de exposición rápido,
  no una garantía.

## Atajos relacionados

| Atajo | Acción |
|---|---|
| **Ctrl+Alt+P** | Pánico Marock: lock + corte total de red |
| Super+L o Ctrl+Alt+L | Solo bloquear pantalla (fijado explícitamente en dconf) |

## Cómo está implementado

Sin binario nuevo: un custom keybinding de GNOME en los defaults de
sistema (`apps/rootfs/etc/dconf/db/local.d/00-marock`, sección
`org/gnome/settings-daemon/plugins/media-keys`). El comando es un
one-liner `python3 -c` que hace el lock con `os.system` (si `loginctl`
fallara, no lanza excepción y el corte de red se intenta igual) y
envía la acción JSON al socket del daemon, esperando respuesta con
timeout de 10 s para no dar por hecho el corte antes de que el daemon
lo aplique.

Verificación: `tests/apps/test_panic_keybinding.py` parsea el dconf,
comprueba binding/comando/acción, compila el one-liner extraído y lo
ejecuta contra un socket falso y un `loginctl` de mentira, afirmando
el orden lock → pánico y que no hay apagado ni borrado en el comando.

## Límites y notas honestas

- **Depende de la sesión gráfica.** El atajo lo escucha
  gnome-settings-daemon: en una TTY, en el Greeter o con la pantalla
  ya bloqueada, Ctrl+Alt+P no hace nada. En el Greeter la sesión ya
  está bloqueada; el corte de red ahí sigue siendo manual tras entrar.
- **Depende del daemon para el corte de red.** Si `marock-agentd` no
  corre, el lock sí ocurre (no lo necesita) pero el corte de red no:
  el one-liner falla al conectar y termina. No hay fallback `rfkill`
  como usuario porque `/dev/rfkill` no es escribible por `amnesia` de
  forma garantizada; fingir un fallback que puede fallar en silencio
  sería peor. Pendiente de evidencia en la Lenovo: confirmar que el
  daemon está vivo en sesión normal (lo está si las apps Marock
  responden).
- **La lista `custom-keybindings` no se fusiona.** Si el usuario crea
  atajos personalizados en su dconf personal, su lista sustituye a la
  del sistema y el pánico desaparece de los defaults (sigue pudiendo
  recrearlo en Ajustes → Teclado → Atajos personalizados con el
  comando de arriba). No se aplica lock de dconf a propósito: el
  usuario debe poder cambiar el atajo. Si en el futuro se quiere
  garantizar, la vía es un archivo en `etc/dconf/db/local.d/locks/`,
  asumiendo que entonces tampoco podrá reasignarlo.
- **Sin evidencia visual todavía.** Como el resto de la GUI, el atajo
  no se ha probado en la Lenovo real: falta confirmar en hardware que
  Ctrl+Alt+P no colisiona con atajos de Tails/GNOME de la imagen y que
  el lock + corte ocurren en sesión. Añadir a la hoja de prueba.
- **Mejora futura recomendada:** sustituir el one-liner por un binario
  propio `marock-panic` (auditable, con log y fallback ordenado) y
  apuntar el keybinding a él. No se hizo aquí para no tocar rutas de
  otros frentes en paralelo; el comando actual usa solo piezas ya
  existentes y probadas.
