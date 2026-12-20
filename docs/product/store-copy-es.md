# Marock Linux — Copy de tienda (ES) · Pack asistido 125 USD

> **BORRADOR INTERNO — NO PUBLICAR TODAVÍA.**
> Marock Linux es hoy **0.3.0-experimental**, sin auditoría independiente
> completada y con veredicto interno **NO-GO para venderlo como producto
> terminado o «stable»**. Este texto solo puede publicarse como oferta de
> **beta experimental** —con el aviso de abajo visible antes del precio y
> del botón de compra— o cuando las puertas del auditor final pasen con
> evidencia. Si se publica como beta, el comprador debe aceptar ese estado
> de forma explícita antes de pagar.
>
> La composición del pack de 125 USD es una propuesta coherente con los
> tiers de `business-model.md` (USB verificada + arranque asistido). Antes
> de publicar hay que confirmar medio, stock, envío, impuestos, plazo de
> garantía del medio, canal y horario de soporte, y política de
> devoluciones, y sustituir todos los `[PENDIENTE: …]`. Sin eso, no hay
> checkout.

---

## Copy visible en la tienda

### Marock Linux — Pack asistido (beta experimental)

**Tu USB. Tu clave. Tu sistema.**

> ⚠️ **Lee esto antes de pagar.** Marock Linux es software
> **experimental (0.3.0-experimental)**, derivado de Tails 7.19.1. No es
> una versión estable, no ha pasado una auditoría de seguridad
> independiente y no garantiza anonimato. Si necesitas hoy la opción
> probada y auditada, usa **Tails stock**, que es gratuito. Compra este
> pack solo si quieres probar el arranque cifrado y las herramientas de
> control de Marock aceptando ese estado.

**Precio: 125 USD** · Envío e impuestos aparte, mostrados antes de pagar.
Sin precio ancla, sin «valor» inventado y sin escasez artificial.

**[PENDIENTE: botón — «Comprar beta experimental» solo tras confirmar
stock, términos y aceptación explícita del estado experimental]**

### Qué pagas exactamente

El software es libre (GPL-3.0-or-later) y la descarga es gratuita. Los
125 USD **no** pagan el código, ni exclusividad, ni un nivel de anonimato.
Pagan el medio físico, el trabajo de prepararlo y verificarlo, la ayuda
para arrancar y el soporte inicial:

- **1 USB de 64 GB de marca** `[PENDIENTE: modelo exacto]`, grabada con la
  imagen instaladora de Marock Linux. La versión exacta y su SHA-256 se
  muestran en esta ficha antes de pagar: `[PENDIENTE: versión + hash]`.
- **Verificación unidad a unidad** contra ese hash antes del envío, y
  sello de manipulación en el empaque.
- **Guía de arranque en español** (impresa o digital): primer arranque,
  wizard de configuración, modos Normal y Secure, recuperación y límites
  conocidos.
- **1 sesión remota de puesta en marcha de 60 minutos**, en español, para
  arrancar en tu equipo, crear **tus** contraseñas (las creas tú; nunca
  nos las compartas) y revisar tu modelo de amenazas básico.
- **Soporte inicial durante 30 días** desde la entrega
  `[PENDIENTE: canal, horario y tiempo de respuesta]`.
- **Garantía del medio físico** `[PENDIENTE: plazo]`: si la USB llega
  defectuosa o falla por defecto del medio dentro del plazo, se repone
  sin coste. La garantía cubre el medio, no el software experimental.
- **Oferta de código fuente correspondiente** conforme a la GPL, válida
  al menos tres años desde la entrega, con licencias y avisos de terceros.

La misma imagen, descargada y verificada por ti, **no es
criptográficamente inferior** a esta USB. Si sabes grabar y verificar una
USB, la descarga gratuita te da el mismo software; este pack es
conveniencia, verificación y ayuda humana.

### Qué incluye el sistema

- **Base Tails 7.19.1**: sistema live amnésico con Tor por defecto,
  heredado de Tails. Marock no está afiliado ni respaldado por el
  proyecto Tails ni por The Tor Project.
- **Modo Normal**: arranca de forma cercana a Tails, con las particiones
  cifradas de Marock selladas, sin desbloquearlas ni montarlas.
- **Modo Secure (experimental)**: wizard en TTY en el primer arranque que
  crea tu única contraseña de arranque y provisiona particiones
  **BOOT y SYSTEM cifradas con LUKS2** en la propia USB; en arranques
  posteriores la contraseña se pide en TTY antes del menú y del sistema.
  La clave del sistema no viaja en la línea de comandos del kernel.
- **Persistencia cifrada opcional**, apagada por defecto, con su propia
  contraseña separada de la de arranque y desbloqueo explícito.
- **Herramientas GNOME propias**: centro de control, cortafuegos y
  Anti-Chupón, red por app (Tor o sin red, nunca salida directa),
  controles de cámara/micrófono/GPS/Bluetooth, mapa de relays de Tor,
  perfiles, killswitch opcional, Duress PIN a nivel app, persistencia
  cifrada, backup cifrado e Identidades con vault y perfil de Tor Browser
  separados. Cada herramienta tiene límites documentados en la guía; que
  exista un interruptor no convierte su efecto en garantía.
- **Identidades**: vault cifrada, home aislado y perfil de navegador
  separado por identidad. **No** son usuarios del sistema operativo
  separados estilo GrapheneOS: comparten sesión, kernel y Tor, y solo
  persisten si la persistencia cifrada está desbloqueada; si no, viven en
  RAM de la sesión.

### Qué NO promete (a ningún precio)

- **No promete anonimato absoluto ni más anonimato que Tails.** El
  anonimato depende de la red Tor y de tu comportamiento. Fijar relays o
  país de salida manualmente puede **reducirlo**; el ajuste automático es
  el recomendado.
- **No es «stable», «auditado», «grado militar/empresarial» ni
  «invulnerable».** No ha pasado una auditoría independiente y su
  auditoría interna mantiene NO-GO para venderlo como producto terminado.
- **No promete Secure Boot con MOK enrolada, actualizaciones firmadas
  operativas ni sellado TPM2** en la imagen actual: son trabajo en curso,
  no funciones que estés comprando hoy.
- **No protege contra firmware o hardware comprometidos**, ni contra un
  atacante con acceso físico repetido que manipule la partición de
  arranque sin cifrar (evil-maid) mientras no exista cadena Secure Boot
  completa y probada.
- **Anti-Chupón no da datos gratis**: cuenta y ayuda a bloquear tráfico
  fuera de Tor; no evade la facturación de ninguna operadora.
- **No detecta directamente IMSI catchers celulares** («Stingrays»): una
  laptop sin equipo de radio especializado no puede; la defensa es
  eliminar la superficie celular/WWAN y detectar redes Wi-Fi falsas, con
  posibles falsos positivos.
- **No recupera contraseñas ni datos.** Si olvidas tu contraseña de
  arranque y no creaste y guardaste fuera de la USB una ranura de
  recuperación, los datos cifrados no se pueden recuperar. Ni nosotros
  podemos.
- **No garantiza compatibilidad general.** Requiere x86_64 con UEFI; el
  equipo de referencia probado físicamente es una Lenovo IdeaPad
  L340-15API. En otros equipos es experimental y puede no arrancar o
  fallar Wi-Fi, audio o gráficos. La sesión asistida ayuda a diagnosticar,
  no certifica tu equipo.
- **No incluye soporte 24/7, SLA, certificación de seguridad de tu
  equipo ni responsabilidad sobre tu operación.** El soporte incluido es
  el descrito arriba, en su horario publicado.
- **No compra exclusividad ni cierra el código.** Puedes copiar,
  modificar y redistribuir el software bajo sus licencias GPL. El soporte
  y la garantía del medio no se transfieren automáticamente a otra
  persona, y compartir tu USB ya provisionada comparte tus particiones
  cifradas: para otra persona, provisiona una USB nueva con sus claves.

### Antes de comprar, comprueba

1. Tu equipo es **x86_64 con arranque UEFI** y puedes arrancar desde USB.
2. Entiendes que es **beta experimental** y no tu única protección si tu
   seguridad depende de ello.
3. Guardarás tu contraseña y tu recuperación **fuera** de la USB.
4. Aceptas que la descarga gratuita existe y que pagas medio,
   verificación, asistencia y soporte —no el software ni una promesa de
   anonimato—.

### Entrega, devoluciones y privacidad de la compra

- Envío: `[PENDIENTE: zonas, coste, plazo y transportista]`. El total con
  envío e impuestos se muestra antes de pagar.
- Devoluciones: `[PENDIENTE: plazo y condiciones conforme a la ley
  aplicable]`. Por privacidad, una USB devuelta **no se revende**: se
  destruye o se retira de circulación.
- Datos de compra: solo los necesarios para cobrar, enviar y dar soporte
  `[PENDIENTE: enlace a términos y privacidad]`. Sin telemetría en el
  sistema y sin venta de datos.

### Preguntas frecuentes

**¿Por qué pagar 125 USD si la descarga es gratis?**
Por la USB de marca grabada y verificada unidad a unidad, la guía en
español, una hora de puesta en marcha contigo y 30 días de soporte
inicial. El software es el mismo y sigue siendo libre.

**¿Es más seguro o más anónimo que Tails?**
No lo reclamamos. Marock añade arranque cifrado y control local de
sensores y red; Tails stock es hoy la opción madura y auditada.

**¿Viene ya provisionada con una contraseña?**
No. La USB llega sin provisionar: tu contraseña la creas tú en el primer
arranque, idealmente durante la sesión asistida. Nadie debe venderte una
USB de Marock con una clave creada por otra persona.

**¿Qué pasa si no arranca en mi equipo?**
Lo diagnosticamos en la sesión asistida y en el soporte inicial. Si el
fallo es del medio, aplica la garantía del medio; si es incompatibilidad
de tu hardware, aplican las condiciones de devolución publicadas. No
prometemos que arranque en cualquier PC.

**¿Puedo compartirla o copiarla?**
El software, sí, bajo la GPL y con su código fuente. Tu USB provisionada
contiene tus particiones cifradas: no la compartas como si fuera una copia
limpia.

---

## Notas internas de publicación (no visibles en la tienda)

- No publicar checkout mientras el NO-GO siga vigente salvo como beta
  experimental con aceptación explícita previa al pago, aviso antes del
  precio y sin claims de «stable», «auditado», «más anónimo que Tails»,
  «grado militar/empresarial», Secure Boot/MOK, updates firmadas o TPM2.
- Sustituir todos los `[PENDIENTE: …]` y enlazar términos, privacidad,
  devoluciones y oferta de fuente completada (sin placeholders) antes de
  vender la primera unidad. Confirmar también la limpieza legal de
  firmware de terceros para venta en USB.
- Si se anuncia que una parte del precio financia la auditoría externa,
  publicar el monto exacto por unidad y el saldo; apartar dinero no
  autoriza decir «auditado» antes de que exista informe.
- La ficha debe fijar versión e imagen exactas (nombre + SHA-256). Si la
  imagen cambia, actualizar la ficha antes de seguir vendiendo; no vender
  una imagen distinta de la anunciada.
- Revisar este copy contra `landing-copy.md`, `business-model.md` y
  `soporte-faq.md` en cada release: si un límite se cierra con evidencia,
  se actualiza el calificador; si no, se queda.
