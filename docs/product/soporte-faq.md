# Marock Linux — Soporte y preguntas frecuentes

> **La privacidad es arquitectura. La seguridad es verificación.**
> Esta guía resuelve los problemas más comunes sin debilitar el cifrado.
> Regla de oro: ningún paso de soporte te pedirá tu contraseña, desactivar
> una verificación de integridad ni enviar datos personales. Si alguien lo
> hace en nombre de Marock, no es soporte: es un ataque.

## Antes de empezar: tres preguntas que ahorran horas

1. **¿Qué modo arrancaste?** *Normal Mode* (por defecto, 10 s de espera en
   el menú), *Secure Mode* (pide tu contraseña única en TTY antes del
   sistema) o *First-Boot Setup* (el asistente de la primera vez).
2. **¿Qué cambió desde la última vez que funcionó?** Otro puerto USB, otra
   red Wi-Fi, actualización de firmware, USB reflasheado…
3. **¿El problema es de arranque, de red o de datos?** Cada sección de esta
   guía ataca una sola capa; cambia una cosa a la vez y anota qué cambiaste.

---

## 1. Arranque y USB

### La computadora no arranca desde el USB / cae a mi sistema interno

- Entra al menú de arranque UEFI (en Lenovo suele ser **F12** al encender)
  y elige el USB explícitamente; no basta con conectarlo.
- La imagen instaladora (`.img`) se flashea en **modo DD** (Rufus DD o
  balenaEtcher) a un USB de **16 GB o más**. La ISO, en cambio, va en modo
  ISO de Rufus. Confundir los modos es la causa nº 1 de «no bootea».
- Prueba otro puerto USB (preferible directo, sin hubs) y desactiva
  temporalmente el arranque rápido (Fast Boot) en el firmware.
- Verifica el hash SHA-256 de tu descarga contra `SHA256SUMS` antes de
  reflashear; una descarga corrupta imita cualquier fallo.

### El menú GRUB no aparece o pasa demasiado rápido

El menú espera **10 segundos** con *Marock Linux (Normal Mode)* por defecto.
Si no tocas nada, arranca Normal. Para Secure Mode o First-Boot Setup,
mueve las flechas en cuanto aparezca el menú.

### El asistente de primer arranque (wizard) falló a la mitad

- No reflashees encima sin leer: el wizard deja `marock-wizard.log` en la
  partición ESP con el paso exacto que falló. Guárdalo (ver §6, diagnóstico
  seguro) antes de reintentar.
- Si el wizard **no** llegó a decir `SETUP COMPLETE`, el USB aún no tiene
  particiones cifradas provisionadas: puedes reintentar el setup.
- Si **sí** dijo `SETUP COMPLETE`, el USB ya está provisionado: no corras
  el wizard otra vez sin respaldo; usa Secure Mode.

### Secure Mode rechaza mi contraseña

- Revisa **Bloq Mayús**, **Bloq Num** y la distribución de teclado: en el
  arranque temprano el teclado puede estar en inglés, y caracteres como
  `@`, `"`, `-`, `_`, `y`/`z` cambian de sitio. Escribe la contraseña en un
  campo visible de un sistema de confianza para ver qué produce tu teclado
  y borra el texto después.
- Hay límite de reintentos y apagado de seguridad (fail-closed): es
  intencional, no un bug. Espera, respira y teclea despacio.
- ¿La olvidaste de verdad? Lee §5 antes de tocar nada. No hay reseteo.

### ¿Puedo usar Normal Mode sin desbloquear mis datos cifrados?

Sí, así está diseñado: Normal Mode arranca el sistema live con las apps
Marock, pero **no desbloquea ni monta** BOOT, SYSTEM ni la persistencia.
Úsalo para tareas sin datos sensibles o para diagnosticar si un fallo es
del sistema o del desbloqueo.

---

## 2. Wi-Fi y red

### No veo mi red Wi-Fi / no conecta

- En Secure/Lockdown el cortafuegos deniega LAN/DNS/IPv6 por diseño: si la
  red exige portal cautivo (hotel, aeropuerto), cambia temporalmente el
  perfil a **Normal**, inicia sesión en el portal y vuelve a Blindado.
- Comprueba en **Marock Anti-Stingray** que tu red no aparezca marcada como
  gemela malvada (evil twin): mismo nombre, otra seguridad. Si fijaste el
  BSSID de tu red y el router cambió, desfija y vuelve a fijar.
- Si activaste el botón **«Matar Wi-Fi + Ethernet»** o el killswitch está
  ACTIVADO, no habrá red hasta restaurarla manualmente. Revisa el estado
  en Marock Control Center antes de culpar al router.
- Bluetooth viene **apagado al arrancar** a propósito; el Wi-Fi no depende
  de él.

### Tor no termina de conectar (bootstrap atascado)

- Espera unos minutos en redes lentas; el killswitch tiene periodo de
  gracia al arrancar para no dispararse durante el bootstrap.
- Si tu proveedor bloquea Tor, configura **puentes** (obfs4/Snowflake) en
  la pantalla de bienvenida y actívalos en **Marock Tor → Protección ante
  ISP**. La app nunca inventa direcciones de puentes: si no están
  configurados, te lo dirá.
- Reloj del sistema muy desfasado = Tor no conecta. Marock usa hora UTC;
  no la «corrijas» a tu zona horaria local, eso crea huella.

### Internet funciona pero una app no tiene red

Probablemente la pusiste en modo **Sin red** en Marock Red por App. Ahí
solo hay dos opciones por diseño: **Tor** o **Sin red**; no existe modo
directo/clearnet, y lanzarla desde terminal tampoco lo crea.

---

## 3. Persistencia cifrada

### La app de Espacio Persistente no es la de Tails

Correcto: está **modificada** como *Espacio Persistente (Marock)*. Crea un
volumen LUKS2 con su **propia contraseña** (separada de la de arranque,
apagado por defecto), carpeta `Persistent/` enlazada a tu home al
desbloquear, y borrado criptográfico escribiendo `BORRAR`. Los presets
automáticos de Tails (bookmarks, impresoras…) no se replican tal cual.

### No puedo crear la persistencia

- Necesitas espacio libre real en el USB (16 GB+ recomendado) y una
  contraseña de 14+ caracteres.
- Si ya existe una partición de persistencia, la app se niega a crear otra
  encima. Desbloquéala o bórrala criptográficamente primero, sabiendo que
  el borrado es **irreversible**.

### Desbloqueé la persistencia y no veo mis archivos

Revisa que desbloqueaste la persistencia **Marock** (no una antigua de
Tails, que la app detecta como heredada y no toca) y que la carpeta
`Persistent` de tu home es el enlace al volumen montado.

---

## 4. Apps Marock: dudas frecuentes

- **¿Por qué la cámara/micrófono/GPS no funcionan?** Porque los apagaste
  (o el perfil Blindado/Lockdown lo hizo) a nivel sistema. Enciéndelos en
  la página de Privacidad solo cuando los necesites; al reiniciar vuelven
  al estado seguro.
- **Fijé un relay/país de salida y ahora todo va lento.** Fijar relays
  reduce tu anonimato y puede darte nodos lentos. Vuelve a **automático**
  en Marock Tor; es el modo seguro y el recomendado.
- **El killswitch cortó la red y no vuelve.** Es manual a propósito:
  botón **Restaurar** en Marock Killswitch. Si al arrancar te pidió
  desbloquear el log cifrado y se reactivó solo, fue porque el apagado
  anterior no fue limpio con el killswitch armado: así está diseñado.
- **¿El Duress PIN borra todo?** Apaga de inmediato y corta radios; el
  borrado de persistencia solo ocurre si lo activaste al configurarlo.
  Pruébalo solo sabiendo exactamente qué configuraste.
- **Perfiles**: sin persistencia desbloqueada, tus perfiles personalizados
  viven solo en la sesión. Guárdalos con la persistencia abierta si
  quieres conservarlos.

---

## 5. Contraseña olvidada: la verdad completa

**No hay recuperación.** Ni soporte, ni los desarrolladores, ni una llave
maestra, ni un reseteo pagado. El cifrado LUKS2/Argon2id de Marock no
tiene puerta trasera; esa es la garantía que compraste.

- Contraseña de arranque olvidada = BOOT/SYSTEM inaccesibles.
- Contraseña de persistencia olvidada = persistencia inaccesible.
- Son **independientes**: olvidar una no condena la otra. Reprovisionar el
  sistema no tiene por qué destruir la persistencia si la herramienta lo
  ofrece explícitamente y verificas el dispositivo dos veces.
- Un respaldo de cabecera LUKS tampoco basta sin una contraseña válida de
  cuando se hizo el respaldo.
- No pagues a nadie ni instales herramientas que prometan saltarse
  LUKS2/Argon2id: en el mejor caso es estafa; en el peor, malware
  cosechando tus demás credenciales.

Lo que sí puedes hacer: revisar tu gestor de contraseñas o nota offline
sellada, probar variantes de teclado (§1) y, si no aparece, reprovisionar
desde una imagen verificada con contraseñas nuevas. Por eso la instalación
insiste en registrar la contraseña **antes** de necesitarla.

---

## 6. Diagnóstico seguro: qué compartir y qué jamás

Para pedir ayuda sin filtrar tu vida, comparte solo:

- Versión de Marock y modo de arranque (Normal/Secure/Setup).
- Modelo de computadora y tamaño/marca del USB.
- El **paso exacto** que falla y el mensaje de error literal (foto de la
  pantalla del error, sin datos personales visibles).
- `marock-wizard.log` de la ESP si el wizard falló (no contiene tu
  contraseña).
- Hash SHA-256 de la imagen que flasheaste y con qué herramienta/modo.

**Jamás compartas:** contraseñas o PIN (ni «solo un pedacito»), el log
cifrado del killswitch con su contraseña, respaldos de cabecera LUKS,
fotos de documentos, tu ubicación, ni el contenido de la persistencia.
Soporte nunca los necesita.

---

## 7. Límites del soporte (qué sí y qué no)

**Sí cubre:** arranque/USB, Wi-Fi/Tor, persistencia, apps Marock,
perfiles, killswitch, anti-stingray, interpretación de errores y
actualizaciones por imagen verificada.

**No cubre:** recuperar contraseñas o datos sin contraseña (§5),
firmware/hardware comprometido, detección directa de IMSI catchers
celulares sin equipo de radio (la defensa es matar WWAN + anti evil-twin
Wi-Fi), anonimato garantizado si fijas relays o reutilizas identidades, ni
soporte de sistemas ajenos instalados en el mismo equipo.

**Estado del producto:** Marock se publica con límites honestos y
evidencia por versión. Funciones marcadas *experimental* pueden cambiar;
las garantías de cifrado no se negocian en ninguna versión.
