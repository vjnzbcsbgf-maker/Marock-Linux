# ML — MAROCK LINUX · Tarjeta de inicio rápido

**La privacidad es arquitectura. La seguridad es verificación.**

> ⚠ **0.3.0-experimental** (base Tails 7.19.1, x86_64/UEFI; objetivo
> probado: Lenovo IdeaPad L340-15API — otros PCs sin probar). No es
> «stable», no está auditado externamente y la auditoría interna
> mantiene **NO-GO** para venderlo como producto terminado. No confíes
> a esta tarjeta nada que no puedas perder: lee el
> [manual completo](manual-usuario.md) y los
> [límites honestos](manual-usuario.md#11-límites-honestos-y-estado-del-proyecto).

Mi versión: ____________ · Fecha de provisionado: ____________
**Nunca escribas contraseñas, PIN ni códigos en esta tarjeta.**

---

## FRENTE — Instalar y arrancar

### 1 · Antes de empezar

- [ ] USB de **16 GB o más** y computadora conectada a la corriente.
      Flashear **destruye el acceso** a todo lo que haya en la USB.
      Si esa USB guardó algo sensible, usa una nueva: la sobrescritura
      es lógica y el *wear-leveling* flash puede retener celdas viejas.
- [ ] Descarga la imagen instaladora `.img` y `SHA256SUMS` solo del
      canal oficial de la versión.
- [ ] **Verifica el SHA-256 antes de grabar** (PowerShell:
      `Get-FileHash .\marock-*.img` · Linux/macOS: `sha256sum <archivo>`).
      Si no coincide, no la uses. Ojo: hoy `SHA256SUMS` va **sin firmar**
      — detecta corrupción, no prueba quién publicó la imagen.
- [ ] Flashea con **Rufus en modo DD** o **balenaEtcher**. (La ISO, si la
      usas, va en modo ISO: confundir los modos es la causa nº 1 de
      «no bootea». La ISO no va cifrada; el cifrado vive en la USB
      instalada que crea el wizard.)

### 2 · Primer arranque: crea tu contraseña (una sola vez)

1. Enciende, abre el menú de arranque UEFI (**F12** en la Lenovo; BIOS
   en UEFI, sin Legacy) y elige la USB.
2. En el menú GRUB baja a **«Marock First-Boot Setup (TTY wizard)»** y
   pulsa Enter. Mueve las flechas en cuanto aparezca: el menú espera
   solo 10 segundos.
3. En la pantalla de texto (TTY), antes de que cargue el sistema:
   - Crea tu **contraseña única de arranque**: mínimo 14 caracteres,
     mejor una frase de 20+ con 3 o más palabras. Se escribe dos
     veces, sin eco. Piensa en el teclado de arranque: puede estar en
     inglés y caracteres como `@ " - _` cambian de sitio.
   - **Recovery slot** (recomendado): frase distinta, guardada
     **fuera** de la USB. Sin ella, contraseña olvidada = datos
     perdidos. No hay contraseña maestra ni reseteo, por diseño.
   - **Persistencia cifrada** (opcional, apagada por defecto): su
     **propia** contraseña, distinta de la de arranque y la de
     recuperación.
   - Escribe `CREATE` para confirmar.
4. El wizard sobrescribe y cifra BOOT + SYSTEM (y PERSIST si la
   pediste). En USB lenta tarda varios minutos: **no desconectes la
   USB ni apagues**.
5. Al ver **«SETUP COMPLETE»**, pulsa Enter; el equipo se apaga. La USB
   ya está provisionada: no vuelvas a correr Setup sobre ella.

### 3 · Uso diario: elige modo al arrancar

| Entrada GRUB | Qué hace |
|---|---|
| **Marock Linux (Normal Mode)** *(por defecto, 10 s)* | Arranca como Tails, sin contraseña. BOOT, SYSTEM y persistencia quedan **sellados**, sin tocar. |
| **Marock Linux (Secure Mode)** | Pide tu contraseña única en TTY **antes del menú y del sistema** y desbloquea BOOT + SYSTEM cifrados. Contraseña incorrecta = no arranca, sin shell de rescate. |

### 4 · Primeros minutos en la sesión

1. Pantalla de bienvenida: idioma/teclado → iniciar. La contraseña de
   administración es opcional; las apps Marock no la necesitan.
2. Conéctate a Wi-Fi y **espera a que Tor termine de conectar**
   (bootstrap) antes de navegar. Todo el tráfico sale por Tor; no
   existe modo directo/clearnet, ni desde terminal.
3. Apps en **Actividades → carpeta Marock** (Control Center, Firewall
   y Anti-Chupón, Red por App, Cámara y Micrófono, Persistencia,
   Tor, Identidades, Killswitch…).
4. **Bluetooth arranca apagado** a propósito. Cámara, micrófono y
   ubicación **no** nacen apagados: apágalos en la página de
   privacidad si no los vas a usar (y tapa la cámara para máxima
   certeza).
5. Acciones que desprotegen o borran piden un **código de un solo uso**
   (90 s) mostrado solo en la GUI Marock o la consola, nunca en una
   notificación. Si te piden un código que tú no provocaste, ignóralo.

<!-- Salto de página al imprimir: el reverso empieza aquí. -->

---

## REVERSO — Reglas de oro, pánico y fallos

### Reglas de oro

- **Amnésico por defecto:** al apagar, la sesión desaparece. Solo
  sobrevive lo que guardes en `Persistent/` con la persistencia
  desbloqueada. Desbloquéala solo cuando la necesites y bloquéala al
  terminar.
- **Una sola clave abre BOOT + SYSTEM.** Quien la aprenda y tenga la
  USB, entra. Protégela como la llave de tu casa; la persistencia
  conserva su contraseña separada.
- **Si la pantalla de arranque se ve distinta de lo habitual, no
  escribas tu contraseña.** La partición de arranque (ESP) va sin
  cifrar —UEFI lo exige— y **Secure Boot no se afirma** hoy: quien
  tuvo la USB un rato podría sustituir el prompt (evil-maid).
  Fotografía la pantalla y reprovisiona desde imagen verificada.
- Tu ISP puede ver que usas Tor salvo que configures **bridges**
  (obfs4/Snowflake) en la bienvenida. No fijes relays ni países de
  salida salvo necesidad concreta: te hace más identificable.
- **Identidades:** cada una tiene vault cifrada, home aislado y perfil
  Tor Browser separado, pero comparten usuario, kernel y daemon Tor:
  no es un usuario de sistema separado tipo GrapheneOS. Solo persisten
  si la persistencia cifrada está desbloqueada; si no, viven en RAM.
- **Actualizar:** no hay actualización automática ni clave de firma de
  release todavía. Antes de reflashear haz un **respaldo cifrado
  verificado fuera de la USB**: reflashear puede destruir el acceso a
  la persistencia y **no basta por sí solo para actualizar Secure
  Mode** (BOOT conserva su propio arranque). Sigue la guía de la
  versión nueva para reprovisionar.

### Si alguien se acerca / la red deja de ser de fiar

| Situación | Acción |
|---|---|
| Solo miran tu pantalla | **Super+L** — bloquea; red y Tor siguen |
| Corte rápido de exposición | **Ctrl+Alt+P** — bloquea la sesión y corta toda la red (experimental, aún sin evidencia en la Lenovo real). No apaga ni borra nada; la sesión sigue viva tras el lock. Restaura la red a mano en **Marock Killswitch → Restaurar** |
| Riesgo de incautación, con tiempo | **Apaga** — cierra sesión y claves en RAM; volver en Secure exige tu contraseña |
| Coacción para desbloquear | **Duress PIN** — flujo deliberado tecleando el PIN, no un atajo. Su borrado opcional de persistencia es **irreversible**: configúralo solo si lo entiendes |

Ninguno protege contra firmware/hardware comprometido ni contra quien
ya tiene tu contraseña.

### Si algo falla

| Síntoma | Qué hacer |
|---|---|
| No arranca desde la USB | F12 y elige la USB explícitamente; UEFI sin Legacy; otro puerto directo, sin hubs; revisa que flasheaste en modo DD |
| GRUB pasó de largo | Es normal: 10 s y arranca Normal. Reinicia y mueve las flechas en cuanto aparezca el menú |
| Wizard interrumpido (corte de luz) | Guarda foto y `marock-wizard.log` (partición MAROCKESP). Vuelve a Setup: si el wizard **ofrece** escribir `BORRAR`, borra solo las particiones parciales y reintenta sin reflashear. Hazlo solo si él lo ofrece y verificando que es tu USB; nunca porque un chat o web te lo pida. Si dice que ya está provisionada, usa Secure Mode |
| Secure rechaza tu contraseña | Bloq Mayús/Num y distribución de teclado (arranque en inglés). Hay límite de reintentos y apagado fail-closed: es intencional. ¿Olvidada de verdad? Recovery slot o nada: no hay reseteo |
| Secure se apaga solo, una y otra vez | Fail-closed (contraseña, verificación o capa de apps incompleta). Foto de la última pantalla TTY; Normal Mode sigue disponible sin tocar lo cifrado |
| Tor no conecta | Espera unos minutos; revisa que el reloj no esté muy desfasado (Marock usa UTC: no lo «corrijas» a tu zona). Si tu proveedor bloquea Tor, bridges en la bienvenida. En portal cautivo (hotel) el firewall Secure deniega LAN/DNS: pasa a Normal, inicia sesión en el portal y vuelve a Secure |
| Una app no tiene red | Probablemente está en «Sin red» en Marock Red por App (solo hay Tor o Sin red), o el killswitch sigue activado: revisa Control Center |
| La app dice que el daemon no responde | Las apps no simulan éxito. Reinicia la sesión; si persiste, anota el error exacto y el modo de arranque |

**Para diagnosticar sin adivinar:** foto de la pantalla exacta donde se
detuvo, entrada de arranque elegida (Normal/Secure/Setup), mensaje de
error completo y hora aproximada. **Nunca fotografíes contraseñas, el
PIN Duress ni códigos de confirmación.**

Más ayuda: [manual de usuario](manual-usuario.md) ·
[soporte y FAQ](soporte-faq.md) · [pánico](panico.md) ·
[identidades](identidades.md) · [recuperación](../recovery.md) ·
[grietas abiertas](grietas.md)

---

*Marock Linux es código GPL-3.0-or-later derivado de Tails
(GPL-3.0-or-later, © desarrolladores de Tails) con paquetes Debian bajo
sus licencias; ver `LICENSES/`. Proyecto independiente, sin afiliación
ni respaldo del proyecto Tails ni de The Tor Project; «Tails» y «Tor»
son marcas de The Tor Project, Inc.*

## Cómo imprimir esta tarjeta

Imprime en Carta o A4, **doble cara** (voltear por el borde corto),
100 % de escala, en blanco y negro sin problema: ningún aviso depende
solo del color. Frente = «Instalar y arrancar»; reverso = «Reglas de
oro, pánico y fallos». Guárdala junto a la USB, nunca con las
contraseñas escritas.
