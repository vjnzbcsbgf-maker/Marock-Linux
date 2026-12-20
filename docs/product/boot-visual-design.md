# Marock Linux — Diseño visual de arranque (GRUB / wizard / Secure)

Estado: **diseño, no implementación**. Marock sigue siendo
0.3.0-experimental; este documento no afirma que el tema visual exista en
la imagen, ni que Secure Boot/MOK estén probados. Define cómo deben verse
las tres superficies previas al sistema operativo — menú GRUB, wizard TTY
de primer arranque y prompt Secure — para que se sientan premium y sean
accesibles **sin filtrar estado sensible** a quien mire la pantalla, la
fotografíe o sostenga la USB.

Relación con otros documentos: la paleta y los nombres salen de
`brand.md`; el flujo y los tokens del wizard, de `installer-ux.md`; la
cadena de arranque real y sus límites, de `../boot-security.md`. Si este
diseño contradice a `grietas.md`, gana `grietas.md`.

## 1. Principio rector: premium = calma, no espectáculo

En el arranque, «premium» no es gradientes, cristal, animación ni un logo
enorme. Es lo contrario: negro puro, mucho aire, una sola jerarquía
tipográfica, cero elementos decorativos y cero sorpresas entre arranques.
La pantalla debe verse **idéntica** en cada encendido, en cada USB y en
cada estado interno, salvo por la decisión que el usuario está tomando en
ese momento.

Tres reglas duras derivan de ahí:

1. **La apariencia no autentica.** Un tema bonito es trivial de copiar por
   un evil-maid que edite la ESP sin firmar. Ninguna pantalla, texto ni
   material de soporte debe enseñar «si se ve así, es genuino». La
   autenticidad la da la cadena firmada (cuando exista y se pruebe), no
   el diseño. El diseño, además, no debe añadir superficie de ataque:
   ver §3.4.
2. **Constancia entre estados.** Lo que se ve antes de autenticarse no
   puede depender de si la USB está aprovisionada, de si existe
   persistencia, de cuántas identidades hay o de si el último arranque
   fue Secure. Si dos estados internos producen pantallas distinguibles,
   la pantalla es un oráculo.
3. **Nada de estado sensible en píxeles.** Ni UUID, ni seriales completos,
   ni tamaños de particiones cifradas, ni nombres de identidad, ni estado
   de Tor/red, ni longitud o fuerza exacta de una contraseña. La lista
   completa está en §2.

## 2. Qué puede mostrar cada superficie (y qué no)

| Superficie | Puede mostrar | Nunca muestra |
|---|---|---|
| GRUB (ESP, pre-autenticación) | Nombre del producto, las entradas fijas (Normal / Secure / Setup / Power off), cuenta atrás, ayuda de teclas | Si Secure está aprovisionado, si hay persistencia o identidades, versión exacta de build, UUID/serial de la USB, último modo usado, estado de Secure Boot/MOK |
| Prompt Secure (GRUB cryptodisk) | Una petición genérica de contraseña y un error genérico | Qué partición se desbloquea, su UUID/dispositivo, intentos restantes, si el fallo fue contraseña errónea vs. no aprovisionado vs. corrupción |
| Menú dentro de BOOT cifrado (post-autenticación) | Entrada Secure y Power off, como hoy | Nombres/tamaño de persistencia, identidades, estado de Tor: eso vive ya en la sesión, no en el arranque |
| Wizard TTY | Paso `[n/5]`, decisiones, resumen destructivo con identidad **parcial** de la USB destino (§5.3), progreso numerado | Contraseñas ni su longitud exacta, serial completo, claves de recuperación generadas (el usuario las crea, no se le enseñan de vuelta), rutas internas con UUID |
| Errores en cualquier superficie | Qué hacer ahora, en lenguaje llano | Causa interna distinguible cuando distinguirla filtra estado (ver §6.2), códigos que mapeen a «existe / no existe» |

Matiz honesto: que el menú nombre «Secure Mode» y «First-Boot Setup» ya
revela que es una USB Marock con capacidad de cifrado. Eso es inherente a
las entradas actuales y no se promete denegabilidad: el diseño evita
filtrar **estado**, no la **naturaleza** del producto. Un modo «discreto»
sin marca sería otra decisión de producto; no se promete aquí.

## 3. GRUB: menú principal

### 3.1 Composición

Rejilla pensada para 1024×768 como mínimo cómodo y degradable a
800×600 sin perder entradas ni ayuda. Márgenes seguros del 8 % por lado
(overscan de TV/monitores externos). Una columna, alineada a la
izquierda, sin centrar el menú: la lectura en columna es más rápida y el
foco se sigue mejor con baja visión.

```
  ML

  MAROCK LINUX

  > Marock Linux (Normal Mode)
    Marock Linux (Secure Mode)
    Marock First-Boot Setup
    Power off

  Arranque automatico en 10 s: Normal Mode
  Flechas: elegir   Enter: arrancar   e: editar entrada
```

- Marca `ML` pequeña (regla de `brand.md`: mínimo 24 px, blanco sobre
  negro, sin recolorear), wordmark en mayúsculas con tracking amplio y
  una regla fina blanca como único ornamento. Nada de logo gigante: en
  el arranque la marca acompaña, no preside — y una pantalla sobria
  llama menos la atención en público que un splash espectacular.
- Entradas con los nombres exactos de `brand.md`
  (`Marock Linux (Normal Mode)`, `Marock Linux (Secure Mode)`,
  `Marock First-Boot Setup`). Sin coletillas técnicas en la entrada
  («LUKS2 + dm-verity», «TTY wizard - creates boot password»): eso es
  jerga que además describe la arquitectura a un observador. La
  explicación va en la documentación y en el wizard, no en el menú.
- Orden y defecto **sin cambios**: Normal primero y por defecto, timeout
  de 10 s (requisito de Mario). El diseño no reordena entradas según el
  estado de aprovisionamiento — ni siquiera tras el setup: el menú de
  una USB recién flasheada y el de una aprovisionada son el mismo menú.
- Sin versión en pantalla. La versión exacta facilita fingerprinting de
  builds vulnerables y no ayuda a decidir; quien la necesite la tiene en
  la sesión y en el manifiesto de la USB. La condición experimental se
  comunica en la caja/descarga/wizard (§5.1), no como adorno del menú.

### 3.2 Foco, cuenta atrás y teclado

- Foco = **barra invertida (negro sobre blanco) + marcador `>`** en el
  margen. Nunca solo color: debe distinguirse en escala de grises y con
  daltonismo.
- La cuenta atrás se muestra como texto («Arranque automatico en N s:
  Normal Mode»), no como barra que se vacía: el número es legible, la
  barra no dice cuánto queda. Cualquier tecla la detiene (comportamiento
  de GRUB) y la ayuda lo dice implícitamente al listar las teclas; tras
  detenerla, la línea pasa a «Arranque automatico detenido» para que
  nadie crea que sigue corriendo.
- Solo teclado, sin ratón ni táctil prometidos. Flechas + Enter como
  camino principal; `e`/`c` de GRUB no se ocultan en la ayuda (ocultarlos
  no es una frontera de seguridad, ver `boot/grub/README.md`), pero
  tampoco se anuncian como función del producto más allá de la línea de
  ayuda estándar.

### 3.3 Color y tipografía en GRUB

Paleta de `brand.md`, sin añadir el cian del wallpaper clásico: en el
arranque el color es semántico o no es.

| Rol | Valor | Uso en arranque |
|---|---|---|
| Marock Black | `#000000` | Fondo siempre |
| Marock White | `#FFFFFF` | Texto principal, foco invertido, marca |
| Neutral Gray | `#9A9996` | Solo ayuda secundaria, nunca texto esencial |
| Signal Amber | `#F5C211` | Avisos (p. ej. experimental en el wizard) |
| Signal Red | `#E01B24` | Solo peligro destructivo/pánico |
| Signal Green | `#2EC27E` | Solo estado verificado ya dentro de sesión; **no** en pre-autenticación |

- Contraste: blanco sobre negro = 21:1. El gris `#9A9996` sobre negro
  supera 7:1 y aun así queda reservado a texto no esencial. Ámbar y
  verde sobre negro superan 4.5:1; el rojo `#E01B24` sobre negro ronda
  4:1, insuficiente para texto pequeño: el rojo se usa en marcos/marcas
  grandes y siempre acompañado de texto (`[!]`, «BORRAR`), nunca como
  único portador del significado.
- Tipografía: una sola familia humanista legible (DejaVu Sans, ya
  presente vía fuentes del sistema) en dos tamaños como máximo: título
  y cuerpo. Cuerpo mínimo equivalente a 18–20 px a 1024×768. Nada de
  texto en mayúsculas sostenidas salvo el wordmark: las entradas en
  caja mixta se leen antes.
- Sin animación, sin parpadeo, sin spinner fingido, sin sonido por
  defecto. El movimiento en el arranque solo aporta riesgo
  fotosensible/vestibular y un pitido anuncia presencia en una sala.

### 3.4 Implementación sin abrir superficie nueva

- **Hoy (ESP sin firmar):** solo `gfxterm` con colores y fuente ya
  cargada (`loadfont unicode`), sin `theme.txt` externo ni PNG de fondo
  en la ESP. Un tema externo es un archivo más que un evil-maid puede
  sustituir para imitar la pantalla «buena», y el parser de temas de
  GRUB es superficie de ataque que no hace falta abrir antes de tener
  GRUB firmado. El aspecto premium se logra con composición y color,
  no con assets.
- **Cuando exista GRUB standalone firmado** (config embebida, ver
  `../boot-security.md` §2.1): el tema, la fuente `.pf2` y cualquier
  imagen van **dentro** de la imagen firmada, generados de forma
  reproducible por script (como `apps/tools/make-wallpaper.py`), con
  licencia de fuente revisada y presupuesto de tamaño declarado. Nunca
  assets sueltos en la ESP.
- **Fallback de texto idéntico:** si `gfxterm` falla o la firmware solo
  da modo texto, el contenido, orden y ayuda son los mismos. La
  accesibilidad no puede depender de que el modo gráfico arranque.
- No forzar resolución nativa agresiva: `gfxmode` automático con la
  rejilla anterior; un escalado borroso a 4K es peor que un 1024×768
  nítido. Verificar en la Lenovo y en un monitor externo 16:9/4:3.

## 4. Prompt Secure: pedir la contraseña sin contar nada

La entrada Secure de hoy delega en `cryptomount`, cuyo prompt propio de
GRUB incluye dispositivo y UUID de la partición. Eso filtra
identificadores a una foto de pantalla y rompe la regla de §2. Diseño
objetivo, en orden de preferencia:

1. Prompt propio y genérico, idéntico siempre:

   ```
   MAROCK LINUX

   Contrasena de arranque: 
   (no se muestra lo que escribes)
   ```

   Sin eco ni asteriscos (los asteriscos filtran longitud a un
   observador y a una cámara). Sin indicador de Bloq Mayús dependiente
   del estado real si la plataforma no lo expone de forma fiable: un
   aviso genérico fijo («revisa Bloq Mayus si falla») es honesto; un
   indicador que a veces miente, no.
2. Si la arquitectura sigue siendo `cryptomount` de GRUB sin parchear,
   **documentar el límite** en vez de disimularlo: el prompt mostrará
   dispositivo/UUID, y el manual debe decirlo. Parchear GRUB para
   personalizar el prompt solo tiene sentido dentro del GRUB firmado;
   un GRUB parcheado sin firmar empeora el evil-maid que pretende
   mitigar.

Comportamiento ante fallo (§6.2): mensaje único y genérico —

```
   No se pudo desbloquear. Revisa la contrasena e intentalo de nuevo.
   Si aun no has hecho el primer arranque, elige First-Boot Setup.
```

— el mismo para contraseña errónea, USB sin aprovisionar y BOOT
corrupto, con la misma pausa antes de volver al menú (la actual de 5 s
es razonable; lo importante es que sea **constante** entre causas para
no crear un oráculo temporal). Sin contador de intentos visibles ni
promesa de bloqueo si no existe bloqueo real. Sin degradación silenciosa
a Normal: volver al menú es lo correcto y se ve como lo que es.

Tras desbloquear, el menú interno de BOOT cifrado hereda la misma
composición (§3.1) con sus dos entradas. Nada de pantalla «¡verificado!»
con escudos verdes: dm-verity/manifiesto verificando es el
funcionamiento normal, no un trofeo, y un check verde pre-sesión enseña
a confiar en iconos que un evil-maid puede pintar. Si la verificación
falla, fail-closed con mensaje genérico y apagado, sin detalle de qué
comprobación cayó.

## 5. Wizard TTY: premium dentro de 80×24

El wizard corre en TTY antes del sistema, en español sin acentos ni `ñ`
(teclado US, ver `installer-ux.md`), con tokens estables `CREATE`,
`BORRAR` y `SETUP COMPLETE`. El diseño visual trabaja con esa materia:
texto plano, ASCII, sin depender de color.

### 5.1 Composición de pantalla

- Rejilla 80×24, líneas de ≤72 caracteres, margen izquierdo de 2,
  una decisión por pantalla, paso `[n/5]` siempre en la misma posición
  (esquina superior) para que el ojo lo encuentre sin buscar.
- Cabecera constante en todas las pantallas: `MAROCK LINUX - PRIMER
  ARRANQUE` + regla de guiones. La constancia es la identidad; no hace
  falta arte ASCII grande, que además rompe en fuentes distintas.
- Primera pantalla: qué pasará, cuánto tarda (sobrescritura completa
  incluida), qué se necesita, y la condición **experimental** en una
  línea con marcador `[!]` — es el momento honesto de decirla, antes de
  crear contraseñas, no en letra pequeña al final.
- Progreso de aprovisionamiento: paso numerado `[n/6]` + estimación en
  los pasos lentos + «no desconectes la USB». Sin barra fingida; si un
  paso no puede medir avance real, no se dibuja avance.

```
  MAROCK LINUX - PRIMER ARRANQUE                    [2/5]
  ----------------------------------------------------------

  Crea tu contrasena unica de arranque

  - Minimo 14 caracteres; ideal una frase de 20 o mas.
  - Sin acentos ni la letra ene: el teclado aqui es US.
  - No se muestra lo que escribes. Revisa Bloq Mayus.

  Contrasena de arranque:
```

### 5.2 Contraseñas: feedback sin filtrar

- Sin eco, sin asteriscos, sin «aceptada (N caracteres)»: la longitud
  exacta en pantalla es información para una foto. Feedback por
  categorías («demasiado corta», «anade palabras», «aceptada»), que
  enseña sin medir en voz alta.
- El ejemplo de frase, si se muestra, marcado «NO uses este» y distinto
  en cada build/documento para que no se convierta en contraseña por
  defecto de facto.
- Recuperación y persistencia: mismas reglas, y la pantalla dice por
  qué deben diferir y que se guardan fuera de la USB (papel), sin
  mostrar nunca de vuelta lo tecleado.

### 5.3 Resumen destructivo: identificar sin exponer

El resumen `[5/5]` debe permitir confirmar que el destino es la USB
correcta sin imprimir su identidad completa (las fotos de pantalla de
soporte son reales):

- Modelo + capacidad + **últimos 4 caracteres** del serial si existe
  (`Kingston DataTraveler 64 GiB, serie ...A3F9`). Suficiente para
  distinguir dos USB en la mesa; insuficiente para clonar identidad.
- Tamaños que se crearán y opciones elegidas (recuperación sí/no,
  persistencia sí/no y tamaño): aquí sí, porque es la decisión del
  usuario en curso y sin verla no hay consentimiento informado. Es la
  única superficie donde el tamaño de persistencia aparece, y es antes
  de crearla, no un estado que se revele en cada arranque.
- Marco distintivo con patrón ASCII (`=` doble regla) + marcador `[!]`
  + texto «esto borra», no solo color rojo: en TTY el color puede no
  existir. Confirmar exige teclear `CREATE`; Enter cancela, y la
  pantalla lo dice en la misma línea de la pregunta.
- Los límites de borrado (sobrescritura lógica, wear-leveling, espacio
  sin asignar intacto, G-32) en el resumen, sin letra pequeña, como ya
  exige `installer-ux.md`.

### 5.4 Cierre y errores

- Éxito: `SETUP COMPLETE` + siguientes pasos numerados (apagar, arrancar
  Secure, teclear la contraseña) + Enter para apagar. Sin resumen de
  «tu configuración» que una foto pueda archivar: lo creado ya se vio en
  el resumen previo a `CREATE`.
- Errores de entrada: re-preguntan con causa y corrección, sin abortar.
  Errores de aprovisionamiento: fail-closed, log sin secretos en
  MAROCKESP, apagado, y mensaje que dice qué hacer al reintentar
  (`BORRAR` + reintento) sin volcar rutas/UUID en pantalla.

## 6. Reglas anti-filtración (transversales)

### 6.1 Constancia visual

- Mismo menú, mismo orden, mismos textos con y sin aprovisionar, con y
  sin persistencia, con y sin identidades, tras éxito y tras fallo.
- Ningún «último modo» recordado en pantalla, ningún cursor que amanezca
  sobre Secure porque ayer se usó Secure: el defecto es Normal siempre
  (10 s), y eso también es predecible para el usuario.
- Brillo/tema no cambian según estado. No hay pantalla «de pánico»
  visualmente distinta que delate que se activó algo: el pánico actúa
  (apaga/corta radios), no se anuncia con un diseño especial.

### 6.2 Errores indistinguibles donde distinguir filtra

Donde la causa distingue estado sensible (contraseña vs. no
aprovisionado vs. corrupción en Secure; existe vs. no existe en
recuperación), un solo mensaje y una sola pausa. Donde la causa es del
propio usuario y no filtra nada (contraseña corta, tamaño que no cabe),
mensaje específico y pedagógico. La frontera es: ¿aprendería un tercero
algo del contenido de la USB leyendo este error? Si sí, genérico.

### 6.3 Tiempo como canal

- Pausas constantes en rutas de fallo de Secure, independientemente de
  la causa y de lo rápido que falle la derivación.
- Sin indicadores de progreso cuya velocidad revele tamaño de
  persistencia o existencia de particiones en arranques normales. En el
  wizard el progreso sí es visible porque el usuario está creando eso
  en ese momento.
- No se promete resistencia a análisis temporal fino de laboratorio:
  se eliminan los oráculos groseros (mensajes y pausas distintos), que
  es lo que una foto o un cronómetro de mano explotan.

### 6.4 Fotografía y hombro

Asumir que toda pantalla puede ser fotografiada y compartida pidiendo
soporte. Por eso: sin seriales completos, sin UUID, sin longitudes de
contraseña, sin nombres de identidad, sin «tu persistencia de X GiB» en
arranques rutinarios. El soporte debe poder pedir «foto del menú» sin
que la foto sea un expediente.

## 7. Accesibilidad: lo que sí, lo que no

Sí, y verificable:

- Contraste ≥7:1 para texto esencial (blanco/negro lo supera de sobra);
  ningún significado solo por color (foco con `>`, avisos con `[!]`,
  peligro con texto + marco).
- Tamaño de cuerpo generoso y rejilla que no exige leer letra pequeña;
  líneas cortas, una decisión por pantalla, pasos numerados.
- Sin límite de tiempo en wizard ni en prompts de contraseña; la única
  cuenta atrás (GRUB, 10 s) se detiene con cualquier tecla y lo anuncia.
- Sin animación, parpadeo ni sonido por defecto.
- Lenguaje llano en español; jerga (LUKS2, dm-verity, UUID) fuera de las
  pantallas de decisión, presente solo en documentación.
- Todo operable con teclado estándar, sin combinaciones exóticas.

No, dicho honestamente:

- **Sin lector de pantalla ni braille pre-OS**: en GRUB/initramfs no hay
  pila de accesibilidad real. La mitigación es texto plano, orden
  constante y pasos numerados — no se vende como accesibilidad completa.
  Una consola serie como salida alternativa filtraría el prompt a otro
  dispositivo y no se ofrece por defecto.
- **Sin magnificación garantizada**: depende de la firmware/`gfxterm`;
  la rejilla grande ayuda, pero no equivale a un zoom del sistema.
- El teclado US sin acentos es una limitación real para contraseñas en
  español; se avisa antes de crearlas, no después de fallar.

## 8. Verificación antes de darlo por hecho

Nada de esto está implementado por escribirlo. Para graduar de diseño a
hecho (escalera de evidencia de `brand.md`):

1. Capturas QEMU del menú y del wizard a 800×600, 1024×768 y 1920×1080,
   en modo gráfico y texto, revisadas en escala de grises.
2. Foto en la Lenovo física (menú, prompt Secure, wizard completo) y en
   un monitor externo con overscan.
3. Test de fugas por strings: ninguna pantalla pre-autenticación contiene
   UUID, serial, tamaño de persistencia ni nombre de identidad de la
   fixture; el error Secure es byte-idéntico en las tres causas.
4. Test de constancia: menú idéntico antes/después de aprovisionar y
   con/sin persistencia e identidades.
5. Contraste medido sobre captura, no sobre la paleta teórica (la
   firmware puede escalar/atenuar).
6. Recorrido solo-teclado y con cuenta atrás detenida; wizard sin
   límite de tiempo confirmado.

Hasta que eso exista con evidencia, el aspecto actual es el de GRUB/TTY
por defecto y así debe describirse: funcional, sobrio, sin tema premium
reclamado.
