# Marock Linux — Rendimiento y arranque

Actualizado 2026-12-18 (auditoría 300, implementador 21/40) sobre la
auditoría 19/30 del 2026-12-17. Estado del producto: **0.3.0-experimental,
NO-GO para «stable»/venta** (ver `grietas.md`): ninguna cifra de este
documento es una promesa comercial. Las mediciones locales son de la VM
de build (sin KVM, a menudo con agentes en paralelo = cota superior
pesimista) o aritmética explícita; **en la Lenovo L340-15API hay que
re-medir** con cronómetro y `systemd-analyze blame` antes de publicar
cualquier cifra.

Regla de honestidad: Normal, Secure y el aprovisionamiento tienen costes
distintos y se presupuestan por separado. Mezclarlos («arranca como
Tails» refiriéndose a Normal, vendiendo Secure) sería publicidad engañosa.

## Presupuesto de producto (objetivo, no resultado)

| Métrica | Objetivo | Estado 2026-12-18 |
|---|---|---|
| Sobrecoste de arranque **Normal** vs Tails stock | ≤ 3 s | ⚠️ hook ya optimizado (abajo); sin medir en Lenovo |
| Sobrecoste de arranque **Secure** vs Normal | declarar el medido, sin objetivo ≤3 s | ⚠️ dm-verity verifica el squashfs completo + PBKDF2 de GRUB: será de decenas de segundos en USB lenta (estimación §3); sin medir en Lenovo |
| Aprovisionamiento (wizard, una vez) | avisar minutos antes de CREATE | ✅ aviso en pantalla; ⚠️ tiempo real en la Kingston sin medir (§3) |
| Tamaño añadido a la imagen | ≤ 2 MB | ✅ ~1,1 MiB de árbol apps (medido abajo) |
| GUI: clic → ventana | ≤ 1 s | ⚠️ sin medir en GNOME real |
| CPU en reposo de guardias | ~0 % | ✅ polling con backoff (§4) |
| RAM residente extra | ≤ 150 MB | ⚠️ sin medir en hardware |

## 1. Árbol de apps e imagen (medido 2026-12-18)

- `apps/rootfs`: **~120 archivos, ~1,19 MB (~1,13 MiB)** sin
  `__pycache__` (que el build purga; con pycache el árbol en disco
  ronda 2,4 MB, pero eso no viaja en la imagen). Cifra redondeada a
  propósito: el árbol cambia con cada pasada y un byte exacto en docs
  caduca en horas; re-medir con
  `find apps/rootfs -type f -not -path '*__pycache__*' -printf '%s\n' | awk '{n++;t+=$1} END{print n,t}'`
  antes de citarla fuera. Creció desde los 57 archivos / 0,56 MB del
  2026-12-17 por backup, boot_slots, MOK guiado y confirmación de
  presencia: sigue bajo el presupuesto de 2 MB, pero el margen ya no es
  holgado y cada app nueva debe justificarse.
- Lo más grande: `marock-agentd` ~122 KB, `marock-control` 84 KB,
  `backup.py` 71 KB, `marock-tor` 67 KB, `torctl.py` 60 KB, wallpaper
  ML 57 KB. Son Python sin compilar: el coste no es disco, es import en
  frío (§5).
- La ISO/img sigue dominada por Tails (~1,8/2,8 GB); el sobrecoste
  Marock es <0,1 % del tamaño. El tamaño no es un problema de producto;
  el tiempo de USB sí (§3).

## 2. Hook init-bottom `0060-marock-apps` — optimizado, falta hardware

La medición original (mediana 2,4 s copiando archivo a archivo en shell,
~200+ procesos) **ya no describe el código**: el hook actual hace un
`cp -a` recursivo por entrada de primer nivel (`etc/`, `usr/`) con
fusión segura frente a usrmerge, y el comentario del propio hook
registra ~0,03–0,12 s en la VM de build frente a ~1,9–3,8 s del método
anterior. Esa cifra es de VM, no de la Lenovo: hasta medirla en hardware
con tmpfs real no se publica como «sobrecoste de arranque».

Costes del hook aún sin medir en hardware: `chroot dconf update`
(necesario para wallpaper/defaults en el primer login; su fallo es
cosmético y no fatal en ambos modos) y la habilitación de unidades.
`ldconfig` solo corre si hay `.so` propios (hoy no hay). En Secure el
hook es fail-closed (G-05 cerrada en código): si la capa de apps no se
instala completa, Secure apaga en bucle en vez de arrancar desprotegido;
eso es seguridad, no un fallo de rendimiento, y no debe «optimizarse»
volviendo a fail-soft.

## 3. Costes de seguridad nuevos (auditoría 95/300): el precio honesto

Tres cierres recientes cuestan tiempo real. Son la decisión correcta,
pero hay que declararlos, porque definen la experiencia y el soporte:

### 3.1 Aprovisionamiento: sobrescritura completa (G-32)
Antes de `luksFormat`, el wizard sobrescribe con ceros **enteras**
BOOT (512 MiB) + SYSTEM (4096 MiB) + PERSIST (2048 MiB por defecto si se
crea), con flush y readback de inicio/medio/fin. Aritmética (no
medición) según velocidad de escritura sostenida de la USB:

| Escritura USB sostenida | Sin PERSIST (4.608 MiB) | Con PERSIST (6.656 MiB) |
|---|---|---|
| 5 MiB/s (USB 2.0 lenta) | ~15 min | ~22 min |
| 10 MiB/s | ~8 min | ~11 min |
| 20 MiB/s | ~4 min | ~6 min |
| 40 MiB/s (USB 3 decente) | ~2 min | ~3 min |

A eso se suman copia de kernel/initrd/squashfs, `luksFormat` y la
generación del árbol dm-verity. El wizard ya avisa «varios minutos» y
del límite honesto (sobrescritura lógica; el wear-leveling flash puede
retener celdas inalcanzables: no es garantía de borrado físico). El
espacio sin asignar fuera de las particiones (~50 GiB en la Kingston)
**no** se sobrescribe: puede retener datos recuperables y debe decirse
antes de CREATE, nunca prometerse por defecto.
Implicación de producto: una USB rápida y probada es parte justificable
de un tier de hardware+soporte (reduce aprovisionamiento y arranque
Secure); vender el software suelto sin avisar de este tiempo genera
devoluciones y soporte. Sin cifras de valor probadas: el precio se
justifica por hardware, soporte y auditoría, no por un múltiplo inventado.

### 3.2 Arranque Secure: dm-verity + manifiesto (G-02)
`marock-secure-unlock` verifica firma Ed25519 del manifiesto v2 y el
árbol dm-verity **completo** (`veritysetup verify`, bloque a bloque)
antes de exponer el squashfs, fail-closed sin fallback a Normal ni a
MAROCKLIVE. Leer ~1,8 GiB de squashfs más su árbol de hashes desde la
USB cuesta, en aritmética de lectura sostenida: ~185 s a 10 MiB/s,
~92 s a 20 MiB/s, ~46 s a 40 MiB/s, ~23 s a 80 MiB/s
(más el árbol de hashes y el coste CPU de hashear: cota inferior). Es decir: **Secure
no puede prometer el presupuesto ≤3 s de Normal** y cualquier texto de
producto que lo insinúe es falso hasta medir lo contrario en la Lenovo.
Durante la sesión, dm-verity además hashea cada bloque leído
(`--panic-on-corruption`): coste por lectura pequeño en CPU moderna
(AES/SHA por hardware en el Ryzen), pero no medido; medir con la carga
real de GNOME/Tor Browser, no con microbenchmarks.
Optimización legítima futura (no aplicada, requiere diseño): verificar
solo bajo demanda dejando que dm-verity autentique al leer, si el
análisis de amenaza acepta detectar corrupción tarde en vez de antes
de arrancar. No recortar la verificación en silencio para «ir rápido».

### 3.3 Desbloqueo y presencia: latencia humana, no bug
- GRUB cryptodisk: PBKDF2-HMAC-SHA512 con 2.000.000 de iteraciones
  forzadas (sin calibración `--iter-time`, para que una CPU lenta de
  aprovisionamiento no acuñe un slot débil) + slot Argon2id
  (512 MiB, t=4, p=4) para SYSTEM vía keyfile. Segundos por arranque,
  a propósito: es el coste anti-fuerza-bruta de la única clave.
- Confirmación de presencia en agentd (G-04, **reabierta**: el código
  ya no viaja por el bus de sesión; GUI Marock verificada → tty, aviso
  sin código): la acción sensible espera tecleo humano con ventana de
  90 s. Esa espera es la función de seguridad; no debe «acelerarse»
  volviendo a entregar el secreto por notificación D-Bus, capturable
  vía BecomeMonitor por cualquier proceso uid 1000. Falta evidencia en
  GNOME real (Lenovo) y test con bus real: hasta entonces, no cerrada.

## 4. Guardias (polling)
- `marock-killswitch-guard`: 5 s armado, **30 s en reposo**, backoff
  exponencial hasta 60 s con deduplicación de errores.
- `marock-stingray-guard`: **60 s** (cada ciclo escanea Wi-Fi vía nmcli,
  despierta la radio y gasta batería; detecta evil-twin en ≤1 min),
  backoff hasta 300 s. El escaneo periódico es también señal de radio:
  60 s + MAC aleatoria de escaneo es el equilibrio actual.
- `marock-dns-guard`: 60 s por defecto (configurable 15–3600 s).
- `marock-tor-rotate`: timer 1 min, solo actúa si venció el intervalo;
  desactivado por defecto y ya ningún perfil salvo «Ubicación cambiante»
  impone rotación (ver `tor-rendimiento.md` §2). Coste en reposo ~0.
- Oneshots de boot (firewall, antichupón, bluetooth-off,
  tor-hardening): nft/sed/rfkill, milisegundos.

## 5. Daemon y GUIs (imports)
- `marock-agentd` (~122 KB) importa módulos de forma defensiva/diferida;
  no carga Gtk. Arranque dominado por el intérprete Python.
- GUIs: Gtk diferido dentro de la función de arranque (verificado en
  `marock-control`); `--help` medido el 2026-12-17 en VM cargada:
  166–491 ms por app (cota superior, incluye Python). Con el árbol
  crecido, re-medir en la Lenovo antes de prometer «clic → ventana ≤1 s»,
  incluyendo la ventana de confirmación de presencia.
- Precompilar bytecode en la imagen recortaría el primer import; hoy el
  build purga pycache por determinismo. Si se hace, con
  `SOURCE_DATE_EPOCH` y la misma versión de Python que Tails, o no
  compensa el riesgo.

## 6. Protocolo de medición pendiente (Lenovo, gate de publicación)
Sin esto no se publica ninguna cifra: misma Kingston, misma red,
≥5 arranques por modo alternando orden, mediana y peor caso de:
(1) encendido → prompt GRUB, (2) clave → Greeter en Normal y en Secure
(separando PBKDF2, verificación verity y hook de apps con marcas en
consola), (3) aprovisionamiento completo con y sin PERSIST,
(4) clic → ventana de cada GUI y de la confirmación de presencia,
(5) RAM/CPU en reposo a los 5 min de sesión. Comparar contra Tails
stock 7.19.1 en la misma USB. Registrar solo agregados; archivar fotos/
logs como evidencia junto a `docs/prueba-lenovo-0.3.0.md`.


## 7. Qué se puede vender con esto (y qué no)

El rendimiento justifica tiers por **hardware probado + soporte +
auditoría**, nunca por «software más rápido» ni por un valor monetario
probado (no existe tal prueba; GPL además permite a cualquiera
compilar el mismo código):

| Tier honesto | Qué aporta de verdad | Claim permitido |
|---|---|---|
| Descarga gratuita | El mismo código GPL, sin soporte | «Experimental; tiempos según tu USB» |
| USB probada + soporte | USB 3 rápida verificada (aprovisionamiento y Secure en minutos, no decenas), ayuda de instalación, reemplazo | Tiempos **medidos en esa USB**, con modo y fecha |
| Soporte/auditoría | Respuesta prioritaria, revisión de configuración, evidencia de medición en tu hardware | Alcance y SLA del servicio, no velocidad de Tor ni «stable» |

Prohibido en cualquier tier: prometer arranque Secure «como Tails»,
Mbps de Tor, «Tor acelerado/prioritario» (no hay relays propios ni
prioridad posible sin romper el anonimato, ver `tor-rendimiento.md`),
o cifras de la VM/QEMU como si fueran de la Lenovo. Toda cifra pública
lleva cuatro etiquetas: **modo** (Normal/Secure/aprovisionamiento),
**USB**, **hardware** y **fecha/método** (mediana de ≥5, §6). Sin esas
etiquetas es marketing, no medición.

### Triage de soporte «va lento» (preguntar en este orden)
1. ¿Qué va lento: aprovisionamiento, arranque Secure, arranque Normal,
   GUI o Tor? Son presupuestos distintos (§3, `tor-rendimiento.md` §8).
2. ¿Modelo/velocidad de la USB y puerto (USB 2 vs 3)? Domina §3.1/§3.2.
3. ¿Modo y perfil aplicados? Lockdown/Snowflake/rotación explican
   lentitud de red sin que sea un bug.
4. Solo entonces: logs agregados y `systemd-analyze blame` de esa
   sesión. Nunca pedir historial de navegación ni destinos para
   diagnosticar rendimiento.

## Riesgos / notas
- Sin KVM no hay tiempos de boot QEMU representativos; QEMU prueba
  corrección (wizard/Secure), no rendimiento. La evidencia de arranque
  sigue pendiente de la Lenovo (gate del auditor final, G-06).
- La velocidad de la USB domina aprovisionamiento y Secure: dos
  usuarios con USB distinta tendrán experiencias que difieren en
  minutos. Soporte debe preguntar modelo/velocidad antes de diagnosticar
  «va lento», y el manual debe recomendar USB 3 rápida sin prometer
  tiempos concretos hasta medirlos.
- Nada de esto autoriza «stable», «10/10», «auditado» ni un valor
  monetario probado. GPL permite vender hardware/soporte sin cerrar el
  código; el rendimiento declarado debe ser el medido, con su USB y su
  modo (Normal/Secure) nombrados.
