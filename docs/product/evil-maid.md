# Anti-evil-maid — qué protege Marock, qué no, y cómo verificar tu USB

Estado: 0.3.0-experimental (base Tails 7.19.1). Este documento no reclama
«arranque verificado» ni «anti-evil-maid» cerrado: describe el riesgo real
(R-01/FA-01 del auditor; grieta **G-01 sigue abierta**, ver
`docs/product/grietas.md`) y las defensas que sí existen hoy en código, con
su procedimiento de uso. Nada de lo aquí descrito está probado de extremo a
extremo en la Lenovo física (wizard + Secure + negativos): evidencia local/
QEMU no es evidencia en hardware.

## El ataque, en una frase

«Evil maid» = alguien con acceso físico temporal a tu USB (hotel, oficina,
envío, préstamo) modifica la parte **sin cifrar** del arranque para que, la
próxima vez que teclees tu contraseña de arranque, un prompt falso la
capture. Con la contraseña capturada, el cifrado de BOOT/SYSTEM/persistencia
ya no protege nada: el atacante vuelve, desbloquea y lee todo.

La criptografía no falla en este ataque; falla la **autenticación de quién
te está pidiendo la contraseña**.

## Superficie real hoy (sin maquillaje)

| Pieza | Estado hoy | ¿Editable por evil-maid? |
|---|---|---|
| ESP (FAT32, `MAROCKESP`): shim + GRUB de upstream, `grub.cfg` en claro con `cryptomount -u <UUID-BOOT>` y marcador `marock-provisioned.txt` | shim/GRUB/kernel de Tails firmados por upstream; `grub.cfg` de Marock **sin firmar** | Sí: `grub.cfg`, entradas, archivos extra `.efi` |
| Secure Boot + MOK de Marock | Flujo guiado de enrolamiento en código (`mok.py`, `docs/product/mok-secure-boot.md`); pipeline probado solo con claves desechables; **sin clave real ni MOK enrolada** en la Lenovo; `protected` es siempre `False` | Enrolar hoy no autentica `grub.cfg`/cmdline/initrd/squashfs: Secure Boot autentica solo shim/GRUB/kernel de Tails |
| Partición BOOT (LUKS2) | Menú GRUB, kernel, initrd, cmdline, keyfile de SYSTEM y clave pública de verity dentro del cifrado. El menú interno lleva candado de edición (`superusers`/`password_pbkdf2`, misma contraseña de arranque) solo si el wizard pudo generar el hash (requiere `python3` en el initrd; si falta, avisa y sigue sin candado): defensa en profundidad *después* de desbloquear, no autentica el prompt de la ESP ni sustituye verificarla; coste PBKDF2 sin medir en la Lenovo | No de forma útil sin la contraseña (pero el prompt que la pide vive fuera, en la ESP) |
| SYSTEM / persistencia (LUKS2) | Cifrados; clave de SYSTEM dentro de BOOT; persistencia con frase separada, apagada por defecto | No sin la contraseña capturada |
| dm-verity + manifiesto v2 firmado (Ed25519) | **Impuestos en código** en la ruta Secure: `marock-secure-unlock` verifica firma y árbol completo fail-closed (poweroff, sin fallback a Normal/MAROCKLIVE) antes de exponer el squashfs. Clave **por instalación**, privada dentro del BOOT cifrado | Autentica SYSTEM contra quien lo escribe sin desbloquear BOOT; quien tenga la contraseña de arranque puede extraer la clave y re-firmar. No prueba origen oficial; anti-rollback autenticado pendiente; sin evidencia física Lenovo |
| MAROCKLIVE (FAT32, instalador/Normal) | En claro, fuera del manifiesto ESP (abajo) | Sí: quien la edite afecta a Normal/instalador; Secure no debe caer a ella. El bloqueo de fallback tuvo un P0 (G-31): exigía UUID largo a una FAT32 cuyo serial es corto (`4D41-524C`), así que Secure moría siempre en el layout real; corregido en código+unit (`is_fat_uuid`, bloquea todas las MAROCKLIVE), pendiente re-ejecutar QEMU y arranque físico en la Lenovo — no darlo por probado |

Conclusión honesta: **hoy, si dejas el USB sin vigilancia y luego tecleas la
contraseña sin verificar, un evil-maid competente puede capturarla.** Esto
es el mismo límite documentado de cualquier sistema con ESP en claro y sin
una cadena firmada enrolada; Marock lo reduce (casi todo vive cifrado tras
el prompt y SYSTEM se verifica con dm-verity) pero no lo elimina todavía.
dm-verity no ayuda contra este ataque: actúa *después* de desbloquear, y
con la contraseña capturada el atacante desbloquea BOOT, extrae la clave
de firma por instalación y puede re-firmar un SYSTEM modificado.

## Por qué un «hash chequeado al boot» no lo arregla

La idea tentadora — que `grub.cfg` calcule el SHA-256 de la ESP y se
autoverifique — es teatro de seguridad, por dos razones técnicas:

1. **Autorreferencia:** el chequeo vive en el mismo `grub.cfg` sin firmar
   que el atacante edita. Quien modifica el arranque modifica también el
   chequeo para que diga «ok». Un hash sin un ancla externa (firma con
   clave que el atacante no tiene, o comparación desde otra máquina) no
   prueba nada.
2. **GRUB ni siquiera puede:** el lenguaje de script de GRUB no captura la
   salida de comandos (`hashsum` imprime, no devuelve un valor comparable
   en script). No hay forma soportada de «si hash != esperado, apaga».

Lo que sí autentica al boot, en orden de fuerza:

1. **Secure Boot + MOK enrolada + GRUB firmado con config embebida**
   (stage-0 mínimo que solo hace `cryptomount` de BOOT): el firmware
   rechaza cualquier binario de arranque modificado. Es la ruta diseñada
   (`boot/uefi/`), pendiente de enrolamiento real y evidencia en Lenovo.
2. **GRUB `check_signatures=enforce`** con la clave pública embebida en un
   GRUB firmado: verifica firmas desprendidas de `grub.cfg`/kernel/initrd.
   Exige construir y firmar nuestro GRUB; no es el GRUB de upstream actual.
3. **TPM2 con PCR**: sellar un secreto a las mediciones del arranque; si el
   arranque cambia, el TPM no lo entrega. Enrola en el hardware destino;
   protege el secreto sellado, no impide un prompt falso que capture lo que
   tecleas (por eso se combina con 1, no lo sustituye).
4. **Verificación offline desde una máquina confiable** (abajo): no es
   automática, pero es real y está disponible hoy.

## Defensa disponible hoy: manifiesto de integridad de la ESP

`boot/grub/esp-manifest.sh` genera y verifica un manifiesto SHA-256
determinista de **todos** los archivos de la ESP. La verificación falla
cerrado ante archivo modificado, faltante **o extra** (un `.efi` añadido es
exactamente como llegaría un capturador de contraseña). Se niega a generar
o aceptar un manifiesto guardado dentro de la propia ESP, porque un
manifiesto auto-almacenado no prueba nada.

### Procedimiento (tras dejar el USB sin vigilancia)

1. **No teclees la contraseña todavía.** Si ya la tecleaste en un arranque
   sospechoso, asume captura: cambia la contraseña de arranque desde un
   entorno confiable y rota la de persistencia.
2. En una máquina que controles, monta la ESP del USB en solo-lectura
   (o copia su contenido) y verifica contra un manifiesto **de confianza**:
   el que generaste tú **después** de aprovisionar (ver abajo) y guardaste
   en otro dispositivo. Un manifiesto de release **no** coincidirá con una
   ESP aprovisionada: el wizard reescribe `cryptomount -u <UUID-BOOT>` y
   añade `marock-provisioned.txt`, así que cada USB aprovisionada tiene su
   propio manifiesto esperado.
   ```sh
   boot/grub/esp-manifest.sh verify /ruta/a/la/esp esp.sha256
   ```
3. Si dice `FAIL`: no arranques ese USB tecleando secretos. Reflashea desde
   una imagen verificada por SHA-256 y reaprovisiona; trata las contraseñas
   ya tecleadas en él como comprometidas.
4. Si dice `ok`: la ESP es bit a bit la esperada. Ojo al alcance: esto no
   detecta firmware comprometido, hardware sustituido (USB clonada entera
   con el mismo contenido + implante), ni un atacante que también controle
   la máquina donde verificas.

### Al aprovisionar (y tras cada reaprovisionamiento)

```sh
# DESPUÉS de SETUP COMPLETE, en una máquina confiable, con la ESP montada
# en solo-lectura. Antes de aprovisionar no sirve: el wizard aún va a
# reescribir grub.cfg con el UUID de BOOT y a añadir el marcador.
boot/grub/esp-manifest.sh generate /ruta/a/la/esp ~/marock-esp.sha256
# guarda ese archivo FUERA del USB (otro equipo, papel con el hash del
# manifiesto, gestor de contraseñas). Sin esa copia externa no hay ancla.
# Regenera tras BORRAR/reaprovisionar, actualizar o tocar la ESP: un
# manifiesto viejo dará FAIL (correcto, pero inútil como referencia).
```

Nota de alcance: el manifiesto cubre **solo los archivos de la ESP**. No
cubre MAROCKLIVE, la tabla de particiones, las cabeceras LUKS, el espacio
sin asignar ni el firmware.

### USB reutilizada: remanencia en claro (G-32)

El cifrado no borra el pasado. Antes de la corrección de la auditoría 300,
el wizard solo ponía a cero los primeros y últimos 16 MiB de cada
partición y `luksFormat` no cifra sectores no escritos: datos anteriores
podían sobrevivir en claro *dentro* de BOOT/SYSTEM/PERSIST, legibles en
crudo sin ninguna contraseña (peor en PERSIST, que el wizard no formatea
por dentro). Hoy el código sobrescribe la partición completa con ceros
antes de `luksFormat`, con readback de inicio/medio/fin y un test unitario
con patrón sembrado en el interior que pasa; falta el test QEMU sembrado
y el tiempo real de wipe en la Kingston/Lenovo. Límites que siguen:
sobrescritura **lógica** (el wear-leveling flash puede retener celdas
viejas inalcanzables; no es garantía de borrado físico), el espacio sin
asignar fuera de las particiones **no** se borra por defecto, y una USB
aprovisionada antes de esta corrección no queda saneada por arte de magia.
Si la USB guardó datos sensibles, la opción honesta es borrado seguro de
todo el dispositivo en una máquina confiable (o USB nueva) y
reaprovisionar, no confiar en que LUKS oculte lo anterior. El contenido de SYSTEM lo autentica dm-verity + manifiesto
firmado impuesto en código (con los límites de la tabla: clave por
instalación, sin anti-rollback autenticado, sin prueba de origen oficial);
BOOT da confidencialidad LUKS2, que por sí sola no es autenticación de
integridad. Un atacante sin la contraseña no puede editar BOOT/SYSTEM de
forma útil, pero sí puede **sustituir** particiones enteras por unas suyas
o reponer una copia antigua (rollback): por eso el prompt falso es el
ataque, y por eso verificar la ESP antes de teclear es el punto de
control.

## Hábitos que sí ayudan (y su límite)

- **El USB contigo, siempre.** La defensa física número uno; todo lo demás
  asume que falló.
- **Sello físico** (esmalte con purpurina sobre tornillos/conector, foto de
  referencia): detecta apertura/sustitución burda, no una copia de archivos
  por software. Útil como evidencia, no como garantía.
- **Desconfía de cambios en el prompt**: texto distinto, orden distinto,
  pide la contraseña dos veces «por error», tarda raro. Ante la duda,
  apaga y verifica offline. (Un imitador perfecto no se detecta a ojo: por
  eso la verificación es por hash, no visual.)
- **Contraseña de recuperación separada y offline**: si sospechas captura,
  la rotación inmediata limita el daño a lo ya expuesto.

## Ruta a cierre real (gates, no promesas)

1. MOK real generada offline + enrolamiento en la Lenovo + evidencia
   `mokutil --sb-state`/`--list-enrolled` (pasos en `boot/uefi/README.md`;
   flujo guiado con verificación fail-closed en
   `docs/product/mok-secure-boot.md`, backend
   `apps/rootfs/usr/local/lib/marock/mok.py`).
2. Stage-0 firmado con config embebida como único contenido de la ESP
   (sin `grub.cfg` externo editable) y prueba negativa: ESP modificada ⇒
   el firmware/GRUB rechaza, foto/evidencia.
3. dm-verity + manifiesto firmado: impuestos en código; falta evidencia
   física en la Lenovo (incluido negativo de tamper, el layout real
   ESP+MAROCKLIVE+BOOT+SYSTEM con el fallback G-31 y el wipe G-32 con
   patrón sembrado), clave offline de release que pruebe
   origen oficial (hoy la clave es por instalación) y anti-rollback
   autenticado.
4. TPM2/PCR como capa adicional sobre 1–3, nunca como sustituto.
5. Publicar el manifiesto ESP de cada release firmado con la clave de
   release offline, para que el procedimiento de arriba no dependa de que
   cada usuario genere el suyo.

Hasta que 1–3 tengan evidencia en hardware, los claims prohibidos siguen
prohibidos: nada de «arranque verificado», «Secure Boot» sin calificador,
«stable», ni «anti-evil-maid» como característica cerrada. Lo correcto hoy:
«arranque cifrado con dm-verity impuesto en código y verificación offline
de la ESP; autenticación de arranque pendiente de clave real, cadena
firmada y enrolamiento MOK probado en hardware (G-01 abierta)».
