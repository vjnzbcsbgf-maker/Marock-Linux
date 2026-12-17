# Anti-evil-maid — qué protege Marock, qué no, y cómo verificar tu USB

Estado: experimental. Este documento no reclama «arranque verificado»:
describe el riesgo real (R-01/FA-01 del auditor) y las defensas que sí
existen hoy, con su procedimiento de uso.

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
| ESP (FAT32): shim + GRUB de upstream, `grub.cfg` de Marock en claro | shim/GRUB firmados por upstream; `grub.cfg` **sin firmar** | Sí: `grub.cfg`, entradas, archivos extra `.efi` |
| Secure Boot + MOK de Marock | Pipeline probado con claves desechables; **MOK no enrolada** en la Lenovo | Sin enrolar, el firmware no autentica nuestro stage-0 |
| Partición BOOT (LUKS2) | Menú, kernel e initrd dentro del cifrado | No sin la contraseña (pero el prompt que la pide vive fuera) |
| SYSTEM / persistencia (LUKS2) | Cifrados, clave de SYSTEM dentro de BOOT | No sin la contraseña capturada |
| dm-verity + manifiesto firmado | Diseñados y probados en unidad; **no impuestos** aún en la ruta Secure | — |

Conclusión honesta: **hoy, si dejas el USB sin vigilancia y luego tecleas la
contraseña sin verificar, un evil-maid competente puede capturarla.** Esto
es el mismo límite documentado de cualquier sistema con ESP en claro y sin
Secure Boot enrolado; Marock lo reduce (casi todo vive cifrado tras el
prompt) pero no lo elimina todavía.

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
   el publicado con la release, o el que generaste tú al aprovisionar y
   guardaste en otro dispositivo.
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

### Al aprovisionar (una sola vez)

```sh
boot/grub/esp-manifest.sh generate /ruta/a/la/esp ~/marock-esp.sha256
# guarda ese archivo FUERA del USB (otro equipo, papel con el hash del
# manifiesto, gestor de contraseñas). Sin esa copia externa no hay ancla.
```

Nota de alcance: el manifiesto cubre la ESP. El contenido de BOOT/SYSTEM
está cifrado; su integridad en reposo la dan LUKS (confidencialidad) y, cuando
se imponga, dm-verity + manifiesto firmado (autenticidad). Un atacante sin la
contraseña no puede editar BOOT de forma útil, pero sí puede **sustituir**
particiones enteras por unas suyas: por eso el prompt falso es el ataque, y
por eso verificar la ESP antes de teclear es el punto de control.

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
   `mokutil --sb-state`/`--list-enrolled` (pasos en `boot/uefi/README.md`).
2. Stage-0 firmado con config embebida como único contenido de la ESP
   (sin `grub.cfg` externo editable) y prueba negativa: ESP modificada ⇒
   el firmware/GRUB rechaza, foto/evidencia.
3. dm-verity + manifiesto firmado impuestos en la ruta Secure.
4. TPM2/PCR como capa adicional sobre 1–3, nunca como sustituto.
5. Publicar el manifiesto ESP de cada release firmado con la clave de
   release offline, para que el procedimiento de arriba no dependa de que
   cada usuario genere el suyo.

Hasta que 1–3 tengan evidencia en hardware, los claims prohibidos siguen
prohibidos: nada de «arranque verificado», «Secure Boot» sin calificador,
ni «anti-evil-maid» como característica cerrada. Lo correcto hoy:
«arranque cifrado con verificación offline de la ESP; autenticación de
arranque pendiente de enrolamiento MOK».
