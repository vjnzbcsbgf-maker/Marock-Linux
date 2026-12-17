# Marock Linux — UX del instalador (wizard de primer arranque)

Objetivo: que una persona sin experiencia en LUKS complete la instalación
cifrada a la primera, entienda qué está creando, y sepa recuperarse de
cada error sin ayuda. El wizard vive en
`build/installer/initramfs-overlay/usr/bin/marock-wizard` y corre en TTY
antes del sistema operativo.

## Principios

1. **Español primero, palabras clave estables.** Toda la interfaz es en
   español; se conservan en inglés solo los tokens que la documentación y
   las pruebas buscan: `CREATE` (confirmación) y `SETUP COMPLETE` (éxito).
   Sin acentos ni `ñ` en pantalla: la consola TTY usa distribución US y
   fuentes limitadas; prometer acentos sería mentir sobre el teclado.
2. **Nada destructivo sin resumen.** Antes de tocar la USB hay pantalla de
   bienvenida (qué pasará, cuánto tarda, qué se necesita) y, justo antes
   de confirmar, un resumen `[5/5]` con destino, tamaños y opciones
   elegidas. Cancelar es Enter; confirmar exige escribir `CREATE`.
3. **Progreso siempre visible.** Preguntas numeradas `[1/5]…[5/5]`;
   aprovisionamiento numerado `[1/6]…[6/6]` con estimación de tiempo en
   los pasos lentos (cifrado ~1 min, copia ~1.8 GiB varios minutos) y la
   advertencia de no desconectar repetida donde importa.
4. **Errores que enseñan.** Cada rechazo dice qué pasó y cómo corregirlo
   (contraseña corta → cuántos caracteres lleva y consejo de frase;
   tamaño inválido → ejemplo; no cabe → cuánto espacio queda). Los
   errores de entrada **re-preguntan**, nunca abortan la instalación.
5. **Fail-closed intacto.** Ningún cambio de UX debilita la seguridad:
   contraseñas sin eco, nunca en argv/cmdline/log; cualquier fallo de
   aprovisionamiento detiene, guarda `marock-wizard.log` (sin secretos)
   en la partición MAROCKESP y apaga. Sin shell de rescate.

## Flujo

| Paso | Pantalla | Decisiones del usuario |
|---|---|---|
| — | Bienvenida: qué pasará, 5–10 min, corriente, teclado US | — |
| 1/5 | USB detectada + espacio libre vs mínimo | — |
| 2/5 | Contraseña única de arranque (×2, sin eco, fuerza) | frase 14+, ideal 20+ |
| 3/5 | Clave de recuperación offline (recomendada) | sí/no + frase distinta |
| 4/5 | Persistencia cifrada (opcional, off por defecto) | sí/no, tamaño, frase propia |
| 5/5 | Resumen + advertencia destructiva | `CREATE` o cancelar |
| 1–6/6 | Particiones → cifrar BOOT → cifrar SYSTEM → instalar BOOT → copiar sistema → apuntar entrada Secure | — |
| — | `SETUP COMPLETE` + siguientes pasos numerados | Enter para apagar |

## Guía de contraseñas (lo que la pantalla enseña)

- Mínimo 14 caracteres; recomendado frase de 20+ con 4–5 palabras sin
  relación. Ejemplo de *estilo* en pantalla, marcado «NO uses este».
- Sin eco ni asteriscos: se avisa antes y se recuerda revisar Bloq Mayús.
- Teclado US en TTY: evitar acentos y `ñ` (la tecla no producirá lo que
  el usuario espera en Secure Mode tampoco).
- Tras 3 intentos fallidos de repetición, consejo específico.
- Recuperación y persistencia deben diferir de la de arranque; el wizard
  lo exige y explica por qué (guardar offline, en papel).

## Recuperación de errores

| Situación | Comportamiento |
|---|---|
| Contraseña débil / no coincide | Mensaje con causa + consejo, re-pregunta |
| Tamaño de persistencia inválido o no cabe | Re-pregunta con el máximo que cabe |
| Cancelar en el resumen | «Cancelado por ti; no se modificó nada», apaga |
| USB < 16 GiB / sin espacio | Detiene antes de tocar nada, dice el mínimo |
| Ya instalado (`marock-boot` existe) | Detiene y manda a Secure Mode |
| Fallo creando particiones/cifrando/copiando | Detiene, log en MAROCKESP, apaga; no reintentar a ciegas |
| Corte de luz a mitad | La USB puede quedar a medio aprovisionar; reinstalar la imagen y repetir (documentado en la hoja de prueba) |

## Pendiente (honesto)

- Barra de progreso real en la copia del squashfs (hoy: paso numerado +
  estimación; `cp` en BusyBox no reporta avance).
- Detección de distribución de teclado / idioma EN seleccionable.
- Accesibilidad TTY (lector de pantalla no viable en initramfs; la
  mitigación es texto plano, pasos numerados y sin colores esenciales).
- Prueba visual en Lenovo del nuevo texto (verificado por dry-run,
  shellcheck 0.10 y tests del instalador; falta foto en hardware).
