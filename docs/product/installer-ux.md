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
   de confirmar, un resumen `[5/5]` con destino, tamaños, identidad de la
   USB y opciones elegidas. Cancelar es Enter; confirmar exige escribir
   `CREATE`. Única excepción a «cancelar no toca nada»: si antes se
   confirmó `BORRAR` para retirar una instalación interrumpida, esas
   particiones ya se borraron y el resumen lo dice explícitamente
   («cancelar ahora no las restaura»).
3. **Progreso siempre visible, tiempos honestos.** Preguntas numeradas
   `[1/5]…[5/5]`; aprovisionamiento numerado con estimación en los pasos
   lentos. Desde el arreglo de remanencia (G-32) BOOT, SYSTEM y PERSIST
   se sobrescriben **enteras** con ceros antes de cifrar: en una USB
   lenta eso añade varios minutos, y la pantalla lo anuncia antes de
   `CREATE` en vez de prometer el total corto de antes. Nada de barra
   de progreso fingida: paso numerado + estimación + «no desconectes»
   donde importa, hasta medir el tiempo real en la Kingston/Lenovo.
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
| — | Bienvenida: qué pasará, tiempo según USB (sobrescritura completa incluida), corriente, teclado US | — |
| 1/5 | USB detectada + espacio libre vs mínimo | — |
| 2/5 | Contraseña única de arranque (×2, sin eco, fuerza) | frase 14+, ideal 20+ |
| 3/5 | Clave de recuperación offline (recomendada) | sí/no + frase distinta |
| 4/5 | Persistencia cifrada (opcional, off por defecto) | sí/no, tamaño, frase propia |
| 5/5 | Resumen + advertencia destructiva + límites de borrado (ver abajo) | `CREATE` o cancelar |
| 1–6/6 | Particiones → sobrescribir BOOT/SYSTEM/PERSIST enteras → cifrar → instalar BOOT (dm-verity + manifiesto) → copiar sistema → apuntar entrada Secure | — |
| — | `SETUP COMPLETE` + siguientes pasos numerados | Enter para apagar |

## Borrado y remanencia: lo que el resumen promete y lo que no (G-32)

El texto `[5/5]` debe decir, sin letra pequeña, las tres cosas:

- **Sí:** BOOT, SYSTEM y PERSIST se sobrescriben enteras con ceros
  antes de `luksFormat` (con readback de inicio/medio/fin), incluidos
  restos de intentos anteriores **dentro de ese hueco**. Una versión
  anterior solo limpiaba los primeros/últimos 16 MiB y el interior
  conservaba plaintext legible en crudo: eso ya no se promete a medias,
  se hace o el wizard muere fail-closed.
- **No es garantía física:** es sobrescritura lógica; el wear-leveling
  de la memoria flash puede retener celdas viejas inalcanzables. Para
  una USB usada con datos sensibles, la recomendación honesta es USB
  nueva, no «queda como nueva».
- **Espacio sin asignar intacto:** lo que quede fuera de las
  particiones Marock (en una Kingston grande pueden ser decenas de
  GiB) no se toca y puede retener datos recuperables de la vida
  anterior de la USB. Nunca se anuncia como borrado; si algún día se
  ofrece borrarlo, será opción explícita con su coste en tiempo.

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
| Cancelar en el resumen | «Cancelado por ti; no se modificó nada», apaga (salvo particiones ya retiradas con `BORRAR`, que el resumen avisa que no se restauran) |
| USB < 16 GiB / sin espacio | Detiene antes de tocar nada, dice el mínimo |
| Ya instalado (marcador de aprovisionamiento presente) | Detiene y manda a Secure Mode; no ofrece `BORRAR` sobre una instalación completa |
| Instalación interrumpida (particiones Marock sin marcador) | Ofrece escribir `BORRAR` para retirar solo BOOT/SYSTEM/PERSIST y reintentar sin reflashear; ESP y MAROCKLIVE no se tocan; cualquier otra respuesta cancela sin modificar |
| Fallo creando particiones/sobrescribiendo/cifrando/copiando | Detiene fail-closed, log en MAROCKESP, apaga; sin `SETUP COMPLETE` falso; reintento vía `BORRAR`, no a ciegas |
| Corte de luz a mitad | La USB puede quedar a medio aprovisionar; al volver a Setup ofrece `BORRAR` + reintento sin reflashear (reflashear sigue siendo el último recurso documentado) |

## Pendiente (honesto)

- Barra de progreso real en la copia del squashfs (hoy: paso numerado +
  estimación; `cp` en BusyBox no reporta avance).
- Detección de distribución de teclado / idioma EN seleccionable.
- Accesibilidad TTY (lector de pantalla no viable en initramfs; la
  mitigación es texto plano, pasos numerados y sin colores esenciales).
- Prueba visual en Lenovo del nuevo texto y del flujo completo
  (verificado por dry-run, shellcheck y tests del instalador, incluido
  el test de remanencia con patrón sembrado en partición de 64 MiB;
  falta foto en hardware, test QEMU de remanencia tras provisionar y
  tiempo real de la sobrescritura completa en la Kingston).
- Decisión de producto sobre el espacio sin asignar: documentarlo
  antes de `CREATE` (hecho en pantalla) u ofrecer borrado explícito
  opcional; nunca prometerlo por defecto.
- El arranque Secure tras `SETUP COMPLETE` depende además del arreglo
  G-31 (UUID FAT corto de MAROCKLIVE): el código ya acepta `4D41-524C`
  y el stub del test ya lo devuelve exigiendo éxito (suite instalador
  38 OK/1 skipped), pero hasta re-ejecutar QEMU y lograr arranque
  físico en el layout real ESP+MAROCKLIVE+BOOT+SYSTEM, la UX no debe
  dar Secure por probado en hardware.
- Cobertura de recuperación (G-33): `BORRAR` y la validación de disco
  ya corren en tests conductuales con stubs (orden de borrado;
  marcador presente, ESP ilegible, etiqueta ajena, identidad cambiada
  o respuesta distinta de `BORRAR` no borran), pero no hay modo QEMU
  `wizard-interrupted` ni e2e de las ramas recuperación=sí /
  persistencia=sí (wizard-full teclea `n`/`n`). La pantalla no debe
  prometer esas rutas como probadas en hardware hasta que existan
  esa evidencia QEMU y la foto en la Lenovo.
