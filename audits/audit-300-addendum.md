# Marock Linux — Addendum auditoría 300 (trazabilidad y gates de cierre)

Fecha: 2026-12-18. Alcance de este documento: registrar en `audits/`
los hallazgos prioritarios de la auditoría 300 que caen sobre Secure
Mode y la confirmación de presencia, su estado verificado en el árbol
y la evidencia exacta que falta para cerrarlos. No cierra ningún
hallazgo por sí mismo, no sustituye a `docs/product/grietas.md`
(G-04/G-31/G-32) ni levanta el NO-GO de `audits/final-audit.md`.

Honestidad: Marock sigue siendo **0.3.0-experimental**. Nada aquí
autoriza afirmar «stable», «10/10», un valor probado de 78.900 USD ni
una auditoría externa. La GPL permite vender sin cerrar el código;
eso no convierte este addendum en certificación de producto.

## Deduplicación

La lista prioritaria repetía dos hallazgos: el canal de notificación
D-Bus (×2) es un solo defecto (G-04) y la remanencia en claro dentro
de BOOT/SYSTEM/PERSIST (×3) es un solo defecto (G-32). Se auditan una
vez cada uno; contarlos varias veces no los hace más cerrados. Un
séptimo hallazgo llegó truncado a este slice (ramas recovery/
persistence del wizard sin ejecutar: `wizard-full` teclea `n`/`n`);
se registra dentro de G-33 sin inventar el resto de su texto.

## Matriz de trazabilidad

| ID | Sev | Defecto | Estado en árbol (2026-12-18) | Evidencia que falta para cerrar |
|---|---|---|---|---|
| G-31 | P0 | `block_installer_fallback` exigía UUID largo (8-4-4-4-12) a MAROCKLIVE, que es FAT32 (`mformat -N 4d41524c` → blkid `4D41-524C`): Secure moría siempre en el layout real ESP+MAROCKLIVE+BOOT+SYSTEM. El stub blkid del test devolvía un UUID largo que una FAT nunca produce y enmascaraba el bug. | Código: `is_fat_uuid` (`XXXX-XXXX`) aceptado sin ensanchar `is_uuid` (que guarda UUID LUKS/ext), valor escrito tal cual en `devices-already-tried-to-mount`, y bloqueo de **todas** las MAROCKLIVE presentes. Test: el stub ya devuelve `4D41-524C` para MAROCKLIVE y exige éxito (los `11111111-…` restantes son UUID LUKS/ext, correctos en ese formato); suite instalador re-ejecutada en este pase: **38 tests OK, 2 skipped**. | (1) Caso negativo con UUID FAT malformado fijado en CI. (2) QEMU con layout provisionado real. (3) Arranque Secure físico en la Lenovo. Código+unit verde no es prueba en hardware: sigue abierto hasta (2)+(3). |
| G-04 | P0 | El código de presencia viajaba en claro en el body de `org.freedesktop.Notifications.Notify` sobre el bus de sesión. Un comentario afirmaba que otros clientes no podían escucharlo: falso, `BecomeMonitor`/eavesdrop está permitido al mismo uid (política por defecto de `session.conf`; `dbus-monitor --session` sin privilegios) y el rootfs no incluye policy que lo restrinja. Autenticar bus/destinatario no detecta monitores. Un proceso uid 1000 comprometido capturaba el código y lo devolvía desde su propio pid en <90 s: la atadura uid+pid+params le favorecía. Bypass sin presencia humana. | Código: el secreto ya no se entrega por el bus — GUI Marock verificada primero, tty después, notificación solo como aviso **sin código** con guarda de que el aviso no lo contenga; comentarios corregidos. Test: `test_channel_order_and_gui_gate` **falla** (espera `notification`, obtiene `gui`): la suite aún codifica el canal inseguro. Re-ejecutado en este pase: 22 tests, 1 fallo, exactamente ese. | (1) Actualizar el test al orden GUI→tty y exigir que ningún payload Notify contenga el código. (2) Test con bus de sesión real: monitor `BecomeMonitor` como uid 1000 intentando capturar el código de una acción protegida; debe obtener, como mucho, el aviso sin código. (3) Evidencia en GNOME real (Lenovo): si ningún canal entrega (tty no visible desde la sesión gráfica), debe fallar cerrado, nunca volver a notificación con código. (4) Límite residual documentado: ptrace del atacante sobre su propio hijo GUI. |
| G-32 | P1 | El resumen del wizard prometía que el espacio de BOOT/SYSTEM/PERSIST «se sobrescribe», pero solo se ponían a cero los primeros/últimos 16 MiB. `luksFormat` no cifra sectores no escritos: el interior conservaba plaintext anterior legible en crudo sin la clave; peor en PERSIST, que nunca se abría ni formateaba por dentro. Dentro de las particiones cifradas, distinto del espacio sin asignar (~50 GiB) ya conocido. | Código: sobrescritura completa con ceros antes de `luksFormat`, readback inicio/medio/fin, post-check de firmas; el resumen avisa del coste en USB lenta y del límite honesto (sobrescritura lógica; el wear-leveling flash puede retener celdas inalcanzables; no es garantía de borrado físico). Test de regresión con patrón sembrado en el interior de partición de 64 MiB: **pasa**; suite installer re-ejecutada en este pase: 38 tests OK (2 skipped). | (1) Test QEMU: sembrar patrón en el hueco libre de BOOT/SYSTEM/PERSIST, provisionar y comprobar que no aparece en crudo fuera de la cabecera LUKS. (2) Tiempo real de wipe en la Kingston/Lenovo (coste UX medido, no estimado). (3) Decisión explícita sobre el espacio sin asignar: opción de borrado o aviso antes de CREATE; nunca prometerlo por defecto. |

| G-33 | P1 | BORRAR/validación de disco y ramas recovery/persistence del wizard sin cobertura conductual: solo asserts de texto y el e2e de camino feliz (`wizard-full` teclea recovery=`n`, persistence=`n`). La recuperación del fallo real de la Lenovo 2026-12-17 nunca corría automatizada. | Ya hay tests con stubs PATH (blkid/parted/mount/…): BORRAR feliz borra en orden; marker presente, ESP ilegible, partlabel ajeno, identidad cambiada o respuesta ≠BORRAR no llaman a `parted rm`; etiquetas duplicadas rechazadas. Suite: 38 OK, 2 skipped (re-ejecutada en este pase). | (1) Modo QEMU `wizard-interrupted`: provisionar a medias, reiniciar en Setup, teclear BORRAR y completar. (2) Ramas recovery/persistence con respuestas reales en QEMU/unit. (3) Prueba física Lenovo. Un stub verde no prueba timing kernel/udev en hardware. |

## Regla de cierre (aplica a los tres)

Un hallazgo se cierra con evidencia, no con el diff: test de regresión
que **falla** contra el código anterior y pasa contra el nuevo, más la
evidencia de hardware indicada. «El código ya cambió» sin evidencia de hardware (G-31/G-32/G-33) o con la suite aún esperando el comportamiento inseguro
(G-04) es estado **abierto**, y así debe figurar en release notes y en
cualquier superficie de venta. Mientras G-04/G-31 sigan abiertos, Gate
P (`audits/final-audit.md`) sigue NO-GO y el canal experimental debe
listarlos como limitaciones conocidas.

## Anti-regresión en CI

Los tres tests que fijan estos defectos deben correr en CI, no solo en
local; el diseño está en `docs/product/workflow-v2.md` §«Audit-300
regression gates». En particular, CI debe fallar si: el stub FAT vuelve
a un UUID largo, cualquier payload de notificación contiene el código
de confirmación, o el patrón sembrado sobrevive al wipe interior.
