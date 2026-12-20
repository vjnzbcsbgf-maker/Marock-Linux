# Rotación y revocación de recovery (BOOT + SYSTEM)

Estado (0.3.0-experimental): **no existe hoy una operación soportada de
rotación/revocación de la frase de recuperación que actúe sobre BOOT y
SYSTEM a la vez**, ni evidencia en la Lenovo real de una operación así.
Este documento fija (a) qué se puede hacer hoy sin mentir, (b) cuándo
revocar slots **no** basta y hay que reprovisionar, y (c) el contrato
que debe cumplir la implementación futura antes de anunciarse. No es
«stable» ni está auditado externamente. Contexto:
[`../recovery.md`](../recovery.md), [`luks.md`](luks.md),
[`../encryption.md`](../encryption.md), [`backup.md`](backup.md).

## El mapa real de credenciales

| Credencial | BOOT (`MAROCK-BOOT`) | SYSTEM (`MAROCK-SYSTEM`) | Persistencia |
|---|---|---|---|
| Frase de arranque | Slot PBKDF2 (GRUB) + slot Argon2id (initramfs), misma frase | — (entra por el keyfile) | No |
| Keyfile aleatorio de 64 B | Guardado dentro de BOOT cifrado | Slot Argon2id principal | No |
| Recovery del wizard | Slot PBKDF2 | Slot Argon2id, **misma frase** | No |
| Recovery añadida desde la GUI (`encryption.add_recovery`) | Slot PBKDF2 | **Sin slot** | No |
| Frase de persistencia | No | No | Su único slot |

Consecuencias que cualquier rotación debe respetar:

1. Hay **dos generaciones de recovery**: la del wizard abre BOOT y
   SYSTEM; la de la GUI solo abre BOOT (suficiente para arrancar,
   porque el keyfile de SYSTEM vive en BOOT, pero inútil si el header
   de BOOT se destruye). Rotar «la recovery» sin inventariar ambos
   volúmenes puede dejar viva la frase vieja en SYSTEM.
2. `change_boot_password()` rota **todos los slots de BOOT que abre la
   frase presentada**, preservando el KDF de cada uno. Si se le
   presenta la frase de recuperación, rota solo su slot de BOOT y
   **SYSTEM sigue aceptando la frase vieja**: eso es un estado partido,
   no una rotación de recovery. No usarlo como tal.
3. La metadata LUKS no dice qué slot es «el de recovery»: solo se sabe
   probando la frase slot a slot. Un error distinto del código 2 de
   cryptsetup (frase que no abre ese slot) es **inconcluyente**, nunca
   «la frase vieja ya no abre».
4. Cambiar o matar slots **no cambia la clave de volumen**. Quien
   copió el header (o la USB entera) antes de la revocación conserva
   una copia que la frase vieja sigue abriendo, y con ella la clave de
   volumen. La revocación solo protege el header **actual** de la USB
   que tienes en la mano.
5. Un backup de header + cualquier frase válida cuando se tomó =
   acceso completo, aunque después la revoques. Todo backup anterior a
   una revocación la anula si cae en manos de quien conoce la frase
   vieja.
6. Quien abre BOOT puede leer el keyfile de SYSTEM y la clave
   per-install de firma dm-verity. Una recovery expuesta **junto con**
   acceso a la USB equivale a exponer ambos secretos, no solo una
   frase.

## Decisión: ¿rotar, revocar o reprovisionar?

| Situación | Acción segura |
|---|---|
| Rotación rutinaria, sin sospecha, USB siempre en tu poder, sin copias del header fuera de tu control | Rotación pareada BOOT+SYSTEM (contrato de abajo). Hoy: reprovisionar, porque la operación pareada no existe. |
| Frase de recovery vista/copiada, pero la USB nunca salió de tu control y no hay backups de header accesibles a terceros | Revocación pareada + backups de header nuevos + destrucción de los viejos. Hoy: reprovisionar. |
| USB perdida, robada, prestada o fuera de tu control un tiempo; copia del header o de la USB en manos ajenas; BOOT desbloqueado por otra persona | **Reprovisionar con claves de volumen nuevas.** Revocar slots no sirve: la copia ajena conserva header + frase vieja. Rotar también frase de arranque, recovery, keyfile de SYSTEM y clave de firma verity (todo nace nuevo al reprovisionar). |
| Sospecha sobre la frase de arranque, recovery a salvo y offline | Rotar arranque con `change_boot_password()` (ya existe) y tomar backups de header nuevos; la recovery sigue viva a propósito. Si la USB estuvo fuera de tu control, fila anterior. |
| Header de BOOT destruido, recovery del wizard disponible | La recovery abre SYSTEM directamente, pero no resucita BOOT (keyfile, clave verity, kernel/initrd). Rescatar lo que haga falta y reprovisionar; ver `../recovery.md` §3. |
| Recovery de GUI y header de BOOT destruido | Esa recovery no abre SYSTEM. Sin backup de header de BOOT, Secure se reprovisiona. |
| Todas las frases perdidas | Irrecuperable por diseño. Sin puerta trasera, sin escrow, sin reset de soporte. |

La persistencia no tiene slot de recovery y no se toca en ninguna de
estas operaciones: su frase es independiente. Pero ojo: reprovisionar
con el wizard actual **borra también la persistencia** (no hay opción
de conservarla), así que antes de reprovisionar hay que copiar sus
datos a un backup cifrado ([`backup.md`](backup.md)) o imagen completa
de la USB, y restaurarlos después.

## Lo seguro hoy (sin operación pareada)

1. Desbloquear y hacer backup cifrado de la persistencia en un segundo
   dispositivo; verificarlo. Sin backup verificado no se empieza.
2. Reprovisionar desde una ISO verificada, con frase de arranque y de
   recovery **nuevas y distintas** entre sí y de la de persistencia y
   la del backup (≥14 caracteres, ASCII imprimible: el prompt
   GRUB/TTY usa layout US).
3. Tomar backups de header nuevos de BOOT, SYSTEM y PERSIST (los tres),
   cifrados, offline y separados de la USB, etiquetados con UUID y
   fecha.
4. Destruir los backups de header viejos y cualquier nota con la frase
   vieja. Mientras exista un backup viejo, la frase vieja sigue siendo
   una credencial viva contra ese backup.
5. Arrancar Secure una vez con la frase de arranque y comprobar que
   dm-verity pasa. Probar la recovery nueva en el prompt de GRUB al
   menos una vez antes de guardarla offline: una recovery no probada
   no es una recovery.

Prohibido como «rotación»: `luksChangeKey` a mano sobre un solo slot
(convierte el KDF — un slot PBKDF2 de BOOT puede pasar a Argon2id y
GRUB deja de poder abrirlo — y deja viva la frase vieja en los demás
slots y en SYSTEM), matar slots sin haber verificado antes la frase
nueva en ambos volúmenes, y anunciar «revocado» conservando backups de
header anteriores.

## Contrato de la implementación futura

Una acción única (p. ej. `recovery_rotate` / `recovery_revoke` en el
daemon, serializada con el resto de mutaciones y con confirmación de
presencia —exigida en el diseño, pero no anunciable como probada
mientras la grieta G-04 siga abierta—) que cumpla todo esto antes de
tocar un solo slot:

### Preflight (sin mutaciones)

- Localizar **exactamente un** BOOT y **exactamente un** SYSTEM por
  PARTLABEL + label LUKS, y re-verificar identidad (PARTUUID/UUID)
  inmediatamente antes de cada mutación: una USB cambiada a mitad de
  operación aborta, no se sigue sobre otro dispositivo.
- Inventariar slots de ambos volúmenes y probar qué slots abre la
  frase vieja en cada uno. Resultado inconcluyente en cualquier slot
  ⇒ abortar sin mutar.
- La frase nueva: ≥14 caracteres, ASCII imprimible, distinta de la de
  arranque, de la de persistencia y de la vieja, y que **no abra ya
  ningún slot** de BOOT ni de SYSTEM (si abriera uno, se fusionarían
  credenciales). Duplicados se rechazan, como ya hace `add_recovery`.
- KDF de los slots nuevos en los pisos de producción de
  [`luks.md`](luks.md), nunca `--iter-time` calibrado: BOOT recovery
  PBKDF2-HMAC-SHA512 con 2 000 000 de iteraciones fijas (GRUB no hace
  Argon2id); SYSTEM recovery Argon2id 512 MiB, t=4, p=4. Un slot
  existente con KDF desconocido o bajo el piso aborta la operación en
  vez de copiarse debilitado.
- Secretos solo por keyfiles temporales `0600` en tmpfs, nunca en
  argv, logs ni cmdline; borrado con sobrescritura al terminar.
- Avisar antes de empezar: los backups de header existentes resucitan
  la frase vieja; la operación no está completa hasta tomar backups
  nuevos y destruir los viejos. Si hay slot TPM2 enrolado, decir que
  esta operación **no** lo revoca.

### Orden de mutación (nunca quedarse sin entrada)

1. Añadir el slot nuevo en BOOT y verificar que la frase nueva lo abre
   (prueba por slot). Si la verificación falla o es inconcluyente,
   matar el slot recién creado y abortar con el estado anterior
   intacto — el patrón que `add_recovery` ya usa en BOOT.
2. Añadir el slot nuevo en SYSTEM y verificar igual. Si esto falla,
   matar también el slot nuevo de BOOT: o la frase nueva abre ambos
   volúmenes, o no abre ninguno. Nada de estados partidos silenciosos.
3. Solo con la frase nueva verificada en ambos, matar los slots de la
   frase vieja en BOOT y en SYSTEM. Nunca matar el último slot que
   abre un volumen, y nunca tocar los slots de arranque (PBKDF2 +
   Argon2id) ni el slot del keyfile de SYSTEM.
4. Verificación final: la frase vieja no abre ningún slot de BOOT ni
   de SYSTEM (código 2 en cada prueba, no «error genérico»), la nueva
   abre exactamente sus slots, y BOOT conserva al menos un slot PBKDF2
   (sin él, GRUB no arranca Secure).
5. Backups de header nuevos de BOOT y SYSTEM (y PERSIST si cambió
   algo, que no debería) y recordatorio de destruir los viejos.

La revocación sin frase nueva (quitar la recovery y quedarse solo con
la de arranque) sigue el mismo orden sin los pasos 1–2, exige probar
antes que la frase de arranque abre sus dos slots de BOOT, y debe
decir en voz alta que se pierde la única vía si se olvida la de
arranque.

### Fallos a mitad y corte de luz

- Cada paso es idempotente o detectable al reintentar: el inventario
  inicial distingue «frase nueva ya añadida», «vieja ya muerta en un
  volumen sí y en el otro no» y «operación completa», y la reanudación
  completa o revierte hasta un estado coherente, informando de cuál.
- Si un rollback falla, el resultado lo dice explícitamente con el
  estado exacto por volumen y slot, y qué frase abre qué. Nunca
  devolver éxito parcial como éxito.
- Un corte entre añadir y matar deja **ambas** frases vivas: es el
  fallo seguro (no hay lockout), pero la revocación no está hecha
  hasta completar el paso 3 y la verificación final. La GUI no debe
  mostrar «revocado» antes de eso.

### Rotación del keyfile de SYSTEM (aparte)

Rotar la recovery no rota el keyfile. Si el keyfile pudo exponerse
(BOOT abierto por terceros, copia de BOOT desbloqueado), cambiar su
slot tampoco basta contra una copia previa del header de SYSTEM: la
clave de volumen es la misma. La respuesta es reprovisionar. Una
futura rotación rutinaria del keyfile, sin sospecha, tendría que:
generar 64 B nuevos con el CRNG ya inicializado, añadir su slot a
SYSTEM (`--keyfile-size 64`), verificarlo, sustituir el archivo dentro
de BOOT de forma atómica, matar el slot viejo, verificar arranque
Secure completo y renovar backups de header — en ese orden, para no
quedar con un BOOT que apunta a un keyfile que SYSTEM ya no acepta.
Hoy esa operación no existe y no debe improvisarse a mano.

## Evidencia exigida antes de anunciarlo

- Tests con LUKS real (loopback), no solo mocks: rotación completa,
  revocación sin reemplazo, recovery de GUI (sin slot en SYSTEM),
  frase nueva que ya abre un slot, KDF débil/desconocido, fallo en
  cada paso con rollback, corte simulado entre pasos y reanudación,
  frase vieja muerta en ambos volúmenes, arranque GRUB con la nueva.
- Prueba en la Lenovo real: rotar, arrancar Secure con arranque y con
  recovery nueva, confirmar que la vieja es rechazada en el prompt.
- Hasta entonces, claims prohibidos: «revocación de recovery»,
  «rotación segura BOOT+SYSTEM», «la frase vieja ya no sirve» sin el
  matiz de copias de header/USB anteriores, y cualquier «stable».

## Resumen para el usuario (texto honesto)

> Cambiar la frase de recuperación hoy significa reprovisionar: no hay
> un botón que la rote en BOOT y SYSTEM a la vez, y hacerlo a medias
> dejaría la frase vieja viva en SYSTEM. Si la USB estuvo fuera de tu
> control, ni siquiera revocar bastaría — quien la copió conserva la
> clave — y reprovisionar con claves nuevas es la única respuesta.
> Guarda la recovery offline, separada de la USB y de los backups de
> header; quien tenga recovery + USB tiene el sistema entero.
