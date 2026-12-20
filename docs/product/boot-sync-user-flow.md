# Marock Linux — Boot Sync: actualizar sin `BORRAR` / update without `BORRAR`

Flujo de usuario bilingüe (ES/EN) para poner al día el arranque cifrado
de una USB Marock ya aprovisionada **sin reaprovisionar**: sin escribir
`BORRAR`, sin `CREATE`, sin recrear particiones y sin perder
persistencia ni identidades.

Bilingual (ES/EN) user flow for bringing the encrypted boot of an
already-provisioned Marock USB up to date **without reprovisioning**:
no typing `BORRAR`, no `CREATE`, no recreating partitions, and no
losing persistence or identities.

> **Estado honesto / Honest status:** este documento define el flujo y
> sus garantías. No afirma que Boot Sync ya esté en una imagen
> publicada ni probado en la Lenovo. Solo debe ofrecerse al usuario
> cuando la imagen que arrancó muestre la entrada de menú descrita
> abajo y las notas de esa versión lo declaren; hasta entonces, el
> camino vigente sigue siendo el documentado en
> `docs/product/manual-usuario.md` / `docs/product/user-manual.md`
> (reflashear + reaprovisionar, con respaldo previo). Marock sigue
> siendo `0.3.0-experimental`: no es «stable» y todavía no existe
> llave de firma de release de Marock (grieta G-03), así que un
> SHA-256 correcto prueba coincidencia con el archivo de hashes, no
> origen.
>
> This document defines the flow and its guarantees. It does not claim
> Boot Sync is already in a published image or proven on the Lenovo.
> It must only be offered to the user when the booted image shows the
> menu entry described below and that version's notes declare it;
> until then, the current path remains the one in the user manuals
> (reflash + reprovision, with a prior backup). Marock is still
> `0.3.0-experimental`: not "stable", and there is still no Marock
> release signing key (gap G-03), so a correct SHA-256 proves a match
> with the hash file, not origin.

---

## Español

### 1. El problema que resuelve

Reflashear una imagen nueva actualiza la ESP (`MAROCKESP`) y
`MAROCKLIVE`, es decir, **Normal Mode**. Pero Secure Mode arranca el
`vmlinuz` + `initrd.img` guardados dentro de la partición cifrada
`MAROCK-BOOT` el día del aprovisionamiento. Sin Boot Sync, Secure
sigue ejecutando el initrd viejo —con sus errores viejos de apps,
agentd o firewall— aunque Normal ya sea nuevo, y la única salida era
reaprovisionar con `BORRAR` + `CREATE`, destruyendo BOOT/SYSTEM (y la
persistencia, si no había respaldo restaurable).

Boot Sync copia el arranque nuevo **dentro** del BOOT cifrado ya
existente, tras desbloquearlo con tu contraseña de arranque, y deja
todo lo demás intacto.

### 2. Qué actualiza y qué no toca

| Sí actualiza (dentro de `MAROCK-BOOT`) | No toca jamás |
|---|---|
| `vmlinuz`, `initrd.img` (con el overlay de apps Marock) | Particiones: no crea, no borra, no mueve, no formatea |
| `grub/grub.cfg` interno y `security-policy.json` | `MAROCK-SYSTEM` y su squashfs/dm-verity/manifiesto* |
| Entrada Secure de la ESP (mismo UUID de BOOT) y marcador `marock-provisioned.txt` | `MAROCK-PERSIST`: archivos, identidades y su contraseña |
| Registro `marock-boot-sync.log` en `MAROCKESP` (sin secretos) | `marock-key.cpio.gz`, llaves de verity, UUIDs y slots LUKS |
| | Tus contraseñas: arranque, recuperación y persistencia no cambian |

\* **Regla de compatibilidad (obligatoria):** el kernel/initrd nuevos
deben ser compatibles con el squashfs de `MAROCK-SYSTEM` ya instalado
(misma base Tails/módulos). Si la versión nueva cambia el squashfs,
Boot Sync solo no basta: la pantalla debe decirlo y negarse, o la
versión debe incluir una sincronización de SYSTEM igualmente atómica
y verificada. Nunca debe dejar un kernel nuevo contra un sistema
incompatible «a ver si arranca».

### 3. Cuándo usarlo y cuándo no

Úsalo cuando: tu USB ya está aprovisionada, Secure arranca (o
arrancaba) con tu contraseña, y quieres que Secure use la imagen
nueva que ya reflasheaste o que arrancas desde otra USB Marock
verificada.

**No** lo uses —y la herramienta debe negarse— si:

- olvidaste la contraseña de arranque y tampoco tienes la de
  recuperación creada en el wizard (sin una de las dos no hay nada que
  sincronizar; ver `docs/recovery.md`);
- la pantalla de contraseña se ve distinta de lo habitual o sospechas
  manipulación de la ESP/USB (posible «evil maid»): no teclees la
  contraseña, fotografía la pantalla y reaprovisiona desde una imagen
  verificada restaurando tu respaldo;
- hay más de una USB Marock conectada o el disco destino es ambiguo;
- la versión nueva es **anterior** a la instalada (sin downgrade: un
  initrd viejo puede reintroducir fallos ya corregidos);
- la imagen nueva no declara compatibilidad con tu SYSTEM (§2).

### 4. Antes de empezar (5 minutos que salvan datos)

1. **Respaldo cifrado verificado** de la persistencia en otro USB
   (pestaña Backup de Marock Control Center) y, si puedes, respaldo de
   cabeceras LUKS de BOOT/SYSTEM/PERSIST fuera de la USB
   (`docs/recovery.md` §3.1). Boot Sync no borra datos por diseño,
   pero una USB que muere a mitad de escritura no entiende de diseño.
2. **Verifica la imagen nueva** antes de flashearla: SHA-256 contra el
   valor publicado, descargada solo del repo oficial. Recuerda el
   límite honesto de la cabecera: sin llave de release, eso no prueba
   origen.
3. Conecta el equipo a corriente, desconecta cualquier otra USB
   Marock y ten a mano tu contraseña de arranque (teclado US en TTY:
   sin acentos ni `ñ`, revisa Bloq Mayús).
4. Anota o fotografía la versión actual de Secure y la nueva: es la
   evidencia de que la sincronización se aplicó.

### 5. Flujo paso a paso

La entrada de menú se llama **`Marock Update — actualizar sin borrar
(Boot Sync)`**. Normal Mode sigue siendo la entrada por defecto con
su espera de 10 s; Boot Sync nunca se ejecuta solo.

| Paso | Pantalla | Tú haces |
|---|---|---|
| 1/5 | USB detectada: modelo, tamaño, particiones `MAROCK-BOOT`/`MAROCK-SYSTEM`(/`MAROCK-PERSIST`) y marcador de aprovisionamiento | Confirmas que es **tu** USB; si no, Enter cancela sin tocar nada |
| 2/5 | Versión en BOOT → versión nueva, y compatibilidad con SYSTEM | Lees; si dice incompatible o downgrade, se detiene solo |
| 3/5 | Pide tu contraseña de arranque (sin eco) para desbloquear BOOT | La escribes una vez; nunca va en cmdline ni en el log |
| 4/5 | Resumen: qué se copia y la lista de lo que **no** se toca (§2) | Escribes `UPDATE` para aplicar, o Enter para cancelar sin modificar nada |
| 5/5 | Copia con verificación de hash de cada archivo, `sync` y relectura | No desconectes la USB ni apagues |
| — | `BOOT SYNC COMPLETE` + siguientes pasos | Enter apaga; luego arrancas Secure Mode para comprobar |

Garantías que la implementación debe cumplir para que este flujo sea
válido (si una no se cumple, la pantalla no debe ofrecer Boot Sync):

- **Fail-closed:** marcador ilegible, UUID que no coincide, disco
  ambiguo, hash que no cuadra o BOOT que no desbloquea ⇒ se detiene
  sin escribir, deja `marock-boot-sync.log` en `MAROCKESP` y apaga.
  Nunca ofrece `BORRAR` como «arreglo» dentro de este flujo.
- **Atómico en lo posible:** copia a nombres temporales dentro de
  BOOT, verifica, hace `sync` y solo entonces renombra sobre
  `vmlinuz`/`initrd.img`; un corte de luz deja el arranque anterior o
  el nuevo completo, nunca uno a medias presentado como bueno.
- **Tokens estables, sin traducir:** `UPDATE` confirma y
  `BOOT SYNC COMPLETE` anuncia éxito en ES y EN, igual que `CREATE` /
  `SETUP COMPLETE` en el wizard. Cancelar es siempre Enter.
- **Sin secretos en pantalla ni en log:** la contraseña no se muestra,
  no se guarda y no viaja a la red; Boot Sync funciona sin conexión.

### 6. Comprobación después (no te saltes esto)

1. Arranca **Secure Mode** y desbloquea con la misma contraseña de
   siempre. Que Normal funcione **no** prueba que Secure se actualizó.
2. Comprueba la versión nueva en Secure y que abren las apps Marock,
   el firewall/Anti-Chupón responde y Tor llega al 100 % (si Tor
   falla, anota modo, hora del sistema y porcentaje de bootstrap:
   puede ser un problema distinto de Boot Sync).
3. Desbloquea la persistencia con su contraseña y verifica tus
   archivos e identidades.
4. Solo entonces da la actualización por hecha. Si algo falla, ve a
   §7 antes de reaprovisionar: `BORRAR` es el último recurso, no el
   primero.

### 7. Advertencias

- ⚠ **Reflashear ≠ actualizar Secure.** Sin Boot Sync (o sin
  reaprovisionar), Secure sigue con el initrd viejo aunque Normal sea
  nuevo y «todo funcione» ahí.
- ⚠ **No escribas `BORRAR`** si tu intención es conservar datos:
  `BORRAR` retira BOOT/SYSTEM/PERSIST de una instalación interrumpida
  y reaprovisionar recrea las particiones cifradas; la persistencia
  no se conserva.
- ⚠ Boot Sync **no** cambia contraseñas, no añade slot de
  recuperación y no resucita una cabecera LUKS dañada sin respaldo.
- ⚠ La ESP sigue sin cifrar y hoy no hay cadena de arranque firmada
  por Marock: Boot Sync actualiza archivos, no crea autenticación de
  origen que no existía. No teclees tu contraseña en una pantalla que
  no reconozcas.
- ⚠ No desconectes la USB ni cortes la corriente durante el paso 5/5,
  y no interrumpas el primer arranque Secure posterior.

### 8. Recuperación

| Situación | Qué hacer |
|---|---|
| Cancelaste antes de `UPDATE` | Nada se modificó. Arranca Secure o Normal como siempre. |
| Contraseña rechazada | Revisa Bloq Mayús y distribución US; reintenta con calma. Si tienes contraseña de recuperación del wizard, úsala. Si ninguna abre BOOT, Boot Sync no puede seguir: ver `docs/recovery.md` §2. |
| Corte de luz / USB retirada a mitad | Vuelve a entrar en Boot Sync: debe detectar la sincronización incompleta y repetirla o dejar el arranque anterior íntegro, sin pedir `BORRAR`. Si ofrece borrar, cancela y guarda foto + `marock-boot-sync.log`. |
| `BOOT SYNC COMPLETE` pero Secure sigue viejo | La sincronización no se aplicó donde GRUB lee. No reaprovisiones aún: fotografía versión/pantalla, guarda el log de `MAROCKESP` y repórtalo con ambas versiones. |
| Secure ya no arranca tras sincronizar | No desactives verificaciones ni insistas con la contraseña si la pantalla cambió. Normal Mode sigue disponible con los datos cifrados sellados. Reentra en Boot Sync para re-sincronizar desde la imagen verificada; si dm-verity/manifiesto fallan, es fallo cerrado: respalda lo que puedas y reaprovisiona como último recurso. |
| No aparece la entrada Boot Sync | Esa imagen no lo incluye o no detecta una instalación completa. No improvises copiando archivos a mano dentro de BOOT: sigue el camino vigente de los manuales (respaldo → reflashear → reaprovisionar) o espera una imagen que lo declare. |
| Persistencia no desbloquea después | Boot Sync no la toca: revisa su contraseña (distinta de la de arranque) y teclado. Si sigue sin abrir, trátala como problema de persistencia (`docs/recovery.md`), no la borres para «probar». |

Para pedir ayuda aporta: versión anterior y nueva, modo arrancado
(Normal/Secure/Boot Sync), foto de la pantalla exacta de error y
`marock-boot-sync.log` de `MAROCKESP`. Nunca compartas tus
contraseñas ni fotos donde se vean.

---

## English

### 1. The problem it solves

Reflashing a new image updates the ESP (`MAROCKESP`) and
`MAROCKLIVE` — that is, **Normal Mode**. But Secure Mode boots the
`vmlinuz` + `initrd.img` stored inside the encrypted `MAROCK-BOOT`
partition on provisioning day. Without Boot Sync, Secure keeps
running the old initrd — with its old app, agentd or firewall bugs —
even though Normal is new, and the only way out was reprovisioning
with `BORRAR` + `CREATE`, destroying BOOT/SYSTEM (and persistence,
without a restorable backup).

Boot Sync copies the new boot files **into** the existing encrypted
BOOT, after unlocking it with your boot passphrase, and leaves
everything else untouched.

### 2. What it updates and what it never touches

| It updates (inside `MAROCK-BOOT`) | It never touches |
|---|---|
| `vmlinuz`, `initrd.img` (with the Marock apps overlay) | Partitions: it creates, deletes, moves and formats none |
| Internal `grub/grub.cfg` and `security-policy.json` | `MAROCK-SYSTEM` and its squashfs/dm-verity/manifest* |
| The ESP Secure entry (same BOOT UUID) and the `marock-provisioned.txt` marker | `MAROCK-PERSIST`: files, identities and its passphrase |
| `marock-boot-sync.log` on `MAROCKESP` (no secrets) | `marock-key.cpio.gz`, verity keys, UUIDs and LUKS slots |
| | Your passphrases: boot, recovery and persistence do not change |

\* **Compatibility rule (mandatory):** the new kernel/initrd must be
compatible with the already-installed `MAROCK-SYSTEM` squashfs (same
Tails base/modules). If the new version changes the squashfs, Boot
Sync alone is not enough: the screen must say so and refuse, or the
version must include an equally atomic, verified SYSTEM sync. It must
never leave a new kernel against an incompatible system "to see if it
boots".

### 3. When to use it and when not to

Use it when: your USB is already provisioned, Secure boots (or
booted) with your passphrase, and you want Secure to use the new image
you already reflashed or are booting from another verified Marock USB.

Do **not** use it — and the tool must refuse — if:

- you forgot the boot passphrase and also have no recovery passphrase
  from the wizard (without one of the two there is nothing to sync;
  see `docs/recovery.md`);
- the passphrase screen looks different from usual or you suspect the
  ESP/USB was tampered with (possible "evil maid"): do not type the
  passphrase, photograph the screen and reprovision from a verified
  image, restoring your backup;
- more than one Marock USB is connected or the target disk is
  ambiguous;
- the new version is **older** than the installed one (no downgrade:
  an old initrd can reintroduce already-fixed bugs);
- the new image does not declare compatibility with your SYSTEM (§2).

### 4. Before you start (5 minutes that save data)

1. **Verified encrypted backup** of persistence on another USB
   (Backup tab in Marock Control Center) and, if you can, LUKS header
   backups of BOOT/SYSTEM/PERSIST kept off the stick
   (`docs/recovery.md` §3.1). Boot Sync does not delete data by
   design, but a USB dying mid-write does not care about design.
2. **Verify the new image** before flashing it: SHA-256 against the
   published value, downloaded only from the official repo. Remember
   the honest limit in the header: without a release key, that does
   not prove origin.
3. Plug the machine into power, disconnect any other Marock USB, and
   have your boot passphrase ready (US keyboard layout in the TTY: no
   accents or `ñ`, check Caps Lock).
4. Note down or photograph the current Secure version and the new
   one: that is the evidence the sync was applied.

### 5. Step-by-step flow

The menu entry is called **`Marock Update — actualizar sin borrar
(Boot Sync)`**. Normal Mode remains the default entry with its 10 s
timeout; Boot Sync never runs by itself.

| Step | Screen | You do |
|---|---|---|
| 1/5 | Detected USB: model, size, `MAROCK-BOOT`/`MAROCK-SYSTEM`(/`MAROCK-PERSIST`) partitions and provisioning marker | Confirm it is **your** USB; if not, Enter cancels without touching anything |
| 2/5 | Version in BOOT → new version, and SYSTEM compatibility | Read it; if it says incompatible or downgrade, it stops by itself |
| 3/5 | Asks for your boot passphrase (no echo) to unlock BOOT | Type it once; it never goes on the cmdline or into the log |
| 4/5 | Summary: what will be copied and the list of what will **not** be touched (§2) | Type `UPDATE` to apply, or Enter to cancel without modifying anything |
| 5/5 | Copy with per-file hash verification, `sync` and read-back | Do not unplug the USB or power off |
| — | `BOOT SYNC COMPLETE` + next steps | Enter powers off; then boot Secure Mode to check |

Guarantees the implementation must meet for this flow to be valid (if
any is missing, the screen must not offer Boot Sync):

- **Fail-closed:** unreadable marker, mismatched UUID, ambiguous
  disk, failing hash or BOOT that will not unlock ⇒ it stops without
  writing, leaves `marock-boot-sync.log` on `MAROCKESP` and powers
  off. It never offers `BORRAR` as a "fix" inside this flow.
- **As atomic as possible:** copy to temporary names inside BOOT,
  verify, `sync`, and only then rename over `vmlinuz`/`initrd.img`; a
  power cut leaves either the previous boot or the complete new one,
  never a half-written one presented as good.
- **Stable, untranslated tokens:** `UPDATE` confirms and
  `BOOT SYNC COMPLETE` announces success in both ES and EN, like
  `CREATE` / `SETUP COMPLETE` in the wizard. Cancelling is always
  Enter.
- **No secrets on screen or in the log:** the passphrase is not shown,
  not stored and never sent over the network; Boot Sync works
  offline.

### 6. Check afterwards (do not skip this)

1. Boot **Secure Mode** and unlock with the same passphrase as always.
   Normal working does **not** prove Secure was updated.
2. Check the new version in Secure and that the Marock apps open, the
   firewall/Anti-Chupón responds and Tor reaches 100% (if Tor fails,
   note the mode, system clock and bootstrap percentage: it may be a
   different problem from Boot Sync).
3. Unlock persistence with its passphrase and verify your files and
   identities.
4. Only then consider the update done. If something fails, go to §7
   before reprovisioning: `BORRAR` is the last resort, not the first.

### 7. Warnings

- ⚠ **Reflashing ≠ updating Secure.** Without Boot Sync (or without
  reprovisioning), Secure keeps the old initrd even if Normal is new
  and "everything works" there.
- ⚠ **Do not type `BORRAR`** if you intend to keep your data:
  `BORRAR` removes BOOT/SYSTEM/PERSIST from an interrupted install and
  reprovisioning recreates the encrypted partitions; persistence is
  not preserved.
- ⚠ Boot Sync does **not** change passphrases, add a recovery slot,
  or resurrect a damaged LUKS header without a backup.
- ⚠ The ESP is still unencrypted and there is still no Marock-signed
  boot chain today: Boot Sync updates files, it does not create
  origin authentication that did not exist. Do not type your
  passphrase into a screen you do not recognise.
- ⚠ Do not unplug the USB or cut power during step 5/5, and do not
  interrupt the first Secure boot afterwards.

### 8. Recovery

| Situation | What to do |
|---|---|
| You cancelled before `UPDATE` | Nothing was modified. Boot Secure or Normal as usual. |
| Passphrase rejected | Check Caps Lock and US layout; retry calmly. If you have the wizard recovery passphrase, use it. If neither opens BOOT, Boot Sync cannot proceed: see `docs/recovery.md` §2. |
| Power cut / USB pulled mid-sync | Enter Boot Sync again: it must detect the incomplete sync and redo it, or leave the previous boot intact, without asking for `BORRAR`. If it offers to erase, cancel and keep a photo + `marock-boot-sync.log`. |
| `BOOT SYNC COMPLETE` but Secure is still old | The sync was not applied where GRUB reads. Do not reprovision yet: photograph the version/screen, keep the log from `MAROCKESP` and report it with both versions. |
| Secure no longer boots after syncing | Do not disable checks or keep typing the passphrase if the screen changed. Normal Mode remains available with the encrypted data sealed. Re-enter Boot Sync to re-sync from the verified image; if dm-verity/manifest fail, that is fail-closed behaviour: back up what you can and reprovision as a last resort. |
| No Boot Sync entry appears | That image does not include it or does not detect a complete install. Do not improvise by copying files into BOOT by hand: follow the manuals' current path (backup → reflash → reprovision) or wait for an image that declares it. |
| Persistence will not unlock afterwards | Boot Sync does not touch it: check its passphrase (different from the boot one) and keyboard. If it still will not open, treat it as a persistence problem (`docs/recovery.md`); do not erase it "to test". |

When asking for help, provide: previous and new versions, the mode
you booted (Normal/Secure/Boot Sync), a photo of the exact error
screen and `marock-boot-sync.log` from `MAROCKESP`. Never share your
passphrases or photos showing them.
