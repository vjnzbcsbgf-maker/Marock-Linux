# Marock Linux — Gates externos: acciones exactas que solo Mario puede hacer

> Frente 12.5/60, 2026-12-19. Lista única de lo que **ningún agente puede
> hacer por Mario**: probar en su Lenovo física, crear y custodiar la
> clave offline de release, enrolar la MOK en su firmware y contratar la
> auditoría externa. Cada acción dice qué hacer, qué evidencia devolver
> y qué gate desbloquea. Los procedimientos largos viven en los docs
> citados; aquí solo va la acción exacta y su prueba de cierre.
>
> **Regla que no cambia:** hasta cerrar estos gates Marock es
> `0.3.0-experimental`, auditor **NO-GO** para «stable», «Marock Real»
> o venderlo como producto real. Cerrar un gate no cierra los demás.
>
> **Nunca enviar a nadie** (ni a Mole, ni por chat/foto): contraseñas,
> passphrases, la clave privada de release, la privada MOK, líneas de
> bridge obfs4, ni fotos donde se vean. Solo salen datos públicos:
> huellas, salidas de verificación y fotos de pantallas sin secretos.

## Orden recomendado

1. **Lenovo** (§1): sin hardware probado, firmar/enrolar es prematuro.
2. **Clave offline** (§2): una sola ceremonia; define la identidad de
   release para siempre (rotar después es posible, pero caro).
3. **MOK** (§3): depende de §2 solo en orden práctico, no técnico —
   son claves distintas y no deben mezclarse.
4. **Auditoría externa** (§4): se contrata sobre una imagen ya
   firmada y probada; auditar antes obliga a re-auditar.

---

## 1. Lenovo IdeaPad L340-15API — prueba física (gate G1)

Procedimiento: `docs/prueba-lenovo-0.3.0.md` (hoja completa) y
`docs/product/tor-lenovo-test.md` (si Tor no conecta).

Acciones exactas, en orden:

- [ ] Descargar el artefacto CI vigente, **verificar su hash** contra
  el publicado y flashear la Kingston (puerto USB-A, Lenovo a
  corriente).
- [ ] Arrancar y confirmar GRUB con **Marock Normal preseleccionado**
  (timeout 10 s).
- [ ] Provisionar con **esta** imagen: Setup → escribir `BORRAR` →
  `CREATE`. Reflashear sin reprovisionar deja el initrd viejo dentro
  de la partición BOOT cifrada: Secure probado así no prueba nada.
- [ ] **Normal Mode:** escritorio, Wi-Fi, audio, Bluetooth, y que lo
  cifrado sigue sellado.
- [ ] **Secure Mode:** una sola clave tecleada una vez, escritorio,
  agentd sin error `agent.sock`, firewall/Anti-Chupón sin errores
  nftables, las 18 apps de la caja de herramientas abren, animaciones
  GNOME activas.
- [ ] **Tor** en la misma sesión, sin cambiar nada entre pruebas:
  bootstrap % y tiempo, Tor Browser vs GUI de Marock, hora del
  sistema en UTC vs teléfono, conexión directa o bridge (solo el
  tipo). Si falla, llenar la hoja de `tor-lenovo-test.md` completa.
- [ ] **Identities:** crear una identidad aislada, comprobar home y
  perfil de Tor Browser separados, y qué pasa al reiniciar sin
  persistencia desbloqueada (debe vivir solo en RAM).
- [ ] Anotar versión de firmware de la Lenovo (pantalla F2) y fecha.

**Evidencia a devolver:** hoja de prueba llenada (o fotos de cada
pantalla de error tal cual, sin secretos), imagen/CI probada,
¿provisionada con BORRAR → CREATE sí/no?, modo de cada fallo.
**Desbloquea:** afirmar «probado en la Lenovo L340-15API» (G1) y
diagnosticar Tor con datos. **No desbloquea:** «stable» ni venta.

## 2. Clave offline de release — ceremonia (solo Mario, air-gapped)

Procedimiento completo: `docs/product/release-signing-ceremony.md`.
Es la llave Ed25519 que firma releases; **no** es la MOK ni la del
manifiesto dm-verity por instalación.

Acciones exactas:

- [ ] Preparar: 2 USB nuevos (o sobrescritos enteros), 2 sobres de
  papel, passphrase de la llave y passphrases LUKS distintas entre sí,
  decididas antes y solo en papel.
- [ ] Arrancar la Lenovo con un live **sin red** (sin IP no basta:
  radios Wi-Fi/Bluetooth bloqueadas; si hay radio encendida, parar y
  reiniciar).
- [ ] Ejecutar la ceremonia del doc (~30 min): generar la llave ya
  cifrada con passphrase (nunca existe privada en claro), exportar la
  pública, prueba de humo firmar/verificar.
- [ ] Anotar la **huella (64 hex) en papel** y compararla dos veces.
- [ ] Respaldar la privada cifrada en los 2 USB LUKS2, verificar hash
  byte a byte de cada copia, guardar USB y sobres **separados**
  (nunca juntos, nunca foto de los sobres).
- [ ] Acta de ceremonia sin secretos: fecha, máquina, huella, dónde
  quedan los respaldos (en términos que solo Mario entienda).
- [ ] Ya con red, en máquina normal: entregar **solo la clave pública
  y la huella** para `releases/keys/`, y publicar la huella en al
  menos **dos canales independientes** que Mario controle.

**Evidencia a devolver:** clave pública + huella + acta sin secretos.
**Desbloquea:** firmar releases con origen verificable y publicar la
huella fuera de banda. **No desbloquea:** Secure Boot (eso es §3) ni
«stable» sin §1 y §4. Si un USB se pierde o la passphrase se ve:
tratarla como comprometida y seguir la revocación del doc, sin
esperar.

## 3. MOK / Secure Boot — enrolamiento en su firmware (gate B5/G2)

Procedimiento completo: `docs/product/mok-secure-boot.md` y
`boot/uefi/README.md`. Hoy **no hay ninguna MOK enrolada** en la
Lenovo: Secure Boot no se afirma. Encolar (`mokutil --import`) no es
enrolar; el cambio ocurre en MokManager al reiniciar.

Acciones exactas:

- [ ] Crear la clave MOK real **offline** con
  `boot/uefi/generate-mok-key.sh`; la privada nunca sale de custodia
  de Mario ni se sube al repo/CI.
- [ ] Firmware (F2): UEFI activado (no Legacy), Secure Boot activado,
  fuera de Setup Mode; anotar qué dice la pantalla. Ojo: cambiar la
  política de arranque (PCR 7) puede disparar BitLocker/TPM de otro
  sistema en el disco interno — decidir antes, no después.
- [ ] Encolar el enrolamiento como root en terminal interactiva;
  contraseña de mokutil de **un solo uso**, solo para MokManager.
- [ ] Reiniciar y en MokManager: **Enroll MOK → Continue → Yes →**
  contraseña de un solo uso.
- [ ] Verificar con evidencia, no de memoria: `mokutil --sb-state`,
  `mokutil --list-enrolled` y el verificador del doc deben dar
  `enrolado_verificado` (salida 0). Sin eso, el estado es
  `inconcluso` y no se afirma nada.
- [ ] Arrancar Secure Mode con Secure Boot activado y confirmar que
  el GRUB/UKI firmado con esa MOK arranca; anotar cualquier rechazo
  de shim tal cual.

**Evidencia a devolver:** salidas de `mokutil --sb-state` y
`--list-enrolled` (son públicas), foto de MokManager si algo difiere.
**Desbloquea:** afirmar «Secure Boot solo con MOK de Marock enrolada»
(B5/G2). **No desbloquea:** anti-evil-maid completo (gate G-01 sigue
abierto: enrolar la MOK no autentica `grub.cfg` por sí solo) ni
«stable» sin §1, §2 y §4.

## 4. Auditoría externa — contratación y alcance

Contexto: `audits/final-audit.md` (NO-GO, segunda pasada pendiente) y
`docs/product/auditoria-producto.md`. La auditoría interna de agentes
no sustituye a un tercero: nadie se audita a sí mismo para vender.

Acciones exactas:

- [ ] Decidir alcance mínimo pagable: **boot chain + daemon/agentd +
  red/Tor (fuga de tráfico)**; es lo que el auditor final marcó como
  bloqueante. Ampliar después, no empezar por todo.
- [ ] Elegir auditor independiente (persona o firma sin relación con
  el proyecto), acordar por escrito: imagen/commit exacto auditado,
  acceso a código fuente, plazo, y que el informe se publica íntegro
  (también si sale mal).
- [ ] Entregarle la imagen firmada con la clave de §2 y la huella por
  canal independiente, para que audite lo que los usuarios reciben.
- [ ] Recibir informe con PASS/FAIL por criterio y severidades;
  corregir bloqueantes y pedir **re-verificación** de lo corregido
  antes de citar la auditoría en público.
- [ ] Publicar el informe (o resumen fiel con enlace) y actualizar
  claims solo hasta donde el informe alcance: «auditado» sin alcance
  y fecha es un claim prohibido.

**Evidencia a devolver:** informe del auditor + lista de correcciones
aplicadas/re-verificadas. **Desbloquea:** junto con §1–§3, reevaluar
Gate P («stable»/venta) con el auditor final. **No desbloquea por sí
sola:** nada si la imagen auditada no es la que se distribuye.

---

## Resumen de cierre

| Gate | Acción de Mario | Evidencia | Claim que habilita |
|---|---|---|---|
| G1 Lenovo | §1 completa en hardware real | Hoja llenada + fotos sin secretos | «Probado en L340-15API» |
| Clave offline | Ceremonia §2 + huella en 2 canales | Pública + huella + acta | Releases firmados verificables |
| B5/G2 MOK | Enrolar §3 en su firmware | `enrolado_verificado` | «Secure Boot con MOK enrolada» |
| Auditoría externa | Contratar §4 sobre imagen firmada | Informe PASS/FAIL publicado | Reevaluar Gate P |

Con los cuatro cerrados y evidenciados se reevalúa «stable»/venta;
con tres de cuatro, sigue siendo experimental y se dice así.
