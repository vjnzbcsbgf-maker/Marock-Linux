# MOK en la Lenovo — guía paso a paso (sin afirmar enrolamiento)

Guía operativa para la **Lenovo IdeaPad L340-15API** objetivo: preparar el
firmware, encolar el enrolamiento de la MOK de Marock en shim, confirmarlo
en MokManager y verificarlo con evidencia. Complementa
[`mok-secure-boot.md`](mok-secure-boot.md) (reglas de evidencia y estados de
la herramienta) y [`../../boot/uefi/README.md`](../../boot/uefi/README.md)
(pipeline de firma); si esta guía y esos documentos difieren, mandan las
reglas fail-closed de `mok-secure-boot.md`.

> **Estado actual — léelo antes de tocar nada.** Hoy **no existe una clave
> real de firma de Marock, ningún GRUB/UKI Marock firmado con clave real y
> ninguna MOK de Marock enrolada en la Lenovo**. El pipeline está probado
> solo con claves desechables/dummy. Por tanto esta guía es el procedimiento
> para *cuando* existan la clave real y los binarios firmados: **no la
> ejecutes con un certificado de prueba**, no enrolarías nada útil y sí
> dejarías una clave de confianza extra en la máquina. Hasta completar la
> verificación de la Fase F en hardware real, nadie puede afirmar
> «MOK enrolada», «compatible con Secure Boot» ni «arranque protegido»
> (ver [`hardware.md`](hardware.md) §5 y [`evil-maid.md`](evil-maid.md)).

## Cuatro cosas distintas (no confundirlas)

| Concepto | Qué prueba | Qué **no** prueba |
|---|---|---|
| **Encolado** (`enrolamiento_en_cola`) | `mokutil --import` dejó la petición en la cola (`--list-new` muestra la huella) | Que la clave esté enrolada: eso ocurre al reiniciar, en MokManager |
| **Secure Boot activado** (`mokutil --sb-state`) | El firmware exige firmas válidas para binarios EFI | Que la MOK de Marock esté enrolada ni que Marock arranque |
| **Enrolado verificado** (`enrolado_verificado`, salida 0) | La huella esperada aparece en `--list-enrolled` (o el DER exacto en `MokListRT`), `--test-key` no lo contradice, Secure Boot está activado, fuera de Setup Mode y la huella coincide con la publicada fuera de banda | Que el GRUB/UKI que arranca esté firmado con esa clave |
| **Protegido** (`protected`) | — | Es **siempre False hoy**: enrolar no autentica `grub.cfg`, cmdline, initrd ni squashfs, y la cadena firmada como único camino de arranque no existe ni está probada en la Lenovo |

Un `mokutil --test-key` positivo a solas es **inconcluso**, nunca
«enrolado». Y no poder leer algo (sin UEFI, sin mokutil, variables EFI
ilegibles) es `sin_uefi` / `sin_evidencia`: no afirma nada en ningún
sentido.

## Puertas de parada (si una falla, no sigas)

Detente y diagnostica —sin «arreglos» como desactivar Secure Boot, borrar
claves del firmware o saltarte la huella— si ocurre cualquiera de estas:

1. No hay clave real creada **offline** ni huella SHA-256 publicada por un
   canal fuera de banda (otro dispositivo, tarjeta impresa). La huella que
   venga en el mismo USB que el certificado no prueba nada: quien cambie
   el USB puede cambiar ambos.
2. Los binarios que se pretende arrancar (GRUB stage-0 y/o UKI) no están
   firmados con esa clave y verificados (`sbverify` / `verify-uki.sh`).
   Enrolar la MOK no firma nada: solo hace que shim acepte lo firmado con
   ella.
3. La huella del `.cer` no coincide con la esperada
   (`huella_no_coincide`): posible sustitución. No encoles nada.
4. El arranque no es UEFI, Secure Boot no consta activado, o la máquina
   está en Setup Mode.
5. Hay Windows con BitLocker en el disco interno y no tienes a mano la
   clave de recuperación de 48 dígitos ni has suspendido BitLocker.
6. MokManager no aparece tras reiniciar, o lo que muestra no es el
   certificado esperado.
7. El estado devuelto por `status` no es el esperado en esa fase (tabla de
   la Fase C). Ningún estado se redondea a «casi enrolado».

## Preparación física

- [ ] Lenovo conectada a corriente AC durante todo el proceso.
- [ ] Copia/respaldo de lo importante del disco interno y del USB; esta
      guía no debería borrar datos, pero un cambio de política de arranque
      puede dejar un sistema sin arrancar hasta deshacerlo.
- [ ] **BitLocker**: si Windows convive en el disco interno, localiza la
      clave de recuperación de 48 dígitos (cuenta Microsoft, copia impresa,
      escrow) o suspende BitLocker en Windows antes de empezar, y reanúdalo
      cuando el cambio esté asentado. Enrolar/borrar una MOK o tocar Secure
      Boot cambia la política medida (PCR 7) y puede disparar la
      recuperación en el siguiente arranque de Windows. La herramienta no
      puede comprobar BitLocker desde Linux; por eso exige `--bitlocker-ack`.
- [ ] Vía alternativa de arranque conocida y probada (menú F12 y un USB
      confiable) por si Marock deja de arrancar tras el cambio.
- [ ] Contraseña de supervisor UEFI conocida si está puesta; no fijes una
      nueva en mitad de este procedimiento.
- [ ] Contraseña **de un solo uso** para MokManager pensada de antemano:
      distinta de la contraseña de arranque/LUKS y de cualquier otra
      reutilizada. En MokManager el teclado suele comportarse como US:
      evita símbolos cuya tecla cambie entre distribuciones (p. ej. `ñ`,
      acentos, `@`/`"` según layout) para no fallar al teclearla a ciegas.
- [ ] Cámara o forma de registrar pantallas y salidas (sin contraseñas)
      para la plantilla de evidencia del final.

## Fase A — Línea base (antes de cambiar nada)

Arranca un Linux confiable **vía UEFI** (Marock Normal o un live confiable)
con el USB conectado y registra el punto de partida. Sustituye las rutas:
`$CER` es el certificado DER público (p. ej. `marock-mok.cer`) y la huella
es **la publicada fuera de banda**, no una leída del propio USB.

```sh
CER=/ruta/a/marock-mok.cer
HUELLA='<huella SHA-256 publicada fuera de banda>'

python3 /usr/local/lib/marock/mok.py plan \
  --cer "$CER" --expected-fingerprint "$HUELLA"
python3 /usr/local/lib/marock/mok.py status \
  --cer "$CER" --expected-fingerprint "$HUELLA"; echo "salida=$?"
mokutil --sb-state
mokutil --list-enrolled
mokutil --list-new
mokutil --list-delete
```

Guarda la salida completa y anota: fecha, versión de BIOS/firmware,
variante del equipo y estado devuelto. Si `mok.py` no está en esa ruta en
el sistema arrancado, usa la copia del repo
(`apps/rootfs/usr/local/lib/marock/mok.py`) desde un medio confiable; no
descargues una herramienta distinta en mitad del procedimiento.

## Fase B — Firmware de la Lenovo

Los nombres exactos de menú pueden variar según la versión de firmware;
si tu pantalla difiere de esta lista, manda lo que veas: fotografía el
menú y para antes de improvisar.

1. Apaga la Lenovo del todo (no suspensión ni hibernación).
2. Entra en la configuración del firmware con **F2** (o **Fn+F2** según el
   modo de teclas de función) pulsado repetidamente al encender, o con el
   **botón Novo** (orificio lateral, con el equipo apagado) → BIOS Setup.
3. Anota/fotografía la versión de BIOS y los ajustes actuales de arranque
   y Secure Boot, para poder volver atrás.
4. En **Boot**: Boot Mode = **UEFI** (nada de Legacy/CSM) y arranque por
   USB activado. Sin arranque UEFI no hay variables EFI que leer y el
   flujo se detiene.
5. En **Security**: Secure Boot = **Enabled**. Deja las claves de fábrica
   (Microsoft UEFI CA en `db`): **no** uses «Clear Secure Boot Keys», no
   entres en Setup Mode y no borres claves `PK`/`KEK`/`db`/`dbx`. Eso
   desactivaría justo la autenticación que se pretende ganar y puede
   dejar Windows u otros sistemas sin arrancar.
6. Guarda con **F10** y reinicia. Para elegir el USB sin cambiar el orden
   permanente usa el menú de arranque con **F12** (o **Fn+F12**) y elige
   la entrada **UEFI** del USB, no una entrada Legacy si apareciera.

Si el firmware pide contraseña de supervisor y no la conoces, para: no
hay atajo seguro dentro de esta guía.

## Fase C — Comprobar el punto de partida en Linux

Arranca de nuevo el Linux confiable vía UEFI (F12 → entrada UEFI del USB)
y repite el `status` de la Fase A. Interpreta el estado tal cual:

| Estado | Significado | Acción |
|---|---|---|
| `sb_activado_no_enrolado` | Lo esperado antes de enrolar | Sigue a la Fase D |
| `enrolamiento_en_cola` | Ya hay una petición encolada (¿de un intento anterior?) | No re-encoles: completa en MokManager (Fase E) o cancela con `revoke-import` |
| `enrolado_verificado` (salida 0) | Ya consta enrolado con Secure Boot activado | No re-encoles; pasa a la Fase F/G y registra la evidencia |
| `sb_desactivado*` | Secure Boot no consta activado | Vuelve a la Fase B; no encoles así |
| `enrolado_sb_desactivado` / `enrolado_sin_huella_verificada` | Hay algo enrolado pero sin la evidencia completa | Para y diagnostica; no lo afirmes como enrolamiento válido |
| `enrolado_borrado_en_cola` / `borrado_en_cola` | Hay un borrado pendiente | Resuélvelo (completar o `revoke-delete`) antes de enrolar |
| `sin_uefi` / `sin_evidencia` / `inconcluso` | No se puede leer la evidencia (¿Legacy?, ¿falta mokutil/shim?, ¿variables ilegibles?) | Diagnostica el arranque UEFI; no afirmes nada en ningún sentido |
| `huella_no_coincide` | El `.cer` no es el de la huella fuera de banda | **Para**: posible sustitución; no encoles |

## Fase D — Encolar el enrolamiento

Como root, en una **terminal interactiva** (mokutil pide la contraseña de
un solo uso por la terminal; la herramienta no la recibe, no la guarda y
nunca va en argv):

```sh
sudo python3 /usr/local/lib/marock/mok.py enroll \
  --cer "$CER" \
  --expected-fingerprint "$HUELLA" \
  --confirm ENROLL --bitlocker-ack
```

Puertas fail-closed, todas antes de tocar variables EFI: confirmación
`ENROLL`, aviso BitLocker aceptado, huella presente y coincidente, root,
arranque UEFI, certificado X.509 DER legible y no caducado, Secure Boot
constando activado y evidencia no contradictoria. Si ya consta enrolado
o en cola, no re-encola.

Al terminar debe decir que quedó **encolado y evidenciado en la cola**
(la herramienta relee `--list-new`; un `mokutil` con salida 0 sin la
huella en la cola se reporta como fallo, no como éxito). Verifica:

```sh
python3 /usr/local/lib/marock/mok.py status \
  --cer "$CER" --expected-fingerprint "$HUELLA"
mokutil --list-new
```

Esperado: `enrolamiento_en_cola`. **Todavía no está enrolado.** Si algo
falla aquí, no reinicies «a ver qué pasa»: diagnostica o cancela la cola
(ver Rollback) y deja constancia del estado real.

## Fase E — MokManager al reiniciar

1. Reinicia la Lenovo y deja que arranque por la misma entrada UEFI del
   USB (F12 si hace falta). Antes del sistema debe aparecer **MokManager**
   (pantalla azul de shim).
2. Si **no aparece**: shim/`mmx64.efi` falta, no es del mismo paquete que
   shim, o el firmware arrancó otra entrada. Para y diagnostica; **no
   desactives Secure Boot como atajo**. La petición sigue en cola
   (`mokutil --list-new`) y se puede cancelar antes de reiniciar con
   `revoke-import`.
3. En MokManager: **Enroll MOK → Continue → Yes →** contraseña de un solo
   uso **→ Reboot**. Las etiquetas exactas pueden variar según la versión
   de shim. Si MokManager ofrece ver el detalle de la clave
   («View key»), compáralo con el certificado esperado antes de aceptar;
   si algo no coincide o no estás seguro, **no pulses Yes**: sal/reinicia
   sin confirmar y revisa la cola desde Linux.
4. Si la contraseña falla: no adivines repetidamente. Vuelve a Linux,
   comprueba con `status`/`--list-new` si la petición sigue en cola; si
   sigue, reintenta con calma (revisa el layout US del teclado) o
   cancélala con `revoke-import` y vuelve a encolar; si ya no consta,
   vuelve a la Fase D. En ningún caso des por enrolado nada.

## Fase F — Verificar con evidencia

Ya en Linux (arranque UEFI, Secure Boot aún activado):

```sh
python3 /usr/local/lib/marock/mok.py status \
  --cer "$CER" --expected-fingerprint "$HUELLA"
echo "salida=$?"
mokutil --sb-state
mokutil --list-enrolled
mokutil --list-new
```

Solo `enrolado_verificado` con **salida 0** permite afirmar, de esa
máquina y en ese momento: «la MOK con la huella esperada consta enrolada
y Secure Boot consta activado». Nada más: ni «arranque protegido», ni
«anti-evil-maid cerrado», ni «compatible con Secure Boot» como claim de
producto, porque `protected` sigue False hasta que la cadena firmada sea
el camino real de arranque y esté probada en hardware. Cualquier otro
estado se reporta tal cual, sin redondear.

Corroboración cruzada recomendada antes de darlo por bueno: la huella en
`--list-enrolled` coincide carácter a carácter con la de fuera de banda,
`--sb-state` dice activado y la petición ya no figura en `--list-new`.

## Fase G — Primera prueba real (evidencia aparte)

El enrolamiento verificado no demuestra que Marock arranque bajo Secure
Boot. La prueba que falta es física y separada:

1. Con Secure Boot **aún activado**, arranca Marock Secure Mode desde el
   menú F12 (entrada UEFI del USB provisionado).
2. Llega hasta el prompt de contraseña de arranque. No hace falta
   introducirla para esta evidencia; si la introduces, que no salga en
   ninguna foto ni log.
3. Registra foto/log, fecha, versión de BIOS, huella enrolada y resultado
   en el reporte de hardware (plantilla siguiente) y en la matriz de
   [`hardware.md`](hardware.md) §7 (fila Secure Boot+MOK).

Hasta esa evidencia —y hasta que el stage-0 firmado sea el único
contenido de la ESP— siguen prohibidos los claims de «arranque
verificado» / «anti-evil-maid» cerrado (gates en
[`evil-maid.md`](evil-maid.md)).

## Problemas frecuentes

| Síntoma | Causa probable | Qué hacer (y qué no) |
|---|---|---|
| `sin_uefi` / `sin_evidencia` | Arranque Legacy/CSM, entrada no-UEFI en F12, falta mokutil o variables EFI ilegibles | Re-arranca por la entrada UEFI; comprueba Boot Mode en firmware. No afirmes «no enrolado» |
| Secure Boot «Enabled» en firmware pero `sb_desactivado*` | No se guardó con F10, Setup Mode, o se arrancó otra entrada | Revisa Fase B y el estado real con `mokutil --sb-state`; no encoles hasta que conste activado |
| MokManager no aparece | Falta `mmx64.efi`, shim y MokManager de paquetes distintos, u otra entrada de arranque | Diagnostica el ESP/shim; la cola sigue en `--list-new`. **No** desactives Secure Boot |
| «Security Violation» / binario rechazado al arrancar | Secure Boot activado y el binario no está firmado con una clave de confianza (esperable hoy sin clave real) | Es el mecanismo funcionando, no un fallo a «arreglar» desactivando Secure Boot: falta la cadena firmada/enrolada |
| Enrolado verificado pero Marock no arranca | Enrolar no firma GRUB/UKI ni autentica `grub.cfg`/initrd/squashfs | Revisa firmas con `sbverify` y el contrato del UKI; no reclames protección |
| Windows pide clave de recuperación BitLocker | Cambio de política de arranque (PCR 7) | Introduce la clave de 48 dígitos localizada en la preparación; reanuda BitLocker cuando se asiente |
| `huella_no_coincide` | `.cer` distinto del publicado fuera de banda | Para: posible sustitución del USB/certificado. No uses `--allow-unverified-fingerprint` ni equivalentes |
| Certificado caducado o aún no válido | Vigencia del certificado | La herramienta se niega a encolar; hace falta certificado vigente y huella nueva fuera de banda |
| Contraseña de MokManager rechazada | Layout de teclado (US) o contraseña distinta de la encolada | Ver Fase E.4; comprueba la cola antes de re-encolar |

## Rollback y revocación

- **Cancelar una cola** sin reiniciar:
  `sudo python3 /usr/local/lib/marock/mok.py revoke-import --cer "$CER" --expected-fingerprint "$HUELLA" --confirm REVOKE`
  (y `revoke-delete` para una cola de borrado). Ojo: mokutil cancela
  **toda** la cola de ese tipo, no un certificado concreto; por eso, si
  pasas `--cer`, la herramienta exige que ese certificado conste en la
  cola antes de tocar nada y verifica después que ya no consta.
- **Borrar una MOK enrolada**:
  `sudo python3 /usr/local/lib/marock/mok.py delete --cer "$CER" --expected-fingerprint "$HUELLA" --confirm DELETE --bitlocker-ack`,
  reinicia y en MokManager: **Delete MOK → Continue → Yes →** contraseña
  de un solo uso **→ Reboot**; verifica con `status` que ya no consta
  enrolada. Después, los binarios firmados con esa clave serán rechazados
  con Secure Boot activado: es el efecto buscado, no un fallo.
- **Clave comprometida o perdida**: borra el certificado viejo en cada
  máquina, genera una clave nueva offline, re-firma GRUB/UKI, publica la
  huella nueva fuera de banda y re-enrola siguiendo esta guía. No hay
  arreglo silencioso ni lista de revocación que shim consulte más allá
  del borrado.
- Desactivar Secure Boot o borrar las claves del firmware **no** es el
  rollback de esta guía: deja la máquina sin la autenticación de fábrica
  y puede disparar BitLocker. El rollback es cancelar la cola o borrar
  la MOK, como arriba.

## Qué no hace esta guía ni la herramienta

- No genera claves, no firma binarios y no construye el stage-0
  (`boot/uefi/` es ese pipeline, probado solo con claves desechables).
- No prueba que el GRUB/UKI instalados estén firmados con la MOK ni que
  dm-verity esté impuesto en la ruta Secure.
- No toca el wizard de primer arranque ni `marock-control`: `mok.py` es
  un backend/CLI aparte.
- No comprueba BitLocker, no cambia ajustes del firmware y nunca
  desactiva Secure Boot como «solución».

## Plantilla de evidencia (rellenar en la prueba real)

Sin esta plantilla rellena con salidas reales, la fila Secure Boot+MOK de
la matriz de hardware se queda sin probar. Nunca incluyas contraseñas ni
claves de recuperación.

```text
Fecha / operador:
Equipo: Lenovo IdeaPad L340-15API — BIOS/firmware:
USB: marca/modelo/capacidad — imagen Marock (versión + SHA-256):
Certificado: nombre del .cer — huella SHA-256 esperada (fuera de banda):
Canal fuera de banda de la huella:
BitLocker: no aplica / clave localizada / suspendido y reanudado
Estado inicial (status + salida):            [ ] sb_activado_no_enrolado  [ ] otro: ____
Firmware: Boot Mode UEFI [ ]  Secure Boot Enabled [ ]  claves de fábrica intactas [ ]
Encolado evidenciado en --list-new:          [ ] sí  [ ] no: ____
MokManager apareció:                         [ ] sí  [ ] no: ____
Estado final (status + salida):              [ ] enrolado_verificado (0)  [ ] otro: ____
mokutil --sb-state:                          [ ] activado  [ ] otro: ____
Huella en --list-enrolled coincide:          [ ] sí  [ ] no: ____
Petición fuera de --list-new:                [ ] sí  [ ] no: ____
protected reportado:                         False (esperado hoy)
Primera prueba Secure Mode (F12, SB on, hasta prompt): [ ] sí  [ ] no: ____
Fotos/logs adjuntos (sin contraseñas):
Negativos/fallos observados:
Conclusión permitida: solo lo que el estado final evidencie; sin claims
de «protegido» / «compatible con Secure Boot» hasta cerrar los gates.
```

## Referencias internas

- [`mok-secure-boot.md`](mok-secure-boot.md) — reglas de evidencia,
  estados y puertas de `mok.py`.
- [`../../boot/uefi/README.md`](../../boot/uefi/README.md) — pipeline de
  firma, ceremonia de huella, BitLocker y rollback.
- [`hardware.md`](hardware.md) §5–§7 — estado real de Secure Boot/MOK y
  matriz de compatibilidad.
- [`../compatibility-lenovo.md`](../compatibility-lenovo.md) — hardware
  objetivo, teclas F2/F12/Novo y pruebas B6.
- [`evil-maid.md`](evil-maid.md) — por qué enrolar no cierra anti-evil-maid.
- Herramienta: `apps/rootfs/usr/local/lib/marock/mok.py`
  (tests: `tests/apps/test_mok.py`, con stubs; ningún test toca EFI real).
