# Secure Boot — claims permitidos y prohibidos hasta tener evidencia

Estado a **2026-12-19**: Marock Linux **0.3.0-experimental**. Este documento
es vinculante para landing, README, instalador, caja/empaque, tienda,
redes, soporte, prensa, comparativas, SEO/metadatos, iconos/badges y
traducciones. Si este documento contradice a `grietas.md`, manda
`grietas.md` y el copy está mal. Ningún claim se desbloquea por intención,
por código escrito, por un test unitario o por una fecha prevista: se
desbloquea solo con el paquete de evidencia de su nivel (§6), registrado
antes de publicar el copy.

Referencias: diseño y cadena objetivo en `../boot-security.md`, flujo de
enrolamiento en `mok-secure-boot.md`, amenaza en `evil-maid.md`, gates en
`grietas.md` (G-01, G-03), voz y claims generales en `brand.md`, tooling
en `../../boot/uefi/README.md`.

## Estado real hoy (la base de todo lo demás)

- **No existe clave real de firma de Marock**, ni GRUB/UKI firmado con una
  clave real, ni ninguna MOK de Marock enrolada en la Lenovo objetivo.
- El pipeline (`boot/uefi/`: `generate-mok-key.sh`, `build-uki.sh`,
  `verify-uki.sh`, `make-stage0.sh`, `enroll-mok.sh`) y el flujo guiado
  (`mok.py`) están probados **solo con claves desechables/dummy** y, en el
  caso del UKI, con kernel/initrd de prueba no arrancables. Eso es
  evidencia de tooling, nunca un claim de Secure Boot.
- El flujo MOK reporta **`protected=false` siempre**: enrolar una MOK hoy
  no autentica el `grub.cfg` de la ESP (sin firmar), ni el cmdline, ni el
  initrd, ni el squashfs que realmente arrancan. **G-01 sigue abierta.**
- Con Secure Boot activado, hoy se autentican solo el shim/GRUB/kernel
  **de upstream Tails sin modificar**. Remasterizar/modificar binarios PE
  rompe las firmas upstream de lo modificado.
- Que Marock arranque en una máquina con Secure Boot activado **no**
  prueba que Marock esté autenticado: puede estar arrancando la cadena
  upstream con un `grub.cfg` editable encima.
- Las releases no están firmadas con clave offline de Marock (**G-03
  abierta**): un SHA-256 detecta corrupción, no prueba origen oficial.
  Secure Boot y firma de releases son gates distintos; cerrar uno no
  cierra el otro.

## Regla de oro y alcance de cualquier claim futuro

1. **Un claim de Secure Boot nunca es del producto en abstracto.** Es, como
   máximo, de una combinación concreta: máquina + versión de firmware +
   estado de Secure Boot/`db`/`dbx` + huella de la MOK enrolada + versión
   e hash de la imagen/USB + binarios exactos de la ESP. Fuera de esa
   combinación, el claim no existe hasta re-verificar (§7).
2. **La evidencia manda sobre el adjetivo.** Cada frase pública debe poder
   señalar su nivel (§2) y su paquete de evidencia (§6). Si no se puede
   señalar, la frase se borra o se degrada al nivel que sí tenga evidencia.
3. **Parcial no redondea a «casi».** Encolado no es enrolado, enrolado no
   es protegido, firmado no es arrancado, arrancado no es autenticado,
   upstream no es Marock (§5).
4. **El calificador viaja con el claim.** Si el claim necesita «requiere
   enrolar la MOK», «en la Lenovo probada» o «experimental», eso va en la
   misma frase/pantalla, no en una nota al pie enlazada. Un badge, icono de
   escudo/candado o titular que implique lo prohibido cuenta como claim
   prohibido aunque el texto fino lo corrija.
5. **Ningún nivel de este documento autoriza** «stable», «auditado»,
   venta como producto terminado ni puntuaciones de seguridad: eso lo
   gobiernan los gates P0 de `grietas.md`/`auditoria-producto.md`.

## 1. Claims permitidos hoy (copiar tal cual o más débil, nunca más fuerte)

### Forma corta (ES)

> Secure Boot de Marock aún no se reclama: no hay clave real ni MOK
> enrolada, y el flujo guiado reporta `protected=false`. Hoy Secure Boot
> activado autentica solo el shim/GRUB/kernel de Tails sin modificar; el
> `grub.cfg` de Marock no está autenticado (G-01 abierta).

### Forma corta (EN)

> Marock Secure Boot is not claimed yet: there is no real signing key and
> no enrolled MOK, and the guided flow reports `protected=false`. Today,
> Secure Boot authenticates only the unmodified Tails shim/GRUB/kernel;
> Marock's `grub.cfg` is not authenticated (G-01 open).

### Forma larga (ES, landing/manual/soporte)

> Marock 0.3.0-experimental incluye el tooling y el flujo guiado para una
> futura cadena Secure Boot (clave MOK offline, GRUB con config embebida
> firmado y UKI firmado), probados solo con claves desechables. Hasta que
> exista una clave real, los binarios firmados sean el camino real de
> arranque y el enrolamiento se pruebe en hardware, Marock no afirma
> «compatible con Secure Boot», «arranque verificado» ni protección
> anti-evil-maid. No desactives Secure Boot como instrucción por defecto:
> si una imagen no arranca con Secure Boot activado, eso se reporta y se
> diagnostica, no se presenta como protección.

### Afirmaciones puntuales permitidas hoy

- «El pipeline de firma/verificación UKI y stage-0 existe y se probó con
  claves desechables; un UKI manipulado o sin firmar es rechazado por
  `sbverify` en esos tests.» (Evidencia: `../../boot/uefi/README.md`.)
- «El flujo MOK guiado exige huella fuera de banda, distingue encolado de
  enrolado con evidencia de `mokutil`, y reporta `protected=false`
  siempre.» (Evidencia: `mok-secure-boot.md`, tests de `mok.py`.)
- «Normal Mode hereda la cadena UEFI de upstream Tails para los archivos
  sin modificar; lo que Marock modifica deja de estar cubierto por esas
  firmas.» Sin convertirlo en «Marock soporta Secure Boot».
- «BOOT/SYSTEM van cifrados con LUKS2 y, en Secure Mode, dm-verity se
  impone en código con clave por instalación dentro de BOOT: detecta
  manipulación de SYSTEM sin la contraseña, no prueba origen oficial y no
  es Secure Boot.» (Con sus calificadores de `../boot-security.md` §7.)
- Hablar del diseño objetivo **en futuro y etiquetado como diseño**:
  «la cadena objetivo es firmware → shim → GRUB firmado con config
  embebida → UKI firmado, con MOK enrolada por máquina; no está
  construida ni probada todavía».

## 2. Niveles de evidencia y qué desbloquea cada uno

Subir de nivel exige **toda** la evidencia del nivel, no una parte. Los
niveles son acumulativos y por combinación máquina/USB/versión (§regla 1).

| Nivel | Evidencia mínima | Claim que se desbloquea (exacto y acotado) | Sigue prohibido |
|---|---|---|---|
| **S0 — Tooling dummy (hoy)** | Tests con claves desechables; UKI de prueba firma/verifica; manipulado/sin firmar rechazado por `sbverify` | Solo §1: «tooling probado con claves desechables; Secure Boot no se reclama» | Todo lo de §3 |
| **S1 — Clave real existe** | Clave generada offline fuera de repo/ISO/CI, custodia documentada, huella SHA-256 publicada fuera de banda; ceremonia registrada sin exponer la privada | «Existe una clave MOK de Marock; su huella oficial es […], publicada en [canal fuera de banda]» | «Firmado», «compatible», «protegido»: una clave sola no firma ni autentica nada |
| **S2 — Binarios reales firmados** | GRUB stage-0 (config embebida) y UKI reales (kernel/initrd/cmdline reales, contrato `marock.*` válido) firmados con la clave S1; `sbverify` OK contra la huella S1; stage-0 es el único contenido ejecutable de la ESP; hashes publicados | «Los binarios de arranque de [versión/hash] están firmados con la clave MOK de Marock [huella corta] y verifican con `sbverify`» | «Arranca con Secure Boot», «compatible», «protegido»: sin enrolamiento ni arranque físico, el firmware los rechazará o no los ha visto |
| **S3 — MOK enrolada y verificada en una máquina** | En esa máquina: huella contrastada fuera de banda, `mokutil --sb-state` = enabled (fuera de Setup Mode), huella presente en `--list-enrolled`, `mok.py status` = `enrolado_verificado` | «En [máquina/firmware], la MOK de Marock [huella corta] está enrolada con Secure Boot activado» — y nada más; `protected` sigue sin afirmarse hasta S4 | «Arranque protegido/verificado», «anti-evil-maid»: enrolar autoriza binarios futuros, no prueba que los instalados sean los firmados ni que arranquen |
| **S4 — Arranque físico positivo** | S2+S3 en la misma máquina/USB: Secure Mode arranca desde el menú del firmware con Secure Boot activado y llega al prompt de contraseña (y, para claim de sesión, al escritorio), con foto/log, versión de firmware, hash de imagen y listado de la ESP guardados | «En [máquina, firmware X], con la MOK [huella corta] enrolada y Secure Boot activado, Marock [versión/hash] arrancó Secure Mode hasta [prompt/escritorio]» | Generalizar a otras máquinas/firmware/USB, «compatible con Secure Boot» sin calificador, «anti-evil-maid cerrado»: aún faltan los negativos S5 |
| **S5 — Negativos y revocación probados** | En la misma combinación: UKI/GRUB sin firmar o manipulado **rechazado**; USB en máquina sin la MOK **rechazado** con Secure Boot activado; `grub.cfg` externo editado no altera el arranque (no es entrada confiable); ningún `.efi` extra sin firmar en la ESP; borrar la MOK hace que los binarios sean rechazados; procedimiento de clave comprometida ensayado (borrar, re-firmar, re-enrolar) | «En [combinación S4], la cadena de arranque de Secure Mode está autenticada por Secure Boot + MOK: binarios no firmados o manipulados son rechazados» y, acotado, «mitiga el evil-maid de ESP descrito en `evil-maid.md` en esa máquina» | «A prueba de evil-maid», anti-rollback (salvo prueba específica de revocación/`dbx`/MOKX y suelo de versión), compatibilidad universal, origen oficial de la release (eso es G-03 + ceremonia de release, no S5) |
| **S6 — Claim de producto acotado** | S5 repetido en la matriz de hardware/firmware que se vaya a anunciar, flujo de enrolamiento usable por el usuario objetivo con sus avisos (BitLocker, huella fuera de banda, rollback), soporte capaz de diagnosticar rechazos, y gates P0 aplicables cerrados con evidencia | «Marock [versión] soporta Secure Boot en [matriz probada] **requiriendo enrolar la MOK de Marock**; sin enrolamiento, Secure Boot rechazará Secure Mode» — siempre con el requisito en la misma frase | «Funciona con Secure Boot en cualquier PC», «sin configuración», «certificado», cualquier forma sin el requisito de enrolamiento |

Notas de nivel:

- **«Compatible con Secure Boot» a secas no se desbloquea nunca.** La
  forma más fuerte permitida es la de S6, con matriz y requisito de MOK.
  Marock no tiene shim propio firmado por Microsoft: la ruta es shim de
  distro + MOK por máquina (o `db` del firmware, opción documentada, no
  defecto), y eso se dice cuando se hable de compatibilidad.
- **Origen oficial ≠ firma MOK.** Una firma verificada prueba «firmado
  por quien tiene esta clave». Afirmar «release oficial de Marock» exige
  además la ceremonia/custodia S1 y cerrar G-03 para las descargas; un
  USB firmado con una clave cuya huella no se contrastó fuera de banda
  no prueba nada (el `.cer` del propio USB no es evidencia).
- **Anti-rollback es un claim aparte.** Secure Boot acepta un binario
  viejo válidamente firmado. Sin revocación (`dbx`/MOKX) o suelo de
  versión autenticado **probados**, prohibido «protege contra
  downgrade/rollback» en cualquier nivel.
- **TPM/measured boot es otro claim aparte.** No está implementado; nada
  de S0–S6 autoriza «measured boot», «sellado al TPM» ni «atestación».

## 3. Claims prohibidos hasta su nivel (ES y EN, también en forma implícita)

Prohibido usar, traducir, insinuar con iconos/badges/titulares o dejar que
un tercero lo afirme en material nuestro sin corregir:

| Prohibido | Por qué / nivel que lo desbloquearía | Decir en su lugar hoy |
|---|---|---|
| «Compatible con Secure Boot» / «Secure Boot compatible/ready/supported» | Implica que arranca protegido sin más; ni S6 lo permite sin matriz + requisito MOK | Forma corta de §1 |
| «Soporta/funciona con Secure Boot» / «works with Secure Boot» | Igual que el anterior, aunque suene más débil | «Secure Boot no se reclama todavía (G-01)» |
| «Arranque verificado/seguro/autenticado» / «verified/secure/authenticated boot» | Exige S5 en la combinación citada; hoy el prompt de contraseña no está autenticado | «Arranque cifrado; autenticación de arranque pendiente de clave real, cadena firmada y MOK probada en hardware» |
| «Anti-evil-maid» / «evil-maid proof/protected», «a prueba de manipulación física» | G-01 abierta; incluso en S5 solo «mitiga … en esa máquina» | «Evil-maid de ESP abierto (G-01); verificación offline de la ESP es el control actual» |
| «Protegido por Secure Boot» / «Secure Boot protected», escudo/candado junto a «Secure Mode» | `protected=false` siempre hoy; el nombre «Secure Mode» no es un claim de Secure Boot | «Secure Mode (cifrado + dm-verity en código); Secure Boot no reclamado» |
| «MOK enrolada = protegido» / «enroll once and you're protected» | Enrolar no autentica `grub.cfg`/cmdline/initrd/squashfs (S3 ≠ S5) | «Enrolar es un paso; la protección exige cadena firmada probada (S4–S5)» |
| «Firmado por Marock» / «signed by Marock» (de imagen, UKI, GRUB o descarga) | No hay clave real (S1) ni binarios firmados (S2); descargas además G-03 | «Sin firmar todavía; SHA-256 detecta corrupción, no prueba origen» |
| «Certificado / avalado por Microsoft/UEFI» / «Microsoft/UEFI certified» | Marock no tiene shim propio firmado por Microsoft ni certificación alguna; prohibido también tras S6 salvo certificación real documentada | «Ruta prevista: shim de distro + MOK de Marock por máquina» |
| «Como Tails soporta Secure Boot, Marock también» | Upstream cubre solo archivos sin modificar; lo modificado pierde la firma | Afirmación upstream acotada de §1 |
| «Arrancó con Secure Boot activado, luego está protegido» | Puede ser la cadena upstream con `grub.cfg` editable | «Arrancar ≠ estar autenticado; falta S4–S5» |
| «Desactiva Secure Boot y listo» como instrucción o solución de soporte | Con Secure Boot apagado nada se verifica; presentarlo como arreglo crea falsa protección | Diagnosticar el rechazo; si el usuario lo desactiva, decir que no hay claim de Secure Boot en ese arranque |
| «Boot totalmente cifrado» / «fully encrypted boot» implicando ESP/UKI cifrados | La ESP es FAT32 en claro por necesidad; Secure Boot firma, no cifra | «BOOT/SYSTEM LUKS2; ESP en claro, hoy sin autenticar (G-01)» |
| «dm-verity = arranque verificado / origen oficial» | Clave por instalación dentro de BOOT; no es Secure Boot ni prueba origen | Calificadores de §1 |
| «Protege contra firmware malicioso, DMA, keyloggers, rollback, malware en runtime» | Fuera del alcance de Secure Boot incluso en S5/S6 (§4) | Límites de `../boot-security.md` §6 |
| Comparativas: «Secure Boot mejor que Tails/GrapheneOS/…», tablas con ✓ en Secure Boot | Hoy sería falso; tras S6 solo con matriz, requisito MOK y fecha de verificación | «— / no reclamado (G-01)» en la tabla |
| Testimonios, reseñas o capturas que afirmen lo anterior en superficies nuestras | Republicar un claim prohibido es afirmarlo | Corregir o no publicar |
| Fechas: «Secure Boot en la próxima versión / el [fecha]» como promesa | La evidencia no se agenda; un roadmap puede decir «objetivo», no prometer el claim | «Objetivo: cadena firmada + MOK probada en hardware; sin fecha de claim» |

## 4. Prohibido siempre (ningún nivel lo desbloquea)

- «Garantiza / invulnerable / inhackeable / a prueba de la NSA» y
  cualquier absoluto de seguridad, con o sin Secure Boot.
- «Secure Boot cifra la ESP / el disco»: firma binarios; el cifrado es
  LUKS2 y la ESP va en claro.
- «Secure Boot hace honesto al firmware» o protege contra firmware/SMM
  comprometidos, hardware malicioso, DMA previo al lockdown de IOMMU,
  keyloggers físicos, coerción o captura de la contraseña por otros
  medios. Un atacante con acceso físico desatendido puede enrolar su
  propia MOK: la mitigación es procedimental (no dejar máquina/USB
  desatendidos, contraseña de firmware), no «imposible».
- «Funciona en cualquier PC/UEFI»: el firmware, `db`/`dbx`, SBAT y el
  estado de Setup Mode varían; todo claim lleva su matriz/combinación.
- «Sin enrolar nada / plug-and-play con Secure Boot» para la ruta MOK:
  el enrolamiento con huella fuera de banda es parte del mecanismo, no
  un detalle ocultable.
- Ocultar los costes del enrolamiento cuando se ofrezca: confiar en todo
  lo firmado por esa clave en esa máquina, posible recuperación de
  BitLocker al cambiar la política de arranque (PCR 7), y que borrar la
  MOK deja Secure Mode sin arrancar bajo Secure Boot hasta re-enrolar.

## 5. Confusiones que invalidan el copy (revisar antes de publicar)

- **Encolado ≠ enrolado**: `mokutil --import` solo encola; el enrolamiento
  ocurre en MokManager al reiniciar y se prueba con la huella en
  `--list-enrolled`. Un `--test-key` positivo a solas es inconcluso.
- **Enrolado ≠ protegido**: S3 no autentica los binarios instalados.
- **Firmado ≠ arrancado ≠ autenticado en esa máquina**: S2, S4 y S5 son
  hechos distintos con evidencias distintas.
- **Upstream ≠ Marock**: shim/GRUB/kernel de Tails firmados no cubren el
  `grub.cfg`, cmdline, initrd ni squashfs de Marock.
- **Cifrado ≠ autenticación**: LUKS2 da confidencialidad; un prompt de
  contraseña falso en la ESP captura la contraseña igual (G-01).
- **Hash ≠ firma; firma dummy ≠ firma real; test ≠ hardware**: SHA-256,
  claves desechables y QEMU/unit tests son evidencia de tooling (S0).
- **«Secure Mode» ≠ Secure Boot**: el modo se llama así por
  cifrado/dm-verity; no usar el nombre para insinuar el claim.
- **Normal Mode ≠ Secure Mode**: un arranque Normal con Secure Boot
  activado no dice nada de la cadena Secure, y viceversa.
- **Una máquina ≠ el producto**: la Lenovo probada no autoriza claims
  sobre otro firmware, otra USB u otra versión (§7).

## 6. Paquete de evidencia exigido por nivel

Sin paquete registrado no hay subida de nivel, aunque «se haya probado».
El paquete vive con el reporte de hardware/release correspondiente y
contiene, según el nivel:

- [ ] Identificación exacta: versión e hash SHA-256 de la imagen/USB,
  máquina y versión de firmware, fecha, quién probó.
- [ ] Huella SHA-256 completa de la MOK y canal fuera de banda donde se
  publicó (S1+). Nunca la clave privada, nunca contraseñas (ni la de
  un solo uso de MokManager, ni la de arranque/LUKS).
- [ ] Salidas literales: `mokutil --sb-state`, `mokutil --list-enrolled`
  (huella visible), `mok.py status` con su estado y código de salida
  (S3+); `sbverify` de GRUB y UKI contra el certificado (S2+).
- [ ] Listado completo de la ESP con hashes: prueba de que el stage-0
  firmado es el único ejecutable y no hay `.efi` extra ni `grub.cfg`
  confiable sin firmar (S2/S5).
- [ ] Foto/log del arranque físico con Secure Boot activado hasta el
  punto afirmado — prompt o escritorio, lo que se afirme (S4).
- [ ] Registro de negativos S5: qué se manipuló/quitó en cada prueba,
  qué rechazo mostró el firmware/shim, y que tras borrar la MOK los
  binarios fueron rechazados. Un negativo «no arrancó por otro motivo»
  no cuenta: debe constar el rechazo por firma/enrolamiento.
- [ ] Redacción: sin números de serie innecesarios, sin datos personales,
  sin secretos en cmdline/logs/fotos (revisar la foto antes de guardarla).

## 7. Caducidad y regresión: cuándo un claim deja de valer

Un claim S3–S6 **caduca automáticamente** para la combinación afectada
—y el copy vuelve al nivel anterior— cuando cambia cualquiera de:
clave MOK, GRUB/shim/kernel/initrd/cmdline, imagen/USB, firmware o su
configuración (Secure Boot apagado, Setup Mode, `db`/`dbx`/SBAT
actualizados), contenido de la ESP, o cuando se sospecha compromiso de
la clave. Re-verificar es repetir la evidencia del nivel, no «asumir que
sigue igual». Si una clave se compromete: se retira el claim en todas
las superficies, se instruye borrar la MOK en cada máquina, y no se
reclama nada con la clave nueva hasta rehacer S1–S5 con ella. Las
actualizaciones de shim/GRUB por CVE (clase BootHole) y de `dbx` son
parte del mantenimiento: un claim que depende de binarios revocados o
vulnerables conocidos se suspende hasta actualizar y re-probar.

## 8. Checklist de revisión de copy y registro de claims

Antes de publicar cualquier superficie que mencione Secure Boot, MOK,
«arranque verificado» o iconografía de escudo/candado:

- [ ] ¿Cada frase señala su nivel (S0–S6) y paquete de evidencia (§6)?
- [ ] ¿El calificador (experimental / requiere MOK / máquina probada)
  viaja en la misma frase o pantalla?
- [ ] ¿Alguna forma implícita (badge, ✓ en tabla, titular, SEO,
  testimonio) afirma más que el texto?
- [ ] ¿La traducción dice lo mismo de débil? Ningún idioma puede afirmar
  más que el nivel evidenciado; ante duda, manda la versión más débil.
- [ ] ¿Soporte tiene guion para «Secure Boot lo rechaza» que no sea
  «desactívalo»? (Diagnosticar enrolamiento/huella; explicar que sin
  enrolar, el rechazo es el comportamiento esperado en S2+.)
- [ ] ¿El claim sigue vigente tras §7 (sin cambios desde la evidencia)?

Registro (una fila por claim publicado; hoy solo existe la fila S0):

| Fecha | Superficie | Claim literal | Nivel | Evidencia (ruta/hash) | Combinación máquina/USB/versión | Revisión/caducidad |
|---|---|---|---|---|---|---|
| 2026-12-19 | Todas | «Secure Boot no se reclama; `protected=false`; G-01 abierta» (§1) | S0 | `mok-secure-boot.md`, `../../boot/uefi/README.md`, `grietas.md` G-01 | 0.3.0-experimental, sin clave real ni MOK enrolada | Al existir clave real (S1) o cambiar G-01 |
