# Cadena de confianza de release — SHA256SUMS, updates y dm-verity

Actualizado 2026-12-19. Marock Linux 0.3.0-experimental, derivado de
Tails 7.19.1. Este documento une en una sola cadena lo que
`release-engineering.md`, `updates.md`, `release-signing-ceremony.md`
y `dm-verity.md` describen por separado, y marca dónde se rompe hoy.
Registro de grietas: `grietas.md` (G-01, G-02, G-03).

## Veredicto honesto

**Hoy no existe cadena de origen de extremo a extremo.** Existen tres
mecanismos reales pero desconectados, y confundirlos es el error que
este documento evita:

1. El **input** Tails se autentica bien (pin SHA-256 + OpenPGP).
2. El **output** Marock no se autentica: no hay llave de release
   (G-03), `SHA256SUMS` va sin firmar y el chequeo de updates falla
   cerrado porque la pública no está fijada en la imagen.
3. El **SYSTEM instalado** en Secure Mode se verifica con dm-verity
   contra una clave **por instalación** generada por el wizard: eso
   da continuidad local («nadie tocó SYSTEM sin la contraseña de
   arranque»), no origen oficial («esto lo publicó Mario»).

Una firma válida en un eslabón nunca hereda confianza al siguiente si
el eslabón de unión no existe. En concreto: dm-verity protegerá con
la misma diligencia un squashfs oficial y uno malicioso flasheado
desde un instalador falso, porque la clave que lo firma nace dentro
de ese instalador.

## La cadena, eslabón a eslabón

```
Tails oficial ──(1) pin SHA-256+OpenPGP──▶ build (CI)
                                              │ produce ISO + .img
                                              ▼
descarga ◀──(2) SHA256SUMS [+ .sig]── artefactos publicados
   │
   │ (3) update-manifest.json firmado, verificado en la imagen
   ▼
wizard provisiona USB ──(4) genera clave per-install──▶ BOOT cifrado
                                              │ firma manifiesto
                                              ▼
arranque Secure ──(5) dm-verity fail-closed──▶ squashfs verificado
        ▲
        └──(0) ESP/GRUB/kernel/initrd en claro: el verificador
               mismo no está autenticado (G-01)
```

| # | Eslabón | Ancla de confianza | Qué prueba | Qué NO prueba | Estado hoy |
|---|---|---|---|---|---|
| 1 | Input Tails | Pins en `build/config.env` (SHA-256, tamaño, huella OpenPGP) + IDF oficial cruzado | La ISO base es la de Tails 7.19.1 publicada | Nada sobre el overlay Marock, el build ni el output | **Funciona** (`fetch-verify.sh` rechaza deriva) |
| 2 | `SHA256SUMS` de la descarga | Futura: llave Ed25519 offline de Mario + huella confirmada fuera de banda | Con firma: los bytes son los que Mario firmó. Sin firma: solo que el fichero coincide con el hash publicado junto a él | Sin firma, nada contra quien sustituya hosting/descarga: sustituye también los hashes | **Sin firmar** (G-03); tooling listo y probado con llave dummy |
| 3 | Manifiesto de updates | Pública fijada en la imagen (`/etc/marock/release-key.pub` + `.id`) | El manifiesto (versión, canal, hashes, `security_version`) lo firmó la llave de release; anti-rollback y expiración acotan replay | Que el artefacto descargado se instale tal cual (lo aplica el usuario re-flasheando), ni disponibilidad (depende de GitHub/Tor) | **Fail-closed**: sin llave ni pin, no hay chequeo posible — correcto, pero inoperante |
| 4 | Provisión (wizard) | Contraseña de arranque que cifra BOOT | La privada per-install solo existe dentro de BOOT cifrado (0600, nunca en SYSTEM/key-cpio/tmpfs) | Que el instalador que generó la clave fuera oficial: es confianza en el momento de flashear (TOFU local) | **Funciona en código**; sin evidencia física completa en la Lenovo |
| 5 | dm-verity en Secure | Manifiesto firmado por la clave per-install (root hash + sal) | Cada bloque del squashfs es el provisionado; tamper sin contraseña ⇒ apagado, `--panic-on-corruption` en runtime | Origen oficial, kernel/initrd/overlay de apps, persistencia, rollback a un SYSTEM antiguo firmado con la misma clave | **Impuesto en código** (G-02 cerrada en código, no en hardware) |
| 0 | Cadena de arranque | Secure Boot de Tails (shim/GRUB/kernel upstream); MOK `protected=false` | Solo los binarios upstream firmados | `grub.cfg`, cmdline, initrd y overlay Marock en la ESP en claro son sustituibles (evil-maid captura la contraseña y luego re-firma) | **Abierta** (G-01) |

## Eslabón 2 — SHA256SUMS: consistencia ≠ autenticidad

- Hoy `SHA256SUMS` detecta corrupción de descarga, no sustitución
  maliciosa. `verify-release.sh --allow-unsigned` lo etiqueta
  UNSIGNED y nunca debe presentarse como verificación de origen.
- El `SHA256SUMS` de CI (`sha256sum ./*.iso ./*.img`, nombres con
  `./`) es un artefacto de build, no los sums de release: sign/verify
  lo rechazan por formato. Los de release se regeneran con
  `make-release.sh` (ISO con nombre canónico) **más la línea del
  `.img` añadida a mano**: sin esa línea, el artefacto que el usuario
  flashea queda sin autenticar aunque la ISO lleve firma válida.
  Artefacto partido (>2 GiB): línea por cada `.part-NN` y por el
  entero reensamblado, verificación en dos fases.
- `verify-release.sh` cubre solo la ISO; la cobertura completa exige
  además `sha256sum -c SHA256SUMS` con todos los artefactos presentes.
- Cuando exista la llave: una sola Ed25519 offline firma
  `SHA256SUMS`, `release-metadata.json` y el sobre de updates
  (`release-signing-ceremony.md`). CI nunca firma. La raíz de
  confianza no es la firma en sí, es la **huella confirmada por un
  canal independiente** (repo + segundo canal): una pública
  descargada junto al artefacto solo prueba que firmó quien te dio
  ambas cosas.
- Límite que la firma no cierra: si CI o el árbol fuente están
  comprometidos, Mario firmaría hashes de un build malicioso sin
  detectarlo comparando contra el log de CI. Procedencia de build
  (attestations) y reproducibilidad entre hosts están propuestas,
  no implementadas; el SBOM va dentro de la imagen
  (`/marock/sbom.json`), no publicado ni firmado.

## Eslabón 3 — Updates: firmado en diseño, inoperante hoy

- `updates.py` verifica el sobre `update-manifest.json` (JSON
  canónico + `signature_b64` Ed25519) contra la pública fijada y el
  `key_id` fijado, **antes** de tocar la red; sin pin falla cerrado.
  El pin aún no está cableado en el build, así que hoy ningún equipo
  puede verificar ningún manifiesto: no hay llave, no hay manifiesto
  publicado en ningún canal.
- Defensas del código: canal coherente (anti-replay entre
  `stable`/`experimental`, `stable` sin prerelease), expiración,
  anti-rollback con suelo `max(instalada, mayor vista)` — un valor
  **igual** al suelo pasa, de ahí la política de subir
  `security_version` en cada release firmada y no reutilizarlo.
- Lo que el código **no** valida y la firma avalaría igual (revisión
  manual obligatoria antes de firmar): URLs apuntando al repo
  oficial, `sha256`/`size` cruzados contra `SHA256SUMS` y el fichero
  real, expiración ≤ 6 meses, `released_utc` no futuro. Detalle en
  `updates.md`.
- Solo el manifiesto viaja por Tor desde la app; el artefacto lo
  descarga y flashea el usuario. Actualizar = re-flashear +
  re-provisionar (nueva clave per-install); la persistencia cifrada
  es partición aparte. El manifiesto autentica la descarga, no el
  SYSTEM resultante tras pasar por el wizard.
- Rotación/revocación: Ed25519 crudo no tiene CRL. Rotar entra por
  imagen nueva con pin nuevo (las viejas rechazan la llave nueva,
  fail-closed); revocar es avisar por dos canales + reinstalar. Un
  manifiesto firmado con llave comprometida verifica en equipos con
  el pin viejo hasta su `expires_utc`: por eso expiración corta.

## Eslabones 4–5 — dm-verity per-install: continuidad, no origen

- El wizard genera la Ed25519 directamente sobre el filesystem de
  BOOT, construye el árbol verity (sal aleatoria pública, root hash
  en manifiesto v2 `RELEASE=per-install-1`, `SECURITY_VERSION=1`),
  verifica el árbol completo y firma. El gate Secure verifica firma
  antes de confiar en ningún campo, `veritysetup verify` completo y
  apertura `--panic-on-corruption`, sin fallback a Normal.
- El campo `RELEASE=per-install-1` lo dice literalmente: el
  manifiesto no nombra ninguna versión oficial. Nada en el gate
  comprueba una firma de Mario, porque no existe llave con la que
  comprobarla ni cadena que delegue en la clave per-install.
- Quien conoce u observa la contraseña de arranque abre BOOT, extrae
  la privada y re-firma un SYSTEM manipulado: la clave per-install
  protege contra escritura sin contraseña, no contra el dueño de la
  contraseña ni contra un evil-maid en la ESP (G-01) que la capture.
- Anti-rollback de dm-verity: solo `SECURITY_VERSION ≥ 1`, sin suelo
  autenticado. Reproducir un SYSTEM antiguo firmado con la misma
  clave pasa. **No confundir** este `SECURITY_VERSION` del manifiesto
  de arranque con el `security_version` del manifiesto de updates
  (suelo por defecto 3 en `updates.py`): son espacios distintos y
  ninguno alimenta al otro hoy.
- Normal Mode no verifica nada de esto: no desbloquea ni comprueba
  las particiones cifradas.

## Per-install vs oficial, en una tabla

| | Clave per-install (dm-verity) | Llave oficial de release (futura) |
|---|---|---|
| Quién la genera | El wizard, en cada provisión, dentro del instalador | Mario, offline y air-gapped, una vez (ceremonia) |
| Privada dónde | Solo en BOOT cifrado del USB (0600) | USBs de respaldo LUKS offline; nunca repo/CI/red |
| Pública dónde | BOOT + `marock-key.cpio.gz` del propio USB | `releases/keys/` + huella en 2 canales + pin en la imagen |
| Qué significa su firma | «Este SYSTEM es el que se provisionó en este USB» | «Mario publicó estos bytes» |
| Si se compromete | Un USB (y solo con su contraseña) | Todos los usuarios hasta rotar + reinstalar |
| Rotación | Re-provisionar (BORRAR + CREATE) genera otra | Ceremonia nueva + imagen con pin nuevo (~2 años) |
| Estado | Implementada en código, sin prueba física completa | **No existe** (G-03) |

Son llaves distintas de la MOK/Secure Boot y de cualquier llave
personal; ninguna sustituye a otra.

## Qué haría falta para cerrar la cadena (en orden)

1. **Ceremonia** de la llave de release y huella publicada en dos
   canales independientes (Mario; nadie más puede generarla).
2. **Pin en la imagen** (`release-key.pub` + `.id` cableados en el
   build) y primera release firmada cubriendo ISO **y** `.img` en
   `SHA256SUMS`, con manifiesto de updates publicado. Recién ahí los
   eslabones 2 y 3 prueban origen.
3. **Unión con dm-verity**, decisión de diseño aún abierta: fijar la
   pública oficial en la imagen **no** autentica el manifiesto
   per-install por sí solo; el gate tendría que verificar una cadena
   desde la llave oficial hasta el root hash (p. ej. manifiesto de
   arranque firmado en tiempo de release con su propia llave, como
   propone `release-engineering.md` §5, o delegación firmada a la
   clave per-install). La privada oficial nunca puede viajar en el
   instalador para que el wizard firme con ella. Hasta diseñar y
   probar esto, dm-verity sigue siendo continuidad local aunque la
   release esté firmada.
4. **Cadena de arranque autenticada** (G-01): MOK enrolada + UKI/GRUB
   firmados que autentiquen kernel/initrd/cmdline, con
   `protected=true` solo con evidencia física.
5. **Suelo anti-rollback autenticado** para dm-verity (config firmada
   como mínimo; TPM2 NV o variable UEFI como objetivo) y evidencia
   Lenovo de los negativos (byte alterado ⇒ apagado, firma ajena ⇒
   rechazo). Sin esto, ni «stable» ni «arranque autenticado».

## Claims permitidos / prohibidos

- Permitido hoy: «la base Tails se verifica por pin SHA-256 y
  OpenPGP; las descargas Marock llevan SHA-256 sin firmar (detecta
  corrupción, no prueba origen); en Secure Mode el squashfs se
  verifica completo con dm-verity contra una clave por instalación
  en el BOOT cifrado, fail-closed en código, sin llave de release,
  sin cadena Secure Boot propia y sin prueba física completa
  todavía; el chequeo de actualizaciones falla cerrado hasta que
  exista la llave».
- Prohibido hasta cerrar los pasos 1–5 según el claim: «descarga
  verificada/firmada», «actualizaciones firmadas» (como hecho, no
  como diseño), «origen oficial garantizado», «arranque
  autenticado», «a prueba de manipulación», «stable», «auditado».
  En particular, nunca usar dm-verity per-install como prueba de
  origen ni un `sha256sum -c` verde como prueba de autenticidad.
