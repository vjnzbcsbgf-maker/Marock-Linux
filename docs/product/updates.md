# Marock Linux — Sistema de actualizaciones firmadas

> Estado honesto: el verificador está implementado y probado en
> unit tests (`apps/rootfs/usr/local/lib/marock/updates.py` +
> `tests/test_release_signing.py`), cableado en el daemon
> (`update_status/check/set_channel/verify_artifact`) y con página
> «Actualizaciones» en Marock Control Center. **Todavía no existe
> llave de release, ninguna release está firmada y no hay manifiesto
> publicado en ningún canal** (grieta G-03 abierta): hasta que Mario
> haga la ceremonia (`docs/product/release-signing-ceremony.md`) y la
> llave pública + `key_id` se fijen en la imagen, el chequeo falla
> cerrado con error claro, antes de tocar la red. La GUI/daemon de
> updates tampoco tienen evidencia en sesión GNOME real en la Lenovo
> (G-06). Nada se actualiza solo, nunca. Esto no es «stable».

## Principios

1. **Firmado offline, verificado en el equipo.** El manifiesto de
   release lo firma una llave Ed25519 que nunca toca GitHub, CI ni
   esta máquina. La imagen solo lleva la llave pública fijada en
   `/etc/marock/release-key.pub`.
2. **Anti-rollback.** Cada manifiesto lleva `security_version`
   monotónica. El equipo recuerda el valor más alto verificado
   (`/etc/marock/update-state.json`, espejo en persistencia cifrada si
   está desbloqueada) y rechaza cualquier manifiesto **inferior** al
   suelo `max(security_version instalada, mayor vista)`, aunque la
   firma sea válida. Ojo al matiz exacto del código: un valor
   **igual** al suelo pasa. Por eso la política de firma (abajo) es
   subir el valor en cada release firmada nueva y nunca reutilizarlo
   para artefactos distintos; el código solo garantiza «nunca por
   debajo del suelo», no «siempre estrictamente mayor». Sin
   `version.json` en la imagen, el suelo instalado por defecto es
   `0.3.0-experimental` / `security_version` 3 (constantes en
   `updates.py`): la primera release firmada debe superar ese suelo
   o los equipos la tratarán como «sin novedad».
3. **Canales separados.** `stable` y `experimental` (defecto:
   `experimental` hasta que exista una stable firmada), URLs y
   manifiestos distintos; un manifiesto de un canal presentado en el
   otro se rechaza (anti-replay entre canales), y el canal `stable`
   rechaza versiones prerelease (con `-`). URLs exactas que busca el
   código hoy (tags de GitHub Releases; hoy no existe manifiesto
   publicado en ninguna):
   `https://github.com/vjnzbcsbgf-maker/Marock-Linux/releases/download/stable/update-manifest.json`
   y `.../download/experimental/update-manifest.json`.
4. **Chequeo vía Tor.** La descarga del manifiesto va por SOCKS de
   Tor (`curl --socks5-hostname 127.0.0.1:9050`, `--proto =https`,
   `--proto-redir =https`, TLS ≥ 1.2, tope 256 KiB y 120 s): el
   servidor no ve tu IP y tu ISP no ve el chequeo. HTTPS **y**
   firma; si cualquiera falla, se aborta. El chequeo solo ocurre al
   pulsar el botón, nunca en segundo plano.
5. **El usuario aplica.** La app verifica y muestra; descargar,
   verificar SHA-256 y flashear/reinstalar es acción deliberada.
   Sin auto-update silencioso: sistema live amnésico, tú mandas.

## Manifiesto (lo que se firma)

JSON canónico (claves ordenadas, separadores compactos, LF final) —
los bytes exactos firmados son reproducibles. Sobre publicado:

```json
{
  "manifest": {
    "schema_version": 1,
    "product": "marock-linux",
    "channel": "experimental",
    "version": "0.3.0-experimental",
    "security_version": 3,
    "tails_base": "7.19.1",
    "released_utc": "2026-12-17T00:00:00Z",
    "expires_utc": "2027-06-17T00:00:00Z",
    "key_id": "marock-release-2026",
    "artifacts": [
      {"name": "marock-linux-0.3.0-experimental-installer-amd64.img",
       "kind": "installer-img",
       "url": "https://github.com/.../marock-....img",
       "sha256": "<64 hex>", "size": 2961178624}
    ],
    "notes_url": "https://github.com/.../releases/..."
  },
  "signature_b64": "<Ed25519 cruda, 64 bytes, base64>"
}
```

Verificación en el equipo (stdlib no trae Ed25519; se usa OpenSSL):

```sh
openssl pkeyutl -verify -pubin -inkey /etc/marock/release-key.pub \
    -rawin -sigfile sig.bin -in manifest.canonical.json
```

Mismo esquema que `encryption/authenticated-boot/sign-manifest.sh`.
El manifiesto expira (`expires_utc`, recomendado ≤ 6 meses): metadatos
viejos no se aceptan aunque la firma sea buena. Ojo: el reloj del
equipo antes de sincronizar por Tor puede estar mal (reloj adelantado
= rechazo falso; reloj atrasado = manifiesto caducado aceptado); la
expiración es defensa en profundidad, el anti-rollback es la defensa
principal.

### Qué valida el código y qué NO (no confundirlos)

`validate_manifest` + `check` + `sign-release.sh` sí imponen: esquema
y tipos estrictos, canal coherente, `stable` sin prerelease, fechas
con formato exacto y `expires_utc > released_utc`, artefactos con
nombre seguro sin duplicados, URL `https://`, SHA-256 de 64 hex y
tamaño > 0, `key_id` igual al fijado, firma Ed25519 válida,
expiración y anti-rollback. El firmador además exige que la versión
del manifiesto coincida con `release-metadata.json`.

**No** imponen, y por tanto son revisión manual obligatoria de Mario
antes de firmar (checklist en
`docs/product/release-signing-ceremony.md`):

- expiración ≤ 6 meses (el validador acepta años: un manifiesto
  firmado comprometido seguiría «válido» para imágenes viejas hasta
  esa fecha);
- que `released_utc` no esté en el futuro;
- que las URL de artefactos/notas apunten al repo oficial (cualquier
  `https://` pasa; la firma lo avalaría igual);
- que el `sha256`/`size` de cada artefacto del manifiesto coincida
  con `SHA256SUMS` y con el artefacto real (el firmador no cruza
  manifiesto contra sums);
- que `security_version` supere el de la release anterior (ver
  matiz del suelo arriba).

## Ceremonia de llaves (Mario, offline, una vez)

Procedimiento completo y vinculante:
**`docs/product/release-signing-ceremony.md`** (generación air-gapped
con passphrase, 2 respaldos LUKS probados, publicación de huella en
2 canales, rotación ~2 años, revocación por aviso + reinstalación).
Resumen: una sola llave Ed25519 firma releases y manifiestos de
actualización; la privada nunca toca repo/CI/red; la pública se fija
en la imagen como `/etc/marock/release-key.pub` junto a su `key_id`
en `/etc/marock/release-key.id`. Sin ese pin, `updates.py` falla
cerrado **antes** de cualquier descarga por Tor, y un manifiesto que
nombre otro `key_id` se rechaza aunque la firma verifique (la
rotación entra por imagen nueva, nunca por afirmación del manifiesto).

## Firmar una release (Mario, offline)

Con el manifiesto preparado (esquema arriba; política:
`security_version` **sube en cada release firmada nueva** — como
mínimo siempre que haya arreglo de seguridad — y nunca se reutiliza
un valor para artefactos distintos; revisa a mano la lista de «qué
NO valida el código» de arriba):

```sh
scripts/release/sign-release.sh \
    --dir releases/v<X.Y.Z> \
    --key /mnt/respaldo/marock-release-2026.pem \
    --key-id marock-release-2026 \
    --pubkey releases/keys/marock-release-2026.pub \
    --update-manifest manifest.json
# genera SHA256SUMS.sig, release-metadata.json.sig y el sobre
# update-manifest.json; se niega ante llave en el repo, permisos
# abiertos, pública que no coincide o directorio ya firmado, y no
# publica nada si algo falla a mitad.
scripts/release/verify-release.sh --iso <iso> --dir releases/v<X.Y.Z> \
    --pubkey releases/keys/marock-release-2026.pub \
    --fingerprint <huella del acta> --key-id marock-release-2026
```

Subir el sobre como `update-manifest.json` al release del tag del
canal (`stable` / `experimental`, URLs exactas arriba) junto a los
artefactos, `.sig` y `SHA256SUMS`. Sustituir el manifiesto de un tag
es el mecanismo normal de publicación; por eso expiración corta +
`security_version` creciente importan: un manifiesto viejo
re-servido debe caducar o quedar bajo el suelo. CI construye los
artefactos y sus SHA-256; **CI nunca firma**: firmar es tu acto
offline después de revisar hashes.

## Integración app/daemon (ya cableada en código)

Backend: `apps/rootfs/usr/local/lib/marock/updates.py`; acciones de
`marock-agentd` ya registradas:

| Acción | Parámetros | Devuelve |
|---|---|---|
| `update_status` | — | versión actual, canal, llave fijada + huella, último chequeo |
| `update_check` | `channel` opcional | `update_available`, versión, `security_version`, artefactos con SHA-256, o error verbatim |
| `update_set_channel` | `channel` | canal guardado (pasar a `experimental` exige confirmación de presencia en el daemon; ver límite G-04 abajo) |
| `update_verify_artifact` | `path`, `sha256` | ok/mismatch antes de flashear; el daemon solo hashea bajo `/home/amnesia`, `/media`, `/run/media` o `/live/persistence`, sin seguir symlinks |

GUI: página «Actualizaciones» en Marock Control Center — estado al
abrir, botón «Buscar actualizaciones» (sin chequeo automático),
selector de canal, lista de artefactos con SHA-256 copiable, y
errores de verificación mostrados tal cual (jamás un «estás al día»
genérico ante un fallo). Sin evidencia aún en GNOME real/Lenovo.

## Aplicar una actualización (usuario)

1. App → Buscar actualizaciones → descargar artefacto (vía Tor
   Browser o el enlace mostrado).
2. Verificar SHA-256 en la app (`update_verify_artifact`) o con
   `sha256sum` contra el valor del manifiesto firmado.
3. Flashear la imagen instaladora a un USB (Rufus DD / balenaEtcher)
   y repetir el wizard, o seguir la guía de migración cuando exista.
   La persistencia cifrada es partición aparte: no se toca al
   reinstalar el sistema, pero **respalda antes** de cualquier cambio.

## Verificar una descarga hoy (sin llave todavía)

Hasta la ceremonia no hay firma que verificar: lo único disponible es
consistencia de hashes, y hay que decirlo así, sin disfrazarlo de
autenticidad.

```sh
scripts/release/verify-release.sh --iso <iso> --dir releases/v<X.Y.Z> \
    --allow-unsigned
```

Esto comprueba que la ISO coincide con `SHA256SUMS` y con
`release-metadata.json`. **No** prueba origen: quien sustituya la
descarga en el hosting sustituye también los hashes. La protección
real hoy es descargar solo del repo oficial y, cuando exista la
llave, repetir con `--pubkey` + `--fingerprint` confirmado por un
canal independiente (sin huella fuera de banda, una firma válida
solo prueba que firmó quien tenga la llave que te dieron junto a la
descarga). Ojo además con el `.img` instalador: su autenticidad
depende de que `SHA256SUMS` lleve su línea (ver checklist de firma
en la ceremonia); si no la lleva, ni siquiera el chequeo de hash lo
cubre.

## Límites honestos

- Sin llave fijada no hay actualizaciones verificables: hoy es así,
  hasta la ceremonia.
- El chequeo depende de Tor bootstrapeado y de GitHub como hosting;
  la firma protege integridad/autenticidad, no disponibilidad.
- Anti-rollback sin persistencia desbloqueada recuerda solo en la
  sesión; el piso mínimo es el `security_version` de la imagen
  instalada, que ya bloquea downgrades bajo lo instalado.
- Esto verifica actualizaciones; no es dm-verity ni Secure Boot
  (puertas separadas de la auditoría, siguen pendientes). La clave
  por instalación que firma el manifiesto dm-verity de Secure Mode
  tampoco es esta llave: no prueba origen oficial.
- La confirmación de presencia que protege pasar a `experimental`
  está **reabierta** (G-04: el código viajaba por el bus de sesión,
  capturable vía `BecomeMonitor`; el arreglo en árbol aún no tiene
  test con bus real ni evidencia GNOME). No vender ese cambio de
  canal como protegido por presencia hasta cerrarla.
- Solo el manifiesto se descarga por Tor desde la app; el artefacto
  lo descarga el usuario (Tor Browser recomendado): si lo baja por
  clearnet, el servidor/ISP aprende qué versión baja. La firma y el
  SHA-256 protegen integridad, no ese metadato.
- No hay todavía buzón de divulgación de vulnerabilidades ni SLA de
  parcheo tras una release de Tails (G-30): la cadencia real depende
  de rebasear sobre el Tails nuevo, firmar offline y publicar, sin
  plazo comprometido. No prometer ventana de parcheo en ninguna
  superficie de venta hasta que exista ese proceso con responsable y
  plazo escritos.
