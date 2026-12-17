# Marock Linux — Sistema de actualizaciones firmadas

> Estado honesto: el verificador está implementado y probado
> (`apps/rootfs/usr/local/lib/marock/updates.py`, 13 tests). **Todavía
> no existe llave de release**: hasta que Mario haga la ceremonia de
> llaves (abajo) y la llave pública se fije en la imagen, la app de
> actualizaciones falla cerrado con error claro. Nada se actualiza
> solo, nunca.

## Principios

1. **Firmado offline, verificado en el equipo.** El manifiesto de
   release lo firma una llave Ed25519 que nunca toca GitHub, CI ni
   esta máquina. La imagen solo lleva la llave pública fijada en
   `/etc/marock/release-key.pub`.
2. **Anti-rollback.** Cada manifiesto lleva `security_version`
   monotónica. El equipo recuerda el valor más alto verificado
   (`/etc/marock/update-state.json`, espejo en persistencia cifrada si
   está desbloqueada) y rechaza cualquier manifiesto inferior, aunque
   la firma sea válida. Una firma válida de una versión vieja no debe
   convertirse en ataque de downgrade.
3. **Canales separados.** `stable` y `experimental`, URLs y
   manifiestos distintos; un manifiesto de un canal presentado en el
   otro se rechaza (anti-replay entre canales).
4. **Chequeo vía Tor.** La descarga del manifiesto va por SOCKS de
   Tor (`curl --socks5-hostname 127.0.0.1:9050`): el servidor no ve
   tu IP y tu ISP no ve el chequeo. HTTPS **y** firma; si cualquiera
   falla, se aborta.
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
equipo antes de sincronizar por Tor puede estar mal; la expiración es
defensa en profundidad, el anti-rollback es la defensa principal.

## Ceremonia de llaves (Mario, offline, una vez)

En una máquina **sin red** (ideal: Marock/Tails live sin conectar, o
tu Kali con Wi-Fi apagado):

```sh
# 1. Generar la llave Ed25519 de release
openssl genpkey -algorithm ed25519 -out marock-release-2026.pem
chmod 600 marock-release-2026.pem

# 2. Exportar la pública (esta SÍ va en la imagen y en el repo)
openssl pkey -in marock-release-2026.pem -pubout \
    -out marock-release-2026.pub

# 3. Huella para publicar y comparar
openssl pkey -pubin -in marock-release-2026.pub -outform DER \
    | sha256sum
```

Reglas:
- La privada vive **fuera del repo y fuera de CI**: USB cifrado
  dedicado + respaldo en papel/USB segundo, guardados separados.
  Quien tenga esta llave puede firmar actualizaciones para todos los
  usuarios: trátala como la llave del producto.
- La pública se commitea y se fija en la imagen como
  `/etc/marock/release-key.pub`; su huella SHA-256 se publica en el
  sitio/README para verificación cruzada.
- Passphrase en la privada: `openssl pkcs8 -topk8 -v2 aes-256-cbc`
  si el USB de respaldo puede perderse. Firmar pedirá la passphrase.
- **Rotación**: llave nueva = manifiesto firmado con la vieja
  anunciando la nueva `key_id` + imagen nueva con la pública nueva.
  **Revocación** si se compromete: no hay arreglo silencioso; se
  publica aviso, se rota y los usuarios reinstalan desde imagen
  verificada por huella. Por eso el respaldo y el cuidado importan.

## Firmar una release (Mario, offline)

```sh
# manifest.json = JSON canónico exacto (ver esquema arriba)
openssl pkeyutl -sign -inkey marock-release-2026.pem -rawin \
    -in manifest.json -out sig.bin
# Sobre: {"manifest": <manifest.json>, "signature_b64": base64(sig.bin)}
```

Subir el sobre como `update-manifest.json` al release del canal
(`stable` / `experimental`) junto a los artefactos. CI construye los
artefactos y sus SHA-256; **CI nunca firma**: firmar es tu acto
offline después de revisar hashes.

`security_version` sube **siempre** que haya arreglo de seguridad,
aunque la versión visible no cambie de menor. Nunca reutilizar un
valor.

## Integración app/daemon (para el integrador)

Backend: `apps/rootfs/usr/local/lib/marock/updates.py`.
Acciones del daemon `marock-agentd` a añadir:

| Acción | Parámetros | Devuelve |
|---|---|---|
| `update_status` | — | versión actual, canal, llave fijada + huella, último chequeo |
| `update_check` | `channel` opcional | `update_available`, versión, `security_version`, artefactos con SHA-256, o error verbatim |
| `update_set_channel` | `channel` | canal guardado |
| `update_verify_artifact` | `path`, `sha256` | ok/mismatch antes de flashear |

GUI: página «Actualizaciones» en Marock Control Center — estado al
abrir, botón «Buscar actualizaciones», selector de canal, lista de
artefactos con SHA-256 copiable, y errores de verificación mostrados
tal cual (jamás un «estás al día» genérico ante un fallo).

## Aplicar una actualización (usuario)

1. App → Buscar actualizaciones → descargar artefacto (vía Tor
   Browser o el enlace mostrado).
2. Verificar SHA-256 en la app (`update_verify_artifact`) o con
   `sha256sum` contra el valor del manifiesto firmado.
3. Flashear la imagen instaladora a un USB (Rufus DD / balenaEtcher)
   y repetir el wizard, o seguir la guía de migración cuando exista.
   La persistencia cifrada es partición aparte: no se toca al
   reinstalar el sistema, pero **respalda antes** de cualquier cambio.

## Límites honestos

- Sin llave fijada no hay actualizaciones verificables: hoy es así,
  hasta la ceremonia.
- El chequeo depende de Tor bootstrapeado y de GitHub como hosting;
  la firma protege integridad/autenticidad, no disponibilidad.
- Anti-rollback sin persistencia desbloqueada recuerda solo en la
  sesión; el piso mínimo es el `security_version` de la imagen
  instalada, que ya bloquea downgrades bajo lo instalado.
- Esto verifica actualizaciones; no es dm-verity ni Secure Boot
  (puertas separadas de la auditoría, siguen pendientes).
