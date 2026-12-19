# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Marock Verify: comprueba una imagen descargada antes de flashearla.

Verifica, todo en local y sin privilegios (nunca red, nunca daemon):
  * SHA-256 de la imagen (streaming, con progreso y cancelación),
    contra un hash pegado por el usuario y/o contra un SHA256SUMS
    formato coreutils (entrada buscada por nombre de archivo).
  * SBOM SPDX-JSON (el que genera build/scripts/make-sbom.py):
    forma SPDX-2.x, paquetes/archivos con checksums SHA256 válidos,
    base Tails fijada con su SHA-256, versión Marock coherente.
  * manifest.json de build (remaster.sh / make-installer-image.sh):
    versión, canal, base Tails + source_sha256, payload_files con
    hashes válidos, y que no reclame Secure Boot sin MOK.
  * Cruces: versión SBOM == versión manifiesto; si el SHA256SUMS
    trae entradas para sbom.json/manifest.json y el usuario los
    adjuntó, esos archivos también se hashean y comparan.
  * Firma opcional Ed25519 desacoplada del SHA256SUMS vía openssl
    (mismo esquema que updates.py) si hay .sig + clave pública. El
    veredicto "ok-signed" exige además que la huella de esa clave
    (SHA-256 del DER) coincida con la que el usuario confirmó por un
    canal independiente: una firma válida de una clave cualquiera
    adjunta por el atacante no prueba nada.
  * Cordura del contenedor: magia ISO9660 (CD001) o GPT (EFI PART)
    / MBR 0x55AA según extensión; tamaño > 0.

Límite honesto (también en la UI): un SHA256SUMS SIN FIRMAR solo
prueba que la imagen coincide con ese archivo; si ambos vinieron
del mismo sitio comprometido, coinciden igual. La autenticidad
exige firma verificada o hash obtenido por un canal independiente.
Este módulo nunca dice "auténtico" sin firma válida: el veredicto
máximo sin firma es "coincide con lo esperado (sin firma)".
"""
import hashlib
import hmac
import json
import os
import re
import subprocess

HEX64 = re.compile(r"^[0-9a-fA-F]{64}\Z")
SUMS_LINE = re.compile(r"^([0-9a-fA-F]{64})[ \t]+(\*?)(.+?)\s*\Z")
CHUNK = 1 << 20


class VerifyError(Exception):
    pass


def _check(checks, level, title, detail=""):
    checks.append({"level": level, "title": title, "detail": detail})


def sha256_file(path, progress=None, cancel=None):
    """SHA-256 streaming. progress(frac) opcional; cancel() -> bool."""
    if not os.path.isfile(path):
        raise VerifyError("No existe el archivo: %s" % path)
    size = os.path.getsize(path)
    h = hashlib.sha256()
    done = 0
    with open(path, "rb") as fh:
        while True:
            if cancel is not None and cancel():
                raise VerifyError("Verificación cancelada por el usuario.")
            chunk = fh.read(CHUNK)
            if not chunk:
                break
            h.update(chunk)
            done += len(chunk)
            if progress is not None and size:
                progress(done / size)
    return h.hexdigest(), size


def parse_sha256sums(text):
    """{basename: hash} desde texto coreutils. Ignora comentarios."""
    entries = {}
    bad = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = SUMS_LINE.match(line)
        if not m:
            bad.append(line[:80])
            continue
        name = os.path.basename(m.group(3).strip())
        entries[name] = m.group(1).lower()
    return entries, bad


def detect_container(path):
    """Tipo real por magia: 'iso9660' | 'gpt' | 'mbr' | 'desconocido'."""
    try:
        with open(path, "rb") as fh:
            fh.seek(32769)
            if fh.read(5) == b"CD001":
                return "iso9660"
            fh.seek(512)
            if fh.read(8) == b"EFI PART":
                return "gpt"
            fh.seek(510)
            if fh.read(2) == b"\x55\xaa":
                return "mbr"
    except OSError:
        pass
    return "desconocido"


def _load_json(path, what):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError) as exc:
        raise VerifyError("%s no es JSON válido: %s" % (what, exc))


def check_sbom(path, checks):
    """Valida SBOM SPDX; devuelve dict resumen o None si ilegible."""
    try:
        sbom = _load_json(path, "El SBOM")
    except VerifyError as exc:
        _check(checks, "fail", "SBOM ilegible", str(exc))
        return None
    if not isinstance(sbom, dict):
        _check(checks, "fail", "SBOM ilegible", "la raíz no es un objeto")
        return None
    version = str(sbom.get("spdxVersion", ""))
    if not version.startswith("SPDX-2."):
        _check(checks, "fail", "SBOM no es SPDX 2.x",
               "spdxVersion=%r" % version)
    else:
        _check(checks, "ok", "SBOM %s" % version,
               str(sbom.get("name", "")))
    packages = sbom.get("packages") or []
    files = sbom.get("files") or []
    bad_sums = 0
    for entry in list(packages) + list(files):
        for cs in entry.get("checksums") or []:
            if cs.get("algorithm") == "SHA256" and not HEX64.match(
                    str(cs.get("checksumValue", ""))):
                bad_sums += 1
    if bad_sums:
        _check(checks, "fail", "SBOM con checksums inválidos",
               "%d checksum(s) SHA256 mal formados" % bad_sums)
    else:
        _check(checks, "ok", "SBOM: %d paquetes, %d archivos"
               % (len(packages), len(files)),
               "todos los checksums SHA256 bien formados")
    tails = next((p for p in packages if p.get("name") == "tails"), None)
    summary = {"name": sbom.get("name", ""), "packages": len(packages),
               "files": len(files), "tails_version": None,
               "tails_sha256": None, "marock_version": None}
    m = re.match(r"marock-linux-(.+)-sbom$", str(sbom.get("name", "")))
    if m:
        summary["marock_version"] = m.group(1)
    if tails is None:
        _check(checks, "warn", "SBOM sin paquete base Tails",
               "no se puede contrastar la base fijada")
    else:
        summary["tails_version"] = tails.get("versionInfo")
        for cs in tails.get("checksums") or []:
            if cs.get("algorithm") == "SHA256":
                summary["tails_sha256"] = str(
                    cs.get("checksumValue", "")).lower()
        if summary["tails_sha256"] and HEX64.match(
                summary["tails_sha256"]):
            _check(checks, "ok", "Base Tails %s fijada en el SBOM"
                   % summary["tails_version"],
                   "SHA-256 base: %s…" % summary["tails_sha256"][:16])
        else:
            _check(checks, "warn", "Base Tails sin SHA-256 en el SBOM",
                   "versión declarada: %s" % summary["tails_version"])
    return summary


def check_manifest(path, checks):
    """Valida manifest.json de build; devuelve resumen o None."""
    try:
        man = _load_json(path, "El manifiesto")
    except VerifyError as exc:
        _check(checks, "fail", "Manifiesto ilegible", str(exc))
        return None
    if not isinstance(man, dict) or not man.get("marock_version"):
        _check(checks, "fail", "Manifiesto sin marock_version",
               "no parece un manifest.json de Marock")
        return None
    base = man.get("base") or {}
    summary = {"marock_version": man.get("marock_version"),
               "channel": man.get("channel"),
               "tails_version": base.get("version"),
               "source_sha256": str(base.get("source_sha256", "")).lower()}
    _check(checks, "ok", "Manifiesto Marock %s (canal %s)"
           % (summary["marock_version"], summary["channel"] or "?"),
           "base %s %s" % (base.get("product", "?"),
                            summary["tails_version"] or "?"))
    if HEX64.match(summary["source_sha256"]):
        _check(checks, "ok", "SHA-256 de la ISO base Tails registrado",
               summary["source_sha256"][:16] + "…")
    else:
        _check(checks, "warn", "Manifiesto sin source_sha256 válido",
               "no se puede contrastar la base")
    payload = man.get("payload_files")
    if isinstance(payload, list) and payload:
        bad = [p for p in payload
               if not HEX64.match(str(p.get("sha256", "")))]
        if bad:
            _check(checks, "fail", "payload_files con hashes inválidos",
                   "%d de %d" % (len(bad), len(payload)))
        else:
            _check(checks, "ok", "payload_files: %d archivos con hash"
                   % len(payload), "")
    sb = str(man.get("secure_boot", ""))
    if sb and "not claimed" not in sb.lower():
        _check(checks, "warn", "El manifiesto reclama Secure Boot",
               "«%s» — exige MOK enrolada; desconfía si no la enrolaste"
               % sb[:90])
    return summary


def verify_sums_signature(sums_path, sig_path, pubkey_path):
    """Ed25519 desacoplada vía openssl. True/False; VerifyError si no
    se puede ni intentar (falta openssl/archivos)."""
    for p, what in ((sums_path, "SHA256SUMS"), (sig_path, "firma"),
                    (pubkey_path, "clave pública")):
        if not os.path.isfile(p):
            raise VerifyError("Falta el archivo de %s: %s" % (what, p))
    try:
        proc = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin",
             "-inkey", pubkey_path, "-rawin",
             "-sigfile", sig_path, "-in", sums_path],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise VerifyError("No se pudo ejecutar openssl: %s" % exc)
    return proc.returncode == 0


def pubkey_fingerprint(pubkey_path):
    """SHA-256 del DER de la pública, o VerifyError si no es válida."""
    if not os.path.isfile(pubkey_path):
        raise VerifyError("Falta el archivo de clave pública: %s"
                          % pubkey_path)
    try:
        proc = subprocess.run(
            ["openssl", "pkey", "-pubin", "-in", pubkey_path,
             "-outform", "DER"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise VerifyError("No se pudo ejecutar openssl: %s" % exc)
    if proc.returncode != 0 or not proc.stdout:
        raise VerifyError("Clave pública ilegible o no válida: %s"
                          % pubkey_path)
    return hashlib.sha256(proc.stdout).hexdigest()


def verify_image(image_path, expected_sha256=None, sums_path=None,
                 sbom_path=None, manifest_path=None, sig_path=None,
                 pubkey_path=None, expected_fingerprint=None,
                 progress=None, cancel=None):
    """Verificación completa. Devuelve dict con checks y veredicto.

    verdict: "fail" | "ok-unsigned" | "ok-signed" | "incomplete"
    (incomplete = hash calculado pero nada contra qué comparar).
    """
    checks = []
    result = {"image": image_path, "sha256": None, "size": None,
              "container": None, "checks": checks, "verdict": "fail",
              "signed": False, "signature_valid": False,
              "pubkey_fingerprint": None}
    if not image_path or not os.path.isfile(image_path):
        _check(checks, "fail", "Imagen no encontrada", str(image_path))
        return result
    digest, size = sha256_file(image_path, progress=progress,
                               cancel=cancel)
    result["sha256"], result["size"] = digest, size
    _check(checks, "ok", "SHA-256 calculado",
           "%s (%d bytes)" % (digest, size))
    if size == 0:
        _check(checks, "fail", "La imagen está vacía", "0 bytes")
        return result
    container = detect_container(image_path)
    result["container"] = container
    ext = os.path.splitext(image_path)[1].lower()
    expect = {".iso": "iso9660", ".img": "gpt"}.get(ext)
    if expect and container == expect:
        _check(checks, "ok", "Contenedor %s coherente con %s"
               % (container, ext), "")
    elif container == "desconocido":
        _check(checks, "warn", "Contenedor no reconocido",
               "sin magia ISO9660/GPT/MBR; ¿descarga truncada o "
               "archivo equivocado?")
    else:
        _check(checks, "warn", "Contenedor %s inesperado para %s"
               % (container, ext or "sin extensión"), "")

    compared = False
    if expected_sha256:
        expected = str(expected_sha256).strip().lower()
        if not HEX64.match(expected):
            _check(checks, "fail", "Hash esperado mal formado",
                   "debe ser 64 caracteres hexadecimales")
        else:
            compared = True
            if hmac.compare_digest(digest, expected):
                _check(checks, "ok", "Coincide con el hash esperado", "")
            else:
                _check(checks, "fail", "NO coincide con el hash esperado",
                       "esperado %s…" % expected[:16])

    entries = {}
    sums_match = False
    if sums_path:
        try:
            with open(sums_path, "r", encoding="utf-8",
                      errors="replace") as fh:
                entries, bad = parse_sha256sums(fh.read())
        except OSError as exc:
            _check(checks, "fail", "SHA256SUMS ilegible", str(exc))
        if bad:
            _check(checks, "warn", "SHA256SUMS con líneas ignoradas",
                   "%d línea(s) no reconocidas" % len(bad))
        name = os.path.basename(image_path)
        if name in entries:
            compared = True
            if hmac.compare_digest(digest, entries[name]):
                sums_match = True
                _check(checks, "ok", "Coincide con SHA256SUMS",
                       "entrada «%s»" % name)
            else:
                _check(checks, "fail", "NO coincide con SHA256SUMS",
                       "entrada «%s»: %s…" % (name, entries[name][:16]))
        elif entries:
            _check(checks, "warn", "La imagen no está en SHA256SUMS",
                   "«%s» no aparece; entradas: %s"
                   % (name, ", ".join(sorted(entries)[:6])))

    if sig_path or pubkey_path:
        if sig_path and pubkey_path and sums_path:
            try:
                fingerprint = pubkey_fingerprint(pubkey_path)
                result["pubkey_fingerprint"] = fingerprint
                pinned = re.sub(r"[\s:]", "",
                                str(expected_fingerprint or "")).lower()
                if verify_sums_signature(sums_path, sig_path,
                                         pubkey_path):
                    result["signature_valid"] = True
                    if not pinned:
                        _check(checks, "warn",
                               "Firma válida pero huella SIN comparar",
                               "huella de la clave dada: %s — compárala "
                               "con releases/keys/README.md y un canal "
                               "independiente; sin eso no hay "
                               "autenticidad" % fingerprint)
                    elif not HEX64.match(pinned):
                        _check(checks, "fail",
                               "Huella esperada mal formada",
                               "debe ser 64 caracteres hexadecimales")
                    elif not hmac.compare_digest(fingerprint, pinned):
                        _check(checks, "fail",
                               "Huella de la clave NO coincide",
                               "esperada %s…, clave dada %s…; no "
                               "flashees esta imagen"
                               % (pinned[:16], fingerprint[:16]))
                    elif not sums_match:
                        # Firma válida sobre un SHA256SUMS que no
                        # contiene ESTA imagen (o no coincide) no
                        # autentica la imagen: un hash pegado que
                        # coincide no basta para ok-signed.
                        _check(checks, "warn",
                               "Firma válida pero la imagen no está "
                               "en el SHA256SUMS firmado",
                               "sin entrada coincidente en el sums "
                               "firmado no hay autenticidad de esta "
                               "imagen")
                    else:
                        result["signed"] = True
                        _check(checks, "ok",
                               "Firma Ed25519 válida y huella "
                               "confirmada", fingerprint)
                else:
                    _check(checks, "fail", "Firma del SHA256SUMS INVÁLIDA",
                           "no flashees esta imagen")
            except VerifyError as exc:
                _check(checks, "fail", "No se pudo verificar la firma",
                       str(exc))
        else:
            _check(checks, "warn", "Firma incompleta",
                   "hacen falta SHA256SUMS + .sig + clave pública")

    sbom = check_sbom(sbom_path, checks) if sbom_path else None
    man = check_manifest(manifest_path, checks) if manifest_path else None
    result["sbom"], result["manifest"] = sbom, man

    # Cruces SBOM <-> manifiesto <-> SHA256SUMS.
    if sbom and man:
        if (sbom["marock_version"] and man["marock_version"]
                and sbom["marock_version"] != man["marock_version"]):
            _check(checks, "fail", "Versión SBOM ≠ versión manifiesto",
                   "%s ≠ %s" % (sbom["marock_version"],
                                man["marock_version"]))
        elif sbom["marock_version"]:
            _check(checks, "ok", "Versión coherente SBOM/manifiesto",
                   sbom["marock_version"])
        if (sbom["tails_sha256"] and man["source_sha256"]
                and HEX64.match(man["source_sha256"])):
            if hmac.compare_digest(sbom["tails_sha256"],
                                   man["source_sha256"]):
                _check(checks, "ok", "Base Tails coherente SBOM/"
                       "manifiesto", "")
            else:
                _check(checks, "fail", "Base Tails distinta en SBOM y "
                       "manifiesto", "posible mezcla de releases")
    for label, path in (("SBOM", sbom_path), ("manifiesto", manifest_path)):
        if path and entries:
            name = os.path.basename(path)
            if name in entries:
                d, _ = sha256_file(path)
                if hmac.compare_digest(d, entries[name]):
                    _check(checks, "ok", "%s coincide con SHA256SUMS"
                           % label, name)
                else:
                    _check(checks, "fail", "%s NO coincide con "
                           "SHA256SUMS" % label, name)

    if any(c["level"] == "fail" for c in checks):
        result["verdict"] = "fail"
    elif not compared:
        result["verdict"] = "incomplete"
        _check(checks, "warn", "Nada contra qué comparar",
               "pega el hash esperado o adjunta el SHA256SUMS; el "
               "hash calculado solo no prueba nada")
    elif result["signed"]:
        result["verdict"] = "ok-signed"
    else:
        result["verdict"] = "ok-unsigned"
        if result["signature_valid"]:
            _check(checks, "warn", "Firma sin huella confirmada",
                   "la firma verifica con la clave adjunta, pero esa "
                   "clave no se comparó con la huella publicada por "
                   "un canal independiente")
        else:
            _check(checks, "warn", "Sin firma verificada",
                   "coincide con lo esperado, pero un SHA256SUMS sin "
                   "firmar del mismo sitio no prueba autenticidad")
    return result


VERDICT_TEXT = {
    "fail": "✗ NO flashees: la verificación falló.",
    "incomplete": "⚠ Incompleto: falta hash o SHA256SUMS de referencia.",
    "ok-unsigned": "✓ Coincide con lo esperado (sin firma: obtén el "
                   "hash por un canal independiente).",
    "ok-signed": "✓ Coincide, firma válida y huella de la clave "
                 "confirmada.",
}
