#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Evalúa los gates de auditoría de Marock con evidencia LOCAL. Nada más.

Qué hace
--------
1. Lee los criterios de ``audits/final-audit.md`` (tablas §2 y addendum
   §7: ID, severidad, criterio, evidencia exigida). Esa es la fuente de
   verdad; este script no redefine los gates.
2. Lee un manifiesto de evidencia local (por defecto
   ``audits/evidence.json`` si existe; si no existe, todo gate queda
   UNKNOWN: la ausencia de evidencia nunca se rellena).
3. Verifica localmente lo verificable: que cada archivo de evidencia
   citado existe dentro del repo (``audits/``, ``tests/`` o
   ``releases/``), no es un symlink, no está vacío y su SHA-256 coincide
   con el declarado; que la entrada trae comando/test, hash del
   artefacto probado, fecha, entorno y umbral de paso (el estándar de
   evidencia de ``audits/final-audit.md`` §1).
4. Comprueba consistencia local del árbol: versión/canal honestos en
   ``build/config.env``, veredicto del auditor presente, estado de la
   clave de release declarado sin contradicciones, límites honestos en
   README/SECURITY y, con ``--release-dir``, SHA256SUMS/metadata de un
   directorio de release contra los artefactos presentes en disco.

Qué NO hace (a propósito)
-------------------------
- No usa la red, no ejecuta comandos externos y no descarga nada.
- No inventa evidencia externa. Los gates cuya evidencia nace fuera del
  repo (hardware físico Lenovo, MOK enrolada, captura host-side,
  ceremonia offline de la clave, auditoría externa / segunda pasada del
  auditor, procedencia upstream) quedan como máximo en
  ``EXTERNAL-UNVERIFIED`` aunque el manifiesto local los declare
  ``pass`` con archivos adjuntos: un archivo local puede *referenciar*
  esa evidencia, pero esta herramienta no puede autenticar su origen.
  Cerrarlos exige la segunda pasada del auditor final, no este script.
- Nunca emite GO para Gate P (production-ready / claims de seguridad /
  stable / vendible). Lo máximo que puede decir es que la evidencia
  local está completa; el veredicto sigue siendo del auditor.
- Una afirmación sin evidencia verificable es UNKNOWN, no PASS
  (``audits/final-audit.md`` §1: la aserción del implementador no pasa
  un BLOCKER). Un ``fail`` declarado se respeta como FAIL.

Manifiesto de evidencia (JSON, esquema 1)
-----------------------------------------
::

    {
      "schema": 1,
      "gates": {
        "B1": {
          "status": "pass",
          "command": "tests/qemu-smoke.sh --uefi",
          "artifact_sha256": "<64 hex del artefacto probado>",
          "date": "2026-12-19",
          "environment": "QEMU/OVMF <versión>",
          "threshold": "menú Marock con Normal y Secure etiquetados",
          "evidence": [
            {"path": "audits/evidence/b1-boot.log",
             "sha256": "<64 hex del archivo de evidencia>"}
          ]
        },
        "B2": {"status": "fail", "notes": "fallback shell alcanzado"}
      }
    }

``status`` ∈ ``pass|fail|unknown``. Para ``pass`` son obligatorios
``command``, ``artifact_sha256``, ``date`` (YYYY-MM-DD, no futura),
``environment``, ``threshold`` y ``evidence`` no vacía con hash por
archivo. URLs como evidencia se rechazan: no se fetchea nada.
Campos desconocidos se rechazan para que un typo no pase en silencio.

Uso y códigos de salida
-----------------------
::

    audit-gates.py [--root DIR] [--evidence PATH] [--release-dir DIR]
                   [--gate E|P] [--json] [--report-only] [--list-gates]

- ``--gate P`` (defecto): salida 0 solo si no queda ningún BLOCKER sin
  evidencia local completa; en cualquier otro caso 1 (NO-GO). Como los
  gates externos nunca pasan aquí, en la práctica Gate P es NO-GO
  hasta que el auditor cierre su segunda pasada fuera de esta
  herramienta.
- ``--gate E``: salida 0 si los checks locales de etiquetado
  experimental pasan (versión/canal honestos, límites declarados,
  estado unsigned consistente). Eso NO es una aprobación de release:
  Gate E exige además listar los items de Gate P sin cumplir en las
  notas, cosa que este script no puede firmar por ti.
- ``--report-only``: imprime el informe y sale 0 (salvo error de uso).
- Error de uso o manifiesto ilegible/malformado: salida 2, sin
  veredicto inventado.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import sys

# Gates cuya evidencia, por definición, nace fuera del repo. Un
# manifiesto local puede referenciarla; esta herramienta no puede
# autenticar su origen, así que nunca los marca PASS.
EXTERNAL_GATES = {
    "A1": "transcript de descarga/firma upstream: origen externo",
    "A2": "commit/tag upstream: origen externo",
    "A3": "advisories upstream revisados a fecha de build: origen externo",
    "B4": "tamper de ESP con Secure Boot/MOK en firmware real",
    "B5": "UKI firmado + MOK enrolada: enrolamiento en hardware real",
    "D2": "captura de paquetes host-side, fuera del guest",
    "G1": "prueba en la Lenovo física; QEMU no sustituye",
    "G2": "enrolamiento MOK en el firmware de la Lenovo física",
    "H2": "metadata firmada con clave offline + verificación por no-autor",
    "I1": "tabla claim-a-claim de la segunda pasada del auditor",
    "I3": "walkthrough ejecutado por un no-autor",
    "A300-1": "arranque Secure físico en la Lenovo con layout provisionado",
    "A300-2": "monitor de bus de sesión real + sesión GNOME real",
    "A300-3": "wipe medido en la Kingston física (wear-leveling)",
}

EVIDENCE_PREFIXES = ("audits/", "tests/", "releases/")
PLACEHOLDERS = {"", "todo", "tbd", "pending", "pendiente", "none", "n/a",
                "unknown", "-", "_none yet_"}
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
GATE_ROW = re.compile(
    r"^\|\s*([A-Z][A-Z0-9]*-\d+|[A-Z]\d+)\b[^|]*\|\s*([^|]+?)\s*\|"
    r"\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*$")
SUMS_LINE = re.compile(r"^([0-9a-fA-F]{64})[ \t]([ *])(.+)$")


class InputError(Exception):
    """Entrada ilegible/malformada: no se inventa veredicto."""


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_text(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def find_line(text, needle):
    """1-based line number of first case-insensitive match, or None."""
    if text is None:
        return None
    low = needle.lower()
    for i, line in enumerate(text.splitlines(), 1):
        if low in line.lower():
            return i
    return None


def parse_gates(audit_text):
    """Criterios de las tablas de final-audit.md, en orden de aparición."""
    gates, seen, problems = [], set(), []
    if audit_text is None:
        return gates, ["audits/final-audit.md no encontrado"]
    for line in audit_text.splitlines():
        m = GATE_ROW.match(line)
        if not m:
            continue
        gid, sev, criterion, evidence = (g.strip() for g in m.groups())
        if gid in seen:
            problems.append("ID duplicado en final-audit.md: %s" % gid)
            continue
        seen.add(gid)
        # "B", "M", "m", "B for any hardware claim", "B for any ... claim"
        blocker = sev.startswith("B")
        gates.append({
            "id": gid,
            "severity": sev,
            "blocker": blocker,
            "criterion": criterion,
            "evidence_required": evidence,
            "external": gid in EXTERNAL_GATES,
            "external_reason": EXTERNAL_GATES.get(gid),
        })
    if not gates:
        problems.append("ningún gate parseado de audits/final-audit.md")
    return gates, problems


def _no_dupes(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise InputError("clave JSON duplicada: %r" % key)
        obj[key] = value
    return obj


def load_manifest(path, explicit):
    """Devuelve (dict|None, estado). Ausente por defecto = sin evidencia."""
    if path is None or not os.path.exists(path):
        if explicit:
            raise InputError("manifiesto no encontrado: %s" % path)
        return None, "ausente (sin evidencia local declarada)"
    if os.path.islink(path) or not os.path.isfile(path):
        raise InputError("manifiesto no es un archivo regular: %s" % path)
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh, object_pairs_hook=_no_dupes)
    except (OSError, ValueError) as exc:
        raise InputError("manifiesto ilegible %s: %s" % (path, exc))
    if not isinstance(data, dict):
        raise InputError("manifiesto: la raíz debe ser un objeto JSON")
    unknown = set(data) - {"schema", "gates"}
    if unknown:
        raise InputError("manifiesto: campos desconocidos %s"
                         % sorted(unknown))
    if data.get("schema") != 1:
        raise InputError("manifiesto: schema debe ser 1, no %r"
                         % (data.get("schema"),))
    if not isinstance(data.get("gates"), dict):
        raise InputError("manifiesto: 'gates' debe ser un objeto")
    return data, "cargado"


def _is_placeholder(value):
    return (not isinstance(value, str)
            or value.strip().lower() in PLACEHOLDERS)


def validate_pass_entry(root, entry, manifest_abs, release_artifact_sha):
    """Problemas que impiden aceptar un 'pass' como evidencia local."""
    problems = []
    allowed = {"status", "command", "artifact_sha256", "date",
               "environment", "threshold", "evidence", "notes"}
    unknown = set(entry) - allowed
    if unknown:
        problems.append("campos desconocidos: %s" % sorted(unknown))
    for field in ("command", "environment", "threshold"):
        if _is_placeholder(entry.get(field)):
            problems.append("falta %s (o es placeholder)" % field)
    artifact = entry.get("artifact_sha256")
    if not (isinstance(artifact, str) and HEX64.match(artifact)):
        problems.append("artifact_sha256 ausente o no es SHA-256 hex")
    elif (release_artifact_sha
          and artifact.lower() != release_artifact_sha.lower()):
        problems.append(
            "artifact_sha256 no coincide con el artefacto del "
            "--release-dir: la evidencia es de otro binario")
    date = entry.get("date")
    try:
        parsed = datetime.date.fromisoformat(date)
        if parsed > datetime.datetime.now(datetime.timezone.utc).date():
            problems.append("date en el futuro: %s" % date)
    except (TypeError, ValueError):
        problems.append("date ausente o no es YYYY-MM-DD: %r" % (date,))
    evidence = entry.get("evidence")
    if not isinstance(evidence, list) or not evidence:
        problems.append("evidence vacía: una afirmación no es evidencia")
        return problems
    for item in evidence:
        problems.extend(_validate_evidence_item(root, item, manifest_abs))
    return problems


def _validate_evidence_item(root, item, manifest_abs):
    if not isinstance(item, dict) or set(item) - {"path", "sha256"}:
        return ["item de evidence debe ser {path, sha256}: %r" % (item,)]
    path, digest = item.get("path"), item.get("sha256")
    if not isinstance(path, str) or not path:
        return ["evidence sin path"]
    if "://" in path or path.startswith(("http:", "https:", "ftp:")):
        return ["evidence remota rechazada (no se fetchea): %s" % path]
    if os.path.isabs(path) or ".." in path.split("/"):
        return ["evidence fuera del repo rechazada: %s" % path]
    if not path.startswith(EVIDENCE_PREFIXES):
        return ["evidence debe vivir en audits/, tests/ o releases/: %s"
                % path]
    if path == "audits/final-audit.md":
        return ["final-audit.md define los criterios; no es evidencia"]
    full = os.path.join(root, path)
    if manifest_abs and os.path.abspath(full) == manifest_abs:
        return ["el manifiesto no puede ser su propia evidencia: %s" % path]
    if os.path.islink(full):
        return ["evidence es un symlink, rechazada: %s" % path]
    if not os.path.isfile(full):
        return ["evidence no existe en disco: %s" % path]
    if os.path.getsize(full) == 0:
        return ["evidence vacía: %s" % path]
    if not (isinstance(digest, str) and HEX64.match(digest)):
        return ["evidence sin sha256 válido: %s" % path]
    if sha256_file(full) != digest.lower():
        return ["sha256 no coincide (evidencia cambiada o stale): %s" % path]
    return []


def evaluate_gates(gates, manifest, root, manifest_abs,
                   release_artifact_sha):
    entries = (manifest or {}).get("gates", {})
    known = {g["id"] for g in gates}
    manifest_problems = [
        "gate desconocido en el manifiesto: %s" % gid
        for gid in sorted(set(entries) - known)]
    results = []
    for gate in gates:
        entry = entries.get(gate["id"])
        result = dict(gate, status="UNKNOWN", problems=[], notes=None)
        if entry is None:
            result["problems"] = ["sin entrada en el manifiesto local"]
        elif not isinstance(entry, dict):
            result["problems"] = ["entrada no es un objeto JSON"]
        else:
            status = entry.get("status")
            result["notes"] = entry.get("notes")
            if status == "fail":
                result["status"] = "FAIL"
            elif status == "unknown":
                result["problems"] = ["declarado unknown en el manifiesto"]
            elif status == "pass":
                problems = validate_pass_entry(
                    root, entry, manifest_abs, release_artifact_sha)
                if problems:
                    result["problems"] = problems
                elif gate["external"]:
                    # Referenciado localmente ≠ autenticado. Nunca PASS.
                    result["status"] = "EXTERNAL-UNVERIFIED"
                    result["problems"] = [
                        "evidencia de origen externo (%s); un archivo "
                        "local la referencia pero no la autentica"
                        % gate["external_reason"]]
                else:
                    result["status"] = "LOCAL-PASS"
            else:
                result["problems"] = ["status inválido: %r" % (status,)]
        results.append(result)
    return results, manifest_problems


def check(name, status, detail):
    return {"name": name, "status": status, "detail": detail}


def local_checks(root, audit_text):
    checks = []

    # Versión/canal: 0.x nunca stable; el canal va en la versión.
    config = read_text(os.path.join(root, "build", "config.env"))
    version = None
    if config:
        m = re.search(r'^MAROCK_VERSION="?([^"\n]+)"?', config, re.M)
        version = m.group(1).strip() if m else None
    if not version:
        checks.append(check("version-canal", "UNKNOWN",
                            "MAROCK_VERSION no encontrado en "
                            "build/config.env"))
    elif version.startswith("0.") and "stable" in version:
        checks.append(check("version-canal", "FAIL",
                            "0.x etiquetado stable: %s" % version))
    elif version.startswith("0.") and not any(
            c in version for c in ("experimental", "alpha", "beta")):
        checks.append(check("version-canal", "FAIL",
                            "0.x sin canal prerelease en la versión: %s"
                            % version))
    else:
        checks.append(check("version-canal", "PASS",
                            "MAROCK_VERSION=%s" % version))

    # Veredicto del auditor: presente y no contradicho por el manifiesto
    # (el manifiesto no puede revocar un NO-GO; solo el auditor puede).
    if audit_text is None:
        checks.append(check("veredicto-auditor", "UNKNOWN",
                            "audits/final-audit.md ausente"))
    elif find_line(audit_text, "NO-GO") is not None:
        checks.append(check(
            "veredicto-auditor", "INFO",
            "final-audit.md mantiene NO-GO (línea %d); este script no "
            "puede revocarlo" % find_line(audit_text, "NO-GO")))
    else:
        checks.append(check("veredicto-auditor", "UNKNOWN",
                            "final-audit.md sin veredicto NO-GO localizable; "
                            "no se asume GO"))

    # Clave de release: consistencia local, nunca ceremonia verificada.
    keys_dir = os.path.join(root, "releases", "keys")
    pubs = []
    if os.path.isdir(keys_dir):
        pubs = sorted(f for f in os.listdir(keys_dir)
                      if f.endswith(".pub")
                      and os.path.isfile(os.path.join(keys_dir, f)))
    keys_readme = read_text(os.path.join(keys_dir, "README.md"))
    placeholder = bool(keys_readme and "_none yet_" in keys_readme)
    if keys_readme is None:
        checks.append(check("clave-release", "UNKNOWN",
                            "releases/keys/README.md ausente"))
    elif pubs and placeholder:
        checks.append(check("clave-release", "FAIL",
                            "hay .pub %s pero el registro dice "
                            "'_none yet_'" % pubs))
    elif pubs:
        checks.append(check(
            "clave-release", "UNKNOWN",
            "clave pública presente %s; ceremonia offline y fingerprint "
            "out-of-band son externos, no verificados aquí" % pubs))
    elif placeholder:
        checks.append(check("clave-release", "PASS",
                            "sin clave de release y declarado: todo "
                            "release es unsigned"))
    else:
        checks.append(check("clave-release", "UNKNOWN",
                            "sin .pub pero el registro no declara "
                            "'_none yet_'; estado no confirmado"))

    # Límites honestos visibles donde un usuario los lee.
    for fname in ("README.md", "SECURITY.md"):
        text = read_text(os.path.join(root, fname))
        if text is None:
            checks.append(check("limites-%s" % fname, "UNKNOWN",
                                "%s ausente" % fname))
            continue
        has_exp = find_line(text, "experimental")
        has_limit = None
        for phrase in ("NO-GO", "not externally audited",
                       "sin auditoría externa",
                       "not completed an external",
                       "no ha completado una auditoría externa",
                       "not production-ready", "no es stable"):
            has_limit = find_line(text, phrase)
            if has_limit:
                break
        if has_exp and has_limit:
            checks.append(check(
                "limites-%s" % fname, "PASS",
                "experimental (línea %d) y límite NO-GO/sin auditoría "
                "externa (línea %d)" % (has_exp, has_limit)))
        else:
            checks.append(check(
                "limites-%s" % fname, "FAIL",
                "falta declaración experimental o de límite "
                "NO-GO/sin auditoría externa"))
    return checks, version


def release_dir_checks(release_dir):
    """SHA256SUMS/metadata contra disco. Devuelve (checks, artifact_sha)."""
    checks, artifact_sha = [], None
    if not os.path.isdir(release_dir):
        return [check("release-dir", "UNKNOWN",
                      "no es un directorio: %s" % release_dir)], None

    sums_path = os.path.join(release_dir, "SHA256SUMS")
    sums = {}
    sums_text = read_text(sums_path)
    if sums_text is None:
        checks.append(check("release-sums", "UNKNOWN", "sin SHA256SUMS"))
    else:
        problems, missing = [], []
        for raw in sums_text.splitlines():
            if not raw.strip():
                continue
            m = SUMS_LINE.match(raw)
            if not m:
                problems.append("línea malformada: %r" % raw)
                continue
            digest, _mode, name = m.groups()
            if name != os.path.basename(name) or name.startswith("."):
                problems.append("nombre no-basename en sums: %s" % name)
                continue
            if name in sums:
                problems.append("entrada duplicada en sums: %s" % name)
                continue
            sums[name] = digest.lower()
            artifact = os.path.join(release_dir, name)
            if os.path.islink(artifact):
                problems.append("artefacto es symlink: %s" % name)
            elif not os.path.isfile(artifact):
                missing.append(name)
            elif sha256_file(artifact) != digest.lower():
                problems.append("hash no coincide: %s" % name)
        if problems:
            checks.append(check("release-sums", "FAIL",
                                "; ".join(problems)))
        elif missing:
            checks.append(check(
                "release-sums", "UNKNOWN",
                "artefactos no presentes en disco, hash no verificable: "
                "%s" % ", ".join(missing)))
        elif not sums:
            checks.append(check("release-sums", "FAIL", "SHA256SUMS vacío"))
        else:
            checks.append(check("release-sums", "PASS",
                                "%d artefacto(s) verificados en disco"
                                % len(sums)))

    meta_path = os.path.join(release_dir, "release-metadata.json")
    meta_text = read_text(meta_path)
    if meta_text is None:
        checks.append(check("release-metadata", "UNKNOWN",
                            "sin release-metadata.json"))
        return checks, artifact_sha
    try:
        meta = json.loads(meta_text, object_pairs_hook=_no_dupes)
    except ValueError as exc:
        checks.append(check("release-metadata", "FAIL",
                            "JSON inválido: %s" % exc))
        return checks, artifact_sha
    if not isinstance(meta, dict):
        checks.append(check("release-metadata", "FAIL",
                            "la raíz no es un objeto"))
        return checks, artifact_sha

    problems, unknowns = [], []
    version, channel = meta.get("version"), meta.get("channel")
    if isinstance(version, str) and version.startswith("0.") \
            and channel == "stable":
        problems.append("0.x con channel=stable")
    if channel == "stable":
        problems.append("channel=stable mientras Gate P no lo autorice "
                        "el auditor (este script nunca lo autoriza)")
    if not meta.get("source_commit"):
        unknowns.append("source_commit ausente/null: procedencia no "
                        "publicable según releases/README.md")
    artifact = meta.get("artifact") or {}
    artifact_sha = artifact.get("sha256")
    fname = artifact.get("filename")
    if not (isinstance(artifact_sha, str) and HEX64.match(artifact_sha)):
        problems.append("artifact.sha256 ausente o inválido")
        artifact_sha = None
    elif fname in sums and sums[fname] != artifact_sha.lower():
        problems.append("metadata y SHA256SUMS discrepan para %s" % fname)
    elif fname not in sums:
        unknowns.append("el artefacto de metadata (%s) no tiene línea "
                        "en SHA256SUMS" % fname)

    signed = meta.get("signed")
    sigs = [f for f in ("SHA256SUMS.sig", "release-metadata.json.sig")
            if os.path.isfile(os.path.join(release_dir, f))
            and os.path.getsize(os.path.join(release_dir, f)) > 0]
    if signed is True and len(sigs) < 2:
        problems.append("metadata dice signed=true pero faltan .sig "
                        "(presentes: %s)" % (sigs or "ninguna"))
    elif signed is True:
        unknowns.append("firmas presentes pero NO verificadas por esta "
                        "herramienta; usar verify-release.sh con "
                        "fingerprint out-of-band")
    elif signed is False and sigs:
        problems.append("metadata dice signed=false pero hay .sig: %s"
                        % sigs)
    elif signed is False:
        notes = read_text(os.path.join(release_dir, "RELEASE_NOTES.md"))
        if notes is None:
            unknowns.append("release unsigned sin RELEASE_NOTES.md que "
                            "lo declare")
        elif find_line(notes, "unsigned") is None:
            problems.append("release unsigned pero las notas no dicen "
                            "'unsigned'")
    else:
        problems.append("campo signed ausente o no booleano: %r" % (signed,))

    if problems:
        checks.append(check("release-metadata", "FAIL",
                            "; ".join(problems + unknowns)))
    elif unknowns:
        checks.append(check("release-metadata", "UNKNOWN",
                            "; ".join(unknowns)))
    else:
        checks.append(check("release-metadata", "PASS",
                            "metadata consistente con sums y estado de "
                            "firma declarado"))
    return checks, artifact_sha


def verdicts(results, checks):
    blockers_open = [r["id"] for r in results
                     if r["blocker"] and r["status"] != "LOCAL-PASS"]
    local_fail = [c["name"] for c in checks if c["status"] == "FAIL"]
    if blockers_open or local_fail or not results:
        gate_p = "NO-GO"
    else:
        # Inalcanzable mientras existan gates externos sin cerrar, y
        # aun así esto no es un GO: lo firma el auditor, no un script.
        gate_p = ("LOCAL-EVIDENCE-COMPLETE (sin veredicto: falta la "
                  "segunda pasada del auditor)")
    e_names = {"version-canal", "clave-release", "limites-README.md",
               "limites-SECURITY.md"}
    e_checks = [c for c in checks
                if c["name"] in e_names
                or c["name"].startswith("release-")]
    if e_checks and all(c["status"] == "PASS" for c in e_checks):
        gate_e = ("LOCAL-CHECKS-PASS (solo etiquetado experimental; "
                  "no es aprobación de release)")
    else:
        gate_e = "NOT-READY (checks locales de etiquetado sin pasar)"
    return gate_p, gate_e, blockers_open


def build_report(root, evidence_path, evidence_explicit, release_dir):
    audit_text = read_text(os.path.join(root, "audits", "final-audit.md"))
    gates, parse_problems = parse_gates(audit_text)
    manifest, manifest_state = load_manifest(evidence_path,
                                             evidence_explicit)
    manifest_abs = (os.path.abspath(evidence_path)
                    if manifest is not None else None)
    checks, version = local_checks(root, audit_text)
    release_artifact_sha = None
    if release_dir:
        rel_checks, release_artifact_sha = release_dir_checks(release_dir)
        checks.extend(rel_checks)
    results, manifest_problems = evaluate_gates(
        gates, manifest, root, manifest_abs, release_artifact_sha)
    gate_p, gate_e, blockers_open = verdicts(results, checks)
    counts = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    return {
        "tool": "audit-gates.py",
        "schema": 1,
        "network_used": False,
        "external_evidence_invented": False,
        "marock_version": version,
        "manifest": {"path": evidence_path, "state": manifest_state,
                     "problems": manifest_problems},
        "parse_problems": parse_problems,
        "gates": results,
        "local_checks": checks,
        "summary": {"gates_total": len(results),
                    "by_status": counts,
                    "blockers_open": blockers_open},
        "verdict": {"gate_p": gate_p, "gate_e": gate_e},
        "disclaimer": ("Evaluación de evidencia local solamente. Los "
                       "gates externos quedan EXTERNAL-UNVERIFIED "
                       "aunque se declaren pass; Gate P lo cierra la "
                       "segunda pasada del auditor final, nunca este "
                       "script. Sin evidencia = UNKNOWN, no PASS."),
    }


def print_human(report):
    print("Marock audit gates — evidencia local solamente "
          "(sin red, sin evidencia externa inventada)")
    print("Versión: %s | Manifiesto: %s (%s)"
          % (report["marock_version"], report["manifest"]["path"],
             report["manifest"]["state"]))
    for problem in report["parse_problems"] + report["manifest"]["problems"]:
        print("  ! %s" % problem)
    print("\nChecks locales:")
    for c in report["local_checks"]:
        print("  [%-7s] %-20s %s" % (c["status"], c["name"], c["detail"]))
    print("\nGates (audits/final-audit.md):")
    for r in report["gates"]:
        tag = "B" if r["blocker"] else r["severity"]
        ext = " [externo]" if r["external"] else ""
        print("  [%-19s] %-8s (%s)%s %s"
              % (r["status"], r["id"], tag, ext, r["criterion"]))
        for problem in r["problems"]:
            print("      - %s" % problem)
    s = report["summary"]
    print("\nResumen: %d gates, %s"
          % (s["gates_total"],
             ", ".join("%s=%d" % kv for kv in sorted(s["by_status"].items()))))
    print("BLOCKERs sin evidencia local completa: %s"
          % (", ".join(s["blockers_open"]) or "ninguno"))
    print("Gate P (stable/vendible/claims): %s" % report["verdict"]["gate_p"])
    print("Gate E (experimental): %s" % report["verdict"]["gate_e"])
    print(report["disclaimer"])


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Evalúa gates de auditoría con evidencia local; "
                    "nunca inventa evidencia externa ni emite GO.")
    parser.add_argument("--root", default=None,
                        help="raíz del repo (defecto: dos niveles sobre "
                             "este script, o el cwd si ahí no hay "
                             "audits/final-audit.md)")
    parser.add_argument("--evidence", default=None,
                        help="manifiesto JSON de evidencia (defecto: "
                             "<root>/audits/evidence.json si existe)")
    parser.add_argument("--release-dir", default=None,
                        help="directorio de release local a contrastar "
                             "(SHA256SUMS + release-metadata.json)")
    parser.add_argument("--gate", choices=("E", "P"), default="P",
                        help="gate que decide el código de salida")
    parser.add_argument("--json", action="store_true",
                        help="informe JSON en stdout")
    parser.add_argument("--report-only", action="store_true",
                        help="solo informe; salida 0 salvo error de uso")
    parser.add_argument("--list-gates", action="store_true",
                        help="lista los gates parseados y sale 0")
    args = parser.parse_args(argv)

    if args.root:
        root = os.path.abspath(args.root)
    else:
        script_root = os.path.abspath(
            os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "..", ".."))
        root = script_root if os.path.isfile(
            os.path.join(script_root, "audits", "final-audit.md")) \
            else os.getcwd()
    if not os.path.isdir(root):
        print("error: --root no es un directorio: %s" % root,
              file=sys.stderr)
        return 2
    evidence_path = args.evidence or os.path.join(
        root, "audits", "evidence.json")

    try:
        report = build_report(root, evidence_path,
                              evidence_explicit=args.evidence is not None,
                              release_dir=args.release_dir)
    except InputError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    if args.list_gates:
        for r in report["gates"]:
            print("%-8s %-28s %s%s" % (
                r["id"], r["severity"], r["criterion"],
                " [evidencia externa: %s]" % r["external_reason"]
                if r["external"] else ""))
        return 0
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False,
                         sort_keys=True))
    else:
        print_human(report)
    if args.report_only:
        return 0
    if args.gate == "E":
        return 0 if report["verdict"]["gate_e"].startswith(
            "LOCAL-CHECKS-PASS") else 1
    return 0 if not report["summary"]["blockers_open"] else 1


if __name__ == "__main__":
    sys.exit(main())
