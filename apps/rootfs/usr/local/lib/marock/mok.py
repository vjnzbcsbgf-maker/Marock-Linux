# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Marock MOK / Secure Boot: flujo guiado de enrolamiento y verificación.

Backend (sin GUI; CLI al final del módulo) para enrolar el certificado
MOK de Marock en shim y verificar el estado con evidencia, pensado para
la Lenovo destino. Complementa boot/uefi/enroll-mok.sh; a diferencia de
ese script, aquí NO existe opción de saltarse la huella: sin huella
SHA-256 esperada obtenida fuera de banda no se encola nada.

REGLA DE HONESTIDAD (fail-closed): este módulo nunca afirma «enrolado»
ni «Secure Boot protege» sin evidencia comprobable en ESTA máquina:

  * «enrolado_verificado» exige que la huella del certificado aparezca
    en `mokutil --list-enrolled` (o el DER exacto dentro de la variable
    EFI MokListRT de shim) Y que `mokutil --test-key` no lo contradiga.
    Un --test-key positivo a solas es INCONCLUSO, no enrolamiento.
  * «enrolled_verified» exige además Secure Boot activado según
    `mokutil --sb-state`, sin contradicción con la variable EFI
    SecureBoot cuando es legible, fuera de Setup Mode, y con la huella
    verificada contra el valor fuera de banda.
  * «protected» es SIEMPRE False en este módulo: enrolar un
    certificado no prueba que el shim/GRUB/UKI del ESP estén
    firmados con esa clave ni que la config esté embebida. Hoy la
    cadena es shim/GRUB/kernel de Tails firmados por upstream y
    grub.cfg/cmdline/initrd/squashfs de Marock SIN autenticar:
    Secure Boot activado autentica solo lo primero y no da
    protección evil-maid. «protected» solo podrá ser True cuando
    exista verificación de la cadena completa firmada por la MOK.
  * Sin UEFI, sin mokutil o sin variables EFI legibles el estado es
    «sin_evidencia»: no se afirma nada en ningún sentido. Que algo no
    se pueda leer jamás se interpreta como «no enrolado» ni como
    «enrolado».
  * Encolar (mokutil --import/--delete) no es enrolar: el cambio ocurre
    al reiniciar, en MokManager. Tras encolar se vuelve a leer la cola
    (--list-new/--list-delete); si la huella no aparece ahí, el
    resultado es ok=False aunque mokutil saliera con código 0.

La contraseña de un solo uso de MokManager la pide mokutil por la
terminal: este módulo no la recibe, no la guarda y nunca va en argv.
Tampoco debe ser la contraseña de arranque/LUKS.

Límite honesto: enrolar la MOK solo hace que shim acepte binarios
firmados con esa clave. No prueba que el GRUB/UKI instalados estén
firmados con ella ni que dm-verity esté impuesto; eso es evidencia
aparte (boot/uefi/README.md, docs/product/evil-maid.md). Hoy no existe
clave real de Marock ni MOK enrolada en la Lenovo: hasta que este
flujo termine con estado «enrolado_verificado» en hardware real, no
hay protección Secure Boot que reclamar.

Runner inyectable para tests: runner(cmd, interactive=False) ->
(returncode, stdout, stderr). Sin efectos al importar. Solo stdlib.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

EFI_DIR = "/sys/firmware/efi"
EFIVARS_DIR = "/sys/firmware/efi/efivars"

# GUIDs de variables EFI. Si un nombre no existe (firmware/shim distinto,
# efivars sin montar) simplemente no hay esa evidencia; mokutil manda.
_GLOBAL_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
_SHIM_GUID = "605dab50-e046-4300-abb6-3dd810dd8b23"
_VAR_SECURE_BOOT = "SecureBoot-" + _GLOBAL_GUID
_VAR_SETUP_MODE = "SetupMode-" + _GLOBAL_GUID
_VAR_MOK_LIST_RT = "MokListRT-" + _SHIM_GUID
_VAR_MOK_NEW = "MokNew-" + _SHIM_GUID
_VAR_MOK_DEL = "MokDel-" + _SHIM_GUID

_MAX_CERT_BYTES = 64 * 1024
_FP256_RE = re.compile(r"^[0-9A-F]{64}\Z")
# "SHA256 Fingerprint=AA:BB:...", "SHA-256 Fingerprint: ...",
# "SHA1 Fingerprint: ..." y el genérico "Fingerprint: ..." de mokutil.
_LIST_FP_RE = re.compile(
    r"(SHA-?256|SHA-?1)?[ \t]*Fingerprint[ \t]*[:=][ \t]*"
    r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2})+|[0-9A-Fa-f]{40,64})")
_KEY_RE = re.compile(r"\[key[ \t]+\d+\]", re.IGNORECASE)


class MokError(Exception):
    """Rechazo fail-closed: no se encoló nada."""


def _sanitize(text, limit=512):
    text = "".join(ch if (ord(ch) >= 0x20 and not 0x7F <= ord(ch) <= 0x9F)
                   else " " for ch in str(text or ""))
    return text.strip()[:limit]


def normalize_fingerprint(value):
    """Huella SHA-256 normalizada (64 hex mayúsculas) o None."""
    if not isinstance(value, str):
        return None
    cleaned = re.sub(r"[:\s-]", "", value).upper()
    return cleaned if _FP256_RE.match(cleaned) else None


def group_fingerprint(fp):
    """AA:BB:... agrupado de 4 en 4 para comparar a ojo."""
    fp = normalize_fingerprint(fp) or ""
    return ":".join(fp[i:i + 4] for i in range(0, len(fp), 4))


def _default_runner(cmd, interactive=False):
    try:
        if interactive:
            # mokutil pide la contraseña de un solo uso por la terminal;
            # hereda stdin/stdout/stderr y no capturamos nada.
            proc = subprocess.run(cmd, timeout=600, check=False)
            return proc.returncode, "", ""
        proc = subprocess.run(cmd, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=30,
                              check=False)
        return (proc.returncode,
                proc.stdout.decode("utf-8", "replace"),
                proc.stderr.decode("utf-8", "replace"))
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)


def cert_info(cer_path, runner=None):
    """Identidad del .cer DER. La huella es el SHA-256 de los bytes DER;
    openssl valida que sea un X.509 legible, coincide en la huella y no
    está caducado. Cualquier duda -> MokError (fail-closed)."""
    runner = runner or _default_runner
    if not cer_path or not os.path.isfile(cer_path):
        raise MokError("certificado no encontrado: %s" % cer_path)
    size = os.path.getsize(cer_path)
    if size == 0 or size > _MAX_CERT_BYTES:
        raise MokError("tamaño de certificado sospechoso: %d bytes" % size)
    with open(cer_path, "rb") as fh:
        der = fh.read()
    sha256 = hashlib.sha256(der).hexdigest().upper()
    sha1 = hashlib.sha1(der).hexdigest().upper()

    rc, out, err = runner(["openssl", "x509", "-inform", "DER", "-in",
                           cer_path, "-noout", "-subject", "-issuer",
                           "-dates", "-fingerprint", "-sha256"])
    if rc != 0:
        raise MokError("%s no es un certificado X.509 DER legible (%s)"
                       % (cer_path, _sanitize(err, 200) or "openssl rc=%d" % rc))
    fields = {}
    for line in out.splitlines():
        if "=" in line:
            key, _, value = line.partition("=")
            fields[key.strip().lower()] = value.strip()
    openssl_fp = normalize_fingerprint(
        fields.get("sha256 fingerprint") or fields.get("sha-256 fingerprint")
        or "")
    if openssl_fp != sha256:
        raise MokError("la huella de openssl no coincide con el SHA-256 "
                       "del archivo; no se confía en este certificado")
    rc, _out, _err = runner(["openssl", "x509", "-inform", "DER", "-in",
                             cer_path, "-noout", "-checkend", "0"])
    if rc != 0:
        raise MokError("certificado caducado o aún no válido; no enrolar")
    rc_soon, _o, _e = runner(["openssl", "x509", "-inform", "DER", "-in",
                              cer_path, "-noout", "-checkend", "31536000"])
    return {
        "path": cer_path,
        "sha256": sha256,
        "sha1": sha1,
        "subject": _sanitize(fields.get("subject", ""), 200),
        "issuer": _sanitize(fields.get("issuer", ""), 200),
        "not_before": _sanitize(fields.get("notbefore", ""), 64),
        "not_after": _sanitize(fields.get("notafter", ""), 64),
        "expires_within_12_months": rc_soon != 0,
        "der": der,
    }


def parse_fingerprint_list(text):
    """Huellas de una lista mokutil (--list-enrolled/-new/-delete).

    Devuelve {sha256: set, sha1: set, keys: int, parse_ok: bool}.
    parse_ok=False si la salida anuncia claves ([key N]) pero no se pudo
    extraer ninguna huella: eso es evidencia ilegible, no lista vacía."""
    sha256, sha1 = set(), set()
    for label, raw in _LIST_FP_RE.findall(text or ""):
        cleaned = raw.replace(":", "").upper()
        label = (label or "").replace("-", "").upper()
        if label == "SHA256" or (not label and len(cleaned) == 64):
            if len(cleaned) == 64:
                sha256.add(cleaned)
        elif label == "SHA1" or (not label and len(cleaned) == 40):
            if len(cleaned) == 40:
                sha1.add(cleaned)
    keys = len(_KEY_RE.findall(text or ""))
    return {"sha256": sha256, "sha1": sha1, "keys": keys,
            "parse_ok": keys == 0 or bool(sha256 or sha1)}


def _read_efivar(efivars_dir, name):
    """Bytes de una variable EFI (con prefijo de atributos) o None."""
    try:
        with open(os.path.join(efivars_dir, name), "rb") as fh:
            return fh.read(_MAX_CERT_BYTES * 16)
    except OSError:
        return None


def _efivar_bool(efivars_dir, name):
    data = _read_efivar(efivars_dir, name)
    if data is None or len(data) < 5:
        return None
    return data[4] != 0


def _list_contains(parsed, cert):
    return cert["sha256"] in parsed["sha256"] or cert["sha1"] in parsed["sha1"]


def collect_evidence(cert=None, runner=None, efi_dir=EFI_DIR,
                     efivars_dir=EFIVARS_DIR):
    """Evidencia cruda de esta máquina. No interpreta: eso es assess().

    Cada fuente que no se puede leer queda en None / *_readable=False,
    nunca como un «no» inventado."""
    runner = runner or _default_runner
    ev = {
        "uefi_boot": os.path.isdir(efi_dir),
        "secure_boot_var": _efivar_bool(efivars_dir, _VAR_SECURE_BOOT),
        "setup_mode_var": _efivar_bool(efivars_dir, _VAR_SETUP_MODE),
        "mokutil_sb_state": None,      # True/False/None
        "mokutil_sb_text": "",
        "mokutil_error": "",
        "enrolled": None,              # parse_fingerprint_list o None
        "queued_import": None,
        "queued_delete": None,
        "test_key": None,              # True/False/None
        "moklistrt_contains_cert": None,
        "moknew_contains_cert": None,
        "mokdel_contains_cert": None,
    }
    if cert is not None:
        for key, var in (("moklistrt_contains_cert", _VAR_MOK_LIST_RT),
                         ("moknew_contains_cert", _VAR_MOK_NEW),
                         ("mokdel_contains_cert", _VAR_MOK_DEL)):
            data = _read_efivar(efivars_dir, var)
            ev[key] = (cert["der"] in data) if data is not None else None

    rc, out, err = runner(["mokutil", "--sb-state"])
    text = _sanitize(out or err)
    ev["mokutil_sb_text"] = text
    if rc != 0:
        ev["mokutil_error"] = text or "mokutil rc=%d" % rc
        return ev
    lowered = text.lower()
    if "secureboot enabled" in lowered:
        ev["mokutil_sb_state"] = True
    elif "secureboot disabled" in lowered:
        ev["mokutil_sb_state"] = False
    else:
        ev["mokutil_error"] = "salida de --sb-state no reconocida: " + text
        return ev

    for key, flag in (("enrolled", "--list-enrolled"),
                      ("queued_import", "--list-new"),
                      ("queued_delete", "--list-delete")):
        rc, out, err = runner(["mokutil", flag])
        if rc == 0:
            ev[key] = parse_fingerprint_list(out)
        else:
            ev["mokutil_error"] = _sanitize(
                "%s falló: %s" % (flag, err or out))
    if cert is not None:
        rc, out, err = runner(["mokutil", "--test-key", cert["path"]])
        combined = (out + " " + err).lower()
        if "is already enrolled" in combined:
            ev["test_key"] = True
        elif "is not enrolled" in combined:
            ev["test_key"] = False
        elif rc == 0:
            ev["test_key"] = True
        elif rc == 1:
            ev["test_key"] = False
        # Otro código: inconcluso, queda None. Jamás se lee un error de
        # mokutil como «no enrolado».
    return ev


def assess(evidence, cert=None, fingerprint_verified=False):
    """Interpreta la evidencia. Función pura; devuelve estado + banderas.

    enrolled_verified=True solo con evidencia completa de
    enrolamiento. protected queda False siempre: este módulo no
    verifica que la cadena de arranque instalada esté firmada por
    esa clave (hoy no lo está: cfg/cmdline/initrd sin autenticar),
    así que afirmar «protegido» sería teatro."""
    ev = evidence
    flags = {
        "enrolled": False,
        "queued_import": False,
        "queued_delete": False,
        "secure_boot": ev["mokutil_sb_state"],
        "fingerprint_verified": bool(fingerprint_verified),
        "enrolled_verified": False,
        "boot_chain_verified": False,
        "protected": False,
    }
    problems = []

    if not ev["uefi_boot"]:
        return {"state": "sin_uefi", "flags": flags,
                "problems": ["no arrancado vía UEFI "
                             "(/sys/firmware/efi ausente)"]}
    if ev["mokutil_sb_state"] is None:
        return {"state": "sin_evidencia", "flags": flags,
                "problems": ["mokutil no puede leer el estado Secure "
                             "Boot: " + (ev["mokutil_error"] or "sin datos")]}
    if (ev["secure_boot_var"] is not None
            and ev["secure_boot_var"] != ev["mokutil_sb_state"]):
        problems.append("mokutil y la variable EFI SecureBoot se "
                        "contradicen; no se afirma ningún estado")
    if ev["setup_mode_var"]:
        problems.append("firmware en Setup Mode: las claves se pueden "
                        "cambiar sin autenticación; Secure Boot no "
                        "protege así")

    if cert is not None:
        enrolled_list = ev["enrolled"]
        in_list = (_list_contains(enrolled_list, cert)
                   if enrolled_list is not None else None)
        if enrolled_list is not None and not enrolled_list["parse_ok"]:
            problems.append("--list-enrolled anuncia claves pero sus "
                            "huellas no se pudieron leer")
            in_list = None
        in_var = ev["moklistrt_contains_cert"]
        if in_list and ev["test_key"] is False:
            problems.append("--list-enrolled muestra el certificado pero "
                            "--test-key dice que no está enrolado")
        if in_var and in_list is False:
            problems.append("MokListRT contiene el certificado pero "
                            "--list-enrolled no lo lista")
        if ev["test_key"] and not in_list and not in_var:
            problems.append("--test-key dice enrolado pero ni "
                            "--list-enrolled ni MokListRT lo confirman; "
                            "no se afirma enrolamiento")
        flags["enrolled"] = bool((in_list or in_var)
                                 and ev["test_key"] is not False
                                 and not problems)
        for flag, key, var_key in (
                ("queued_import", "queued_import", "moknew_contains_cert"),
                ("queued_delete", "queued_delete", "mokdel_contains_cert")):
            parsed = ev[key]
            if parsed is not None and not parsed["parse_ok"]:
                problems.append("la cola %s no se pudo leer" % key)
            flags[flag] = bool(
                (parsed is not None and _list_contains(parsed, cert))
                or ev[var_key])

    if problems:
        return {"state": "inconcluso", "flags": flags, "problems": problems}

    sb = ev["mokutil_sb_state"]
    if cert is None:
        state = "sb_activado" if sb else "sb_desactivado"
    elif flags["enrolled"] and flags["queued_delete"]:
        state = "enrolado_borrado_en_cola"
    elif flags["enrolled"] and sb and fingerprint_verified:
        state = "enrolado_verificado"
    elif flags["enrolled"] and sb:
        state = "enrolado_sin_huella_verificada"
    elif flags["enrolled"]:
        state = "enrolado_sb_desactivado"
    elif flags["queued_import"]:
        state = "enrolamiento_en_cola"
    elif flags["queued_delete"]:
        state = "borrado_en_cola"
    elif sb:
        state = "sb_activado_no_enrolado"
    else:
        state = "sb_desactivado_no_enrolado"
    flags["enrolled_verified"] = state == "enrolado_verificado"
    # protected exige además boot_chain_verified, que nadie produce
    # todavía: se deja False a propósito (ver docstring del módulo).
    flags["protected"] = bool(flags["enrolled_verified"]
                              and flags["boot_chain_verified"])
    return {"state": state, "flags": flags, "problems": []}


# --- Instrucciones guiadas (Lenovo IdeaPad L340-15API destino) ----------

LENOVO_BIOS_STEPS = [
    "Apaga la Lenovo. Entra en la configuración del firmware con F2 "
    "(pulsado repetidamente al encender) o con el botón Novo (orificio "
    "lateral) -> BIOS Setup. Los nombres exactos de menú pueden variar "
    "según la versión de firmware.",
    "En Boot: Boot Mode = UEFI (nada de Legacy/CSM). El USB de Marock "
    "debe arrancar en modo UEFI o no habrá variables EFI que leer.",
    "En Security: Secure Boot = Enabled. Deja las claves de fábrica "
    "(Microsoft UEFI CA en db): NO uses «Clear Secure Boot Keys» ni "
    "entres en Setup Mode; eso desactivaría la autenticación.",
    "Guarda con F10 y reinicia. Con F12 eliges el dispositivo de "
    "arranque (el USB) sin cambiar el orden permanente.",
    "Si hay Windows con BitLocker en el disco interno: antes de tocar "
    "Secure Boot o enrolar una MOK, ten a mano la clave de recuperación "
    "de 48 dígitos o suspende BitLocker en Windows; el cambio de "
    "política de arranque (PCR 7) puede disparar la recuperación.",
]

MOKMANAGER_ENROLL_STEPS = [
    "Reinicia. Antes del sistema debe aparecer MokManager (pantalla "
    "azul de shim). Si no aparece, shim/mmx64.efi falta o el firmware "
    "arrancó otra entrada: para y diagnostica; no desactives Secure "
    "Boot como atajo. La petición sigue en cola (mokutil --list-new) "
    "y se puede cancelar con la acción revoke-import de este módulo.",
    "En MokManager: Enroll MOK -> Continue -> Yes -> escribe la "
    "contraseña de un solo uso que pusiste al encolar -> Reboot.",
    "Ya en Linux, verifica con la acción status de este módulo: solo "
    "«enrolado_verificado» (código de salida 0) permite afirmar que "
    "está enrolado con Secure Boot activado.",
    "Primera prueba real: arranca Marock Secure Mode desde el menú F12 "
    "con Secure Boot aún activado y llega al prompt de contraseña de "
    "arranque. Hasta esa foto/log, no se reclama Secure Boot en esta "
    "máquina.",
]

MOKMANAGER_DELETE_STEPS = [
    "Reinicia y espera MokManager (pantalla azul). La cola se ve con "
    "mokutil --list-delete y se cancela con revoke-delete.",
    "En MokManager: Delete MOK -> Continue -> Yes -> contraseña de un "
    "solo uso -> Reboot.",
    "Verifica con status: el certificado ya no debe figurar enrolado. "
    "Desde entonces los binarios firmados con esa clave serán "
    "RECHAZADOS con Secure Boot activado: es el efecto buscado del "
    "rollback, no un fallo.",
]

_CLAIMS = {
    "sin_uefi": "Sin evidencia: no arrancado vía UEFI. No se afirma "
                "nada sobre enrolamiento ni Secure Boot.",
    "sin_evidencia": "Sin evidencia: mokutil/variables EFI no legibles "
                     "en esta máquina. No se afirma enrolamiento.",
    "inconcluso": "Evidencia contradictoria o ilegible: no se afirma "
                  "enrolamiento (fail-closed).",
    "huella_no_coincide": "La huella del archivo NO coincide con la "
                          "esperada fuera de banda: no enrolar.",
    "sb_desactivado": "Secure Boot desactivado según mokutil.",
    "sb_activado": "Secure Boot activado según mokutil (sin "
                   "certificado evaluado).",
    "sb_desactivado_no_enrolado": "Secure Boot desactivado y el "
                                  "certificado no figura enrolado.",
    "sb_activado_no_enrolado": "Secure Boot activado; el certificado "
                               "NO figura enrolado en la evidencia.",
    "enrolamiento_en_cola": "Enrolamiento EN COLA, aún no enrolado: "
                            "falta reiniciar y completar MokManager.",
    "borrado_en_cola": "Borrado en cola; el certificado no figura "
                       "enrolado en la evidencia actual.",
    "enrolado_borrado_en_cola": "Enrolado según la evidencia, con el "
                                "borrado ya en cola para el reinicio.",
    "enrolado_sb_desactivado": "El certificado figura enrolado, pero "
                               "Secure Boot está desactivado: no hay "
                               "protección.",
    "enrolado_sin_huella_verificada": "El certificado del archivo "
                                      "figura enrolado con Secure Boot "
                                      "activado, pero su huella no se "
                                      "contrastó fuera de banda: no se "
                                      "afirma que sea el de Marock.",
    "enrolado_verificado": "Enrolado verificado: huella en la lista de "
                           "enrolados, Secure Boot activado y huella "
                           "contrastada fuera de banda. OJO: eso no "
                           "autentica grub.cfg/cmdline/initrd/squashfs "
                           "de Marock ni da protección evil-maid; la "
                           "cadena firmada por esta MOK aún no existe.",
}


def _next_steps(state):
    if state in ("sin_uefi", "sb_desactivado",
                 "sb_desactivado_no_enrolado", "enrolado_sb_desactivado"):
        return list(LENOVO_BIOS_STEPS)
    if state == "enrolamiento_en_cola":
        return list(MOKMANAGER_ENROLL_STEPS)
    if state in ("borrado_en_cola", "enrolado_borrado_en_cola"):
        return list(MOKMANAGER_DELETE_STEPS)
    if state == "sb_activado_no_enrolado":
        return ["Contrasta la huella SHA-256 del .cer con el valor "
                "publicado fuera de banda (notas de release en otro "
                "dispositivo / tarjeta impresa), nunca con una copia "
                "del mismo USB.",
                "Encola con la acción enroll de este módulo (root, "
                "confirmación ENROLL, aviso BitLocker aceptado). "
                "mokutil pedirá una contraseña de un solo uso: que no "
                "sea la de arranque/LUKS."] + list(MOKMANAGER_ENROLL_STEPS)
    if state == "enrolado_sin_huella_verificada":
        return ["Repite status pasando --expected-fingerprint con el "
                "valor fuera de banda para poder afirmar que el "
                "certificado enrolado es el de Marock."]
    if state == "enrolado_verificado":
        return [MOKMANAGER_ENROLL_STEPS[-1]]
    return ["Diagnostica antes de seguir: revisa mokutil --sb-state, "
            "--list-enrolled, --list-new y --list-delete en la máquina "
            "destino arrancada vía UEFI. No desactives Secure Boot "
            "como atajo."]


def _public_cert(cert):
    if cert is None:
        return None
    return {k: cert[k] for k in ("path", "sha256", "sha1", "subject",
                                 "issuer", "not_before", "not_after",
                                 "expires_within_12_months")}


def status(cer_path=None, expected_fingerprint=None, runner=None,
           efi_dir=EFI_DIR, efivars_dir=EFIVARS_DIR):
    """Estado con evidencia. Solo lectura: no encola ni escribe nada."""
    runner = runner or _default_runner
    cert = cert_info(cer_path, runner=runner) if cer_path else None
    fingerprint_verified = False
    if expected_fingerprint is not None:
        expected = normalize_fingerprint(expected_fingerprint)
        if expected is None:
            raise MokError("--expected-fingerprint no es una huella "
                           "SHA-256 (64 hex)")
        if cert is None:
            raise MokError("la huella esperada exige también --cer")
        if expected != cert["sha256"]:
            return {"state": "huella_no_coincide", "protected": False,
                    "claim_es": _CLAIMS["huella_no_coincide"],
                    "cert": _public_cert(cert),
                    "expected_fingerprint": expected,
                    "flags": {"enrolled": False, "queued_import": False,
                              "queued_delete": False, "secure_boot": None,
                              "fingerprint_verified": False,
                              "enrolled_verified": False,
                              "boot_chain_verified": False,
                              "protected": False},
                    "problems": ["huella esperada %s != huella del "
                                 "archivo %s" % (expected, cert["sha256"])],
                    "next_steps_es": _next_steps("huella_no_coincide")}
        fingerprint_verified = True
    evidence = collect_evidence(cert, runner=runner, efi_dir=efi_dir,
                                efivars_dir=efivars_dir)
    result = assess(evidence, cert, fingerprint_verified)
    state = result["state"]
    warnings = []
    if cert is not None and cert["expires_within_12_months"]:
        warnings.append("el certificado caduca en menos de 12 meses; "
                        "planifica el re-enrolamiento antes")
    return {
        "state": state,
        "enrolled_verified": result["flags"]["enrolled_verified"],
        "boot_chain_verified": result["flags"]["boot_chain_verified"],
        "protected": result["flags"]["protected"],
        "claim_es": _CLAIMS[state],
        "cert": _public_cert(cert),
        "flags": result["flags"],
        "problems": result["problems"],
        "warnings": warnings,
        "evidence": {
            "uefi_boot": evidence["uefi_boot"],
            "secure_boot_var": evidence["secure_boot_var"],
            "setup_mode_var": evidence["setup_mode_var"],
            "mokutil_sb_state": evidence["mokutil_sb_state"],
            "mokutil_sb_text": evidence["mokutil_sb_text"],
            "mokutil_error": evidence["mokutil_error"],
            "enrolled_keys": (evidence["enrolled"]["keys"]
                              if evidence["enrolled"] else None),
            "test_key": evidence["test_key"],
            "moklistrt_contains_cert": evidence["moklistrt_contains_cert"],
        },
        "next_steps_es": _next_steps(state),
    }


def plan(cer_path=None, expected_fingerprint=None, runner=None,
         efi_dir=EFI_DIR, efivars_dir=EFIVARS_DIR):
    """Flujo guiado completo con cada paso marcado según la evidencia."""
    current = status(cer_path, expected_fingerprint, runner=runner,
                     efi_dir=efi_dir, efivars_dir=efivars_dir)
    flags = current["flags"]
    state = current["state"]

    def step(step_id, title, step_state, detail):
        return {"id": step_id, "title_es": title, "state": step_state,
                "detail_es": detail}

    huella = ("done" if flags["fingerprint_verified"]
              else "blocked" if state == "huella_no_coincide" else "todo")
    sb = ("done" if flags["secure_boot"] is True
          else "todo" if flags["secure_boot"] is False else "blocked")
    encolado = ("done" if (flags["queued_import"] or flags["enrolled"])
                else "todo" if sb == "done" and huella == "done"
                else "blocked")
    mokmanager = ("done" if flags["enrolled"]
                  else "todo" if flags["queued_import"] else "blocked")
    verificado = "done" if state == "enrolado_verificado" else "blocked"
    steps = [
        step("huella", "Contrastar la huella SHA-256 fuera de banda",
             huella,
             "El .cer del USB no prueba nada por sí solo: compara su "
             "huella con la publicada por un canal que quien manipule "
             "el USB no pueda reescribir. Sin coincidencia no se "
             "encola nada."),
        step("secure_boot", "UEFI + Secure Boot activado en la Lenovo",
             sb, " ".join(LENOVO_BIOS_STEPS)),
        step("bitlocker", "Aviso BitLocker / arranque alternativo",
             "manual",
             "Si Windows con BitLocker convive en el disco, ten la "
             "clave de recuperación de 48 dígitos o suspende BitLocker "
             "antes. Confirma también otra vía de arranque (menú F12, "
             "USB confiable) por si Marock deja de arrancar."),
        step("encolar", "Encolar el enrolamiento (mokutil --import)",
             encolado,
             "Acción enroll de este módulo, como root. mokutil pide "
             "una contraseña de un solo uso para MokManager: nunca la "
             "de arranque/LUKS ni ninguna reutilizada."),
        step("mokmanager", "Completar MokManager al reiniciar",
             mokmanager, " ".join(MOKMANAGER_ENROLL_STEPS[:2])),
        step("verificar", "Verificar enrolamiento con evidencia",
             verificado,
             "Acción status con --expected-fingerprint: solo el estado "
             "enrolado_verificado (salida 0) permite afirmarlo."),
        step("prueba_real", "Primera prueba real en Secure Mode",
             "manual", MOKMANAGER_ENROLL_STEPS[-1]),
    ]
    return {"state": state,
            "enrolled_verified": current["enrolled_verified"],
            "boot_chain_verified": current["boot_chain_verified"],
            "protected": current["protected"],
            "claim_es": current["claim_es"], "steps": steps,
            "status": current}


# --- Acciones que escriben variables EFI (encolar / revocar) ------------

def _require_queue_gates(cer_path, expected_fingerprint, confirm,
                         confirm_word, bitlocker_ack, runner, efi_dir,
                         efivars_dir, euid):
    """Puertas comunes fail-closed. Devuelve (cert, status_previo)."""
    if confirm != confirm_word:
        raise MokError("confirmación no dada: escribe %s para encolar; "
                       "no se encoló nada" % confirm_word)
    if not bitlocker_ack:
        raise MokError("falta aceptar el aviso BitLocker/dual-boot; "
                       "no se encoló nada")
    expected = normalize_fingerprint(expected_fingerprint or "")
    if expected is None:
        raise MokError("se exige la huella SHA-256 esperada obtenida "
                       "fuera de banda; sin ella no se encola nada "
                       "(no hay opción de saltársela)")
    if euid != 0:
        raise MokError("hay que ser root (mokutil escribe variables "
                       "EFI); usa sudo")
    if not os.path.isdir(efi_dir):
        raise MokError("no arrancado vía UEFI (%s ausente); arranca la "
                       "Lenovo en modo UEFI primero" % efi_dir)
    cert = cert_info(cer_path, runner=runner)
    if expected != cert["sha256"]:
        raise MokError("HUELLA NO COINCIDE: esperada %s, archivo %s. "
                       "No se encoló nada." % (expected, cert["sha256"]))
    current = status(cer_path, expected, runner=runner, efi_dir=efi_dir,
                     efivars_dir=efivars_dir)
    if current["flags"]["secure_boot"] is not True:
        raise MokError("Secure Boot no consta activado (estado: %s); "
                       "actívalo en el firmware y reintenta. No se "
                       "encoló nada." % current["state"])
    if current["state"] == "inconcluso":
        raise MokError("evidencia contradictoria (%s); no se encola "
                       "nada hasta diagnosticarlo"
                       % "; ".join(current["problems"]))
    return cert, current


def _queue(action, cer_path, expected_fingerprint, confirm,
           bitlocker_ack, runner, efi_dir, efivars_dir, euid):
    runner = runner or _default_runner
    euid = os.geteuid() if euid is None else euid
    word = "ENROLL" if action == "import" else "DELETE"
    cert, current = _require_queue_gates(
        cer_path, expected_fingerprint, confirm, word, bitlocker_ack,
        runner, efi_dir, efivars_dir, euid)
    flags = current["flags"]
    if action == "import" and flags["enrolled"]:
        return {"ok": True, "action": action, "queued_evidenced": False,
                "already_enrolled": True, "state": current["state"],
                "claim_es": "Ya consta enrolado según la evidencia; "
                            "no se encoló nada.",
                "next_steps_es": current["next_steps_es"]}
    if action == "import" and flags["queued_import"]:
        return {"ok": True, "action": action, "queued_evidenced": True,
                "already_queued": True, "state": current["state"],
                "claim_es": _CLAIMS["enrolamiento_en_cola"],
                "next_steps_es": list(MOKMANAGER_ENROLL_STEPS)}
    if action == "import" and flags["queued_delete"]:
        raise MokError("hay un borrado de este certificado en cola; "
                       "revócalo (revoke-delete) o complétalo antes "
                       "de encolar el enrolamiento")
    if action == "delete" and not flags["enrolled"]:
        raise MokError("el certificado no consta enrolado; nada que "
                       "revertir (un enrolamiento en cola se cancela "
                       "con revoke-import)")
    if action == "delete" and flags["queued_delete"]:
        return {"ok": True, "action": action, "queued_evidenced": True,
                "already_queued": True, "state": current["state"],
                "claim_es": _CLAIMS["enrolado_borrado_en_cola"],
                "next_steps_es": list(MOKMANAGER_DELETE_STEPS)}

    rc, _out, err = runner(["mokutil", "--" + action, cer_path],
                           interactive=True)
    if rc != 0:
        raise MokError("mokutil --%s falló (rc=%d): %s. No se afirma "
                       "que quedara encolado."
                       % (action, rc, _sanitize(err, 300)))
    after = status(cer_path, cert["sha256"], runner=runner,
                   efi_dir=efi_dir, efivars_dir=efivars_dir)
    evidenced = after["flags"]["queued_import" if action == "import"
                               else "queued_delete"]
    steps = (MOKMANAGER_ENROLL_STEPS if action == "import"
             else MOKMANAGER_DELETE_STEPS)
    if not evidenced:
        return {"ok": False, "action": action, "queued_evidenced": False,
                "state": after["state"],
                "claim_es": "mokutil salió con código 0 pero la cola "
                            "no muestra la huella: NO se afirma que "
                            "quedara encolado. Revisa mokutil "
                            "--list-new/--list-delete antes de "
                            "reiniciar.",
                "next_steps_es": after["next_steps_es"]}
    return {"ok": True, "action": action, "queued_evidenced": True,
            "state": after["state"],
            "claim_es": ("Encolado y evidenciado en la cola. Aún NO "
                         "está %s: falta MokManager al reiniciar."
                         % ("enrolado" if action == "import"
                            else "borrado")),
            "next_steps_es": list(steps)}


def queue_enroll(cer_path, expected_fingerprint, confirm=None,
                 bitlocker_ack=False, runner=None, efi_dir=EFI_DIR,
                 efivars_dir=EFIVARS_DIR, euid=None):
    """Encola el enrolamiento. confirm debe ser "ENROLL"."""
    return _queue("import", cer_path, expected_fingerprint, confirm,
                  bitlocker_ack, runner, efi_dir, efivars_dir, euid)


def queue_delete(cer_path, expected_fingerprint, confirm=None,
                 bitlocker_ack=False, runner=None, efi_dir=EFI_DIR,
                 efivars_dir=EFIVARS_DIR, euid=None):
    """Rollback: encola el borrado. confirm debe ser "DELETE"."""
    return _queue("delete", cer_path, expected_fingerprint, confirm,
                  bitlocker_ack, runner, efi_dir, efivars_dir, euid)


def revoke(kind, cer_path=None, expected_fingerprint=None, confirm=None,
           runner=None, efi_dir=EFI_DIR, efivars_dir=EFIVARS_DIR,
           euid=None):
    """Cancela una petición en cola (kind: "import" | "delete").

    mokutil --revoke-import/--revoke-delete cancela TODA la cola de ese
    tipo, no un certificado concreto: por eso se exige confirmación
    REVOKE y, si se pasa --cer, que ese certificado conste en la cola
    antes de tocar nada."""
    runner = runner or _default_runner
    euid = os.geteuid() if euid is None else euid
    if kind not in ("import", "delete"):
        raise MokError("kind debe ser import o delete")
    if confirm != "REVOKE":
        raise MokError("confirmación no dada: escribe REVOKE; no se "
                       "canceló nada")
    if euid != 0:
        raise MokError("hay que ser root (mokutil escribe variables EFI)")
    if not os.path.isdir(efi_dir):
        raise MokError("no arrancado vía UEFI (%s ausente)" % efi_dir)
    if cer_path:
        current = status(cer_path, expected_fingerprint, runner=runner,
                         efi_dir=efi_dir, efivars_dir=efivars_dir)
        queued = current["flags"]["queued_import" if kind == "import"
                                  else "queued_delete"]
        if not queued:
            raise MokError("este certificado no consta en la cola de "
                           "%s; no se canceló nada" % kind)
    rc, _out, err = runner(["mokutil", "--revoke-" + kind])
    if rc != 0:
        raise MokError("mokutil --revoke-%s falló (rc=%d): %s"
                       % (kind, rc, _sanitize(err, 300)))
    result = {"ok": True, "action": "revoke-" + kind,
              "claim_es": "Petición en cola cancelada según mokutil.",
              "next_steps_es": ["Verifica con status que la cola quedó "
                                "vacía antes de reiniciar."]}
    if cer_path:
        after = status(cer_path, expected_fingerprint, runner=runner,
                       efi_dir=efi_dir, efivars_dir=efivars_dir)
        still = after["flags"]["queued_import" if kind == "import"
                               else "queued_delete"]
        result["state"] = after["state"]
        if still:
            result["ok"] = False
            result["claim_es"] = ("mokutil salió con código 0 pero el "
                                  "certificado sigue en la cola: NO se "
                                  "afirma la cancelación.")
    return result


# --- CLI ------------------------------------------------------------------

def _print_human(result):
    print("Estado: %s" % result.get("state", "-"))
    print(result.get("claim_es", ""))
    cert = result.get("cert")
    if cert:
        print("Certificado: %s" % cert["path"])
        print("  %s" % cert["subject"])
        print("  SHA-256: %s" % group_fingerprint(cert["sha256"]))
        print("  Válido: %s -> %s" % (cert["not_before"],
                                      cert["not_after"]))
    for problem in result.get("problems", []):
        print("Problema: %s" % problem)
    for warning in result.get("warnings", []):
        print("Aviso: %s" % warning)
    for step in result.get("steps", []):
        print("[%-7s] %s" % (step["state"], step["title_es"]))
    steps = result.get("next_steps_es") or []
    if steps:
        print("Siguientes pasos:")
        for i, text in enumerate(steps, 1):
            print("  %d. %s" % (i, text))


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="mok.py",
        description="Flujo guiado MOK/Secure Boot de Marock "
                    "(fail-closed: sin evidencia no se afirma nada).")
    parser.add_argument("action", choices=[
        "status", "plan", "enroll", "delete",
        "revoke-import", "revoke-delete"])
    parser.add_argument("--cer", help="certificado DER (marock-mok.cer)")
    parser.add_argument("--expected-fingerprint",
                        help="huella SHA-256 de fuera de banda")
    parser.add_argument("--confirm",
                        help="ENROLL / DELETE / REVOKE según la acción")
    parser.add_argument("--bitlocker-ack", action="store_true",
                        help="acepto el aviso BitLocker/dual-boot")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        if args.action == "status":
            result = status(args.cer, args.expected_fingerprint)
        elif args.action == "plan":
            result = plan(args.cer, args.expected_fingerprint)
        elif args.action in ("enroll", "delete"):
            if not args.cer:
                parser.error("--cer es obligatorio para %s" % args.action)
            if not sys.stdin.isatty():
                raise MokError("mokutil necesita una terminal para la "
                               "contraseña de un solo uso; ejecuta esto "
                               "en una terminal interactiva")
            fn = queue_enroll if args.action == "enroll" else queue_delete
            result = fn(args.cer, args.expected_fingerprint,
                        confirm=args.confirm,
                        bitlocker_ack=args.bitlocker_ack)
        else:
            kind = args.action.split("-", 1)[1]
            result = revoke(kind, args.cer, args.expected_fingerprint,
                            confirm=args.confirm)
    except MokError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2,
                         default=str))
    else:
        _print_human(result)

    if args.action == "status":
        # Salida 0 = enrolamiento verificado con evidencia. No
        # significa «protegido»: la cadena firmada por la MOK no
        # existe todavía (protected sigue False).
        if result["enrolled_verified"]:
            return 0
        if result["state"] in ("sin_uefi", "sin_evidencia",
                               "inconcluso", "huella_no_coincide"):
            return 2
        return 1
    if args.action == "plan":
        return 0
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
