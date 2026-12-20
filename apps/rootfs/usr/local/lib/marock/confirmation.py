# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Token efímero de confirmación ligado a acción + hash + expiración.

Pieza del lado servidor (pensada para marock-agentd) complementaria a
``confirm.py``, que es el lado cliente GUI (diálogo de texto exacto y
reto de presencia). Este módulo NO está cableado todavía en el daemon:
importarlo no cambia ningún comportamiento; la integración es un
frente posterior y debe hacerse en agentd, no aquí.

Modelo:

* ``ConfirmationTokenStore.issue(action, params, subject=None)``
  emite un token aleatorio de 256 bits (``secrets``) válido una sola
  vez y durante un TTL corto (90 s por defecto, como el reto actual
  de agentd; máximo 300 s).
* El token queda ligado a la acción exacta y al hash de los
  parámetros exactos: ``params_hash`` es HMAC-SHA256 con una clave
  aleatoria por instancia (nunca sale del proceso) sobre el JSON
  canónico de ``{"action", "params", "subject"}``. Usar HMAC y no un
  hash pelado importa porque los parámetros pueden llevar secretos
  (PIN, passphrase): ni el hash expuesto ni un volcado de memoria
  permiten probarlos offline sin la clave.
* ``subject`` opcional (str o int, p. ej. ``"1000:4242:123456"`` para
  uid:pid:starttime del peer) ata además el token a quién lo pidió;
  forma parte del hash. Emitir un token nuevo para la misma
  acción+subject revoca el anterior: solo vale la confirmación más
  reciente.
* ``consume(token, action, params, subject=None)`` devuelve True
  solo si el token existe, no ha caducado (reloj monotónico, nunca
  de pared: un cambio de hora no alarga ni acorta la ventana) y la
  acción, el hash de parámetros y el subject coinciden exactamente.
  Presentar un token válido lo consume siempre, acierte o falle la
  ligadura: no hay oráculo para probar parámetros contra un token
  robado ni replay tras un acierto. Un token malformado o
  desconocido no quema el legítimo (su digest no identifica ningún
  registro), y adivinar 256 bits no es viable, así que no hacen
  falta intentos limitados como en el código tecleado de 8
  caracteres del reto actual.
* Solo se guarda el digest HMAC del token, nunca el token en claro,
  y las comparaciones de ligadura son en tiempo constante. El
  almacén está acotado (32 por defecto, como agentd): lleno y sin
  caducados que purgar, ``issue`` falla cerrado en vez de expulsar
  tokens ajenos. Nada se persiste: reiniciar el proceso (o crear
  otro store) invalida todos los tokens.

Límites honestos:

* Es un token *bearer*: quien lo posee dentro del TTL puede gastarlo
  para esa acción y esos parámetros exactos, ni uno más. No prueba
  presencia humana por sí solo; eso lo aporta el canal de entrega
  (GUI Marock verificada o tty, nunca el bus de sesión, que
  cualquier proceso del uid puede monitorizar) y que la persona
  teclee/confirme. Si el token viaja de vuelta al mismo proceso que
  lo pidió sin intervención humana, no añade nada.
* ``params`` debe ser el dict JSON exacto de la acción, sin el campo
  del token: las claves reservadas (``confirmation_token``,
  ``confirm_token``, ``challenge_id``, ``confirm_code``) se rechazan
  para obligar a retirarlas antes de hashear, igual que agentd
  retira challenge_id/confirm_code antes de verificar. ``None`` y
  ``{}`` equivalen. Tipos no-JSON (bytes, tuplas, sets, claves no
  str, NaN/Inf) se rechazan en vez de coercionarse: dos peticiones
  distintas no deben hashear igual por una coerción silenciosa.
* La emisión debe seguir rate-limitada por el llamante (agentd ya lo
  hace para el reto); este módulo solo acota cuántos tokens vivos
  puede haber.

Integración futura en agentd (ejemplo, no aplicada):

    from marock.confirmation import ConfirmationTokenStore

    _TOKENS = ConfirmationTokenStore()  # TTL 90 s

    issued = _TOKENS.issue(action, clean_params,
                           subject="%d:%d:%s" % (uid, pid, starttime))
    # entregar issued.token solo por el canal verificado...
    ok = _TOKENS.consume(token_recibido, action, clean_params,
                         subject="%d:%d:%s" % (uid, pid, starttime))
"""
import hashlib
import hmac
import json
import math
import re
import secrets
import threading
import time

DEFAULT_TTL_SECONDS = 90.0
MAX_TTL_SECONDS = 300.0
DEFAULT_MAX_TOKENS = 32
TOKEN_PREFIX = "mct1."
_TOKEN_BYTES = 32  # 256 bits
_TOKEN_RE = re.compile(r"^mct1\.[A-Za-z0-9_-]{43}\Z")
_ACTION_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}\Z")
# Claves que transportan la propia confirmación: nunca forman parte
# de los parámetros hasheados (ver docstring del módulo).
RESERVED_PARAM_KEYS = frozenset({
    "confirmation_token", "confirm_token",
    "challenge_id", "confirm_code"})
MAX_CANONICAL_BYTES = 64 * 1024
MAX_PARAMS_DEPTH = 32
MAX_PARAMS_NODES = 10000
MAX_SUBJECT_CHARS = 256

_DOMAIN_PARAMS = b"marock-confirmation-params-v1\x00"
_DOMAIN_TOKEN = b"marock-confirmation-token-v1\x00"
_DOMAIN_SUBJECT = b"marock-confirmation-subject-v1\x00"

__all__ = [
    "ConfirmationError", "ConfirmationTokenStore", "IssuedToken",
    "canonical_params", "params_hash",
    "DEFAULT_TTL_SECONDS", "MAX_TTL_SECONDS", "DEFAULT_MAX_TOKENS",
    "TOKEN_PREFIX", "RESERVED_PARAM_KEYS",
]


class ConfirmationError(ValueError):
    """Confirmación inválida, caducada o no disponible.

    ``code`` es estable para que el daemon lo mapee a su protocolo
    sin parsear el mensaje: ``confirmation_invalid``,
    ``confirmation_expired``, ``confirmation_unavailable`` o
    ``confirmation_validation`` (entrada malformada del llamante).
    El mensaje nunca incluye el token ni los parámetros.
    """

    def __init__(self, message, code="confirmation_invalid"):
        super().__init__(message)
        self.code = code


def _validation(message):
    return ConfirmationError(message, code="confirmation_validation")


def _check_action(action):
    if not isinstance(action, str) or not _ACTION_RE.match(action):
        raise _validation("acción inválida: %r" % (action,))
    return action


def _check_subject(subject):
    """Subject opcional: None, int >= 0 o str corto sin controles.

    Se compone como str (``"uid:pid:starttime"``) en vez de aceptar
    tuplas: lo que se hashea debe ser inequívoco, y ``"1"`` y ``1``
    hashean distinto a propósito.
    """
    if subject is None:
        return None
    if isinstance(subject, bool):
        raise _validation("subject inválido")
    if isinstance(subject, int):
        if not 0 <= subject < 2 ** 63:
            raise _validation("subject inválido")
        return subject
    if isinstance(subject, str):
        if not subject or len(subject) > MAX_SUBJECT_CHARS or any(
                ord(ch) < 0x20 or ord(ch) == 0x7f for ch in subject):
            raise _validation("subject inválido")
        return subject
    raise _validation("subject debe ser str, int o None")


def _check_key(key):
    if not isinstance(key, bytes) or len(key) < 32:
        raise _validation("la clave HMAC debe ser bytes de >= 32")
    return key


def _check_ttl(ttl_seconds):
    if isinstance(ttl_seconds, bool) \
            or not isinstance(ttl_seconds, (int, float)) \
            or not math.isfinite(ttl_seconds) \
            or not 0 < ttl_seconds <= MAX_TTL_SECONDS:
        raise _validation(
            "ttl_seconds debe estar en (0, %g]" % MAX_TTL_SECONDS)
    return float(ttl_seconds)


def _validate_json(value, depth, budget):
    """Rechaza lo no-JSON y acota tamaño/profundidad antes de
    serializar, para que hashear parámetros hostiles sea barato."""
    if depth > MAX_PARAMS_DEPTH:
        raise _validation("parámetros demasiado anidados")
    budget[0] += 1
    if budget[0] > MAX_PARAMS_NODES:
        raise _validation("parámetros demasiado grandes")
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if value.bit_length() > 512:
            raise _validation("entero de parámetros demasiado grande")
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise _validation("float no finito en parámetros")
        return
    if isinstance(value, str):
        budget[1] += len(value)
        if budget[1] > MAX_CANONICAL_BYTES:
            raise _validation("parámetros demasiado grandes")
        return
    if isinstance(value, list):
        for item in value:
            _validate_json(item, depth + 1, budget)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or len(key) > 1024:
                raise _validation("clave de parámetros inválida")
            budget[1] += len(key)
            if budget[1] > MAX_CANONICAL_BYTES:
                raise _validation("parámetros demasiado grandes")
            _validate_json(item, depth + 1, budget)
        return
    raise _validation(
        "tipo no JSON en parámetros: %s" % type(value).__name__)


def _canonical_bytes(value):
    _validate_json(value, 0, [0, 0])
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=True, allow_nan=False)
    encoded = raw.encode("ascii")
    if len(encoded) > MAX_CANONICAL_BYTES:
        raise _validation("parámetros demasiado grandes")
    return encoded


def _clean_params(params):
    if params is None:
        return {}
    if not isinstance(params, dict):
        raise _validation("params debe ser un dict o None")
    reserved = RESERVED_PARAM_KEYS.intersection(params)
    if reserved:
        raise _validation(
            "params trae claves de confirmación %s; retíralas antes "
            "de hashear" % sorted(reserved))
    return params


def canonical_params(params=None):
    """JSON canónico (bytes ASCII) de los parámetros de una acción.

    Claves ordenadas, sin espacios, ``ensure_ascii``: el mismo dict
    produce siempre los mismos bytes y dicts distintos, bytes
    distintos. Levanta ConfirmationError ante entrada no-JSON,
    claves reservadas o tamaño/profundidad excesivos.
    """
    return _canonical_bytes(_clean_params(params))


def _params_digest(action, params, subject, key):
    envelope = {"action": action, "params": _clean_params(params),
                "subject": subject}
    return hmac.new(key, _DOMAIN_PARAMS + _canonical_bytes(envelope),
                    hashlib.sha256).digest()


def params_hash(action, params=None, subject=None, *, key):
    """Hash (hex) que liga un token a acción+params+subject.

    HMAC-SHA256 con ``key`` (bytes >= 32, la del store que emite):
    sin la clave no se puede probar si un hash corresponde a unos
    parámetros dados, importante si llevan PIN o passphrase. El
    store usa exactamente esta función; se expone para auditoría y
    tests, no para verificar tokens a mano (usa ``consume``).
    """
    _check_action(action)
    _check_subject(subject)
    _check_key(key)
    return _params_digest(action, params, subject, key).hex()


class IssuedToken(object):
    """Token recién emitido. ``token`` es el secreto a entregar por
    el canal verificado; ``repr`` lo redacta para que un log
    accidental no lo filtre. ``expires_at`` es del reloj monotónico
    del store (solo comparable con ese reloj); para mostrar o
    transmitir, ``expires_in`` (segundos)."""

    __slots__ = ("token", "action", "params_hash", "issued_at",
                 "expires_at", "expires_in")

    def __init__(self, token, action, params_hash_hex, issued_at,
                 expires_at):
        self.token = token
        self.action = action
        self.params_hash = params_hash_hex
        self.issued_at = issued_at
        self.expires_at = expires_at
        self.expires_in = expires_at - issued_at

    def __repr__(self):
        return ("IssuedToken(action=%r, params_hash=%r, "
                "expires_in=%r, token=<redacted>)"
                % (self.action, self.params_hash, self.expires_in))


class _Record(object):
    __slots__ = ("action", "params_digest", "subject_digest",
                 "issued_at", "expires_at")

    def __init__(self, action, params_digest, subject_digest,
                 issued_at, expires_at):
        self.action = action
        self.params_digest = params_digest
        self.subject_digest = subject_digest
        self.issued_at = issued_at
        self.expires_at = expires_at


class ConfirmationTokenStore(object):
    """Almacén en memoria de tokens efímeros de un solo uso.

    Thread-safe. ``clock`` debe ser monotónico (por defecto
    ``time.monotonic``) y no debe llamar de vuelta al store; se
    inyecta solo para tests. ``key`` permite fijar la clave HMAC en
    tests; en producción déjala en None (aleatoria por instancia,
    así un reinicio invalida todo lo emitido).
    """

    def __init__(self, ttl_seconds=DEFAULT_TTL_SECONDS,
                 max_tokens=DEFAULT_MAX_TOKENS, clock=None, key=None):
        self._ttl = _check_ttl(ttl_seconds)
        if isinstance(max_tokens, bool) \
                or not isinstance(max_tokens, int) \
                or not 1 <= max_tokens <= 1024:
            raise _validation("max_tokens debe ser un int en [1, 1024]")
        self._max_tokens = max_tokens
        if clock is not None and not callable(clock):
            raise _validation("clock debe ser callable")
        self._clock = clock if clock is not None else time.monotonic
        self._key = _check_key(key) if key is not None \
            else secrets.token_bytes(32)
        self._records = {}  # digest del token -> _Record
        self._lock = threading.Lock()

    # -- internos --------------------------------------------------
    def _now(self):
        now = self._clock()
        if isinstance(now, bool) \
                or not isinstance(now, (int, float)) \
                or not math.isfinite(now):
            raise ConfirmationError(
                "reloj monotónico no disponible",
                code="confirmation_unavailable")
        return float(now)

    def _token_digest(self, token):
        return hmac.new(self._key,
                        _DOMAIN_TOKEN + token.encode("ascii"),
                        hashlib.sha256).digest()

    def _subject_digest(self, subject):
        if subject is None:
            return None
        return hmac.new(self._key,
                        _DOMAIN_SUBJECT + _canonical_bytes(subject),
                        hashlib.sha256).digest()

    def _purge_expired_locked(self, now):
        stale = [digest for digest, record in self._records.items()
                 if record.expires_at <= now]
        for digest in stale:
            del self._records[digest]
        return len(stale)

    # -- API -------------------------------------------------------
    def issue(self, action, params=None, subject=None,
              ttl_seconds=None):
        """Emite un token ligado a acción+hash(params)+expiración.

        ``ttl_seconds`` por token, acotado a (0, 300]. Si ya había un
        token vivo para la misma acción+subject (con subject), se
        revoca: solo la confirmación más reciente puede gastarse.
        Levanta ConfirmationError si la entrada es inválida o el
        almacén está lleno de tokens vivos (falla cerrado; el
        llamante debe rate-limitar la emisión).
        """
        _check_action(action)
        _check_subject(subject)
        ttl = self._ttl if ttl_seconds is None \
            else _check_ttl(ttl_seconds)
        digest_params = _params_digest(action, params, subject,
                                       self._key)
        digest_subject = self._subject_digest(subject)
        with self._lock:
            now = self._now()
            self._purge_expired_locked(now)
            if digest_subject is not None:
                superseded = [
                    digest for digest, record in self._records.items()
                    if record.action == action
                    and record.subject_digest is not None
                    and hmac.compare_digest(record.subject_digest,
                                            digest_subject)]
                for digest in superseded:
                    del self._records[digest]
            if len(self._records) >= self._max_tokens:
                raise ConfirmationError(
                    "demasiadas confirmaciones pendientes; "
                    "inténtalo más tarde",
                    code="confirmation_unavailable")
            while True:
                token = TOKEN_PREFIX + secrets.token_urlsafe(
                    _TOKEN_BYTES)
                digest = self._token_digest(token)
                if digest not in self._records:
                    break
            record = _Record(action, digest_params, digest_subject,
                             now, now + ttl)
            self._records[digest] = record
        return IssuedToken(token, action, digest_params.hex(),
                           record.issued_at, record.expires_at)

    def consume_or_raise(self, token, action, params=None,
                         subject=None):
        """Como ``consume`` pero levanta ConfirmationError con
        ``code`` estable (``confirmation_expired`` distingue el
        caducado del inválido, como el protocolo actual de agentd).
        Devuelve True si el token era válido y quedó consumido.

        Entrada malformada (acción/params/subject/token con formato
        imposible) levanta sin quemar ningún token: es un error del
        llamante, no un intento de gasto. Presentar un token válido
        con ligadura distinta o caducado sí lo quema.
        """
        _check_action(action)
        _check_subject(subject)
        # Hashear antes de tocar el almacén: params malformados no
        # deben quemar el token legítimo.
        digest_params = _params_digest(action, params, subject,
                                       self._key)
        digest_subject = self._subject_digest(subject)
        if not isinstance(token, str) or not _TOKEN_RE.match(token):
            raise ConfirmationError("token de confirmación inválido")
        digest = self._token_digest(token)
        with self._lock:
            record = self._records.pop(digest, None)
            if record is None:
                raise ConfirmationError(
                    "token de confirmación inválido")
            # Desde aquí el token está quemado pase lo que pase.
            now = self._now()
            if record.expires_at <= now:
                raise ConfirmationError(
                    "token de confirmación caducado",
                    code="confirmation_expired")
            # Todas las comparaciones, sin cortocircuito: que falle
            # la acción no debe distinguirse por tiempo de que falle
            # el hash o el subject.
            action_ok = hmac.compare_digest(
                record.action.encode("ascii"), action.encode("ascii"))
            params_ok = hmac.compare_digest(record.params_digest,
                                            digest_params)
            if record.subject_digest is None \
                    or digest_subject is None:
                subject_ok = record.subject_digest is None \
                    and digest_subject is None
            else:
                subject_ok = hmac.compare_digest(
                    record.subject_digest, digest_subject)
            # Un reloj que retrocede por debajo de la emisión no es
            # monotónico: falla cerrado.
            clock_ok = now >= record.issued_at
            if not (action_ok & params_ok & subject_ok & clock_ok):
                raise ConfirmationError(
                    "token de confirmación inválido")
        return True

    def consume(self, token, action, params=None, subject=None):
        """True solo si el token confirma exactamente esta acción
        con estos parámetros (y subject) dentro de su TTL; queda
        consumido. Nunca levanta ante entrada hostil o malformada:
        cualquier duda es False. Para distinguir caducado de
        inválido usa ``consume_or_raise``."""
        try:
            return self.consume_or_raise(token, action, params,
                                         subject=subject)
        except ConfirmationError:
            return False

    def revoke(self, token):
        """Revoca un token vivo (p. ej. la persona cancela el
        diálogo). True si había un token vivo que revocar."""
        if not isinstance(token, str) or not _TOKEN_RE.match(token):
            return False
        digest = self._token_digest(token)
        with self._lock:
            record = self._records.pop(digest, None)
            if record is None:
                return False
            return record.expires_at > self._now()

    def purge_expired(self):
        """Elimina los tokens caducados; devuelve cuántos."""
        with self._lock:
            return self._purge_expired_locked(self._now())

    def __len__(self):
        """Tokens vivos (purga los caducados antes de contar)."""
        with self._lock:
            self._purge_expired_locked(self._now())
            return len(self._records)
