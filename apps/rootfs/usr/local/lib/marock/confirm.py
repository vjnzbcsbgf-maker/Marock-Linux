# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Confirmación interactiva de acciones destructivas (lado cliente GUI).

Cada GUI de Marock duplica hoy su propio ``agent_call`` (JSON por línea
sobre /run/marock/agent.sock) y su propio diálogo de confirmación. El
único flujo con texto exacto, ``persistence_erase``, vive dentro de
marock-control con un entry en la página y la GUI rellenando ella
misma ``{"confirm": "BORRAR"}`` al llamar al daemon: el texto que el
daemon exige lo pone el cliente, no la persona.

Este módulo es el helper reutilizable para ese flujo, sin tocar
ninguna GUI existente:

* ``ConfirmationSpec`` / ``spec_for_action``: qué acción, qué texto
  exacto hay que teclear y qué consecuencia se muestra. El registro
  ``DESTRUCTIVE_ACTIONS`` solo contiene acciones cuyo texto exacto el
  daemon YA revalida en el servidor (hoy: ``persistence_erase`` ->
  "BORRAR", ver marock-agentd). Añadir una acción sin esa revalidación
  sería teatro: el diálogo no debe prometer una protección que el
  daemon no impone. (``backup.py`` exige RESTAURAR/PODAR, pero esas
  acciones no están en la allowlist del daemon; por eso no están
  aquí.)
* ``ask_confirmation(parent, spec)``: diálogo Gtk3 modal que muestra
  la acción y la consecuencia, pide teclear el texto exacto en un
  entry que empieza VACÍO (sin pre-rellenar, sin placeholder con el
  texto) y mantiene el botón de confirmación insensible hasta que lo
  tecleado coincide carácter a carácter (sin recortar espacios ni
  cambiar mayúsculas: "BORRAR " y "borrar" no confirman). Devuelve
  el texto tecleado o None si se cancela/cierra/no coincide.
* ``confirmed_params(spec, typed, params)``: copia de ``params`` con
  ``confirm`` = lo tecleado por la persona (nunca una constante del
  cliente). Rechaza parámetros que ya traigan ``confirm`` puesto:
  un confirm pre-rellenado por código es exactamente el fallo que
  este helper existe para evitar.
* ``confirm_and_call(parent, spec, params, call_fn=...)``: flujo
  completo síncrono. Si no hay confirmación exacta levanta
  ``ConfirmationCancelled`` y NO llama al daemon. ``call_fn`` permite
  reutilizar el ``agent_call`` que cada GUI ya tiene (con su propio
  AgentError); por defecto usa el ``agent_call`` de este módulo.
* ``agent_call(action, params, timeout, socket_path)``: el cliente
  JSON-por-línea de siempre, con la respuesta acotada en tamaño (las
  GUI actuales leen sin límite) y validada como objeto {ok, data}.
  Si el daemon exige confirmación de presencia
  (``confirmation_required``), pide el código a la persona mediante
  el prompt registrado con ``set_confirmation_prompt`` (diálogo Gtk
  en el hilo principal, ver ``ask_challenge_code``) y reintenta UNA
  vez con los mismos parámetros + ``challenge_id``/``confirm_code``
  desde el mismo proceso (el daemon ata el reto a uid+pid+params).
  Sin prompt registrado, o si la persona cancela, no se reintenta:
  la acción no se ejecuta. El código NUNCA se auto-responde: aunque
  la entrega sea ``gui`` y el código viaje en la respuesta para
  mostrarlo, lo teclea la persona.

Integración en una GUI existente (ejemplo futuro para el
``on_per_erase`` de marock-control; este módulo no lo modifica):

    # bootstrap de ruta igual que marock-verify:
    sys.path.insert(0, "/usr/local/lib")
    from marock import confirm

    def on_per_erase(self, btn):
        spec = confirm.spec_for_action("persistence_erase")
        typed = confirm.ask_confirmation(self, spec)   # hilo Gtk
        if typed is None:
            return
        self.call_or_dialog(
            spec.action,
            confirm.confirmed_params(spec, typed),
            ok, widget=btn, status_text="Borrando persistencia…")

El diálogo es síncrono (``dlg.run()``, como los confirm_dialog
actuales) y debe llamarse desde el hilo principal de Gtk; la llamada
al daemon sigue yendo en hilo con GLib.idle_add en cada GUI.

Límite honesto: el texto exacto (BORRAR/RESTAURAR/PODAR) evita
clics accidentales y que la propia GUI confirme por la persona; la
defensa que distingue a la persona de un proceso local del uid
1000 es el reto de presencia del daemon (código de un solo uso
entregado solo a la GUI Marock verificada o en la tty, nunca por
el bus de sesión -- cualquier proceso uid 1000 puede monitorizarlo
con BecomeMonitor --, atado a acción+params+uid+pid). Este helper
solo transporta ese flujo:
sin código tecleado por la persona no hay reintento.

Sin Gtk al importar: gi solo se carga dentro de ask_confirmation,
así el núcleo (spec, coincidencia exacta, parámetros, socket) se
puede testear sin pantalla y el daemon podría importarlo sin coste.
"""
import hmac
import json
import re
import socket

SOCKET_PATH = "/run/marock/agent.sock"
# El daemon capa su respuesta a 2 MiB (MAX_RESPONSE_BYTES); leer más
# que eso solo puede ser un daemon falso o roto.
MAX_RESPONSE_BYTES = 2 * 1024 * 1024 + 1024
MAX_PHRASE_CHARS = 64
MAX_DESCRIPTION_CHARS = 1024
_ACTION_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}\Z")
_PARAM_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}\Z")


class AgentError(Exception):
    """No se pudo contactar al daemon o rechazó la acción.

    ``data`` conserva el dict ``data`` de la respuesta (p. ej. el
    reto ``confirmation_required``) para que la GUI pueda actuar.
    """

    def __init__(self, message, data=None):
        super().__init__(message)
        self.data = data if isinstance(data, dict) else None


class ConfirmationError(ValueError):
    """Spec inválida o confirmación que no coincide exactamente."""


class ConfirmationCancelled(Exception):
    """La persona canceló o no tecleó el texto exacto; no se llamó
    al daemon."""


def _has_control(text, allow_newline=False):
    for ch in text:
        code = ord(ch)
        if allow_newline and ch in "\n\t":
            continue
        if code < 0x20 or 0x7f <= code <= 0x9f:
            return True
    return False


class ConfirmationSpec(object):
    """Una acción destructiva y el texto exacto que la confirma.

    ``phrase`` es el texto que la persona debe teclear y que viaja
    al daemon en ``params[confirm_param]``; debe ser el mismo que el
    daemon revalida. Sin caracteres de control ni saltos de línea:
    el diálogo lo muestra tal cual y un salto podría falsificar el
    texto de la ventana.
    """

    __slots__ = ("action", "phrase", "description", "title",
                 "confirm_param")

    def __init__(self, action, phrase, description, title=None,
                 confirm_param="confirm"):
        if not isinstance(action, str) or not _ACTION_RE.match(action):
            raise ConfirmationError("acción inválida: %r" % (action,))
        if not isinstance(phrase, str) or not phrase \
                or len(phrase) > MAX_PHRASE_CHARS \
                or phrase != phrase.strip() \
                or _has_control(phrase):
            raise ConfirmationError(
                "texto de confirmación inválido para %s" % action)
        if not isinstance(description, str) or not description.strip() \
                or len(description) > MAX_DESCRIPTION_CHARS \
                or _has_control(description, allow_newline=True):
            raise ConfirmationError(
                "descripción inválida para %s" % action)
        if title is not None and (not isinstance(title, str)
                                  or not title.strip()
                                  or len(title) > 128
                                  or _has_control(title)):
            raise ConfirmationError("título inválido para %s" % action)
        if not isinstance(confirm_param, str) \
                or not _PARAM_RE.match(confirm_param):
            raise ConfirmationError(
                "parámetro de confirmación inválido: %r"
                % (confirm_param,))
        self.action = action
        self.phrase = phrase
        self.description = description
        self.title = title or "Confirmar acción destructiva"
        self.confirm_param = confirm_param

    def __repr__(self):
        return "ConfirmationSpec(action=%r, phrase=%r)" % (
            self.action, self.phrase)


# Solo acciones con revalidación del texto exacto en el daemon.
# persistence_erase: marock-agentd exige confirm == "BORRAR" y
# persistence.erase() lo vuelve a exigir. backup_restore/prune:
# backup.handle() exige RESTAURAR/PODAR y el daemon además exige el
# reto de presencia para ambas.
DESTRUCTIVE_ACTIONS = {
    "persistence_erase": {
        "phrase": "BORRAR",
        "title": "Borrar la persistencia para siempre",
        "description": (
            "⚠ BORRADO CRIPTOGRÁFICO de la persistencia cifrada: "
            "destruye las claves LUKS y los datos quedan "
            "irrecuperables para siempre, ni con la passphrase."),
    },
    "backup_restore": {
        "phrase": "RESTAURAR",
        "title": "Restaurar copia de seguridad",
        "description": (
            "⚠ La restauración escribe sobre la persistencia "
            "cifrada (/live/persistence/marock): los archivos con "
            "el mismo nombre se sustituyen por los de la copia. "
            "El daemon además pedirá el código de presencia."),
    },
    "backup_prune": {
        "phrase": "PODAR",
        "title": "Podar copias antiguas",
        "description": (
            "⚠ Se borran las copias de seguridad más antiguas del "
            "volumen elegido, conservando solo las más recientes. "
            "El borrado no se puede deshacer. El daemon además "
            "pedirá el código de presencia."),
    },
}


def spec_for_action(action, description=None):
    """Spec registrada para ``action``; KeyError si no está registrada
    (fail-closed: no inventar textos que el daemon no revalida)."""
    entry = DESTRUCTIVE_ACTIONS.get(action)
    if entry is None:
        raise ConfirmationError(
            "acción sin confirmación registrada: %r" % (action,))
    return ConfirmationSpec(
        action, entry["phrase"],
        description if description is not None
        else entry["description"],
        title=entry.get("title"))


def matches_exact(typed, phrase):
    """True solo si ``typed`` es ``phrase`` carácter a carácter.

    Sin strip, sin casefold, sin normalización Unicode: lo que el
    daemon acepta es la igualdad exacta y el cliente no debe ser más
    permisivo que él.
    """
    if not isinstance(typed, str) or not isinstance(phrase, str):
        return False
    return hmac.compare_digest(typed.encode("utf-8"),
                               phrase.encode("utf-8"))


def confirmed_params(spec, typed, params=None):
    """Copia de ``params`` con el confirm tecleado por la persona.

    Levanta ConfirmationError si ``typed`` no coincide exactamente o
    si ``params`` ya traía el parámetro de confirmación puesto por
    código. Nunca muta el dict del llamante.
    """
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise ConfirmationError("params debe ser un dict")
    if spec.confirm_param in params:
        raise ConfirmationError(
            "params ya trae %r pre-rellenado; la confirmación debe "
            "teclearla la persona" % spec.confirm_param)
    if not matches_exact(typed, spec.phrase):
        raise ConfirmationError(
            "el texto tecleado no coincide exactamente con %r"
            % spec.phrase)
    out = dict(params)
    out[spec.confirm_param] = typed
    return out


# ---------------------------------------------------------------- daemon
_confirmation_prompt = None


def set_confirmation_prompt(prompt):
    """Registra el prompt de código de presencia de esta GUI.

    ``prompt(data) -> str | None`` se llama desde el hilo que hizo
    ``agent_call`` (normalmente un hilo trabajador) con el dict del
    reto (action, reason, delivery, expires_in y, solo si la
    entrega es ``gui``, confirm_code para MOSTRARLO). Debe mostrar
    el diálogo en el hilo Gtk principal y devolver lo tecleado por
    la persona, o None si cancela. Sin prompt, un reto del daemon
    se propaga como AgentError y la acción no se ejecuta.
    """
    global _confirmation_prompt
    _confirmation_prompt = prompt


def _agent_call_once(action, params, timeout, socket_path):
    """Una petición JSON por línea a marock-agentd; devuelve data.

    Mismo protocolo que el agent_call duplicado en cada GUI, con la
    respuesta acotada y validada. Los parámetros (pueden llevar
    secretos) nunca se registran ni se incluyen en errores.
    """
    if not isinstance(action, str) or not _ACTION_RE.match(action):
        raise AgentError("acción inválida: %r" % (action,))
    if params is not None and not isinstance(params, dict):
        raise AgentError("params debe ser un dict")
    req = json.dumps({"action": action, "params": params or {}}) + "\n"
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(socket_path)
            sock.sendall(req.encode("utf-8"))
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = sock.recv(65536)
                if not chunk:
                    break
                buf += chunk
                if len(buf) > MAX_RESPONSE_BYTES:
                    raise AgentError(
                        "Respuesta del agente demasiado grande; "
                        "no se aplicó ningún cambio.")
    except AgentError:
        raise
    except (OSError, socket.timeout) as exc:
        raise AgentError(
            "No se pudo contactar al agente de Marock (%s): %s. "
            "¿Está corriendo marock-agentd?" % (socket_path, exc))
    try:
        resp = json.loads(buf.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise AgentError("Respuesta inválida del agente: %s" % exc)
    if not isinstance(resp, dict) or not isinstance(resp.get("ok"),
                                                    bool):
        raise AgentError("Respuesta inválida del agente: "
                         "no es un objeto {ok, ...}")
    if not resp["ok"]:
        error = resp.get("error")
        if not isinstance(error, str) or not error:
            error = "Error desconocido del agente"
        # Sin caracteres de control: el error va a un diálogo/journal.
        error = "".join(ch if not _has_control(ch) else "?"
                        for ch in error)[:512]
        data = resp.get("data")
        raise AgentError(error,
                         data if isinstance(data, dict) else None)
    data = resp.get("data")
    return data if isinstance(data, dict) else {}


def agent_call(action, params=None, timeout=30,
               socket_path=SOCKET_PATH):
    """agent_call con reto de presencia del daemon.

    Si el daemon responde ``confirmation_required``, pide el código
    a la persona (prompt registrado) y reintenta una sola vez con
    los mismos parámetros + challenge_id + confirm_code tecleado.
    Cancelar, no tener prompt o un reto malformado = AgentError sin
    reintento; la acción nunca se ejecuta sin el código.
    """
    params = dict(params or {})
    try:
        return _agent_call_once(action, params, timeout, socket_path)
    except AgentError as exc:
        data = exc.data or {}
        if str(exc) != "confirmation_required" \
                or data.get("confirmation_required") is not True \
                or _confirmation_prompt is None:
            raise
        challenge_id = data.get("challenge_id")
        if not isinstance(challenge_id, str) or not challenge_id:
            raise
        typed = _confirmation_prompt(data)
        if not isinstance(typed, str) or not typed.strip():
            raise AgentError(
                "Confirmación cancelada: la acción no se ejecutó.")
        retry = dict(params)
        retry["challenge_id"] = challenge_id
        retry["confirm_code"] = typed.strip()
        return _agent_call_once(action, retry, timeout, socket_path)


# ---------------------------------------------------------------- diálogo
def _load_gtk():
    import gi
    gi.require_version("Gtk", "3.0")
    from gi.repository import Gtk
    return Gtk


def ask_confirmation(parent, spec, gtk=None):
    """Diálogo modal: teclear el texto exacto de ``spec`` o cancelar.

    Devuelve el texto tecleado (== spec.phrase) solo si la persona
    pulsa el botón de confirmación con la coincidencia exacta ya
    tecleada; en cualquier otro caso (cancelar, cerrar, texto
    distinto) devuelve None. El entry empieza vacío y el botón de
    confirmación permanece insensible hasta la coincidencia exacta;
    aun así el resultado se revalida tras dlg.run(), sin fiarse de
    la sensibilidad del botón.

    Debe llamarse desde el hilo principal de Gtk. ``gtk`` permite
    inyectar un Gtk falso en tests.
    """
    if not isinstance(spec, ConfirmationSpec):
        raise ConfirmationError("spec debe ser ConfirmationSpec")
    Gtk = gtk if gtk is not None else _load_gtk()

    dlg = Gtk.Dialog(title=spec.title, transient_for=parent,
                     modal=True)
    try:
        dlg.add_button("_Cancelar", Gtk.ResponseType.CANCEL)
        dlg.add_button("Confirmar: %s" % spec.action,
                       Gtk.ResponseType.OK)
        ok_button = dlg.get_widget_for_response(Gtk.ResponseType.OK)
        if ok_button is not None:
            ok_button.set_sensitive(False)
        # Enter en el entry solo confirma cuando el botón ya es
        # sensible, es decir, con el texto exacto tecleado.
        dlg.set_default_response(Gtk.ResponseType.OK)

        box = dlg.get_content_area()
        box.set_spacing(10)
        box.set_margin_start(16)
        box.set_margin_end(16)
        box.set_margin_top(16)
        box.set_margin_bottom(16)

        # set_text, nunca markup: acción/descripción/texto se muestran
        # verbatim aunque contengan "<b>" u otro marcado.
        body = Gtk.Label()
        body.set_text("%s\n\nAcción: %s\n\nPara confirmar, escribe "
                      "exactamente este texto:" % (
                          spec.description, spec.action))
        body.set_line_wrap(True)
        body.set_xalign(0)
        box.pack_start(body, False, False, 0)

        phrase_label = Gtk.Label()
        phrase_label.set_text(spec.phrase)
        phrase_label.set_selectable(True)
        phrase_label.set_xalign(0)
        box.pack_start(phrase_label, False, False, 0)

        entry = Gtk.Entry()
        # Vacío a propósito: ni set_text(phrase) ni placeholder con
        # el texto. Lo teclea la persona o no hay confirmación.
        entry.set_visibility(True)
        entry.set_activates_default(True)
        try:
            entry.get_accessible().set_name(
                "Escribe %s para confirmar %s"
                % (spec.phrase, spec.action))
        except Exception:
            pass
        box.pack_start(entry, False, False, 0)

        def on_changed(ent):
            if ok_button is not None:
                ok_button.set_sensitive(
                    matches_exact(ent.get_text(), spec.phrase))

        entry.connect("changed", on_changed)
        dlg.show_all()
        response = dlg.run()
        typed = entry.get_text()
    finally:
        dlg.destroy()
    if response != Gtk.ResponseType.OK:
        return None
    return typed if matches_exact(typed, spec.phrase) else None


def confirm_and_call(parent, spec, params=None, call_fn=None,
                     ask_fn=None, timeout=30, socket_path=SOCKET_PATH):
    """Confirmación interactiva + llamada al daemon, síncrono.

    Sin confirmación exacta levanta ConfirmationCancelled y el
    daemon no recibe nada. Con ella, llama a ``call_fn(action,
    params_con_confirm, timeout=timeout)`` — por defecto el
    agent_call de este módulo; una GUI puede pasar el suyo — y
    devuelve su resultado. Un ``ask_fn`` inyectado que devuelva un
    texto distinto también se rechaza: no se confía en el diálogo.
    """
    # Fail-fast antes de molestar a la persona: un confirm ya puesto
    # por código invalida el flujo entero.
    if isinstance(params, dict) and spec.confirm_param in params:
        raise ConfirmationError(
            "params ya trae %r pre-rellenado; la confirmación debe "
            "teclearla la persona" % spec.confirm_param)
    ask = ask_fn if ask_fn is not None else ask_confirmation
    typed = ask(parent, spec)
    if typed is None:
        raise ConfirmationCancelled(
            "confirmación cancelada; no se ejecutó %s" % spec.action)
    merged = confirmed_params(spec, typed, params)
    if call_fn is not None:
        return call_fn(spec.action, merged, timeout=timeout)
    return agent_call(spec.action, merged, timeout=timeout,
                      socket_path=socket_path)


def ask_challenge_code(parent, data, gtk=None):
    """Diálogo modal del reto de presencia; hilo Gtk principal.

    Muestra acción y motivo; si la entrega fue ``gui`` muestra el
    código para que la persona lo teclee (nunca se pre-rellena el
    entry ni se responde automáticamente); si fue tty, indica
    dónde mirarlo (el código nunca llega por notificación: el bus
    de sesión es monitorizable por cualquier proceso uid 1000).
    Devuelve lo tecleado o None.
    """
    if not isinstance(data, dict):
        return None
    Gtk = gtk if gtk is not None else _load_gtk()
    action = data.get("action") if isinstance(data.get("action"), str) \
        else "acción"
    reason = data.get("reason") if isinstance(data.get("reason"), str) \
        else ""
    delivery = data.get("delivery")
    code = data.get("confirm_code") \
        if delivery == "gui" and isinstance(
            data.get("confirm_code"), str) else None
    expires = data.get("expires_in")
    dlg = Gtk.Dialog(title="Marock — Confirmación de presencia",
                     transient_for=parent, modal=True)
    try:
        dlg.add_button("_Cancelar", Gtk.ResponseType.CANCEL)
        dlg.add_button("Confirmar acción", Gtk.ResponseType.OK)
        ok_button = dlg.get_widget_for_response(Gtk.ResponseType.OK)
        if ok_button is not None:
            ok_button.set_sensitive(False)
        dlg.set_default_response(Gtk.ResponseType.CANCEL)
        box = dlg.get_content_area()
        box.set_spacing(10)
        box.set_margin_start(16)
        box.set_margin_end(16)
        box.set_margin_top(16)
        box.set_margin_bottom(16)
        lines = ["El agente exige confirmar que eres tú quien pide "
                 "esta acción, no un programa de tu sesión.",
                 "", "Acción: %s" % action]
        if reason:
            lines.append(reason)
        if code:
            lines += ["", "Código de un solo uso: %s" % code,
                      "Escríbelo abajo para confirmar."]
        elif delivery == "tty":
            lines += ["", "El código se mostró en la consola "
                      "(tty). Escríbelo abajo para confirmar."]
        else:
            lines += ["", "El código se mostró en la consola "
                      "(tty); nunca viaja por notificación. "
                      "Escríbelo abajo para confirmar."]
        if isinstance(expires, int) and expires > 0:
            lines.append("Caduca en %d segundos." % expires)
        body = Gtk.Label()
        body.set_text("\n".join(lines))
        body.set_line_wrap(True)
        body.set_xalign(0)
        box.pack_start(body, False, False, 0)
        entry = Gtk.Entry()
        entry.set_visibility(True)
        entry.set_activates_default(False)
        try:
            entry.get_accessible().set_name(
                "Código de confirmación para %s" % action)
        except Exception:
            pass
        box.pack_start(entry, False, False, 0)

        def on_changed(ent):
            if ok_button is not None:
                ok_button.set_sensitive(len(ent.get_text().strip()) >= 8)

        entry.connect("changed", on_changed)
        dlg.show_all()
        response = dlg.run()
        typed = entry.get_text().strip()
    finally:
        dlg.destroy()
    if response != Gtk.ResponseType.OK or len(typed) < 8:
        return None
    return typed


def gtk_confirmation_prompt(parent, gtk=None, glib=None):
    """Prompt para set_confirmation_prompt() usable desde hilos.

    agent_call corre en un hilo trabajador; el diálogo debe correr
    en el hilo Gtk principal. El prompt agenda ask_challenge_code
    con GLib.idle_add y espera (con margen sobre la caducidad del
    reto) a que la persona responda. ``parent`` puede ser la
    ventana o una función que la devuelve.
    """
    import threading

    def prompt(data):
        if glib is not None:
            GLib = glib
        else:
            import gi
            gi.require_version("Gtk", "3.0")
            from gi.repository import GLib
        done = threading.Event()
        result = {}

        def show():
            try:
                win = parent() if callable(parent) else parent
                result["code"] = ask_challenge_code(win, data, gtk=gtk)
            except Exception:
                result["code"] = None
            finally:
                done.set()
            return False

        GLib.idle_add(show)
        expires = data.get("expires_in") \
            if isinstance(data, dict) else None
        wait = (expires + 30) if isinstance(expires, int) \
            and expires > 0 else 180
        if not done.wait(wait):
            return None
        return result.get("code")

    return prompt
