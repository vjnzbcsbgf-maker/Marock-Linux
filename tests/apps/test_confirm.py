# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Tests del helper cliente de confirmación (confirm.py). Stdlib.

Sin pantalla: Gtk falso que registra lo que el diálogo hace (entry
vacío, sin pre-rellenar, botón OK insensible hasta la coincidencia
exacta) y daemon falso en un socket Unix real para agent_call.
"""
import json
import os
import socket
import sys
import tempfile
import threading
import types
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(
    ROOT, "apps", "rootfs", "usr", "local", "lib"))
from marock import confirm  # noqa: E402

SPEC = confirm.spec_for_action("persistence_erase")


# ---------------------------------------------------------------- Gtk falso
class FakeAccessible(object):
    def __init__(self):
        self.name = None

    def set_name(self, name):
        self.name = name


class FakeLabel(object):
    def __init__(self):
        self.text = None
        self.markup_calls = []
        self.selectable = False

    def set_text(self, text):
        self.text = text

    def set_markup(self, markup):
        self.markup_calls.append(markup)

    def set_line_wrap(self, _wrap):
        pass

    def set_xalign(self, _align):
        pass

    def set_selectable(self, selectable):
        self.selectable = selectable


class FakeEntry(object):
    def __init__(self):
        self.text = ""
        self.set_text_calls = []
        self.placeholder_calls = []
        self.handlers = {}
        self.accessible = FakeAccessible()

    def get_text(self):
        return self.text

    def set_text(self, text):
        self.set_text_calls.append(text)
        self.text = text

    def set_placeholder_text(self, text):
        self.placeholder_calls.append(text)

    def set_visibility(self, _visible):
        pass

    def set_activates_default(self, _activates):
        pass

    def get_accessible(self):
        return self.accessible

    def connect(self, signal, handler):
        self.handlers[signal] = handler

    def type_text(self, text):
        """Simula teclear: cambia el texto y emite 'changed'."""
        self.text = text
        if "changed" in self.handlers:
            self.handlers["changed"](self)


class FakeButton(object):
    def __init__(self):
        self.sensitive = True

    def set_sensitive(self, sensitive):
        self.sensitive = sensitive


class FakeBox(object):
    def __init__(self):
        self.children = []

    def set_spacing(self, _spacing):
        pass

    def set_margin_start(self, _m):
        pass

    def set_margin_end(self, _m):
        pass

    def set_margin_top(self, _m):
        pass

    def set_margin_bottom(self, _m):
        pass

    def pack_start(self, child, _expand, _fill, _padding):
        self.children.append(child)


def make_fake_gtk(response, typed_steps=()):
    """Gtk falso: al run() teclea typed_steps en orden y responde."""
    captured = {}

    class ResponseType(object):
        CANCEL = -6
        OK = -5
        DELETE_EVENT = -4

    class Dialog(object):
        def __init__(self, title=None, transient_for=None, modal=False):
            self.title = title
            self.transient_for = transient_for
            self.modal = modal
            self.buttons = {}
            self.box = FakeBox()
            self.destroyed = False
            self.default_response = None
            self.ok_sensitivity = []  # tras cada tecleo
            captured["dialog"] = self

        def add_button(self, label, response_id):
            self.buttons[response_id] = (label, FakeButton())

        def get_widget_for_response(self, response_id):
            return self.buttons[response_id][1]

        def set_default_response(self, response_id):
            self.default_response = response_id

        def get_content_area(self):
            return self.box

        def show_all(self):
            pass

        def destroy(self):
            self.destroyed = True

        def run(self):
            entry = next(c for c in self.box.children
                         if isinstance(c, FakeEntry))
            captured["entry"] = entry
            captured["entry_initial"] = entry.text
            ok = self.get_widget_for_response(ResponseType.OK)
            captured["ok_initially_sensitive"] = ok.sensitive
            for step in typed_steps:
                entry.type_text(step)
                self.ok_sensitivity.append(ok.sensitive)
            return response

    gtk = types.SimpleNamespace(
        Dialog=Dialog, Label=FakeLabel, Entry=FakeEntry,
        ResponseType=ResponseType)
    return gtk, captured


# ---------------------------------------------------------------- spec
class TestSpec(unittest.TestCase):
    def test_registry_matches_daemon(self):
        self.assertEqual(SPEC.phrase, "BORRAR")
        self.assertEqual(SPEC.confirm_param, "confirm")
        # El registro solo promete lo que el daemon revalida.
        with open(os.path.join(
                ROOT, "apps", "rootfs", "usr", "local", "sbin",
                "marock-agentd"), encoding="utf-8") as fh:
            agentd = fh.read()
        self.assertIn('params.get("confirm") != "BORRAR"', agentd)
        self.assertEqual(
            confirm.spec_for_action("backup_restore").phrase,
            "RESTAURAR")
        self.assertEqual(
            confirm.spec_for_action("backup_prune").phrase, "PODAR")
        self.assertEqual(confirm.SOCKET_PATH, "/run/marock/agent.sock")

    def test_unknown_action_fails_closed(self):
        with self.assertRaises(confirm.ConfirmationError):
            confirm.spec_for_action("backup_create")
        with self.assertRaises(confirm.ConfirmationError):
            confirm.spec_for_action("killswitch_panic")

    def test_invalid_specs_rejected(self):
        bad = [
            ("Persistence_Erase", "BORRAR", "desc"),
            ("persistence_erase", "", "desc"),
            ("persistence_erase", " BORRAR", "desc"),
            ("persistence_erase", "BORRAR ", "desc"),
            ("persistence_erase", "BOR\nRAR", "desc"),
            ("persistence_erase", "BOR\x1bRAR", "desc"),
            ("persistence_erase", "X" * 65, "desc"),
            ("persistence_erase", "BORRAR", ""),
            ("persistence_erase", "BORRAR", "desc\x1b[31m"),
            ("persistence_erase", "BORRAR", "x" * 1025),
        ]
        for action, phrase, desc in bad:
            with self.assertRaises(confirm.ConfirmationError,
                                   msg=(action, phrase, desc[:20])):
                confirm.ConfirmationSpec(action, phrase, desc)
        with self.assertRaises(confirm.ConfirmationError):
            confirm.ConfirmationSpec("a_b", "BORRAR", "desc",
                                     confirm_param="Confirm!")

    def test_description_override(self):
        spec = confirm.spec_for_action("persistence_erase",
                                       description="Otra consecuencia")
        self.assertEqual(spec.description, "Otra consecuencia")
        self.assertEqual(spec.phrase, "BORRAR")


class TestMatchesExact(unittest.TestCase):
    def test_exact_only(self):
        self.assertTrue(confirm.matches_exact("BORRAR", "BORRAR"))
        for typed in ("borrar", "BORRAR ", " BORRAR", "BORRA", "BORRARR",
                      "", None, True, 1, b"BORRAR"):
            self.assertFalse(confirm.matches_exact(typed, "BORRAR"),
                             repr(typed))


class TestConfirmedParams(unittest.TestCase):
    def test_merges_typed_without_mutating(self):
        params = {"otro": 1}
        out = confirm.confirmed_params(SPEC, "BORRAR", params)
        self.assertEqual(out, {"otro": 1, "confirm": "BORRAR"})
        self.assertEqual(params, {"otro": 1})

    def test_prefilled_confirm_rejected(self):
        with self.assertRaises(confirm.ConfirmationError):
            confirm.confirmed_params(SPEC, "BORRAR",
                                     {"confirm": "BORRAR"})

    def test_mismatch_rejected(self):
        for typed in ("borrar", "BORRAR ", None):
            with self.assertRaises(confirm.ConfirmationError):
                confirm.confirmed_params(SPEC, typed)


# ---------------------------------------------------------------- diálogo
class TestDialog(unittest.TestCase):
    def ask(self, response, steps=(), spec=SPEC):
        gtk, captured = make_fake_gtk(response, steps)
        result = confirm.ask_confirmation(object(), spec, gtk=gtk)
        return result, captured

    def test_exact_typing_confirms(self):
        result, cap = self.ask(-5, ["B", "BORRA", "BORRAR"])
        self.assertEqual(result, "BORRAR")
        self.assertTrue(cap["dialog"].destroyed)
        self.assertTrue(cap["dialog"].modal)

    def test_entry_starts_empty_and_never_prefilled(self):
        _result, cap = self.ask(-5, ["BORRAR"])
        self.assertEqual(cap["entry_initial"], "")
        self.assertEqual(cap["entry"].set_text_calls, [])
        self.assertEqual(cap["entry"].placeholder_calls, [])

    def test_ok_sensitive_only_on_exact_match(self):
        _result, cap = self.ask(
            -5, ["BORRA", "BORRAR ", "borrar", "BORRAR", "BORRARR"])
        self.assertFalse(cap["ok_initially_sensitive"])
        self.assertEqual(cap["dialog"].ok_sensitivity,
                         [False, False, False, True, False])

    def test_cancel_and_close_return_none_even_if_typed(self):
        for response in (-6, -4):
            result, cap = self.ask(response, ["BORRAR"])
            self.assertIsNone(result)
            self.assertTrue(cap["dialog"].destroyed)

    def test_programmatic_ok_with_wrong_text_returns_none(self):
        # No fiarse de la sensibilidad del botón: revalidar tras run().
        result, _cap = self.ask(-5, ["borrar"])
        self.assertIsNone(result)
        result, _cap = self.ask(-5, [])
        self.assertIsNone(result)

    def test_dialog_shows_action_description_and_phrase_verbatim(self):
        spec = confirm.ConfirmationSpec(
            "persistence_erase", "BORRAR",
            "Destruye <b>todo</b> & más", title="Título")
        _result, cap = self.ask(-6, [], spec=spec)
        labels = [c for c in cap["dialog"].box.children
                  if isinstance(c, FakeLabel)]
        texts = [lbl.text for lbl in labels]
        self.assertTrue(any("Destruye <b>todo</b> & más" in t
                            and "persistence_erase" in t
                            for t in texts))
        self.assertIn("BORRAR", texts)  # el texto exacto, tal cual
        for lbl in labels:
            self.assertEqual(lbl.markup_calls, [])  # nunca markup
        self.assertIn("BORRAR", cap["entry"].accessible.name)


# ---------------------------------------------------------------- flujo
class TestConfirmAndCall(unittest.TestCase):
    def test_cancel_never_calls_daemon(self):
        calls = []
        with self.assertRaises(confirm.ConfirmationCancelled):
            confirm.confirm_and_call(
                None, SPEC,
                call_fn=lambda *a, **k: calls.append((a, k)),
                ask_fn=lambda _p, _s: None)
        self.assertEqual(calls, [])

    def test_exact_calls_with_typed_confirm(self):
        calls = []

        def call_fn(action, params, timeout=None):
            calls.append((action, params, timeout))
            return {"erased": True}

        out = confirm.confirm_and_call(
            None, SPEC, {"otro": 1}, call_fn=call_fn,
            ask_fn=lambda _p, _s: "BORRAR", timeout=7)
        self.assertEqual(out, {"erased": True})
        self.assertEqual(calls, [("persistence_erase",
                                  {"otro": 1, "confirm": "BORRAR"}, 7)])

    def test_ask_returning_wrong_text_never_calls_daemon(self):
        calls = []
        with self.assertRaises(confirm.ConfirmationError):
            confirm.confirm_and_call(
                None, SPEC,
                call_fn=lambda *a, **k: calls.append((a, k)),
                ask_fn=lambda _p, _s: "borrar")
        self.assertEqual(calls, [])

    def test_prefilled_params_rejected_before_dialog(self):
        asked = []
        with self.assertRaises(confirm.ConfirmationError):
            confirm.confirm_and_call(
                None, SPEC, {"confirm": "BORRAR"},
                ask_fn=lambda _p, _s: asked.append(True))
        self.assertEqual(asked, [])


# ---------------------------------------------------------------- socket
class FakeDaemon(object):
    """Daemon falso de una petición en un socket Unix temporal."""

    def __init__(self, reply):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "agent.sock")
        self.reply = reply
        self.request = None
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(self.path)
        self.server.listen(1)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        conn, _ = self.server.accept()
        data = b""
        while not data.endswith(b"\n"):
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
        self.request = json.loads(data.decode("utf-8"))
        conn.sendall(self.reply)
        conn.close()

    def close(self):
        self.thread.join(timeout=5)
        self.server.close()
        self.tmp.cleanup()


class TestAgentCall(unittest.TestCase):
    def call(self, reply, action="persistence_erase",
             params={"confirm": "BORRAR"}):
        daemon = FakeDaemon(reply)
        try:
            return confirm.agent_call(action, params,
                                      socket_path=daemon.path), daemon
        except Exception:
            daemon.close()
            raise

    def test_ok_returns_data_and_sends_json_line(self):
        data, daemon = self.call(b'{"ok": true, "data": {"x": 1}}\n')
        self.assertEqual(data, {"x": 1})
        daemon.close()
        self.assertEqual(daemon.request,
                         {"action": "persistence_erase",
                          "params": {"confirm": "BORRAR"}})

    def test_error_reply_raises_agent_error(self):
        with self.assertRaises(confirm.AgentError) as ctx:
            self.call(b'{"ok": false, "error": "rechazado"}\n')
        self.assertEqual(str(ctx.exception), "rechazado")

    def test_garbage_and_oversize_replies_rejected(self):
        with self.assertRaises(confirm.AgentError):
            self.call(b"no es json\n")
        with self.assertRaises(confirm.AgentError):
            self.call(b'{"ok": "si", "data": {}}\n')
        big = b'{"ok": true, "data": {"x": "' + \
            b"A" * (confirm.MAX_RESPONSE_BYTES + 1) + b'"}}\n'
        with self.assertRaises(confirm.AgentError):
            self.call(big)

    def test_missing_socket_raises_agent_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(confirm.AgentError):
                confirm.agent_call(
                    "persistence_erase", {"confirm": "BORRAR"},
                    socket_path=os.path.join(tmp, "no.sock"))

    def test_end_to_end_dialog_to_daemon(self):
        daemon = FakeDaemon(b'{"ok": true, "data": {"erased": true}}\n')
        gtk, _cap = make_fake_gtk(-5, ["BORRAR"])
        try:
            out = confirm.confirm_and_call(
                None, SPEC, socket_path=daemon.path,
                ask_fn=lambda parent, spec: confirm.ask_confirmation(
                    parent, spec, gtk=gtk))
        finally:
            daemon.close()
        self.assertEqual(out, {"erased": True})
        self.assertEqual(daemon.request["params"],
                         {"confirm": "BORRAR"})


class TestModuleHygiene(unittest.TestCase):
    def test_no_gtk_import_at_module_level(self):
        with open(os.path.join(
                ROOT, "apps", "rootfs", "usr", "local", "lib",
                "marock", "confirm.py"), encoding="utf-8") as fh:
            src = fh.read()
        for line in src.splitlines():
            if line.startswith(("import gi", "from gi")):
                self.fail("gi importado a nivel de módulo: %r" % line)
        # La frase se MUESTRA (phrase_label) pero nunca se escribe en
        # el entry ni viaja como constante: viaja lo tecleado.
        self.assertNotIn("entry.set_text", src)
        self.assertIn("out[spec.confirm_param] = typed", src)


if __name__ == "__main__":
    unittest.main()


class TwoStepDaemon(object):
    """Daemon falso: primero reto, luego ok; guarda ambas peticiones."""

    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "agent.sock")
        self.requests = []
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(self.path)
        self.server.listen(2)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        replies = [
            {"ok": False, "error": "confirmation_required",
             "data": {"confirmation_required": True,
                      "challenge_id": "abc123",
                      "action": "backup_prune",
                      "reason": "podar copias",
                      "expires_in": 90, "delivery": "gui",
                      "confirm_code": "ABCD-EFGH"}},
            {"ok": True, "data": {"pruned": 2}},
        ]
        for reply in replies:
            conn, _ = self.server.accept()
            data = b""
            while not data.endswith(b"\n"):
                chunk = conn.recv(65536)
                if not chunk:
                    break
                data += chunk
            self.requests.append(json.loads(data.decode("utf-8")))
            conn.sendall((json.dumps(reply) + "\n").encode())
            conn.close()

    def close(self):
        self.thread.join(timeout=5)
        self.server.close()
        self.tmp.cleanup()


class TestPresenceChallenge(unittest.TestCase):
    def tearDown(self):
        confirm.set_confirmation_prompt(None)

    def test_typed_code_retries_once_same_params(self):
        daemon = TwoStepDaemon()
        seen = []
        confirm.set_confirmation_prompt(
            lambda data: seen.append(data) or "ABCD-EFGH")
        try:
            out = confirm.agent_call(
                "backup_prune",
                {"dest_dir": "/media/amnesia/USB", "keep": 3,
                 "confirm": "PODAR"},
                socket_path=daemon.path)
        finally:
            daemon.close()
        self.assertEqual(out, {"pruned": 2})
        self.assertEqual(len(seen), 1)
        self.assertEqual(len(daemon.requests), 2)
        first, second = daemon.requests
        self.assertNotIn("confirm_code", first["params"])
        self.assertEqual(second["params"]["challenge_id"], "abc123")
        self.assertEqual(second["params"]["confirm_code"], "ABCD-EFGH")
        self.assertEqual(second["params"]["confirm"], "PODAR")

    def test_cancel_never_retries(self):
        daemon = TwoStepDaemon()
        confirm.set_confirmation_prompt(lambda data: None)
        try:
            with self.assertRaises(confirm.AgentError):
                confirm.agent_call("backup_prune", {"confirm": "PODAR"},
                                   socket_path=daemon.path)
            # Solo la primera petición llegó; el daemon sigue
            # esperando la segunda, que nunca se envió.
            self.assertEqual(len(daemon.requests), 1)
        finally:
            daemon.server.close()
            daemon.tmp.cleanup()

    def test_no_prompt_propagates_challenge_data(self):
        daemon = TwoStepDaemon()
        confirm.set_confirmation_prompt(None)
        try:
            with self.assertRaises(confirm.AgentError) as ctx:
                confirm.agent_call("backup_prune", {"confirm": "PODAR"},
                                   socket_path=daemon.path)
            self.assertEqual(str(ctx.exception),
                             "confirmation_required")
            self.assertTrue(
                ctx.exception.data["confirmation_required"])
        finally:
            daemon.server.close()
            daemon.tmp.cleanup()
