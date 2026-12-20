#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Confirmación interactiva de marock-agentd: replay, expiración y
acción distinta.

Complementa test_agentd_confirmation.py (qué acciones exigen reto y
por qué canal viaja el código) fijando el ciclo de vida del reto ya
emitido:

- Replay: un código consumido no vuelve a autorizar nada, ni con
  otro formato, ni en concurrencia, ni pegado a un reto nuevo; un
  reto nuevo de la misma acción sustituye al anterior sin usar.
- Expiración: TTL de 90 s medido con reloj monotónico, válido hasta
  el instante de expiración pero no en él; un reto caducado se
  rechaza como tal (antes de mirar código o acción), se borra y no
  bloquea emitir uno nuevo.
- Acción distinta: el código está ligado a acción+parámetros; usarlo
  en otra acción protegida lo quema al instante, mientras que los
  retos de acciones distintas coexisten y una dirección benigna no
  consume el reto ajeno.

La entrega se sustituye por un stub que captura el código (el canal
real se prueba en test_agentd_confirmation.py) y todas las acciones
por grabadoras: aquí nunca se ejecuta una acción real.

Run: python3 tests/apps/test_confirmation.py
"""
import importlib.util
import os
import tempfile
import threading
import time
import unittest
from unittest import mock

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ROOTFS = os.path.join(REPO, "apps", "rootfs")
AGENTD = os.path.join(ROOTFS, "usr", "local", "sbin", "marock-agentd")

_TMP = tempfile.mkdtemp(prefix="marock-confirmation-")
os.environ["MAROCK_AGENTD_ALLOW_ENV"] = "1"
os.environ["MAROCK_LIB_DIR"] = os.path.join(_TMP, "lib")
os.environ["MAROCK_ETC_DIR"] = os.path.join(_TMP, "etc")
os.environ["MAROCK_NFT_DIR"] = os.path.join(ROOTFS, "etc", "nftables")

from importlib.machinery import SourceFileLoader  # noqa: E402
_spec = importlib.util.spec_from_loader(
    "marock_agentd_confirmation_replay",
    SourceFileLoader("marock_agentd_confirmation_replay", AGENTD))
agentd = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(agentd)


class ConfirmationLifecycleTestCase(unittest.TestCase):
    def setUp(self):
        self.executed = []
        self.delivered = []
        self._executed_lock = threading.Lock()
        self._saved_actions = dict(agentd.ACTIONS)
        self._saved_delivery = agentd._deliver_confirmation
        self._saved_fw_mode = agentd.firewall_mode
        self._saved_limiters = (agentd.MUTATION_LIMITER,
                                agentd.SECRET_LIMITER,
                                agentd.DURESS_LIMITER)
        agentd.MUTATION_LIMITER = agentd.RateLimiter(1000, 60.0)
        agentd.SECRET_LIMITER = agentd.RateLimiter(1000, 300.0)
        agentd.DURESS_LIMITER = agentd.RateLimiter(1000, 300.0)
        agentd.firewall_mode = lambda: "lockdown"
        for action in list(agentd.ACTIONS):
            agentd.ACTIONS[action] = self._recorder(action)
        agentd._deliver_confirmation = self._deliver
        self.reset_challenges()

    def tearDown(self):
        agentd.ACTIONS.clear()
        agentd.ACTIONS.update(self._saved_actions)
        agentd._deliver_confirmation = self._saved_delivery
        agentd.firewall_mode = self._saved_fw_mode
        (agentd.MUTATION_LIMITER, agentd.SECRET_LIMITER,
         agentd.DURESS_LIMITER) = self._saved_limiters
        self.reset_challenges()

    def reset_challenges(self):
        # Los límites de creación tienen su propio test en
        # test_agentd_confirmation.py; aquí no deben interferir con
        # emitir varios retos seguidos de la misma acción.
        with agentd._CHALLENGE_LOCK:
            agentd._CHALLENGES.clear()
            agentd._CONFIRM_CREATE_LIMITER = agentd.RateLimiter(
                1000, 300.0)
            agentd._CONFIRM_CREATE_LIMITERS.clear()
            for action in agentd.CONFIRMABLE_ACTIONS:
                agentd._CONFIRM_CREATE_LIMITERS[action] = \
                    agentd.RateLimiter(1000, 300.0)

    def _recorder(self, action):
        def run(params):
            with self._executed_lock:
                self.executed.append((action, dict(params)))
            return {"done": action}
        return run

    def _deliver(self, action, reason, code, uid, pid):
        self.delivered.append((action, code, uid, pid))
        return "tty"

    def call(self, action, params=None, uid=1000, pid=None):
        # Los retos se ligan a pid+starttime: el llamante por defecto
        # es este proceso de test real.
        if pid is None:
            pid = os.getpid()
        return agentd.handle_request(
            {"action": action, "params": params or {}},
            caller_uid=uid, caller_pid=pid)

    def issue(self, action, params):
        resp = self.call(action, params)
        self.assertFalse(resp["ok"], resp)
        self.assertEqual(resp["error"], "confirmation_required", resp)
        self.assertEqual(self.delivered[-1][0], action)
        return resp["data"]["challenge_id"], self.delivered[-1][1]

    @staticmethod
    def confirmed(params, challenge_id, code):
        return dict(params, challenge_id=challenge_id,
                    confirm_code=code)

    def stored_ids(self):
        with agentd._CHALLENGE_LOCK:
            return set(agentd._CHALLENGES)


class ReplayTests(ConfirmationLifecycleTestCase):
    def test_consumed_code_never_replays_in_any_formatting(self):
        params = {"enabled": True}
        challenge_id, code = self.issue("camera_set", params)
        resp = self.call("camera_set",
                         self.confirmed(params, challenge_id, code))
        self.assertTrue(resp["ok"], resp)
        # Exacto, en minúsculas, sin guion y con espacios: la
        # normalización que aceptó el primer uso no resucita el reto.
        for replay_code in (code, code.lower(),
                            code.replace("-", ""),
                            code.replace("-", " ")):
            resp = self.call(
                "camera_set",
                self.confirmed(params, challenge_id, replay_code))
            self.assertFalse(resp["ok"], resp)
            self.assertEqual(resp["error"], "confirmation_invalid")
        self.assertEqual(self.executed, [("camera_set", params)])
        self.assertEqual(self.stored_ids(), set())

    def test_concurrent_replay_executes_exactly_once(self):
        params = {"enabled": True}
        challenge_id, code = self.issue("mic_set", params)
        confirmed = self.confirmed(params, challenge_id, code)
        barrier = threading.Barrier(8)
        results = []
        results_lock = threading.Lock()

        def replay():
            barrier.wait(timeout=10)
            resp = self.call("mic_set", dict(confirmed))
            with results_lock:
                results.append(resp)

        threads = [threading.Thread(target=replay) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
            self.assertFalse(thread.is_alive())
        oks = [r for r in results if r["ok"]]
        invalids = [r for r in results
                    if r.get("error") == "confirmation_invalid"]
        self.assertEqual(len(results), 8)
        self.assertEqual(len(oks), 1, results)
        self.assertEqual(len(invalids), 7, results)
        self.assertEqual(self.executed, [("mic_set", params)])

    def test_new_challenge_same_action_supersedes_unused_old_one(self):
        params = {"confirm": "BORRAR"}
        old_id, old_code = self.issue("persistence_erase", params)
        new_id, new_code = self.issue("persistence_erase", params)
        self.assertNotEqual(old_id, new_id)
        self.assertEqual(self.stored_ids(), {new_id})
        # El reto sustituido ya no autoriza, y probarlo no quema ni
        # gasta intentos del reto vigente.
        resp = self.call("persistence_erase",
                         self.confirmed(params, old_id, old_code))
        self.assertEqual(resp["error"], "confirmation_invalid")
        self.assertEqual(self.executed, [])
        with agentd._CHALLENGE_LOCK:
            self.assertEqual(
                agentd._CHALLENGES[new_id].attempts_left,
                agentd.CONFIRM_MAX_ATTEMPTS)
        resp = self.call("persistence_erase",
                         self.confirmed(params, new_id, new_code))
        self.assertTrue(resp["ok"], resp)
        self.assertEqual(self.executed,
                         [("persistence_erase", params)])

    def test_consumed_code_does_not_authorize_fresh_challenge(self):
        params = {"enabled": True}
        challenge_id, code = self.issue("gps_set", params)
        resp = self.call("gps_set",
                         self.confirmed(params, challenge_id, code))
        self.assertTrue(resp["ok"], resp)
        # Reto nuevo (id nuevo): el código viejo no vale para él,
        # porque el digest liga código e id. Reemitir hasta que el
        # código nuevo difiera del viejo (colisión despreciable,
        # pero el test no debe depender de la suerte).
        fresh_id, fresh_code = self.issue("gps_set", params)
        for _ in range(10):
            if fresh_code != code:
                break
            fresh_id, fresh_code = self.issue("gps_set", params)
        self.assertNotEqual(fresh_code, code)
        resp = self.call("gps_set",
                         self.confirmed(params, fresh_id, code))
        self.assertEqual(resp["error"], "confirmation_invalid")
        self.assertEqual(len(self.executed), 1)
        # Ligadura correcta + código erróneo solo gasta un intento:
        # el código bueno del reto nuevo sigue funcionando.
        with agentd._CHALLENGE_LOCK:
            self.assertEqual(
                agentd._CHALLENGES[fresh_id].attempts_left,
                agentd.CONFIRM_MAX_ATTEMPTS - 1)
        resp = self.call("gps_set",
                         self.confirmed(params, fresh_id, fresh_code))
        self.assertTrue(resp["ok"], resp)
        self.assertEqual(len(self.executed), 2)

    def test_malformed_or_fabricated_replay_does_not_burn_challenge(self):
        params = {"enabled": True}
        challenge_id, code = self.issue("bluetooth_set", params)
        attempts = [
            # Solo uno de los dos campos.
            dict(params, challenge_id=challenge_id),
            dict(params, confirm_code=code),
            # Tipos que no son str.
            dict(params, challenge_id=1234, confirm_code=code),
            dict(params, challenge_id=challenge_id, confirm_code=1234),
            dict(params, challenge_id=None, confirm_code=code),
            # Id fabricado con el código correcto.
            dict(params, challenge_id="0" * 32, confirm_code=code),
        ]
        for attempt in attempts:
            resp = self.call("bluetooth_set", attempt)
            self.assertFalse(resp["ok"], resp)
            self.assertEqual(resp["error"], "confirmation_invalid")
        self.assertEqual(self.executed, [])
        # Ningún intento malformado tocó el reto genuino.
        with agentd._CHALLENGE_LOCK:
            self.assertEqual(
                agentd._CHALLENGES[challenge_id].attempts_left,
                agentd.CONFIRM_MAX_ATTEMPTS)
        resp = self.call("bluetooth_set",
                         self.confirmed(params, challenge_id, code))
        self.assertTrue(resp["ok"], resp)
        self.assertEqual(self.executed, [("bluetooth_set", params)])


class ExpirationTests(ConfirmationLifecycleTestCase):
    def test_ttl_is_90_seconds_from_issue_and_reported(self):
        issued_at = 1_000_000.0
        with mock.patch.object(agentd.time, "monotonic",
                               return_value=issued_at):
            resp = self.call("camera_set", {"enabled": True})
        self.assertEqual(resp["error"], "confirmation_required")
        self.assertEqual(agentd.CONFIRM_TTL_SECONDS, 90.0)
        self.assertEqual(resp["data"]["expires_in"], 90)
        challenge_id = resp["data"]["challenge_id"]
        with agentd._CHALLENGE_LOCK:
            self.assertEqual(
                agentd._CHALLENGES[challenge_id].expires_at,
                issued_at + agentd.CONFIRM_TTL_SECONDS)

    def test_valid_until_but_not_at_the_expiry_instant(self):
        params = {"enabled": True}
        expiry = time.monotonic() + 3600.0

        # Un instante antes de caducar: todavía autoriza.
        challenge_id, code = self.issue("camera_set", params)
        with agentd._CHALLENGE_LOCK:
            agentd._CHALLENGES[challenge_id].expires_at = expiry
        with mock.patch.object(agentd.time, "monotonic",
                               return_value=expiry - 0.001):
            resp = self.call(
                "camera_set",
                self.confirmed(params, challenge_id, code))
        self.assertTrue(resp["ok"], resp)
        self.assertEqual(self.executed, [("camera_set", params)])

        # En el instante exacto de expiración ya está caducado, se
        # borra, y reintentarlo ya es inválido (no "expired" otra vez
        # ni, desde luego, una ejecución).
        self.reset_challenges()
        self.executed.clear()
        challenge_id, code = self.issue("camera_set", params)
        with agentd._CHALLENGE_LOCK:
            agentd._CHALLENGES[challenge_id].expires_at = expiry
        with mock.patch.object(agentd.time, "monotonic",
                               return_value=expiry):
            resp = self.call(
                "camera_set",
                self.confirmed(params, challenge_id, code))
        self.assertEqual(resp["error"], "confirmation_expired")
        self.assertEqual(self.executed, [])
        self.assertEqual(self.stored_ids(), set())
        resp = self.call("camera_set",
                         self.confirmed(params, challenge_id, code))
        self.assertEqual(resp["error"], "confirmation_invalid")
        self.assertEqual(self.executed, [])

    def test_expired_code_never_executes_and_fresh_challenge_recovers(self):
        params = {"confirm": "BORRAR"}
        challenge_id, code = self.issue("persistence_erase", params)
        with agentd._CHALLENGE_LOCK:
            agentd._CHALLENGES[challenge_id].expires_at = \
                time.monotonic() - 1.0
        resp = self.call("persistence_erase",
                         self.confirmed(params, challenge_id, code))
        self.assertEqual(resp["error"], "confirmation_expired")
        self.assertEqual(self.executed, [])
        # Caducar no deja la acción bloqueada: reto nuevo, código
        # nuevo, ejecución única.
        fresh_id, fresh_code = self.issue("persistence_erase", params)
        resp = self.call("persistence_erase",
                         self.confirmed(params, fresh_id, fresh_code))
        self.assertTrue(resp["ok"], resp)
        self.assertEqual(self.executed,
                         [("persistence_erase", params)])

    def test_expiry_is_checked_before_code_and_action_and_deletes(self):
        params = {"enabled": True}
        # Código correcto pero acción distinta sobre un reto caducado:
        # manda la expiración, y el reto desaparece igualmente.
        challenge_id, code = self.issue("camera_set", params)
        with agentd._CHALLENGE_LOCK:
            agentd._CHALLENGES[challenge_id].expires_at = 0.0
        resp = self.call("mic_set",
                         self.confirmed(params, challenge_id, code))
        self.assertEqual(resp["error"], "confirmation_expired")
        self.assertEqual(self.stored_ids(), set())
        resp = self.call("camera_set",
                         self.confirmed(params, challenge_id, code))
        self.assertEqual(resp["error"], "confirmation_invalid")
        self.assertEqual(self.executed, [])

        # Código erróneo sobre un reto caducado: también "expired",
        # sin gastar intentos de ningún reto vivo.
        self.reset_challenges()
        challenge_id, code = self.issue("camera_set", params)
        wrong = "AAAA-AAAA" if code != "AAAA-AAAA" else "BBBB-BBBB"
        with agentd._CHALLENGE_LOCK:
            agentd._CHALLENGES[challenge_id].expires_at = 0.0
        resp = self.call("camera_set",
                         self.confirmed(params, challenge_id, wrong))
        self.assertEqual(resp["error"], "confirmation_expired")
        self.assertEqual(self.stored_ids(), set())
        self.assertEqual(self.executed, [])

    def test_issuing_another_challenge_purges_expired_ones(self):
        params = {"enabled": True}
        stale_id, stale_code = self.issue("camera_set", params)
        with agentd._CHALLENGE_LOCK:
            agentd._CHALLENGES[stale_id].expires_at = \
                time.monotonic() - 1.0
        # Emitir para otra acción purga el caducado (no lo sustituye:
        # eso solo pasa con la misma acción y uid).
        live_id, live_code = self.issue("mic_set", params)
        self.assertEqual(self.stored_ids(), {live_id})
        resp = self.call("camera_set",
                         self.confirmed(params, stale_id, stale_code))
        # Ya purgado: inválido, no expirado.
        self.assertEqual(resp["error"], "confirmation_invalid")
        resp = self.call("mic_set",
                         self.confirmed(params, live_id, live_code))
        self.assertTrue(resp["ok"], resp)
        self.assertEqual(self.executed, [("mic_set", params)])

    def test_wall_clock_jump_does_not_expire_challenge(self):
        # La expiración usa el reloj monotónico: mover el reloj de
        # pared (NTP, ajuste manual) ni caduca ni revive retos.
        params = {"enabled": True}
        challenge_id, code = self.issue("gps_set", params)
        far_future = time.time() + 10 * 365 * 24 * 3600
        with mock.patch.object(agentd.time, "time",
                               return_value=far_future):
            resp = self.call(
                "gps_set",
                self.confirmed(params, challenge_id, code))
        self.assertTrue(resp["ok"], resp)
        self.assertEqual(self.executed, [("gps_set", params)])


class DifferentActionTests(ConfirmationLifecycleTestCase):
    def test_sensor_code_does_not_enable_another_sensor_and_burns(self):
        # Mismos parámetros {"enabled": True} en las cuatro: solo la
        # acción distingue los retos, y aun así no se transfieren.
        pairs = [("camera_set", "mic_set"),
                 ("mic_set", "gps_set"),
                 ("gps_set", "bluetooth_set"),
                 ("bluetooth_set", "camera_set")]
        params = {"enabled": True}
        for issued_for, attempted in pairs:
            with self.subTest(issued_for=issued_for,
                              attempted=attempted):
                self.reset_challenges()
                self.executed.clear()
                challenge_id, code = self.issue(issued_for, params)
                resp = self.call(
                    attempted,
                    self.confirmed(params, challenge_id, code))
                self.assertEqual(resp["error"],
                                 "confirmation_invalid")
                # Ligadura rota = quemado al instante, sin esperar a
                # agotar los intentos: ni la acción original puede
                # ya usar ese código.
                self.assertEqual(self.stored_ids(), set())
                resp = self.call(
                    issued_for,
                    self.confirmed(params, challenge_id, code))
                self.assertEqual(resp["error"],
                                 "confirmation_invalid")
                self.assertEqual(self.executed, [])

    def test_destructive_challenge_does_not_transfer(self):
        erase = {"confirm": "BORRAR"}
        prune = {"confirm": "PODAR",
                 "dest_dir": "/media/amnesia/USB", "keep": 3}
        cases = [
            ("persistence_erase", erase, "backup_prune", prune),
            ("backup_prune", prune, "persistence_erase", erase),
            # Bajar el firewall tampoco hereda un reto de cámara.
            ("camera_set", {"enabled": True},
             "firewall_set", {"mode": "normal"}),
        ]
        for issued_for, issued_params, attempted, attempt_params \
                in cases:
            with self.subTest(issued_for=issued_for,
                              attempted=attempted):
                self.reset_challenges()
                self.executed.clear()
                challenge_id, code = self.issue(issued_for,
                                                issued_params)
                resp = self.call(
                    attempted,
                    self.confirmed(attempt_params, challenge_id,
                                   code))
                self.assertEqual(resp["error"],
                                 "confirmation_invalid")
                self.assertEqual(self.stored_ids(), set())
                resp = self.call(
                    issued_for,
                    self.confirmed(issued_params, challenge_id, code))
                self.assertEqual(resp["error"],
                                 "confirmation_invalid")
                self.assertEqual(self.executed, [])

    def test_challenges_for_different_actions_coexist(self):
        # Emitir para otra acción no sustituye el reto anterior:
        # ambos siguen vivos y cada uno autoriza solo lo suyo, en
        # cualquier orden y una sola vez.
        params = {"enabled": True}
        camera_id, camera_code = self.issue("camera_set", params)
        mic_id, mic_code = self.issue("mic_set", params)
        self.assertEqual(self.stored_ids(), {camera_id, mic_id})
        resp = self.call("mic_set",
                         self.confirmed(params, mic_id, mic_code))
        self.assertTrue(resp["ok"], resp)
        resp = self.call("camera_set",
                         self.confirmed(params, camera_id,
                                        camera_code))
        self.assertTrue(resp["ok"], resp)
        self.assertEqual(self.executed,
                         [("mic_set", params),
                          ("camera_set", params)])
        for action, challenge_id, code in (
                ("camera_set", camera_id, camera_code),
                ("mic_set", mic_id, mic_code)):
            resp = self.call(action,
                             self.confirmed(params, challenge_id,
                                            code))
            self.assertEqual(resp["error"], "confirmation_invalid")
        self.assertEqual(len(self.executed), 2)

    def test_benign_or_unknown_action_does_not_consume_challenge(self):
        params = {"enabled": True}
        challenge_id, code = self.issue("camera_set", params)
        # Acción no confirmable: los campos de confirmación ni
        # siquiera son parámetros válidos; el reto queda intacto.
        resp = self.call("status",
                         {"challenge_id": challenge_id,
                          "confirm_code": code})
        self.assertFalse(resp["ok"], resp)
        self.assertIn("unknown parameter", resp["error"])
        # Dirección benigna de otra acción (apagar el micrófono): se
        # ejecuta sin reto, los campos se retiran antes de la acción
        # y el reto de la cámara no se consume ni se quema.
        resp = self.call("mic_set",
                         self.confirmed({"enabled": False},
                                        challenge_id, code))
        self.assertTrue(resp["ok"], resp)
        self.assertEqual(self.executed,
                         [("mic_set", {"enabled": False})])
        with agentd._CHALLENGE_LOCK:
            self.assertEqual(
                agentd._CHALLENGES[challenge_id].attempts_left,
                agentd.CONFIRM_MAX_ATTEMPTS)
        resp = self.call("camera_set",
                         self.confirmed(params, challenge_id, code))
        self.assertTrue(resp["ok"], resp)
        self.assertEqual(self.executed,
                         [("mic_set", {"enabled": False}),
                          ("camera_set", params)])


if __name__ == "__main__":
    unittest.main()
