# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Tests estáticos de accesibilidad GUI (71/80).

Sin Gtk/display: parsean el AST de cada GUI y comprueban que
1. todo botón/check con etiqueta literal lleva mnemónico ``_X``
   (salvo botones repetidos por fila/tarjeta, que en su lugar deben
   llevar nombre accesible con contexto: «Aplicar perfil X»);
2. los botones de diálogo (``add_buttons``) llevan mnemónico;
3. cada control sin etiqueta propia (Entry/Spin/Combo/TreeView/
   Switch/TextView/ProgressBar/FileChooserButton) tiene cobertura
   de nombre accesible o etiqueta con mnemónico en el mismo archivo
   (los helpers cuentan una vez: cubren todas sus instancias);
4. nadie usa ``set_property("accessible-name", ...)``: es Gtk4 y en
   Gtk3 puede lanzar; lo correcto es ``get_accessible().set_name``.
"""
import ast
import pathlib
import re
import unittest

BIN = (pathlib.Path(__file__).resolve().parents[2]
       / "apps" / "rootfs" / "usr" / "local" / "bin")
GUIS = sorted(p for p in BIN.glob("marock-*")
              if not p.suffix and p.name != "marock-run")
# Botones repetidos (uno por tarjeta/fila): un mnemónico repetido
# sería peor; exigen nombre accesible con contexto.
REPEATED = {"Aplicar", "Borrar", "Quitar", "Abrir"}
UNLABELED = re.compile(
    r"Gtk\.(Entry|SpinButton|ComboBoxText|TreeView|Switch|TextView"
    r"|ProgressBar|FileChooserButton)\b")


def literal_labels(tree):
    """Etiquetas literales de Button/CheckButton y add_buttons."""
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = ast.unparse(node.func)
        if func in ("Gtk.Button", "Gtk.CheckButton"):
            for kw in node.keywords:
                if kw.arg == "label" and isinstance(
                        kw.value, ast.Constant):
                    out.append(kw.value.value)
        elif func.endswith("add_buttons"):
            out += [a.value for a in node.args
                    if isinstance(a, ast.Constant)
                    and isinstance(a.value, str)]
    return out


class TestGuiAccessibility(unittest.TestCase):
    def test_guis_exist(self):
        self.assertGreaterEqual(len(GUIS), 9)

    def test_literal_buttons_have_mnemonic(self):
        for path in GUIS:
            src = path.read_text(encoding="utf-8")
            for label in literal_labels(ast.parse(src)):
                if label in REPEATED:
                    self.assertIn(
                        'get_accessible().set_name(\n', src,
                        "%s: «%s» repetido sin nombre accesible"
                        % (path.name, label))
                    continue
                self.assertRegex(
                    label, r"_[A-Za-zÁÉÍÓÚÑáéíóúñ]",
                    "%s: botón sin mnemónico: %r" % (path.name, label))

    def test_no_gtk4_accessible_name_property(self):
        for path in GUIS:
            src = path.read_text(encoding="utf-8")
            self.assertNotIn('set_property("accessible-name"', src,
                             path.name)
            self.assertNotIn("set_property('accessible-name'", src,
                             path.name)

    def test_unlabeled_controls_have_accessible_coverage(self):
        for path in GUIS:
            src = path.read_text(encoding="utf-8")
            creates = len(UNLABELED.findall(src))
            coverage = (src.count("get_accessible().set_name")
                        + src.count("set_mnemonic_widget"))
            self.assertGreaterEqual(
                coverage, creates,
                "%s: %d controles sin etiqueta, %d nombres/mnemónicos"
                % (path.name, creates, coverage))

    def test_notebook_tabs_have_mnemonic(self):
        # Pestañas literales de Notebook: Label(label="X") junto a
        # append_page debe ser new_with_mnemonic.
        for path in GUIS:
            src = path.read_text(encoding="utf-8")
            for m in re.finditer(
                    r"append_page\([^)]*Gtk\.Label\(label=", src):
                self.fail("%s: pestaña sin mnemónico cerca de %r"
                          % (path.name, src[m.start():m.start() + 60]))


if __name__ == "__main__":
    unittest.main()
