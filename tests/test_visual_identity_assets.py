#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Identidad visual ML: generadores, determinismo y contraste.

Puerta única sobre los assets de identidad (docs/product/brand.md):
wallpapers de ``apps/tools/make-wallpaper.py`` e iconos de
``apps/tools/make-icons.py``. Solo stdlib, sin display ni red.

Qué se fija aquí (y qué no):

* Generador: catálogo de variantes, CLI y rechazo de entradas
  inválidas; PNG 3840x2160 RGB con solo IHDR/IDAT/IEND (sin tIME ni
  texto: ningún metadato del host ni dato por-usuario en la imagen,
  así ninguna variante es única por instalación).
* Determinismo: dos ``--all`` en subprocesos con PYTHONHASHSEED, TZ,
  LANG y umask distintos producen bytes idénticos, modo 0644 y mtime
  fijado por SOURCE_DATE_EPOCH; cambiar SOURCE_DATE_EPOCH cambia el
  mtime, nunca los bytes. Iconos: regenerar == árbol embarcado.
  OJO: el ``marock-ml.png`` del árbol local puede ser el render PIL
  histórico (docs/product/reproducibility.md); el build lo regenera,
  así que se valida la salida del generador, no ese archivo.
* Contraste (WCAG 2.2, luminancia relativa) donde aplica: texto y
  marca ML blancos sobre negro >= 7:1 (AAA), acento cian y señales
  ámbar/verde/gris sobre negro >= 4.5:1 (AA texto), rojo de peligro
  >= 3:1 (objeto gráfico / texto grande; a 4.35:1 NO es AA para
  texto pequeño y no debe usarse así). Excepciones intencionales,
  no fallos: ``stealth`` es ML atenuado sin texto ni acento
  (discreción en público) y la rejilla/marco de ``architecture``
  son decoración sutil; en ambas la marca principal sí se comprueba
  en la medida de su propósito (stealth: gris puro <= 38, sin cian
  ni blanco; architecture: ML/acento sobre su fondo).
"""
import ast
import hashlib
import importlib.machinery
import importlib.util
import os
import re
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
WALLPAPER_TOOL = os.path.join(ROOT, "apps", "tools", "make-wallpaper.py")
ICON_TOOL = os.path.join(ROOT, "apps", "tools", "make-icons.py")
ICON_DIR = os.path.join(
    ROOT, "apps", "rootfs", "usr", "share", "icons",
    "hicolor", "scalable", "apps")
BRAND_MD = os.path.join(ROOT, "docs", "product", "brand.md")
DCONF = os.path.join(
    ROOT, "apps", "rootfs", "etc", "dconf", "db", "local.d", "00-marock")

EXPECTED_VARIANTS = {
    "classic": "marock-ml.png",
    "minimal": "marock-ml-minimal.png",
    "stealth": "marock-ml-stealth.png",
    "architecture": "marock-ml-architecture.png",
    "lockscreen": "marock-ml-lockscreen.png",
}
EPOCH = "1700000000"


def load_module(name, path):
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def hex_rgb(value):
    value = value.lstrip("#")
    return tuple(int(value[i:i + 2], 16) for i in (0, 2, 4))


def contrast_ratio(fg, bg):
    """WCAG 2.2 contrast ratio between two (r, g, b) 0-255 tuples."""
    def luminance(rgb):
        def linear(channel):
            c = channel / 255.0
            return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
        r, g, b = (linear(c) for c in rgb)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b
    hi, lo = sorted((luminance(fg), luminance(bg)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def parse_png(data):
    """Return (chunk_tags, ihdr_tuple, raw_scanlines); CRCs verified."""
    assert data[:8] == b"\x89PNG\r\n\x1a\n", "firma PNG"
    tags, idat, ihdr, pos = [], b"", None, 8
    while pos < len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        tag = data[pos + 4:pos + 8]
        payload = data[pos + 8:pos + 8 + length]
        crc = struct.unpack(
            ">I", data[pos + 8 + length:pos + 12 + length])[0]
        assert crc == zlib.crc32(tag + payload) & 0xFFFFFFFF, tag
        tags.append(tag)
        if tag == b"IHDR":
            ihdr = struct.unpack(">IIBBBBB", payload)
        elif tag == b"IDAT":
            idat += payload
        pos += 12 + length
    assert pos == len(data), "bytes sobrantes tras IEND"
    return tags, ihdr, zlib.decompress(idat)


class WallpaperFacts:
    """Hechos extraídos de un PNG generado; el raw no se retiene."""

    def __init__(self, path):
        with open(path, "rb") as fh:
            self.data = fh.read()
        self.digest = sha256(self.data)
        self.tags, self.ihdr, raw = parse_png(self.data)
        width, height = self.ihdr[0], self.ihdr[1]
        stride = width * 3 + 1
        assert len(raw) == height * stride, "IDAT != H*(1+W*3)"
        self.filters = {raw[y * stride] for y in range(height)}
        rows = [raw[y * stride + 1:(y + 1) * stride]
                for y in range(height)]
        self.pixels = b"".join(rows)
        self.rows = rows
        self.width, self.height = width, height

    def pixel(self, x, y):
        row = self.rows[y]
        return tuple(row[x * 3:x * 3 + 3])

    def plane_max(self, channel):
        return max(self.pixels[channel::3])


def run_wallpaper_all(directory, env_extra, umask):
    env = dict(os.environ)
    env.update(env_extra)
    proc = subprocess.run(
        [sys.executable, WALLPAPER_TOOL, "--all", directory],
        capture_output=True, text=True, env=env, timeout=300,
        preexec_fn=lambda: os.umask(umask))
    assert proc.returncode == 0, proc.stderr
    return proc


class TestWallpaperGenerator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tool = load_module("make_wallpaper_identity", WALLPAPER_TOOL)
        cls._tmp = tempfile.TemporaryDirectory()
        cls.dir_a = os.path.join(cls._tmp.name, "a")
        cls.dir_b = os.path.join(cls._tmp.name, "b")
        # Mismo SOURCE_DATE_EPOCH; todo lo demás que podría filtrarse
        # a los bytes (hash seed, zona horaria, locale, umask) difiere.
        run_wallpaper_all(cls.dir_a, {
            "SOURCE_DATE_EPOCH": EPOCH, "PYTHONHASHSEED": "1",
            "TZ": "UTC", "LANG": "C"}, umask=0o022)
        run_wallpaper_all(cls.dir_b, {
            "SOURCE_DATE_EPOCH": EPOCH, "PYTHONHASHSEED": "424242",
            "TZ": "America/Mazatlan", "LANG": "es_MX.UTF-8"},
            umask=0o077)
        cls.facts = {
            name: WallpaperFacts(os.path.join(cls.dir_a, filename))
            for name, filename in EXPECTED_VARIANTS.items()}

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_catalog_and_cli(self):
        self.assertEqual(
            {name: spec["filename"]
             for name, spec in self.tool.VARIANTS.items()},
            EXPECTED_VARIANTS)
        self.assertEqual(self.tool.DEFAULT_VARIANT, "classic")
        proc = subprocess.run(
            [sys.executable, WALLPAPER_TOOL, "--list-variants"],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        listed = {}
        for line in proc.stdout.strip().splitlines():
            name, filename, description = line.split("\t")
            listed[name] = filename
            self.assertTrue(description.strip(), name)
        self.assertEqual(listed, EXPECTED_VARIANTS)
        for argv in (["--variant", "no-existe"],
                     ["--all", self._tmp.name, "salida.png"],
                     ["--all", self._tmp.name, "--variant", "minimal"]):
            with self.subTest(argv=argv):
                proc = subprocess.run(
                    [sys.executable, WALLPAPER_TOOL] + argv,
                    capture_output=True, text=True, timeout=60)
                self.assertNotEqual(proc.returncode, 0)

    def test_png_structure_no_metadata(self):
        for name, facts in self.facts.items():
            with self.subTest(variant=name):
                # Solo chunks esenciales: sin tIME/tEXt/iTXt/zTXt ni
                # perfil de color del host que rompa la reproducibilidad
                # o filtre datos de la máquina que compiló.
                self.assertEqual(facts.tags, [b"IHDR", b"IDAT", b"IEND"])
                # 3840x2160, 8 bits, RGB (2), sin entrelazado.
                self.assertEqual(facts.ihdr, (3840, 2160, 8, 2, 0, 0, 0))
                self.assertEqual(facts.filters, {0})

    def test_determinism_across_environment(self):
        for filename in EXPECTED_VARIANTS.values():
            with self.subTest(file=filename):
                paths = [os.path.join(d, filename)
                         for d in (self.dir_a, self.dir_b)]
                digests = []
                for path in paths:
                    with open(path, "rb") as fh:
                        digests.append(sha256(fh.read()))
                    stat = os.stat(path)
                    self.assertEqual(stat.st_mode & 0o777, 0o644, path)
                    self.assertEqual(int(stat.st_mtime), int(EPOCH), path)
                self.assertEqual(digests[0], digests[1],
                                 "bytes dependen del entorno")
        # Las variantes son imágenes distintas entre sí.
        self.assertEqual(
            len({f.digest for f in self.facts.values()}),
            len(EXPECTED_VARIANTS))

    def test_source_date_epoch_changes_mtime_not_bytes(self):
        out = os.path.join(self._tmp.name, "otra-fecha.png")
        env = dict(os.environ, SOURCE_DATE_EPOCH="946684800")
        proc = subprocess.run(
            [sys.executable, WALLPAPER_TOOL, out],
            capture_output=True, text=True, env=env, timeout=300)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(out, "rb") as fh:
            self.assertEqual(sha256(fh.read()),
                             self.facts["classic"].digest)
        self.assertEqual(int(os.stat(out).st_mtime), 946684800)

    def test_invalid_inputs_fail_before_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "x.png")
            with self.assertRaises(ValueError):
                self.tool.render(out, "no-existe")
            self.assertFalse(os.path.exists(out))
            with self.assertRaises(ValueError):
                self.tool.render_line("ML!", 100, 10)  # glifo ausente
            env = dict(os.environ, SOURCE_DATE_EPOCH="no-es-numero")
            proc = subprocess.run(
                [sys.executable, WALLPAPER_TOOL, out],
                capture_output=True, text=True, env=env, timeout=60)
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(os.path.exists(out))

    def test_variant_identity_and_palette(self):
        accent = self.tool.ACCENT
        self.assertEqual(accent, (0, 229, 255))  # cian #00e5ff
        # Sondas exactas sobre la línea de acento de cada variante
        # (x fuera del centro: en architecture la rejilla la cruza).
        accent_y = {"classic": 1080 + 588 + 5, "minimal": 1080 + 390 + 5,
                    "architecture": 1080 + 540 + 5, "lockscreen": 1964}
        for name, y in accent_y.items():
            with self.subTest(variant=name):
                self.assertEqual(self.facts[name].pixel(1900, y), accent)
        for name in ("classic", "minimal"):
            facts = self.facts[name]
            with self.subTest(variant=name):
                self.assertEqual(facts.pixel(0, 0), (0, 0, 0))
                self.assertEqual(facts.pixel(3839, 2159), (0, 0, 0))
                # ML blanco presente en cantidad (conteo de patrón;
                # la alineación es irrelevante a esta magnitud).
                self.assertGreater(
                    facts.pixels.count(b"\xff\xff\xff"), 10000)
                self.assertGreater(
                    facts.pixels.count(bytes(accent)), 1000)
        arch = self.facts["architecture"]
        self.assertEqual(arch.pixel(0, 0), (2, 6, 8))       # fondo
        self.assertGreater(arch.pixels.count(b"\xff\xff\xff"), 10000)
        self.assertGreater(arch.pixels.count(bytes((0, 55, 64))), 1000)
        # Lockscreen: mitad superior negra pura (reloj/desbloqueo),
        # ML gris 150 abajo, jamás blanco puro.
        lock = self.facts["lockscreen"]
        self.assertFalse(any(b"".join(lock.rows[:1000])))
        self.assertEqual(lock.plane_max(0), 150)
        self.assertGreater(lock.pixels.count(bytes((150, 150, 150))), 1000)
        # Stealth: solo gris atenuado <= 38, sin acento ni blanco ni
        # wordmark que delate en público; sigue habiendo marca.
        stealth = self.facts["stealth"]
        self.assertEqual(stealth.pixels[0::3], stealth.pixels[1::3])
        self.assertEqual(stealth.pixels[1::3], stealth.pixels[2::3])
        self.assertEqual(stealth.plane_max(0), 38)
        self.assertGreater(
            stealth.pixels.count(bytes((38, 38, 38))), 10000)


class TestIconGenerator(unittest.TestCase):
    def _regen(self, directory):
        proc = subprocess.run(
            [sys.executable, ICON_TOOL, "--out", directory],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = {}
        for name in sorted(os.listdir(directory)):
            with open(os.path.join(directory, name), "rb") as fh:
                out[name] = fh.read()
        return out

    def test_check_and_byte_determinism(self):
        proc = subprocess.run(
            [sys.executable, ICON_TOOL, "--check"],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with tempfile.TemporaryDirectory() as tmp:
            first = self._regen(os.path.join(tmp, "1"))
            second = self._regen(os.path.join(tmp, "2"))
        self.assertEqual(first, second)
        shipped = {}
        for name in sorted(os.listdir(ICON_DIR)):
            if name.endswith(".svg"):
                with open(os.path.join(ICON_DIR, name), "rb") as fh:
                    shipped[name] = fh.read()
        self.assertEqual(first, shipped, "iconos embarcados != generador")
        self.assertEqual(len(set(first.values())), len(first),
                         "iconos duplicados")

    def test_icon_palette_contrast_on_black_tile(self):
        # Todo color no-negro de un icono es objeto gráfico sobre la
        # baldosa negra: mínimo WCAG no-textual 3:1; el glifo blanco
        # además cumple AAA. El rojo (4.35:1) pasa como gráfico, no
        # como texto pequeño.
        for name in sorted(os.listdir(ICON_DIR)):
            if not name.endswith(".svg"):
                continue
            with open(os.path.join(ICON_DIR, name),
                      encoding="utf-8") as fh:
                colors = {c.lower() for c in
                          re.findall(r"#[0-9a-fA-F]{6}", fh.read())}
            with self.subTest(icon=name):
                self.assertIn("#000000", colors)
                self.assertIn("#ffffff", colors)
                for color in colors - {"#000000"}:
                    ratio = contrast_ratio(hex_rgb(color), (0, 0, 0))
                    self.assertGreaterEqual(ratio, 3.0, color)
                self.assertGreaterEqual(
                    contrast_ratio((255, 255, 255), (0, 0, 0)), 7.0)


class TestBrandPaletteContrast(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(BRAND_MD, encoding="utf-8") as fh:
            cls.palette = {
                role.strip(): value.lower()
                for role, value in re.findall(
                    r"^\| ([^|]+) \| `(#[0-9a-fA-F]{6})` \|",
                    fh.read(), re.M)}

    def test_brand_palette_present_and_consistent_with_generators(self):
        self.assertEqual(self.palette, {
            "Marock Black": "#000000",
            "Marock White": "#ffffff",
            "Signal Red": "#e01b24",
            "Signal Amber": "#f5c211",
            "Signal Green": "#2ec27e",
            "Neutral Gray": "#9a9996",
        })
        wallpaper = load_module("make_wallpaper_brand", WALLPAPER_TOOL)
        icons = load_module("make_icons_brand", ICON_TOOL)
        self.assertEqual(wallpaper.BLACK, hex_rgb("#000000"))
        self.assertEqual(wallpaper.WHITE, hex_rgb("#ffffff"))
        self.assertEqual(icons.BLACK, "#000000")
        self.assertEqual(icons.WHITE, "#ffffff")
        self.assertEqual(icons.RED, self.palette["Signal Red"])
        # El acento cian es el mismo en wallpaper e iconos.
        self.assertEqual(wallpaper.ACCENT, hex_rgb(icons.CYAN))

    def test_contrast_on_marock_black(self):
        black = hex_rgb(self.palette["Marock Black"])
        # Texto/marca principal: AAA. Señales de estado y texto
        # secundario sobre el tema oscuro por defecto: AA texto.
        for role, minimum in (("Marock White", 7.0),
                              ("Signal Amber", 4.5),
                              ("Signal Green", 4.5),
                              ("Neutral Gray", 4.5)):
            with self.subTest(role=role):
                ratio = contrast_ratio(
                    hex_rgb(self.palette[role]), black)
                self.assertGreaterEqual(
                    ratio, minimum,
                    "%s %.2f:1 < %.1f:1" % (role, ratio, minimum))
        # Peligro: gráfico/texto grande (>= 3:1). No se exige 4.5:1
        # porque el rojo de marca mide 4.35:1; si algún día se aclara
        # por encima de AA, este test sigue pasando.
        red = contrast_ratio(hex_rgb(self.palette["Signal Red"]), black)
        self.assertGreaterEqual(red, 3.0)
        # Acento cian (fuera de la tabla de brand.md, pero es el acento
        # real de wallpaper/iconos/GUI): AA texto sobre negro y sobre
        # el fondo architecture; negro sobre cian también AA (badges).
        cyan = (0, 229, 255)
        self.assertGreaterEqual(contrast_ratio(cyan, black), 4.5)
        self.assertGreaterEqual(contrast_ratio(cyan, (2, 6, 8)), 4.5)
        self.assertGreaterEqual(contrast_ratio(black, cyan), 4.5)
        self.assertGreaterEqual(
            contrast_ratio((255, 255, 255), (2, 6, 8)), 7.0)
        # ML atenuado de lockscreen: aún AAA sobre negro.
        self.assertGreaterEqual(
            contrast_ratio((150, 150, 150), black), 7.0)


class TestGeneratorPurity(unittest.TestCase):
    """Sin fuentes de no-determinismo ni personalización en el código."""

    FORBIDDEN_IMPORTS = {"random", "time", "datetime", "socket",
                         "urllib", "requests", "PIL", "getpass",
                         "uuid", "secrets"}
    FORBIDDEN_CALLS = {"gethostname", "uname", "getuser", "now",
                       "today", "time", "urandom", "randint", "choice"}

    def test_no_nondeterministic_or_personal_inputs(self):
        for path in (WALLPAPER_TOOL, ICON_TOOL):
            with open(path, encoding="utf-8") as fh:
                tree = ast.parse(fh.read())
            with self.subTest(tool=os.path.basename(path)):
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            self.assertNotIn(
                                alias.name.split(".")[0],
                                self.FORBIDDEN_IMPORTS, alias.name)
                    elif isinstance(node, ast.ImportFrom):
                        self.assertNotIn(
                            (node.module or "").split(".")[0],
                            self.FORBIDDEN_IMPORTS, node.module)
                    elif isinstance(node, ast.Call):
                        func = node.func
                        if isinstance(func, ast.Attribute):
                            self.assertNotIn(func.attr,
                                             self.FORBIDDEN_CALLS,
                                             func.attr)
                            # Única variable de entorno leída:
                            # SOURCE_DATE_EPOCH (mtime, no bytes).
                            if func.attr == "get" and node.args and \
                                    isinstance(node.args[0],
                                               ast.Constant) and \
                                    isinstance(node.args[0].value, str):
                                self.assertEqual(
                                    node.args[0].value,
                                    "SOURCE_DATE_EPOCH")


class TestIdentityWiring(unittest.TestCase):
    def test_dconf_points_at_generated_classic_on_black(self):
        with open(DCONF, encoding="utf-8") as fh:
            text = fh.read()
        uris = re.findall(r"^picture-uri(?:-dark)?='([^']+)'",
                          text, re.M)
        # Fondo claro, fondo oscuro y pantalla de bloqueo: la misma
        # imagen classic que genera el catálogo, sin variante por
        # sesión que revele una elección.
        self.assertEqual(
            set(uris),
            {"file:///usr/share/backgrounds/" +
             EXPECTED_VARIANTS["classic"]})
        self.assertEqual(len(uris), 3)
        self.assertEqual(
            set(re.findall(r"^(?:primary|secondary)-color='([^']+)'",
                           text, re.M)),
            {"#000000"})


if __name__ == "__main__":
    unittest.main()
