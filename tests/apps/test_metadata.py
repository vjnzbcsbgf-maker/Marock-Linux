# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Tests for Marock Metadatos (marock-metadata). Stdlib only."""
import configparser
import importlib.util
import io
import json
import os
import struct
import tempfile
import unittest
import zipfile
import zlib
from contextlib import redirect_stderr, redirect_stdout

ROOT = os.path.join(os.path.dirname(__file__), "..", "..")
BIN = os.path.join(ROOT, "apps", "rootfs", "usr", "local", "bin",
                   "marock-metadata")
DESKTOP = os.path.join(ROOT, "apps", "rootfs", "usr", "share",
                       "applications", "marock-metadata.desktop")

_spec = importlib.util.spec_from_loader(
    "marock_metadata",
    importlib.machinery.SourceFileLoader("marock_metadata", BIN))
meta = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(meta)


# --- constructores de archivos sintéticos ---------------------------

def make_tiff_with_gps():
    # II, magic 42, IFD0 en 8: Make + puntero GPS; GPS IFD después.
    make = b"Canon\x00"
    # layout: header 8 | IFD0 2+2*12+4=30 (8..38) | make (38..44)
    #         | GPS IFD 2+2*12+4=30 (44..74)
    ifd0 = struct.pack("<H", 2)
    ifd0 += struct.pack("<HHI", 0x010F, 2, len(make)) \
        + struct.pack("<I", 38)
    ifd0 += struct.pack("<HHI", 0x8825, 4, 1) + struct.pack("<I", 44)
    ifd0 += struct.pack("<I", 0)
    gps = struct.pack("<H", 2)
    gps += struct.pack("<HHI", 0x0001, 2, 2) + b"N\x00\x00\x00"
    gps += struct.pack("<HHI", 0x0002, 5, 3) + struct.pack("<I", 74)
    gps += struct.pack("<I", 0)
    return b"II*\x00" + struct.pack("<I", 8) + ifd0 + make + gps \
        + b"\x00" * 24


def jpeg_segment(marker, payload):
    return b"\xff" + bytes([marker]) + struct.pack(
        ">H", len(payload) + 2) + payload


def make_jpeg():
    scan = b"\x11\x22\x33\xff\x00\x44"  # datos de imagen + stuffing
    return (
        b"\xff\xd8"
        + jpeg_segment(0xE0, b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01"
                       b"\x00\x00")
        + jpeg_segment(0xE1, b"Exif\x00\x00" + make_tiff_with_gps())
        + jpeg_segment(0xE1, b"http://ns.adobe.com/xap/1.0/\x00"
                       b"<x:xmpmeta>autor</x:xmpmeta>")
        + jpeg_segment(0xFE, b"foto de Mario en Mazatlan")
        + jpeg_segment(0xDB, b"\x00" + bytes(range(64)))  # DQT
        + b"\xff\xda" + struct.pack(">H", 8) + b"\x01\x01\x00\x00"
        + b"\x3f\x00" + scan + b"\xff\xd9")


def png_chunk(ctype, payload):
    return struct.pack(">I", len(payload)) + ctype + payload \
        + struct.pack(">I", zlib.crc32(ctype + payload) & 0xFFFFFFFF)


def make_png():
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr)
            + png_chunk(b"tEXt", b"Author\x00Mario")
            + png_chunk(b"tIME", struct.pack(">HBBBBB", 2026, 12, 17,
                                             16, 0, 0))
            + png_chunk(b"IDAT", zlib.compress(b"\x00\xff\xff\xff"))
            + png_chunk(b"IEND", b""))


def make_gif():
    return (b"GIF89a" + struct.pack("<HHBB", 1, 1, 0, 0) + b"\x00"
            + b"\x21\xf9\x04\x00\x00\x00\x00\x00"          # GCE
            + b"\x21\xfe\x0bsecreto gps\x00"               # comentario
            + b"\x2c" + struct.pack("<HHHHB", 0, 0, 1, 1, 0)
            + b"\x02\x02\x44\x01\x00"                      # imagen
            + b"\x3b")


def make_pdf():
    return (b"%PDF-1.4\n1 0 obj<</Author (Mario Soto) "
            b"/Creator (Word) /CreationDate (D:20261217)>>endobj\n"
            b"2 0 obj<</Type/Metadata>>stream\n"
            b"<x:xmpmeta><rdf>autor</rdf></x:xmpmeta>\nendstream\n"
            b"%%EOF\n%%EOF\n")


def make_docx():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("docProps/core.xml",
                    "<cp:coreProperties><dc:creator>Mario"
                    "</dc:creator></cp:coreProperties>")
        zf.writestr("docProps/thumbnail.jpeg", b"\xff\xd8\xff")
        zf.writestr("word/document.xml", "<w:document>hola"
                    "</w:document>")
    return buf.getvalue()


def make_mp3():
    frame = b"TIT2" + struct.pack(">I", 5) + b"\x00\x00" \
        + b"\x00Hola"
    tag = b"ID3\x03\x00\x00" + bytes([
        (len(frame) >> 21) & 0x7F, (len(frame) >> 14) & 0x7F,
        (len(frame) >> 7) & 0x7F, len(frame) & 0x7F]) + frame
    audio = b"\xff\xfb\x90\x00" + b"\x00" * 100
    v1 = b"TAG" + b"Titulo".ljust(125, b"\x00")
    return tag + audio + v1


def flac_block(btype, payload, last=False):
    return bytes([(0x80 if last else 0) | btype]) \
        + struct.pack(">I", len(payload))[1:] + payload


def make_flac():
    vendor = b"reference libFLAC"
    comment = b"ARTIST=Mario"
    vc = struct.pack("<I", len(vendor)) + vendor \
        + struct.pack("<I", 1) + struct.pack("<I", len(comment)) \
        + comment
    return (b"fLaC" + flac_block(0, b"\x00" * 34)
            + flac_block(4, vc) + flac_block(6, b"\x00" * 20)
            + flac_block(1, b"\x00" * 8, last=True)
            + b"\xff\xf8audio")


def make_wav():
    def chunk(cid, payload):
        pad = b"\x00" if len(payload) & 1 else b""
        return cid + struct.pack("<I", len(payload)) + payload + pad
    fmt = chunk(b"fmt ", struct.pack("<HHIIHH", 1, 1, 8000, 16000,
                                     2, 16))
    info = chunk(b"LIST", b"INFO" + chunk(b"IART", b"Mario\x00"))
    data = chunk(b"data", b"\x00\x00" * 10)
    body = b"WAVE" + fmt + info + data
    return b"RIFF" + struct.pack("<I", len(body)) + body


# --- inspección ------------------------------------------------------

class InspectTests(unittest.TestCase):
    def kinds(self, data):
        fmt, findings = meta.inspect_bytes(data)
        return fmt, {f["kind"]: f for f in findings}

    def test_jpeg_gps_critical(self):
        fmt, found = self.kinds(make_jpeg())
        self.assertEqual(fmt, "jpeg")
        self.assertEqual(found["gps"]["severity"], "critical")
        self.assertIn("Canon", found["device"]["detail"])
        self.assertIn("xmp", found)
        self.assertIn("comment", found)

    def test_png_author_and_time(self):
        fmt, found = self.kinds(make_png())
        self.assertEqual(fmt, "png")
        self.assertEqual(found["text"]["severity"], "high")
        self.assertIn("datetime", found)

    def test_gif_comment(self):
        fmt, found = self.kinds(make_gif())
        self.assertEqual(fmt, "gif")
        self.assertIn("comment", found)

    def test_pdf_info_xmp_revisions(self):
        fmt, findings = meta.inspect_bytes(make_pdf())
        found = {f["kind"]: f for f in findings}
        self.assertEqual(fmt, "pdf")
        self.assertIn("Mario Soto", str(findings))
        self.assertIn("xmp", found)
        self.assertIn("pdf-revisions", found)

    def test_docx_core_and_thumbnail(self):
        fmt, found = self.kinds(make_docx())
        self.assertEqual(fmt, "zip-office")
        self.assertIn("Mario", found["office-meta"]["detail"])
        self.assertIn("thumbnail", found)

    def test_mp3_id3_both(self):
        fmt, findings = meta.inspect_bytes(make_mp3())
        self.assertEqual(fmt, "mp3")
        self.assertEqual(len([f for f in findings
                              if f["kind"] == "id3"]), 2)
        self.assertIn("TIT2", findings[0]["detail"])

    def test_flac_comment_and_picture(self):
        fmt, found = self.kinds(make_flac())
        self.assertEqual(fmt, "flac")
        self.assertIn("ARTIST", found["vorbis-comment"]["detail"])
        self.assertIn("picture", found)

    def test_wav_info(self):
        fmt, found = self.kinds(make_wav())
        self.assertEqual(fmt, "wav")
        self.assertIn("riff-info", found)

    def test_unknown_is_honest(self):
        fmt, findings = meta.inspect_bytes(b"\x00\x01\x02\x03")
        self.assertEqual(fmt, "unknown")
        self.assertIn("no se puede afirmar", findings[0]["detail"])

    def test_extension_not_trusted(self):
        # Magic bytes mandan: un PNG se detecta aunque se llame .jpg
        self.assertEqual(meta.detect_format(make_png()), "png")


# --- limpieza pura ---------------------------------------------------

class CleanPureTests(unittest.TestCase):
    def assert_clean(self, data):
        fmt, _ = meta.inspect_bytes(data)
        cleaned = meta.clean_bytes(data, fmt)
        _f, after = meta.inspect_bytes(cleaned)
        bad = [f for f in after
               if meta.SEVERITY_ORDER[f["severity"]] >= 2]
        self.assertEqual(bad, [], "quedan: %s" % bad)
        return cleaned

    def test_jpeg(self):
        cleaned = self.assert_clean(make_jpeg())
        self.assertNotIn(b"Exif", cleaned)
        self.assertNotIn(b"Mazatlan", cleaned)
        self.assertIn(b"JFIF", cleaned)          # APP0 conservado
        self.assertIn(b"\x11\x22\x33\xff\x00\x44", cleaned)  # scan
        self.assertTrue(cleaned.endswith(b"\xff\xd9"))

    def test_png(self):
        cleaned = self.assert_clean(make_png())
        self.assertNotIn(b"Mario", cleaned)
        self.assertIn(b"IDAT", cleaned)
        self.assertIn(b"IEND", cleaned)

    def test_gif(self):
        cleaned = self.assert_clean(make_gif())
        self.assertNotIn(b"secreto", cleaned)
        self.assertIn(b"\x21\xf9", cleaned)      # GCE conservado
        self.assertTrue(cleaned.endswith(b"\x3b"))

    def test_pdf_same_length(self):
        data = make_pdf()
        cleaned = meta.clean_bytes(data, "pdf")
        self.assertEqual(len(cleaned), len(data))  # xref válido
        self.assertNotIn(b"Mario Soto", cleaned)
        self.assertNotIn(b"autor", cleaned)

    def test_docx(self):
        cleaned = self.assert_clean(make_docx())
        zf = zipfile.ZipFile(io.BytesIO(cleaned))
        self.assertNotIn("docProps/thumbnail.jpeg", zf.namelist())
        self.assertNotIn(b"Mario", zf.read("docProps/core.xml"))
        self.assertIn(b"hola", zf.read("word/document.xml"))
        for item in zf.infolist():
            self.assertEqual(item.date_time[:3], (2000, 1, 1))

    def test_mp3(self):
        cleaned = self.assert_clean(make_mp3())
        self.assertTrue(cleaned.startswith(b"\xff\xfb"))
        self.assertNotIn(b"TAG", cleaned[-128:])

    def test_flac(self):
        cleaned = self.assert_clean(make_flac())
        self.assertNotIn(b"Mario", cleaned)
        self.assertIn(b"\xff\xf8audio", cleaned)
        # último bloque metadata marcado como last
        self.assertEqual(cleaned[4] & 0x7F, 0)  # STREAMINFO primero

    def test_wav(self):
        cleaned = self.assert_clean(make_wav())
        self.assertNotIn(b"Mario", cleaned)
        riff_size = struct.unpack_from("<I", cleaned, 4)[0]
        self.assertEqual(riff_size, len(cleaned) - 8)
        self.assertIn(b"data", cleaned)


# --- limpieza de archivos / motores ---------------------------------

class CleanFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, name, data):
        path = os.path.join(self.tmp.name, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def test_copy_default_original_untouched(self):
        path = self.write("foto.jpg", make_jpeg())
        res = meta.clean_file(path)
        self.assertEqual(res["output"],
                         os.path.join(self.tmp.name,
                                      "foto.clean.jpg"))
        self.assertTrue(res["verified_clean"])
        with open(path, "rb") as fh:
            self.assertIn(b"Exif", fh.read())  # original intacto
        self.assertEqual(int(os.stat(res["output"]).st_mtime),
                         meta.NORMALIZED_MTIME)

    def test_in_place(self):
        path = self.write("foto.jpg", make_jpeg())
        res = meta.clean_file(path, in_place=True)
        self.assertEqual(res["output"], path)
        with open(path, "rb") as fh:
            self.assertNotIn(b"Exif", fh.read())

    def test_in_place_symlink_refused(self):
        path = self.write("foto.jpg", make_jpeg())
        link = os.path.join(self.tmp.name, "link.jpg")
        os.symlink(path, link)
        with self.assertRaises(ValueError):
            meta.clean_file(link, in_place=True)

    def test_tiff_without_exiftool_honest_error(self):
        path = self.write("scan.tiff", make_tiff_with_gps())
        with self.assertRaises(ValueError) as ctx:
            meta.clean_file(path, which=lambda _n: None)
        self.assertIn("exiftool", str(ctx.exception))
        self.assertFalse(os.path.exists(
            meta.clean_output_path(path)))

    def test_tiff_with_exiftool_mock(self):
        path = self.write("scan.tiff", make_tiff_with_gps())
        calls = []

        def runner(cmd):
            calls.append(cmd)
            # simula exiftool dejando un TIFF sin GPS
            with open(cmd[-1], "wb") as fh:
                fh.write(b"II*\x00" + struct.pack("<I", 8)
                         + struct.pack("<H", 0)
                         + struct.pack("<I", 0))
            return 0, "", ""

        res = meta.clean_file(path, runner=runner,
                              which=lambda _n: "/usr/bin/exiftool")
        self.assertEqual(res["engine"], "exiftool")
        self.assertEqual(calls[0][:3],
                         ["exiftool", "-all=", "-overwrite_original"])
        self.assertTrue(res["verified_clean"])

    def test_pure_engine_rejects_unsupported(self):
        path = self.write("video.mp4",
                          b"\x00\x00\x00\x18ftypisom" + b"\x00" * 32)
        with self.assertRaises(ValueError):
            meta.clean_file(path, engine="pure")


# --- CLI / desktop ---------------------------------------------------

class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "foto.jpg")
        with open(self.path, "wb") as fh:
            fh.write(make_jpeg())

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = meta.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_inspect_and_fail_on_findings(self):
        rc, out, _ = self.run_cli(["inspect", self.path])
        self.assertEqual(rc, 0)
        self.assertIn("GPS", out)
        rc, _o, _e = self.run_cli(
            ["inspect", "--fail-on-findings", self.path])
        self.assertEqual(rc, 1)

    def test_inspect_json(self):
        rc, out, _ = self.run_cli(["inspect", "--json", self.path])
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertEqual(data[0]["max_severity"], "critical")

    def test_clean_cli(self):
        rc, out, _ = self.run_cli(["clean", self.path])
        self.assertEqual(rc, 0)
        self.assertIn("verificado limpio", out)
        self.assertTrue(os.path.exists(
            meta.clean_output_path(self.path)))

    def test_help_without_gtk(self):
        out = io.StringIO()
        with redirect_stdout(out):
            with self.assertRaises(SystemExit) as ctx:
                meta.main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("metadatos", out.getvalue().lower())

    def test_desktop_entry(self):
        parser = configparser.ConfigParser(interpolation=None)
        parser.optionxform = str
        parser.read(DESKTOP, encoding="utf-8")
        entry = parser["Desktop Entry"]
        self.assertEqual(entry["Exec"], "/usr/bin/python3 -I "
                         "/usr/local/bin/marock-metadata")
        self.assertEqual(entry["Type"], "Application")
        self.assertIn("Name[en]", entry)
        self.assertIn("Comment[en]", entry)
        self.assertIn("Security", entry["Categories"])


if __name__ == "__main__":
    unittest.main()
