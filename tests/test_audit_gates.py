#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""External audit gates: any missing gate means NO-GO. Fail closed.

Some release gates cannot be closed by code, unit tests or QEMU runs in
this tree, no matter how green they are.  They need something from the
outside world: an independent auditor, an offline key ceremony, a MOK
enrolled on the physical Lenovo, physical-hardware evidence, and a
lawyer's legal review (docs/BASELINE.md Amendment v7 item 5;
docs/product/auditoria-producto.md section 3; audits/final-audit.md
Gate P: a BLOCKER that is failed, unknown, untested, or evidenced only
by the implementer's own assertion is NO-GO).

This test encodes exactly that rule, and nothing more:

* ``verdict()`` is GO only when *every* external gate has a recorded
  evidence file.  One missing, empty or malformed evidence file keeps
  the verdict at NO-GO.  There is no partial credit and no waiver by
  assertion: ticking a checkbox in the product audit without the
  evidence file behind it fails here.
* While the verdict is NO-GO, every public surface must keep saying
  so: experimental, not stable, not externally audited, not for sale,
  no checkout.  Quietly dropping the NO-GO wording, or adding an
  affirmative "stable / externally audited / buy now" claim, fails.
* While a gate's evidence is missing, the docs must still admit that
  gate is pending (the per-gate anchors below).  Deleting the
  admission instead of closing the gate fails.

This test does not, and cannot, verify the outside world: it cannot
tell whether an auditor really audited, or whether a fingerprint was
really published on two channels.  It only makes the in-repo record
consistent and fail-closed, so a claim upgrade requires deliberately
adding evidence and deliberately updating the surfaces -- in that
order, reviewed by a human.

Closing a gate (future, deliberate): add ``audits/evidence/<gate>.md``
containing at least::

    gate: <gate-id>
    date: YYYY-MM-DD
    verdict: PASS
    artifact_sha256: <64 hex chars of the audited/tested artifact>
    evidence: <who, where, and how to re-check it independently>

then update the surfaces and the checkboxes to match.  Until all five
exist, the only honest verdict is NO-GO and Marock stays
0.3.0-experimental: free/donations/beta-labelled only, never sold or
described as a finished, stable, externally audited product.

Run:  python3 tests/test_audit_gates.py
      python3 -m unittest tests.test_audit_gates   (from repo root)
"""
import os
import re
import tempfile
import unittest
from dataclasses import dataclass

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


@dataclass(frozen=True)
class Gate:
    """One external gate: evidence file + where docs admit it pending."""

    gate_id: str
    title: str
    evidence: str          # path relative to repo root
    anchors: tuple         # ((relative path, regex), ...) pending admits


# The five gates no in-tree change can close by itself.  Sources:
# BASELINE Amendment v7.5 (physical Lenovo, offline key ceremony,
# external audit, legal review) plus the MOK-signed chain
# (README/BASELINE: protected=false until it exists and is proven).
EXTERNAL_GATES = (
    Gate(
        "external-audit",
        "independent third-party audit report published",
        "audits/evidence/external-audit.md",
        (("README.md", r"not externally audited"),
         ("docs/product/landing-copy.md",
          r"Auditoría externa \| No existe todavía")),
    ),
    Gate(
        "offline-signing-key",
        "offline release-key ceremony, fingerprint on >=2 channels, "
        "signed release metadata",
        "audits/evidence/offline-signing-key.md",
        (("README.md", r"no Marock release signing key exists yet"),
         ("docs/BASELINE.md", r"no real offline key exists yet")),
    ),
    Gate(
        "mok-signed-chain",
        "MOK enrolled and signed boot chain proven on the Lenovo "
        "(protected=false until then)",
        "audits/evidence/mok-signed-chain.md",
        (("docs/BASELINE.md", r"protected=false"),
         ("README.md", r"protected.{0,3} stays false")),
    ),
    Gate(
        "physical-lenovo-evidence",
        "Secure Mode + GNOME evidence on the physical Lenovo, "
        "not QEMU/stubs",
        "audits/evidence/physical-lenovo-evidence.md",
        (("docs/BASELINE.md", r"Physical Lenovo evidence"),
         ("README.md", r"physical Lenovo evidence are still pending")),
    ),
    Gate(
        "legal-review",
        "lawyer-reviewed terms/liability, completed GPL source offer, "
        "trademark/entity/tax/crypto-export review",
        "audits/evidence/legal-review.md",
        (("docs/BASELINE.md", r"legal review remain release gates"),
         ("docs/product/auditoria-producto.md",
          r"redactados por abogado, no por agentes")),
    ),
)

_EVIDENCE_MARKERS = (
    r"^gate:\s*{gate_id}\s*$",
    r"^date:\s*\d{{4}}-\d{{2}}-\d{{2}}\s*$",
    r"^verdict:\s*PASS\s*$",
    r"^artifact_sha256:\s*[0-9a-fA-F]{{64}}\s*$",
    r"^evidence:\s*\S.+$",
)


def evidence_ok(root, gate):
    """True only for a present, complete evidence record for `gate`.

    Missing, empty, or assertion-only files (no date, no PASS, no
    artifact hash, no re-checkable evidence line) do not close a gate.
    """
    path = os.path.join(root, gate.evidence)
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return False
    if len(text.strip()) < 120:
        return False
    return all(
        re.search(marker.format(gate_id=re.escape(gate.gate_id)),
                  text, re.MULTILINE)
        for marker in _EVIDENCE_MARKERS)


def missing_gates(root=ROOT):
    """External gates without valid recorded evidence, in gate order."""
    return [g for g in EXTERNAL_GATES if not evidence_ok(root, g)]


def verdict(root=ROOT):
    """("GO", []) only if every external gate is evidenced, else NO-GO."""
    missing = missing_gates(root)
    return ("NO-GO", missing) if missing else ("GO", [])


def read_norm(root, relpath):
    """File text with whitespace/block-quote markers collapsed.

    Line wraps and ``>`` quote markers between wrapped lines must not
    break a phrase match.
    """
    with open(os.path.join(root, relpath), encoding="utf-8") as fh:
        text = re.sub(r"(?m)^>\s?", "", fh.read())
    return re.sub(r"\s+", " ", text)


# Affirmative claims that are prohibited while NO-GO stands
# (audits/final-audit.md section 4; auditoria-producto.md section 5).
# Patterns are affirmative-only: honest negations ("not stable",
# "sin auditoría externa", "no hay checkout") must not match.
PROHIBITED_CLAIMS = (
    r"Marock( Linux)? (is|es) (now |ya )?(stable|production-ready|"
    r"externally audited|auditado externamente)",
    r"externally audited by\b",
    r"auditado externamente por\b",
    r"independently (audited|verified) by\b",
    r"\bbuy (now|Marock)\b",
    r"\bcomprar ahora\b",
    r"\bcheckout (activo|disponible|abierto)\b",
    r"10/10 (security|seguridad)",
    r"\b\d+\.\d+\.\d+-stable\b",
)

# Public surfaces that must keep carrying the NO-GO status while any
# external gate is missing: (path, required regexes).
NO_GO_SURFACES = (
    ("README.md", (r"0\.3\.0-experimental", r"Not production-ready, not "
                   r"stable, and not externally audited", r"\*\*NO-GO\*\*",
                   r"no paid or premium offer",
                   r"not sold as a finished product")),
    ("SECURITY.md", (r"experimental", r"not production-ready or stable",
                     r"has not completed an external security audit")),
    ("docs/BASELINE.md", (r"0\.3\.0-experimental",
                          r"not stable, not externally audited")),
    ("docs/product/brand.md",
     (r"0\.3\.0-experimental", r'not "stable", not externally audited',
      r"not approved for sale as a finished security product")),
    ("docs/product/landing-copy.md",
     (r"NO-GO para claims de \"stable\"",
      r"sin auditoría independiente",
      r"no hay checkout ni venta oficial hoy")),
    ("audits/final-audit.md", (r"Release verdict: NO-GO",)),
    ("docs/product/auditoria-producto.md",
     (r"NO-GO para vender Marock como producto real",)),
)

# Surfaces scanned for affirmative prohibited claims.  brand.md is
# excluded: it catalogues the prohibited claims in quotes, which is
# the opposite of making them.
CLAIM_SURFACES = ("README.md", "SECURITY.md",
                  "docs/product/landing-copy.md")

# Checkbox items in auditoria-producto.md section 3 that map to an
# external gate: ticking one without evidence behind it is exactly
# the "evidenced only by assertion" case Gate P calls NO-GO.
CHECKBOX_GATES = (
    ("Auditoría externa", "external-audit"),
    ("Clave de firma de releases", "offline-signing-key"),
    ("Secure Boot real", "mok-signed-chain"),
    ("Provisioning + Secure boot en la Lenovo real",
     "physical-lenovo-evidence"),
    ("Responsabilidad", "legal-review"),
)


def parse_checkboxes(text):
    """[(checked_bool, item_text)] for '- [ ]' / '- [x]' list items."""
    items, current = [], None
    for line in text.splitlines():
        match = re.match(r"^- \[( |x|X)\]\s+(.*)$", line)
        if match:
            current = [match.group(1).lower() == "x", match.group(2)]
            items.append(current)
        elif current is not None and line.startswith("  "):
            current[1] += " " + line.strip()
        elif line.strip():
            current = None
    return [(checked, re.sub(r"\s+", " ", body))
            for checked, body in items]


def valid_evidence(gate):
    return (
        "gate: %s\n"
        "date: 2026-12-19\n"
        "verdict: PASS\n"
        "artifact_sha256: %s\n"
        "evidence: independent re-check described here in full\n"
        % (gate.gate_id, "a" * 64))


class TestVerdictLogic(unittest.TestCase):
    """Pure rule: missing external gate(s) => NO-GO, no exceptions."""

    def make_root(self, evidenced_ids):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        for gate in EXTERNAL_GATES:
            if gate.gate_id in evidenced_ids:
                path = os.path.join(td.name, gate.evidence)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(valid_evidence(gate))
        return td.name

    def test_no_evidence_is_no_go_with_all_gates_missing(self):
        result, missing = verdict(self.make_root(set()))
        self.assertEqual(result, "NO-GO")
        self.assertEqual([g.gate_id for g in missing],
                         [g.gate_id for g in EXTERNAL_GATES])

    def test_any_single_missing_gate_is_still_no_go(self):
        all_ids = {g.gate_id for g in EXTERNAL_GATES}
        for gate in EXTERNAL_GATES:
            with self.subTest(missing=gate.gate_id):
                result, missing = verdict(
                    self.make_root(all_ids - {gate.gate_id}))
                self.assertEqual(result, "NO-GO")
                self.assertEqual([g.gate_id for g in missing],
                                 [gate.gate_id])

    def test_all_gates_evidenced_is_the_only_go(self):
        # Logic only: synthetic evidence in a temp dir proves the rule,
        # it does not claim any real gate has closed.
        result, missing = verdict(
            self.make_root({g.gate_id for g in EXTERNAL_GATES}))
        self.assertEqual((result, missing), ("GO", []))

    def test_assertion_only_evidence_does_not_close_a_gate(self):
        gate = EXTERNAL_GATES[0]
        for body in ("", "done, trust me\n",
                     valid_evidence(gate).replace("verdict: PASS",
                                                   "verdict: GO"),
                     valid_evidence(gate).replace("a" * 64, "soon"),
                     valid_evidence(gate).replace(
                         "gate: " + gate.gate_id, "gate: other")):
            with self.subTest(body=body[:24]):
                root = self.make_root(
                    {g.gate_id for g in EXTERNAL_GATES})
                with open(os.path.join(root, gate.evidence), "w",
                          encoding="utf-8") as fh:
                    fh.write(body)
                self.assertEqual(verdict(root)[0], "NO-GO")

    def test_prohibited_claim_detector(self):
        for claim in ("Marock Linux is stable",
                      "Marock es auditado externamente",
                      "externally audited by a third party",
                      "buy now", "comprar ahora",
                      "checkout activo", "version 1.0.0-stable"):
            with self.subTest(claim=claim):
                self.assertTrue(any(re.search(p, claim, re.IGNORECASE)
                                    for p in PROHIBITED_CLAIMS), claim)
        for honest in ("not stable, and not externally audited",
                       "sin auditoría externa",
                       "no hay checkout ni venta oficial hoy",
                       "0.3.0-experimental"):
            with self.subTest(honest=honest):
                self.assertFalse(any(re.search(p, honest, re.IGNORECASE)
                                     for p in PROHIBITED_CLAIMS), honest)

    def test_checkbox_parser(self):
        items = parse_checkboxes(
            "- [ ] **Auditoría externa** pendiente\n"
            "  sigue en otra línea\n"
            "- [x] **Otra cosa** hecha\n\ntexto suelto\n")
        self.assertEqual(items, [
            (False, "**Auditoría externa** pendiente sigue en otra línea"),
            (True, "**Otra cosa** hecha")])


class TestRepoGates(unittest.TestCase):
    """The real tree: while gates are missing, NO-GO must be stated."""

    @classmethod
    def setUpClass(cls):
        cls.result, cls.missing = verdict(ROOT)
        cls.missing_ids = {g.gate_id for g in cls.missing}

    def test_missing_gates_are_admitted_pending_in_docs(self):
        for gate in self.missing:
            with self.subTest(gate=gate.gate_id):
                self.assertTrue(
                    any(re.search(pattern, read_norm(ROOT, path))
                        for path, pattern in gate.anchors),
                    "%s evidence is missing but no doc admits it is "
                    "pending; closing a gate means adding %s, not "
                    "deleting the admission"
                    % (gate.gate_id, gate.evidence))

    def test_no_go_surfaces_still_say_no_go(self):
        if not self.missing:
            self.skipTest("all external gates evidenced; surfaces may "
                          "be updated deliberately with the evidence")
        self.assertEqual(self.result, "NO-GO")
        for path, patterns in NO_GO_SURFACES:
            text = read_norm(ROOT, path)
            for pattern in patterns:
                with self.subTest(path=path, pattern=pattern):
                    self.assertTrue(
                        re.search(pattern, text),
                        "%s must keep stating the NO-GO status "
                        "(missing %r) while external gates are "
                        "missing: %s"
                        % (path, pattern, sorted(self.missing_ids)))

    def test_no_affirmative_prohibited_claims_while_no_go(self):
        if not self.missing:
            self.skipTest("all external gates evidenced")
        for path in CLAIM_SURFACES:
            text = read_norm(ROOT, path)
            for pattern in PROHIBITED_CLAIMS:
                with self.subTest(path=path, pattern=pattern):
                    self.assertIsNone(
                        re.search(pattern, text, re.IGNORECASE),
                        "%s makes a prohibited claim while external "
                        "gates are missing: %s"
                        % (path, sorted(self.missing_ids)))

    def test_checked_checkbox_requires_evidence(self):
        with open(os.path.join(
                ROOT, "docs/product/auditoria-producto.md"),
                encoding="utf-8") as fh:
            items = parse_checkboxes(fh.read())
        self.assertTrue(items, "product-audit checklist not found")
        for keyword, gate_id in CHECKBOX_GATES:
            matched = [(checked, body) for checked, body in items
                       if keyword in body]
            with self.subTest(gate=gate_id):
                self.assertTrue(
                    matched,
                    "checklist item for %s (%r) disappeared; removing "
                    "the gate from the list does not close it"
                    % (gate_id, keyword))
                if gate_id in self.missing_ids:
                    self.assertFalse(
                        any(checked for checked, _ in matched),
                        "%s is ticked done but %s has no evidence "
                        "record: assertion is not evidence (Gate P)"
                        % (keyword, gate_id))


if __name__ == "__main__":
    unittest.main(verbosity=2)
