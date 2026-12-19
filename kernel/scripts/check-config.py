#!/usr/bin/env python3
"""Valida fragmento Marock contra config efectivo. Uso:
check-config.py FRAGMENT [EFFECTIVE_CONFIG]
Sin efectivo: valida sintaxis/duplicados/contradicciones del fragmento.

Falla (exit 1) ante: contradicción entre cualquier par de líneas del mismo
CONFIG_ (incluido "=y" contra "# ... is not set", en cualquier orden),
línea CONFIG_ malformada o valor vacío. Exit 2: uso incorrecto o fichero
ilegible. Una opción ausente del config efectivo cuenta como MISMATCH:
una opción que no aplica (dependencia no cumplida) es fallo, no aviso.
"""
import pathlib
import re
import sys

SET_RE = re.compile(r"^(CONFIG_[A-Z0-9_]+)=(\S+)$")
# Effective configs carry quoted strings with spaces (CONFIG_CC_VERSION_TEXT=
# "gcc (Debian ...) ..."): only fragments are held to the strict form.
SET_RE_LENIENT = re.compile(r"^(CONFIG_[A-Z0-9_]+)=(.+)$")
UNSET_RE = re.compile(r"^# (CONFIG_[A-Z0-9_]+) is not set$")


def parse(path, strict=True):
    """Return {option: value} or None after printing every problem found."""
    try:
        lines = pathlib.Path(path).read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        print(f"ERROR cannot read {path}: {exc}", file=sys.stderr)
        return None
    options, problems = {}, 0
    for lineno, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or (line.startswith("#") and not UNSET_RE.match(line)
                        and (not strict or "CONFIG_" not in line)):
            continue
        match = (SET_RE if strict else SET_RE_LENIENT).match(line)
        unset = UNSET_RE.match(line)
        if match:
            name, value = match.group(1), match.group(2)
        elif unset:
            name, value = unset.group(1), "n"
        else:
            print(f"MALFORMED {path}:{lineno}: {line!r}")
            problems += 1
            continue
        if name in options and options[name] != value:
            print(f"CONFLICT {name}: {options[name]!r} vs {value!r} "
                  f"({path}:{lineno})")
            problems += 1
            continue
        options[name] = value
    return None if problems else options


def main(argv):
    if len(argv) not in (2, 3):
        print(__doc__.strip().splitlines()[1], file=sys.stderr)
        return 2
    frag = parse(argv[1])
    if frag is None:
        return 1
    if not frag:
        print(f"ERROR {argv[1]}: no CONFIG_ options found", file=sys.stderr)
        return 1
    print(f"fragment options: {len(frag)}")
    if len(argv) == 2:
        print("PASS syntax")
        return 0
    eff = parse(argv[2], strict=False)
    if eff is None:
        return 1
    bad = 0
    for name, want in sorted(frag.items()):
        if eff.get(name) != want:
            print(f"MISMATCH {name} want={want} got={eff.get(name)}")
            bad += 1
    print("FAIL" if bad else "PASS")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
