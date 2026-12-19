#!/bin/sh
# Build reproducible Marock Kernel — SOLO host Debian con fuentes.
# No corre en workspace/CI actual: requiere linux-source, llave firma, MOK.
set -eu
SRC="${1:?uso: build-kernel.sh /ruta/linux-source}"
HERE=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)

# Fail early with a clear message instead of merging into a half-tree.
[ -f "$SRC/.config" ] || {
    echo "error: $SRC/.config no existe (copia primero la config Debian/Tails)" >&2
    exit 1
}
[ -x "$SRC/scripts/kconfig/merge_config.sh" ] || {
    echo "error: $SRC/scripts/kconfig/merge_config.sh no ejecutable" >&2
    exit 1
}
# Keep the pristine Debian config: never overwrite the backup on re-runs,
# or the "original" silently becomes an already-merged Marock config.
if [ ! -e "$SRC/.config.debian-orig" ]; then
    cp "$SRC/.config" "$SRC/.config.debian-orig"
fi
"$SRC/scripts/kconfig/merge_config.sh" -m -O "$SRC" "$SRC/.config" \
  "$HERE/config/marock-hardening.config" "$HERE/config/marock-kernel.config"
make -C "$SRC" olddefconfig
# BOTH fragments must survive olddefconfig: an option dropped for an unmet
# dependency is a build failure (see marock-hardening.config header), and
# checking only marock-kernel.config let hardening options vanish silently.
python3 "$HERE/scripts/check-config.py" \
  "$HERE/config/marock-hardening.config" "$SRC/.config"
python3 "$HERE/scripts/check-config.py" \
  "$HERE/config/marock-kernel.config" "$SRC/.config"
echo "Config OK. Compilar: make -C $SRC -j$(nproc) bindeb-pkg (firmar módulos/UKI después)"
