# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 the Marock Linux contributors
"""Validación de rutas, symlinks y modos para restore (Marock).

Capa pura y reutilizable, extraída de la política que ``backup.py``
aplicaba en privado, para que cualquier restore (backup de
persistencia hoy; identidades/persistencia mañana) comparta EXACTAMENTE
las mismas reglas sin importar ``backup`` (sin ciclos) y sin que cada
llamante reinvente su propio chequeo de ``..``.

Este módulo NO extrae ni escribe nada: valida. Las únicas lecturas de
filesystem son ``resolve_link_targets`` / ``preflight_destinations`` /
``validate_parent_components``, ancladas en un ``dir_fd`` ya abierto por
el llamante y caminando cada componente con ``O_NOFOLLOW``.

Política (fail-closed, paridad con ``backup.py`` salvo lo indicado):

  * Rutas: relativas, sin ``..`` (tampoco tras ``\\``), sin absolutas,
    sin NUL, componente <= 255 bytes, ruta <= 4096 bytes, profundidad
    acotada. ``.`` y componentes vacíos colapsan (``a//b`` -> ``a/b``).
    Un primer componente reservado (p. ej. el staging
    ``.marock-restore-*``) se rechaza si el llamante lo declara.
  * Miembros: solo fichero regular, directorio y symlink. Hardlinks,
    dispositivos, fifos, sparse/contiguous y cualquier otro tipo se
    rechazan; symlink/directorio con datos también. Cabeceras PAX
    fuera de una allowlist benigna se rechazan (en particular
    ``SCHILY.xattr.*`` / ``SCHILY.acl.*`` / ``GNU.sparse.*``: un
    extractor futuro que aplicara xattrs podría plantar
    ``security.capability``; ``create()`` nunca los emite).
  * Symlinks: destino relativo, solo subidas ``../`` iniciales y no
    más que la profundidad del padre del enlace. Un ``..`` tras un
    componente con nombre (``d/e/../..``) se rechaza: si ``d/e`` es a
    su vez un symlink, el kernel resuelve el ``..`` desde el destino
    real, no léxicamente (escape por cadena clásico). Con solo
    subidas iniciales, la composición de enlaces así validados no
    puede salir de la raíz. Además, ``resolve_link_targets`` resuelve
    cada enlace contra el árbol destino real (enlaces del archivo
    sobreescribiendo entradas preexistentes), cerrando la cadena que
    pasa por un symlink plantado antes en el destino
    (``enlace -> puente/x``, ``puente -> /etc``).
  * Modos: NUNCA se restaura el modo tal cual. ``sanitize_mode``
    elimina setuid/setgid/sticky y escritura de grupo/otros
    (``0o4755`` -> ``0o755``, ``0o666`` -> ``0o644``, ``0o777`` ->
    ``0o755``; antes ``backup.py`` solo enmascaraba ``& 0o777`` y
    conservaba world-writable). En directorios garantiza además
    ``rwx`` del propietario, para que el árbol restaurado sea usable
    y atravesable por su dueño. El modo de un symlink se ignora
    (Linux no lo aplica; nunca hacer chmod sobre un symlink).
  * Propiedad: uid/gid/uname/gname del archivo se IGNORAN siempre.
    Restaurar nunca hace chown desde datos del archivo: un uid 0
    plantado no debe producir ficheros de root en la persistencia.

Contrato para el llamante que extrae (esto no lo hace el módulo):
extraer a staging dentro del destino, ficheros primero y symlinks al
final, caminando padres con ``dir_fd`` + ``O_NOFOLLOW``, aplicar el
modo saneado con ``fchmod`` tras escribir el contenido (no fiarse del
modo de ``open``: la umask lo recorta) y los modos de directorio al
final, de más profundo a menos (``dir_modes_deepest_first``), para que
un directorio ``0o500`` no bloquee la escritura de sus hijos.

Los mensajes de error pueden contener nombres de miembro (útiles en
local); una capa daemon/GUI NO debe reenviarlos tal cual a un cliente
no confiable, solo el ``code`` estable de ``SafeRestoreError``.
"""

import os
import stat
import tarfile
from dataclasses import dataclass

__all__ = [
    "MAX_LINK_TARGET_BYTES",
    "MAX_MEMBERS",
    "MAX_PATH_BYTES",
    "MAX_PATH_DEPTH",
    "MAX_TOTAL_BYTES",
    "MemberSetValidator",
    "SafeRestoreError",
    "ValidatedMember",
    "check_link_targets",
    "dir_modes_deepest_first",
    "is_safe_link_target",
    "is_safe_mode",
    "lexical_join",
    "normalize_member_name",
    "normalize_or_none",
    "preflight_destinations",
    "resolve_link_targets",
    "safe_link_target",
    "sanitize_mode",
    "split_member_name",
    "validate_link_target",
    "validate_member",
    "validate_parent_components",
]

# Mismos topes que backup.py: create() no debe producir un backup que
# restore rechace, ni restore aceptar lo que create() no produciría.
MAX_MEMBERS = 200_000
MAX_TOTAL_BYTES = 256 << 30
MAX_PATH_BYTES = 4096
MAX_PATH_DEPTH = 2048
MAX_COMPONENT_BYTES = 255
MAX_LINK_TARGET_BYTES = 4096
MAX_LINK_EXPANSIONS = 40     # como el límite de symlinks del kernel

# Bits que jamás se restauran: setuid/setgid/sticky + escritura ajena.
FORBIDDEN_MODE_BITS = 0o7000 | 0o022
_KIND_ALIASES = {"file": "file", "regular": "file",
                 "dir": "dir", "directory": "dir",
                 "symlink": "symlink", "link": "symlink"}
# PAX benigno: lo que tarfile puede emitir para nombre/link largos o
# metadatos que restore ignora. Todo lo demás (xattrs, ACLs, sparse)
# se rechaza en vez de ignorarse en silencio.
_ALLOWED_PAX_KEYS = frozenset({
    "path", "linkpath", "size", "mtime", "atime", "ctime",
    "uid", "gid", "uname", "gname", "comment", "hdrcharset",
})


class SafeRestoreError(ValueError):
    """Rechazo de validación con código estable (``.code``).

    Subclase de ValueError: el ``except ValueError`` existente en
    backup/daemon sigue funcionando sin cambios.
    """

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _encoded_len(text):
    return len(text.encode("utf-8", "surrogateescape"))


# ------------------------------------------------------------------ rutas
def normalize_or_none(name):
    """Ruta de archivo canónica relativa, o None si es insegura.

    Rechaza absolutas, cualquier componente ``..``, NUL y la ruta
    vacía. ``.`` y componentes vacíos (``a//b``, ``dir/``) colapsan.
    Una barra invertida es un carácter normal en Linux, pero un
    ``..`` escondido tras ella (``..\\x``) también se rechaza, para
    que el archivo siga siendo seguro si una herramienta Windows lo
    desempaqueta algún día.
    """
    if not isinstance(name, str) or not name or "\x00" in name:
        return None
    if _encoded_len(name) > MAX_PATH_BYTES:
        return None
    if name.startswith("/") or name.startswith("\\"):
        return None
    if ".." in name.replace("\\", "/").split("/"):
        return None
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or len(parts) > MAX_PATH_DEPTH \
            or any(_encoded_len(p) > MAX_COMPONENT_BYTES
                   for p in parts):
        return None
    return "/".join(parts)


def _reserved_set(reserved_name):
    if reserved_name is None:
        return frozenset()
    if isinstance(reserved_name, str):
        return frozenset({reserved_name})
    return frozenset(reserved_name)


def normalize_member_name(name, reserved_name=None):
    """Como ``normalize_or_none`` pero lanza SafeRestoreError.

    ``reserved_name``: primer componente prohibido (str) o iterable
    de ellos, p. ej. el nombre del directorio staging del restore.
    """
    normalized = normalize_or_none(name)
    if normalized is None:
        raise SafeRestoreError("unsafe_path",
                               "unsafe path in archive: %r" % (name,))
    if normalized.split("/", 1)[0] in _reserved_set(reserved_name):
        raise SafeRestoreError(
            "unsafe_path",
            "unsafe path in archive: %r collides with the restore "
            "staging dir" % normalized)
    return normalized


def split_member_name(name, reserved_name=None):
    """Tupla de componentes de una ruta ya validada."""
    return tuple(normalize_member_name(name, reserved_name).split("/"))


def lexical_join(root, name, reserved_name=None):
    """``root`` + ruta validada, SOLO léxicamente.

    No resuelve symlinks: sirve para mostrar/comparar, nunca como
    única defensa antes de abrir. La apertura real debe caminar los
    componentes con dir_fd + O_NOFOLLOW desde la raíz fijada.
    """
    if not isinstance(root, str) or not root or "\x00" in root \
            or not os.path.isabs(root):
        raise SafeRestoreError("unsafe_path",
                               "restore root must be an absolute path")
    parts = split_member_name(name, reserved_name)
    return os.path.join(root, *parts)


# --------------------------------------------------------------- symlinks
def safe_link_target(member_name, target):
    """True si un symlink en ``member_name`` -> ``target`` no puede
    escapar de la raíz, ni siquiera a través de otros symlinks.

    Solo subidas ``../`` iniciales, y no más que la profundidad del
    padre del enlace (``a/b/link`` puede subir como mucho 2). Ver la
    cabecera del módulo para el porqué del ``..`` tras nombre.
    ``member_name`` debe venir ya normalizado.
    """
    if not isinstance(member_name, str) \
            or normalize_or_none(member_name) != member_name:
        return False
    if not isinstance(target, str) or not target \
            or "\x00" in target or os.path.isabs(target) \
            or target.startswith("\\") \
            or _encoded_len(target) > MAX_LINK_TARGET_BYTES \
            or len(target.split("/")) > MAX_PATH_DEPTH:
        return False
    if ".." in target.replace("\\", "/").split("/") \
            and ".." not in target.split("/"):
        return False        # ".." de contrabando tras barra invertida
    parts = [p for p in target.split("/") if p not in ("", ".")]
    if not parts:
        return True         # "." -- el propio directorio padre
    leading = 0
    descending = False
    for part in parts:
        if part == "..":
            if descending:
                return False    # ".." tras componente con nombre
            leading += 1
        else:
            descending = True
    return leading <= member_name.count("/")


# Alias con el nombre que un lector busca primero; misma función.
is_safe_link_target = safe_link_target


def validate_link_target(member_name, target):
    """``safe_link_target`` lanzando SafeRestoreError si no."""
    if not safe_link_target(member_name, target):
        raise SafeRestoreError(
            "unsafe_symlink",
            "unsafe symlink in archive: %r -> %r"
            % (member_name, target))
    return target


# ------------------------------------------------------------------ modos
def _canonical_kind(kind):
    try:
        return _KIND_ALIASES[kind]
    except (KeyError, TypeError):
        raise SafeRestoreError("unsafe_mode",
                               "unknown member kind: %r" % (kind,))


def sanitize_mode(mode, kind="file"):
    """Modo restaurable a partir del modo declarado en el archivo.

    Elimina setuid/setgid/sticky y escritura de grupo/otros; en
    directorios garantiza rwx del propietario; en symlinks devuelve
    0o777 (convencional, nunca se aplica). Un modo que no sea un int
    en [0, 0o7777] se rechaza: los bits de tipo de fichero
    (0o100644) no tienen sitio en el campo mode de un tar legítimo.
    """
    kind = _canonical_kind(kind)
    if isinstance(mode, bool) or not isinstance(mode, int) \
            or mode < 0 or mode > 0o7777:
        raise SafeRestoreError("unsafe_mode",
                               "unsafe mode in archive: %r" % (mode,))
    if kind == "symlink":
        return 0o777
    clean = mode & 0o777 & ~FORBIDDEN_MODE_BITS
    if kind == "dir":
        clean |= 0o700
    return clean


def is_safe_mode(mode, kind="file"):
    """True si ``mode`` ya es restaurable tal cual (punto fijo de
    ``sanitize_mode``): sin bits prohibidos y, en directorios, con
    rwx del propietario."""
    try:
        return sanitize_mode(mode, kind) == mode
    except SafeRestoreError:
        return False


def dir_modes_deepest_first(dirs):
    """[(nombre, modo_saneado)] de más profundo a menos.

    ``dirs``: iterable de ValidatedMember de directorio o de pares
    (nombre, modo). Aplicar los modos de directorio en este orden,
    tras mover todos los hijos, evita que un directorio de solo
    lectura bloquee su propio contenido durante el restore.
    """
    pairs = []
    for item in dirs:
        if isinstance(item, ValidatedMember):
            if item.kind != "dir":
                continue
            pairs.append((item.name, item.mode))
        else:
            name, mode = item
            pairs.append((normalize_member_name(name),
                          sanitize_mode(mode, "dir")))
    return sorted(pairs, key=lambda p: (-p[0].count("/"), p[0]))


# --------------------------------------------------------------- miembros
@dataclass(frozen=True)
class ValidatedMember:
    """Miembro ya validado; ``mode`` es el saneado, listo para
    fchmod, y ``raw_mode`` el declarado (solo para diagnóstico)."""
    name: str
    kind: str               # "file" | "dir" | "symlink"
    mode: int
    raw_mode: int
    size: int = 0
    linkname: str = ""


def _member_type(member):
    mtype = getattr(member, "type", None)
    if isinstance(mtype, str):
        mtype = mtype.encode("utf-8", "surrogateescape")
    return mtype


def _is(member, method, types):
    fn = getattr(member, method, None)
    if callable(fn):
        return bool(fn())
    return _member_type(member) in types


def validate_member(member, reserved_name=None,
                    max_size=MAX_TOTAL_BYTES):
    """Valida un miembro tipo tarfile.TarInfo (duck-typed).

    Devuelve ValidatedMember o lanza SafeRestoreError. Solo fichero
    regular, directorio y symlink chain-safe; hardlinks rechazados
    de plano (create() nunca los emite y un hardlink es otro nombre
    para contenido que el manifiesto no puede verificar bajo ese
    nombre).
    """
    name = normalize_member_name(getattr(member, "name", None),
                                 reserved_name)
    size = getattr(member, "size", 0)
    if isinstance(size, bool) or not isinstance(size, int) \
            or size < 0 or size > max_size:
        raise SafeRestoreError(
            "unsafe_path",
            "unsafe path in archive: member size out of bounds "
            "for %r" % name)
    pax = getattr(member, "pax_headers", None) or {}
    if not isinstance(pax, dict):
        raise SafeRestoreError("unsupported_member",
                               "unsupported member type: %r" % name)
    bad_pax = sorted(k for k in pax if k not in _ALLOWED_PAX_KEYS)
    if bad_pax:
        raise SafeRestoreError(
            "unsupported_member",
            "unsupported member type: pax header %r on %r"
            % (bad_pax[0], name))
    raw_mode = getattr(member, "mode", None)
    mtype = _member_type(member)
    if _is(member, "islnk", (tarfile.LNKTYPE,)):
        raise SafeRestoreError("unsupported_member",
                               "hardlink member rejected: %r" % name)
    if _is(member, "isdev", (tarfile.CHRTYPE, tarfile.BLKTYPE)) \
            or _is(member, "isfifo", (tarfile.FIFOTYPE,)):
        raise SafeRestoreError("unsupported_member",
                               "device/fifo member rejected: %r" % name)
    if _is(member, "issym", (tarfile.SYMTYPE,)):
        if mtype != tarfile.SYMTYPE or size != 0:
            raise SafeRestoreError(
                "unsupported_member",
                "unsupported member type: symlink with data %r" % name)
        linkname = getattr(member, "linkname", "")
        validate_link_target(name, linkname)
        kind, default_mode = "symlink", 0o777
    elif _is(member, "isdir", (tarfile.DIRTYPE,)):
        if mtype != tarfile.DIRTYPE or size != 0:
            raise SafeRestoreError(
                "unsupported_member",
                "unsupported member type: directory with data %r"
                % name)
        linkname, kind, default_mode = "", "dir", 0o755
    elif mtype in (tarfile.REGTYPE, tarfile.AREGTYPE):
        # isfile() también acepta CONTTYPE/GNUTYPE_SPARSE; ninguno lo
        # emite create() y la expansión sparse es un vector clásico
        # de llenado de disco.
        linkname, kind, default_mode = "", "file", 0o644
    else:
        raise SafeRestoreError("unsupported_member",
                               "unsupported member type: %r" % name)
    if raw_mode is None:
        raw_mode = default_mode
    return ValidatedMember(name=name, kind=kind,
                           mode=sanitize_mode(raw_mode, kind),
                           raw_mode=raw_mode, size=size,
                           linkname=linkname)


class MemberSetValidator:
    """Validación incremental del conjunto completo de miembros.

    Además de ``validate_member`` por miembro, caza lo que un miembro
    suelto no puede: duplicados, confusión de tipo (fichero tras
    symlink con el mismo nombre y viceversa), miembros bajo un
    fichero/symlink, y los topes de número de miembros y bytes
    totales. Un directorio explícito tras ficheros bajo él es válido
    (los directorios implícitos no cuentan como duplicado), igual que
    en backup.py.
    """

    def __init__(self, reserved_name=None, max_members=MAX_MEMBERS,
                 max_total_bytes=MAX_TOTAL_BYTES):
        self.reserved_name = reserved_name
        self.max_members = max_members
        self.max_total_bytes = max_total_bytes
        self._seen = set()          # nombres explícitos
        self._dir_names = set()     # explícitos + implícitos
        self._leaf_names = set()    # ficheros y symlinks
        self.files = {}             # nombre -> ValidatedMember
        self.dirs = {}              # nombre -> ValidatedMember
        self.links = {}             # nombre -> destino
        self.total_bytes = 0
        self.count = 0

    def add(self, member):
        """Valida y registra un miembro tar; devuelve ValidatedMember."""
        return self.add_validated(validate_member(
            member, reserved_name=self.reserved_name,
            max_size=self.max_total_bytes))

    def add_validated(self, validated):
        # Revalidar aunque venga "ya validado": ValidatedMember es
        # construible a mano y no debe ser una vía para saltarse
        # validate_member.
        name = validated.name
        if normalize_or_none(name) != name \
                or name.split("/", 1)[0] \
                in _reserved_set(self.reserved_name) \
                or validated.kind not in ("file", "dir", "symlink") \
                or not is_safe_mode(validated.mode, validated.kind) \
                or isinstance(validated.size, bool) \
                or not isinstance(validated.size, int) \
                or validated.size < 0 \
                or (validated.kind != "file" and validated.size != 0):
            raise SafeRestoreError("unsafe_path",
                                   "unsafe path in archive: %r" % name)
        if validated.kind == "symlink":
            validate_link_target(name, validated.linkname)
        if self.count + 1 > self.max_members:
            raise SafeRestoreError(
                "unsafe_path",
                "unsafe path in archive: too many members")
        parts = name.split("/")
        ancestors = ["/".join(parts[:i])
                     for i in range(1, len(parts))]
        if any(a in self._leaf_names for a in ancestors):
            raise SafeRestoreError(
                "duplicate_member",
                "member below a file/symlink: %r" % name)
        if validated.kind == "dir":
            if name in self._seen or name in self._leaf_names:
                raise SafeRestoreError("duplicate_member",
                                       "duplicate member: %r" % name)
        elif name in self._seen or name in self._dir_names:
            # Duplicado, o una hoja donde ya hay un directorio
            # (explícito o implícito): la confusión de tipo que
            # sigue a un symlink plantado.
            raise SafeRestoreError("duplicate_member",
                                   "duplicate member: %r" % name)
        # Sin mutar estado hasta que todo valida: un add() que
        # lanza deja el validador como estaba.
        if validated.kind == "file" \
                and self.total_bytes + validated.size \
                > self.max_total_bytes:
            raise SafeRestoreError(
                "unsafe_path",
                "unsafe path in archive: total size over cap")
        self.count += 1
        if validated.kind == "file":
            self.total_bytes += validated.size
            self.files[name] = validated
        elif validated.kind == "dir":
            self.dirs[name] = validated
        else:
            self.links[name] = validated.linkname
        self._seen.add(name)
        self._dir_names.update(ancestors)
        if validated.kind == "dir":
            self._dir_names.add(name)
        else:
            self._leaf_names.add(name)
        return validated

    def check_manifest(self, expected_files, expected_links):
        """Cruce exacto contra el manifiesto: ni un fichero/symlink
        de más ni de menos. Los directorios no van en el manifiesto."""
        for label, got, expected in (
                ("file", set(self.files), set(expected_files)),
                ("symlink", set(self.links), set(expected_links))):
            if got != expected:
                bad = sorted(got ^ expected)[:5]
                raise SafeRestoreError(
                    "manifest_mismatch",
                    "manifest %s mismatch for: %s"
                    % (label, ", ".join(bad)))
        return True


# ------------------------------------------- resolución contra el destino
# Todo anclado en dir_fd y O_NOFOLLOW: ningún symlink -- del archivo,
# preexistente en el destino, o cambiado a mitad de chequeo -- se sigue
# por la vía del kernel; los preexistentes se resuelven virtualmente,
# componente a componente, y la caminata no puede subir sobre la raíz.
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW \
    | getattr(os, "O_CLOEXEC", 0)


def _parent_fd(root_fd, parts):
    """Fd del directorio ``parts`` bajo root_fd, o None si falta un
    componente. SafeRestoreError si un componente existe pero no es
    un directorio real (symlink, fichero...). Solo lectura."""
    cur = os.dup(root_fd)
    try:
        for part in parts:
            try:
                nxt = os.open(part, _DIR_FLAGS, dir_fd=cur)
            except FileNotFoundError:
                os.close(cur)
                return None
            except OSError as exc:
                raise SafeRestoreError(
                    "unsafe_component",
                    "unsafe path component %r (symlink or not a "
                    "directory)" % part) from exc
            os.close(cur)
            cur = nxt
        return cur
    except BaseException:
        try:
            os.close(cur)
        except OSError:
            pass
        raise


def _lstat_at(root_fd, parts):
    if root_fd is None:
        return None
    parent = _parent_fd(root_fd, parts[:-1])
    if parent is None:
        return None
    try:
        return os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None
    finally:
        os.close(parent)


def _readlink_at(root_fd, parts):
    parent = _parent_fd(root_fd, parts[:-1])
    if parent is None:
        raise SafeRestoreError("unsafe_symlink",
                               "symlink vanished during restore check")
    try:
        return os.readlink(parts[-1], dir_fd=parent)
    except OSError as exc:
        raise SafeRestoreError(
            "unsafe_symlink",
            "unsafe symlink changed during restore check") from exc
    finally:
        os.close(parent)


def _as_name_set(names):
    """Nombres (str) o tuplas de componentes -> set de tuplas."""
    out = set()
    for item in names or ():
        if isinstance(item, str):
            out.add(tuple(normalize_member_name(item).split("/")))
        else:
            out.add(tuple(item))
    return out


def _as_link_pairs(links):
    if hasattr(links, "items"):
        pairs = list(links.items())
    else:
        pairs = [(name, target) for name, target in links]
    for name, target in pairs:
        if normalize_or_none(name) != name:
            raise SafeRestoreError("unsafe_path",
                                   "unsafe path in archive: %r"
                                   % (name,))
        validate_link_target(name, target)
    return pairs


def resolve_link_targets(root_fd, links, restored_dirs=(),
                         restored_files=()):
    """Resuelve cada symlink restaurado contra el árbol destino.

    ``root_fd``: fd del destino ya fijado por el llamante, o None
    para resolver solo contra el propio archivo (destino vacío).
    ``links``: mapping nombre->destino o pares. ``restored_dirs`` /
    ``restored_files``: nombres (o tuplas) que el restore creará;
    tienen prioridad sobre lo preexistente porque lo reemplazarán.
    Un destino colgante (apunta a algo que no existe) es válido;
    escapar de la raíz, pasar por un symlink preexistente absoluto o
    un bucle, no.
    """
    pairs = _as_link_pairs(links)
    overlay = {tuple(name.split("/")): target
               for name, target in pairs}
    dirs = _as_name_set(restored_dirs)
    files = _as_name_set(restored_files)
    # Los padres de todo lo restaurado serán directorios reales.
    for name in list(dirs) + list(files) + list(overlay):
        for i in range(1, len(name)):
            dirs.add(name[:i])
    for name, target in pairs:
        _resolve_link(root_fd, overlay, dirs, files,
                      name.split("/")[:-1], target, name)
    return True


# Nombre histórico en backup.py (_check_link_targets).
check_link_targets = resolve_link_targets


def _resolve_link(root_fd, overlay, restored_dirs, restored_files,
                  start_dir, target, link_name):
    cur = list(start_dir)       # componentes de directorio verificados
    queue = target.split("/")
    idx = 0
    expansions = 0
    while idx < len(queue):
        comp = queue[idx]
        idx += 1
        if comp in ("", "."):
            continue
        if comp == "..":
            if not cur:
                raise SafeRestoreError(
                    "symlink_escape",
                    "symlink escapes target: %r" % link_name)
            cur.pop()
            continue
        cand = tuple(cur + [comp])
        if cand in overlay:
            expansions += 1
            if expansions > MAX_LINK_EXPANSIONS:
                raise SafeRestoreError(
                    "symlink_loop",
                    "symlink loop in archive: %r" % link_name)
            tgt = overlay[cand]
            if os.path.isabs(tgt):
                raise SafeRestoreError(
                    "symlink_escape",
                    "symlink escapes target: %r" % link_name)
            queue[idx:idx] = tgt.split("/")
            continue
        if cand in restored_dirs:
            cur.append(comp)    # directorio que el restore crea
            continue
        if cand in restored_files:
            return              # el restore pone un fichero ahí
                                # primero, reemplazando lo plantado
        st = _lstat_at(root_fd, cand)
        if st is None:
            return              # colgante bajo un dir ausente
        if stat.S_ISLNK(st.st_mode):
            expansions += 1
            if expansions > MAX_LINK_EXPANSIONS:
                raise SafeRestoreError(
                    "symlink_loop",
                    "symlink loop through target: %r" % link_name)
            tgt = _readlink_at(root_fd, cand)
            if os.path.isabs(tgt):
                raise SafeRestoreError(
                    "symlink_escape",
                    "symlink escapes target via pre-existing "
                    "link: %r" % link_name)
            queue[idx:idx] = tgt.split("/")
            continue
        if stat.S_ISDIR(st.st_mode):
            cur.append(comp)
            continue
        return                  # fichero/otro: más hondo es ENOTDIR


def validate_parent_components(root_fd, name):
    """True si todos los padres de ``name`` ya existen como
    directorios reales bajo root_fd; False si falta alguno (el
    restore los creará). Lanza si un padre es symlink o no-directorio:
    seguirlo redirigiría el restore fuera del destino."""
    parts = split_member_name(name)
    parent = _parent_fd(root_fd, parts[:-1])
    if parent is None:
        return False
    os.close(parent)
    return True


def preflight_destinations(root_fd, names):
    """Chequeo de destinos antes de mover nada.

    Padres reales (ver arriba) y componente final que no sea un
    directorio real. Devuelve los nombres que ya existen y serían
    sobreescritos, para que el llamante exija su confirmación.
    """
    collisions = []
    seen = set()
    for raw in names:
        name = normalize_member_name(raw)
        if name in seen:
            raise SafeRestoreError("duplicate_member",
                                   "duplicate member: %r" % name)
        seen.add(name)
        parts = name.split("/")
        parent = _parent_fd(root_fd, parts[:-1])
        if parent is None:
            continue            # padres se crearán de cero
        try:
            st = os.stat(parts[-1], dir_fd=parent,
                         follow_symlinks=False)
        except FileNotFoundError:
            continue
        finally:
            os.close(parent)
        if stat.S_ISDIR(st.st_mode):
            raise SafeRestoreError(
                "restore_collision",
                "cannot overwrite directory in target: %r" % name)
        collisions.append(name)
    return collisions
