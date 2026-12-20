#!/usr/bin/env python3
"""Extract comparator evidence from one downloaded binary.

Usage: snapshot-extract.py <binary> <meta-out> <payload-out>

Format dispatch is by filename suffix, the same dispatch
dualrun-compare.py applies to the snapshot layout:

    .deb             ar archive; meta is the control file plus
                     a digest line per other control member
                     (maintainer scripts, conffiles, md5sums),
                     payload rows from the data tar
    .pkg.tar.zst     meta is .PKGINFO plus a digest line for
    .pkg.tar.xz      .INSTALL when present, payload rows from
    .pkg.tar.gz      the tar minus .PKGINFO/.MTREE/.BUILDINFO
                     (.MTREE carries mtimes, .BUILDINFO the
                     build directory and date)
    .flatpak         bundle imported into a throwaway ostree
                     repository; meta is the ref plus the app
                     metadata file, payload rows from
                     `ostree ls -R -C`

Container members are validated totally, never dropped
silently: a .deb is exactly debian-binary (content "2.0"),
one control.tar.*, and one data.tar.* ar member, with no
duplicate, extra, or trailing bytes; control/.PKGINFO
entries are unique and regular files (a symlinked
maintainer script is a difference, not an omission), and
duplicate payload paths refuse. Anything the extractor
cannot encode in the evidence shape is a named refusal, so
an artifact differing from stock in a member the evidence
does not carry cannot compare clean.

Payload rows are the common shape the comparator validates:
`path type size mode digest [target]`, path absolute and
normalized, type one of f (file), d (directory), l
(symlink), h (hardlink), p (fifo), c (char device), b
(block device), s (socket), size ASCII decimal, mode four
octal digits, digest sha256 hex for files and `-` for
entries with no content. The target field carries the
symlink/hardlink target, or `major,minor` for devices, so
entry type and device numbers diff like content does.
Path and target are percent-encoded UTF-8 (every byte
outside printable ASCII, plus `%` itself), so a path with
spaces encodes unambiguously instead of truncating or
splitting the row. Rows are sorted by path. Uids/gids and
mtimes never reach the rows: they name the build user and
clock, not the package.

Every failure is a named error and a nonzero exit with no
partial evidence written: a malformed binary, an unsupported
compression, or a missing tool (zstd, flatpak, ostree) is
missing evidence the comparator diffs, never a fabricated
meta/payload pair. The binary is opened as a regular
non-symlink file without blocking (a FIFO named .deb
refuses, it does not hang the driver), decompression and
read errors are named, subprocesses run with a timeout,
and both output files are written to temporaries before
either is replaced into place.
"""

import errno
import hashlib
import io
import lzma
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zlib
from pathlib import Path

TIMEOUT_SECONDS = 120
# Evidence a corpus package can carry: a payload file past
# 2^63-1 bytes is malformed evidence, not a size.
MAX_SIZE = 2**63 - 1

# TarInfo type -> payload row type token. Anything else
# (global/pax headers reach here only as members tarfile
# could not fold, sparse, contiguous) refuses by name
# instead of collapsing into a generic row.
TAR_TYPES = {
    tarfile.REGTYPE: "f",
    tarfile.AREGTYPE: "f",
    tarfile.DIRTYPE: "d",
    tarfile.SYMTYPE: "l",
    tarfile.LNKTYPE: "h",
    tarfile.FIFOTYPE: "p",
    tarfile.CHRTYPE: "c",
    tarfile.BLKTYPE: "b",
}


class ExtractError(Exception):
    """Named extraction failure; the message is the verdict."""


def encode_field(text):
    """Percent-encode a row field (path or target).

    Printable ASCII except `%` stays literal, so ordinary
    corpus paths read as themselves; spaces, controls, and
    non-ASCII bytes encode as %XX of the UTF-8 form. The
    comparator requires this exact canonical encoding.
    """
    out = []
    for byte in text.encode("utf-8", "surrogateescape"):
        char = chr(byte)
        if 0x21 <= byte <= 0x7E and char != "%":
            out.append(char)
        else:
            out.append(f"%{byte:02X}")
    return "".join(out)


def read_binary(path):
    """Binary bytes, refusing non-regular files without hanging.

    O_NOFOLLOW refuses symlinks and O_NONBLOCK plus the
    fstat check refuse FIFOs, devices, and sockets before
    any read can block on them.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ExtractError(f"{path.name!r} is a symlink") from error
        raise ExtractError(f"{path.name!r} unreadable: {error!r}") from error
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ExtractError(f"{path.name!r} is not a regular file")
        with os.fdopen(fd, "rb") as handle:
            fd = None
            return handle.read()
    except OSError as error:
        raise ExtractError(f"{path.name!r} unreadable: {error!r}") from error
    finally:
        if fd is not None:
            os.close(fd)


def run_tool(argv, data=None):
    try:
        result = subprocess.run(
            argv,
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError as error:
        raise ExtractError(
            f"required tool {argv[0]!r} not found; "
            "evidence cannot be extracted"
        ) from error
    except subprocess.TimeoutExpired as error:
        raise ExtractError(
            f"tool {argv[0]!r} timed out after {TIMEOUT_SECONDS}s"
        ) from error
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise ExtractError(
            f"tool {argv[0]!r} failed ({result.returncode}): {detail!r}"
        )
    return result.stdout


def open_tar(name, data):
    if name.endswith(".zst"):
        data = run_tool(["zstd", "-dc", "-q"], data)
        mode = "r:"
    elif name.endswith(".gz"):
        mode = "r:gz"
    elif name.endswith(".xz"):
        mode = "r:xz"
    elif name.endswith(".bz2"):
        mode = "r:bz2"
    elif name.endswith(".tar"):
        mode = "r:"
    else:
        raise ExtractError(f"unsupported tar compression in {name!r}")
    try:
        return tarfile.open(fileobj=io.BytesIO(data), mode=mode)
    except (tarfile.TarError, EOFError, OSError, lzma.LZMAError,
            zlib.error) as error:
        raise ExtractError(f"{name!r} is not a readable tar: {error!r}") from error


def normalize_payload_path(name, context):
    """Canonical absolute payload path, or a named refusal.

    Tar member names are relative (`./usr/...`, `usr/...`);
    the row path is absolute with no empty, `.`, or `..`
    component and no trailing slash (the root itself is
    `/`). A member that cannot normalize -- traversal,
    `//`, a NUL or control character -- refuses instead of
    encoding a path the comparator would have to guess at.
    """
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in name):
        raise ExtractError(f"{context} path carries control characters: {name!r}")
    stripped = name.strip("/")
    if not stripped:
        return "/"
    parts = stripped.split("/")
    if any(part in ("", ".", "..") for part in parts):
        # A leading ./ is the tar spelling, not traversal;
        # drop exactly those components before refusing.
        while parts and parts[0] == ".":
            parts.pop(0)
        if not parts:
            return "/"
        if any(part in ("", ".", "..") for part in parts):
            raise ExtractError(
                f"{context} path is not normalized: {name!r}"
            )
    return "/" + "/".join(parts)


def payload_row(path, entry_type, size, mode, digest, target=None):
    row = (
        f"{encode_field(path)} {entry_type} {size} "
        f"{mode & 0o7777:04o} {digest}"
    )
    if target is not None:
        row += f" {encode_field(target)}"
    return row


def payload_rows(members, context):
    """Sorted common-shape rows from (path, TarInfo, bytes|None).

    Duplicate paths refuse: two entries at one path is an
    artifact shape the row set cannot represent, and keeping
    either one would hide the other from the comparison.
    """
    rows = []
    seen = set()
    for name, info, content in members:
        path = normalize_payload_path(name, context)
        if path in seen:
            raise ExtractError(f"{context} duplicate payload path: {path!r}")
        seen.add(path)
        entry_type = TAR_TYPES.get(info.type)
        if entry_type is None:
            raise ExtractError(
                f"{context} entry {path!r} has unsupported tar type "
                f"{info.type!r}"
            )
        if entry_type == "f":
            if info.size < 0 or info.size > MAX_SIZE:
                raise ExtractError(
                    f"{context} entry {path!r} size out of range: {info.size!r}"
                )
            if content is None or len(content) != info.size:
                raise ExtractError(f"{context} entry {path!r} truncated")
            digest = hashlib.sha256(content).hexdigest()
            rows.append(payload_row(path, "f", info.size, info.mode, digest))
        elif entry_type in ("l", "h"):
            if not info.linkname:
                raise ExtractError(
                    f"{context} link {path!r} has no target"
                )
            if any(
                ord(char) < 0x20 or ord(char) == 0x7F
                for char in info.linkname
            ):
                raise ExtractError(
                    f"{context} link {path!r} target carries "
                    f"control characters: {info.linkname!r}"
                )
            rows.append(
                payload_row(path, entry_type, 0, info.mode, "-",
                            info.linkname)
            )
        elif entry_type in ("c", "b"):
            if info.devmajor < 0 or info.devminor < 0:
                raise ExtractError(
                    f"{context} device {path!r} has invalid rdev "
                    f"{info.devmajor!r},{info.devminor!r}"
                )
            rows.append(
                payload_row(
                    path, entry_type, 0, info.mode, "-",
                    f"{info.devmajor},{info.devminor}",
                )
            )
        else:
            rows.append(payload_row(path, entry_type, 0, info.mode, "-"))
    return sorted(rows)


def tar_members(tar, context, skip=()):
    """(name, TarInfo, content|None) per member, total or refused.

    Names lose the leading `./` tar spelling. Skipped names
    (arch .MTREE/.BUILDINFO) must still be unique regular
    files: a duplicate or symlinked skipped member is
    container evidence, not an omission. Truncated or
    corrupt compression surfaces as a named ExtractError,
    never a traceback.
    """
    members = []
    seen = set()
    try:
        infos = tar.getmembers()
    except (tarfile.TarError, EOFError, OSError, lzma.LZMAError,
            zlib.error) as error:
        raise ExtractError(
            f"{context} tar member list unreadable: {error!r}"
        ) from error
    for info in infos:
        name = info.name
        while name.startswith("./"):
            name = name[2:]
        if not name:
            continue
        if name in seen:
            raise ExtractError(f"{context} duplicate tar member: {name!r}")
        seen.add(name)
        if name in skip:
            if not info.isfile():
                raise ExtractError(
                    f"{context} member {name!r} is not a regular file"
                )
            continue
        content = None
        if info.isfile():
            try:
                handle = tar.extractfile(info)
                if handle is None:
                    raise ExtractError(f"{context} tar member {name!r} unreadable")
                content = handle.read()
            except (tarfile.TarError, EOFError, OSError, lzma.LZMAError,
                    zlib.error) as error:
                raise ExtractError(
                    f"{context} tar member {name!r} unreadable: {error!r}"
                ) from error
            if len(content) != info.size:
                raise ExtractError(f"{context} tar member {name!r} truncated")
        members.append((name, info, content))
    return members


def regular_member(members, name, context):
    """The unique regular-file member `name`, or None.

    A present-but-non-regular member (symlinked control
    file, directory .PKGINFO) refuses by name: dropping it
    would hide the difference from the comparison.
    """
    found = None
    for member_name, info, content in members:
        if member_name != name:
            continue
        if found is not None:
            raise ExtractError(f"{context} duplicate member: {name!r}")
        if not info.isfile():
            raise ExtractError(
                f"{context} member {name!r} is not a regular file"
            )
        found = content or b""
    return found


def extract_deb(path):
    data = read_binary(path)
    if not data.startswith(b"!<arch>\n"):
        raise ExtractError(f"{path.name!r} is not an ar archive (.deb)")
    members = {}
    order = []
    offset = 8
    while offset < len(data):
        if offset + 60 > len(data):
            raise ExtractError(
                f"{path.name!r} ar archive has trailing garbage "
                f"({len(data) - offset} bytes)"
            )
        header = data[offset:offset + 60]
        if header[58:60] != b"`\n":
            raise ExtractError(f"{path.name!r} ar member header malformed")
        try:
            name = header[0:16].decode("ascii").strip().rstrip("/")
            size_text = header[48:58].decode("ascii").strip()
        except UnicodeDecodeError as error:
            raise ExtractError(
                f"{path.name!r} ar member header is not ASCII"
            ) from error
        if not size_text or any(
            char not in "0123456789" for char in size_text
        ):
            raise ExtractError(f"{path.name!r} ar member size malformed")
        size = int(size_text)
        if offset + 60 + size > len(data):
            raise ExtractError(f"{path.name!r} ar member {name!r} truncated")
        if name in members:
            raise ExtractError(f"{path.name!r} duplicate ar member: {name!r}")
        members[name] = data[offset + 60:offset + 60 + size]
        order.append(name)
        offset += 60 + size + (size % 2)
        if offset > len(data):
            raise ExtractError(
                f"{path.name!r} ar member {name!r} truncated"
            )
    # Exactly the .deb member set: debian-binary first with
    # the 2.0 format version, one control tar, one data tar.
    # Extra members (signatures, _gpgorigin, a second control
    # tar under another compression) are artifact content the
    # evidence does not carry, so they refuse instead of
    # comparing clean.
    control_names = [n for n in order if n.startswith("control.tar")]
    data_names = [n for n in order if n.startswith("data.tar")]
    expected = {"debian-binary", *control_names, *data_names}
    if (
        len(order) != 3
        or order[0] != "debian-binary"
        or len(control_names) != 1
        or len(data_names) != 1
        or set(order) != expected
    ):
        raise ExtractError(
            f"{path.name!r} ar members are not exactly "
            f"debian-binary/control.tar.*/data.tar.*: {order!r}"
        )
    if members["debian-binary"] != b"2.0\n":
        raise ExtractError(
            f"{path.name!r} debian-binary is not 2.0: "
            f"{members['debian-binary']!r}"
        )
    control_name, data_name = control_names[0], data_names[0]
    for member_name in (control_name, data_name):
        if not member_name.endswith(
            (".tar", ".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst")
        ):
            raise ExtractError(
                f"{path.name!r} unsupported tar compression in "
                f"{member_name!r}"
            )
    context = f"{path.name!r} control tar"
    control_members = tar_members(
        open_tar(control_name, members[control_name]), context
    )
    control_bytes = regular_member(control_members, "control", context)
    if control_bytes is None:
        raise ExtractError(f"{path.name!r} control tar lacks the control file")
    extra = []
    for name, info, content in control_members:
        if name == "control":
            continue
        if not info.isfile():
            # A symlinked or device maintainer script is
            # package content; digesting only regular files
            # would drop it from the evidence.
            raise ExtractError(
                f"{context} member {name!r} is not a regular file"
            )
        digest = hashlib.sha256(content or b"").hexdigest()
        extra.append(f"Control-File: {name} {digest}")
    control = control_bytes.decode("utf-8", "replace")
    meta = control.rstrip("\n") + "\n" + "".join(
        line + "\n" for line in sorted(extra)
    )
    rows = payload_rows(
        tar_members(
            open_tar(data_name, members[data_name]),
            f"{path.name!r} data tar",
        ),
        f"{path.name!r} data tar",
    )
    return meta, rows


def extract_arch(path):
    context = f"{path.name!r}"
    members = tar_members(
        open_tar(path.name, read_binary(path)),
        context,
        skip=(".MTREE", ".BUILDINFO"),
    )
    pkginfo_bytes = regular_member(members, ".PKGINFO", context)
    if pkginfo_bytes is None:
        raise ExtractError(f"{path.name!r} lacks .PKGINFO")
    install_bytes = regular_member(members, ".INSTALL", context)
    extra = []
    if install_bytes is not None:
        digest = hashlib.sha256(install_bytes).hexdigest()
        extra.append(f"install-script = {digest}")
    payload = [
        (name, info, content)
        for name, info, content in members
        if name not in (".PKGINFO", ".INSTALL")
    ]
    # Any other dotfile member (.CHANGELOG, a second metadata
    # file) is package content the evidence does not carry;
    # refuse rather than encoding it as payload or dropping
    # it. Payload paths proper never start with a dot
    # component at the archive root in this corpus shape.
    for name, _info, _content in payload:
        if name.startswith("."):
            raise ExtractError(
                f"{path.name!r} carries unmodelled metadata member: {name!r}"
            )
    pkginfo = pkginfo_bytes.decode("utf-8", "replace")
    meta = pkginfo.rstrip("\n") + "\n" + "".join(
        line + "\n" for line in sorted(extra)
    )
    return meta, payload_rows(payload, context)


# ostree ls -R -C row: `<type><mode> uid gid size checksum
# [dirmeta-checksum] path[ -> target]`, type one of -, d, l.
# The path is the remainder of the line and may carry spaces;
# a symlink target follows the one ` -> ` separator.
OSTREE_ROW = re.compile(
    r"^([-dl])([0-7]+) ([0-9]+) ([0-9]+) ([0-9]+) "
    r"([0-9a-f]{64}) (.*)$"
)


def flatpak_rows(listing):
    rows = []
    seen = set()
    for line in listing.splitlines():
        if not line.strip():
            continue
        match = OSTREE_ROW.match(line)
        if match is None:
            raise ExtractError(f"ostree ls row malformed: {line!r}")
        type_char, mode_text, _uid, _gid, size_text, digest, rest = (
            match.groups()
        )
        mode = int(mode_text, 8) & 0o7777
        size = int(size_text)
        if size > MAX_SIZE:
            raise ExtractError(f"ostree ls row size out of range: {line!r}")
        entry_type = {"-": "f", "d": "d", "l": "l"}[type_char]
        target = None
        if entry_type == "d":
            # Directory rows carry a second (dirmeta) checksum
            # before the path; dirmeta names uid/gid/mode, so
            # it is dropped like uids/gids. The tree checksum
            # covers children and is likewise not row content.
            parts = rest.split(" ", 1)
            if len(parts) != 2 or not re.fullmatch(r"[0-9a-f]{64}", parts[0]):
                raise ExtractError(f"ostree ls row malformed: {line!r}")
            entry_path = parts[1]
            size, digest = 0, "-"
        elif entry_type == "l":
            if rest.count(" -> ") != 1:
                raise ExtractError(
                    f"ostree ls symlink row malformed: {line!r}"
                )
            entry_path, target = rest.split(" -> ")
            if not target:
                raise ExtractError(
                    f"ostree ls symlink row malformed: {line!r}"
                )
            size, digest = 0, "-"
        else:
            entry_path = rest
        if not entry_path.startswith("/"):
            raise ExtractError(f"ostree ls row path not absolute: {line!r}")
        path = normalize_payload_path(entry_path, "ostree ls")
        if path in seen:
            raise ExtractError(f"ostree ls duplicate path: {path!r}")
        seen.add(path)
        rows.append(payload_row(path, entry_type, size, mode, digest, target))
    return sorted(rows)


def extract_flatpak(path):
    # Refuse a non-regular bundle before handing the path to
    # flatpak, which would block opening a FIFO. The bytes
    # themselves are flatpak's to read.
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except OSError as error:
        raise ExtractError(f"{path.name!r} unreadable: {error!r}") from error
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ExtractError(f"{path.name!r} is not a regular file")
    finally:
        os.close(fd)
    for tool in ("flatpak", "ostree"):
        if shutil.which(tool) is None:
            raise ExtractError(
                f"required tool {tool!r} not found; "
                "flatpak bundle evidence cannot be extracted"
            )
    with tempfile.TemporaryDirectory(prefix="dualrun-flatpak-") as tmp:
        repo = str(Path(tmp) / "repo")
        run_tool(["ostree", f"--repo={repo}", "init", "--mode=archive-z2"])
        run_tool(["flatpak", "build-import-bundle", repo, str(path)])
        refs = run_tool(["ostree", f"--repo={repo}", "refs"]).decode(
            "utf-8", "replace"
        ).split()
        if len(refs) != 1:
            raise ExtractError(
                f"{path.name!r} imported refs are not exactly one: {refs!r}"
            )
        ref = refs[0]
        metadata = run_tool(
            ["ostree", f"--repo={repo}", "cat", ref, "/metadata"]
        ).decode("utf-8", "replace")
        listing = run_tool(
            ["ostree", f"--repo={repo}", "ls", "-R", "-C", ref]
        ).decode("utf-8", "replace")
    meta = f"ref={ref}\n" + metadata.rstrip("\n") + "\n"
    return meta, flatpak_rows(listing)


def extract(path):
    name = path.name
    if name.endswith(".deb"):
        return extract_deb(path)
    if name.endswith((".pkg.tar.zst", ".pkg.tar.xz", ".pkg.tar.gz")):
        return extract_arch(path)
    if name.endswith(".flatpak"):
        return extract_flatpak(path)
    raise ExtractError(
        f"unsupported binary format {name!r}: no extractor for this suffix"
    )


def write_pair(meta_out, meta, payload_out, rows):
    """Write both evidence files or neither.

    Both temporaries are written before either replace, so
    a payload path in a missing directory cannot leave a
    fresh meta beside a stale or absent payload. Write
    failures are named errors, and temporaries are removed.
    """
    payload = "".join(row + "\n" for row in rows)
    tmps = []
    try:
        for out, text in ((meta_out, meta), (payload_out, payload)):
            tmp = out.with_name(out.name + ".tmp")
            tmp.write_text(text)
            tmps.append((tmp, out))
        for tmp, out in tmps:
            os.replace(tmp, out)
    except OSError as error:
        for tmp, _out in tmps:
            try:
                tmp.unlink()
            except OSError:
                pass
        raise ExtractError(f"evidence write failed: {error!r}") from error


def main(argv):
    if len(argv) != 4:
        print(
            "usage: snapshot-extract.py <binary> <meta-out> <payload-out>",
            file=sys.stderr,
        )
        return 2
    binary, meta_out, payload_out = (Path(arg) for arg in argv[1:])
    try:
        meta, rows = extract(binary)
        write_pair(meta_out, meta, payload_out, rows)
    except ExtractError as error:
        print(f"snapshot-extract: {error}", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"snapshot-extract: {binary}: {error!r}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
