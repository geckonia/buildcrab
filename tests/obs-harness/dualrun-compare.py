#!/usr/bin/env python3
"""Compare stock and buildcrab OBS harness snapshots for one package.

A snapshot directory (written by run-harness.sh) holds:

    result.json     package, result_code, job_code, exit_code
                    (exit_code is null only when no job dispatched),
                    binaries_list_ok, log_ok (evidence fetch proof),
                    requested_at, job_endtime (freshness window)
    binaries.txt    sorted OBS binary list, one filename per line
    binaries.tsv    filename, size, mtime per listed binary
    log.txt         build log (empty when the API has none)
    files/<name>    every downloaded binary, by listed filename
    <fmt>/<name>.meta     package metadata for the binary's
    <fmt>/<name>.payload  format (rpm/deb/arch/flatpak, by
                        filename suffix; snapshot-extract.py
                        writes the non-rpm evidence, the rpm
                        query format excludes buildhost/
                        buildtime). Payload rows are paths,
                        sizes, modes, and per-file digests;
                        build-specific metadata lines
                        (deb Installed-Size, arch builddate/
                        packager) are dropped here. Non-rpm
                        payload rows are `path type size mode
                        digest [target]` with percent-encoded
                        path/target (snapshot-extract.py).

The comparison is exact after the normalizations the dual-run
contract allows: exit 0 and 2 are the same success (unchanged),
job codes succeeded/unchanged are the same success, payload dump
mtimes are dropped, `_statistics` compares by key shape (values
are timings), `_buildenv` compares by presence in the binary
list (its content names the build host and time), and the log
compares by canonical stage markers rather than verbatim text.
Everything else -- result, failure shape, binary list including
SRPM/debuginfo/_buildenv/_statistics/OTHER entries, rpm metadata,
payload paths/sizes/modes/digests, non-rpm artifact content, and
the marker sequence -- must match. A malformed snapshot is a
difference, never a pass: missing evidence cannot prove parity.
Meta identity is total too: identity values must be
non-empty, unique, and match the package/version/arch the
binary filename names, and payload rows must be canonical
(normalized absolute paths, entry type and device numbers
encoded, type-consistent size/digest/target, non-empty for
a succeeded corpus package) -- identical garbage meta or
payload in both arms is malformed evidence, never parity.
Validation is total at load: every result.json field is
type- and range-checked and an invalid value is replaced before
comparison, binary names must be safe relative paths, downloaded
sizes must match the binary list, and unlisted, symlinked, or
non-regular files are differences -- so malformed evidence in
either arm, or both, reports as differences instead of crashing
or hanging the comparator or reading outside the snapshot.
Directory enumeration is owned (scandir, never rglob, which
suppresses permission errors): an unreadable directory or entry
is a difference, never silently skipped evidence. Numeric
evidence fields are ASCII digits only; unicode digits that
int() rejects diff instead of crashing.
Evidence-derived strings reach verdict lines only through repr,
so a crafted name cannot forge a verdict line. Only the corpus
shapes (succeeded, failed, unresolvable) are claimable results;
any other terminal result is a difference, never parity.

Usage: dualrun-compare.py <stock-snapshot> <engine-snapshot>
Exit 0 when clean, 1 with one `dualrun: <package>: ...` line per
difference otherwise.
"""

import errno
import hashlib
import json
import os
import stat
import xml.etree.ElementTree as ET
import re
import sys
from pathlib import Path

# Binaries whose content is compared by shape or presence only.
SHAPE_ONLY = {"_statistics"}
PRESENCE_ONLY = {"_buildenv"}

# The corpus shapes the comparison claims to measure. Other
# OBS terminal results (broken, disabled, excluded) have no
# corpus package and no defined internal shape here, so they
# diff instead of comparing clean on inconsistent evidence.
CLAIMABLE_RESULTS = {"succeeded", "failed", "unresolvable"}
# Plausible epoch window for freshness evidence: 2020-01-01 to
# 2100-01-01 UTC. Non-positive or far-future epochs defeat the
# stale-evidence checks the fields exist for.
EPOCH_MIN = 1577836800
EPOCH_MAX = 4102444800
SUCCESS_JOBS = {"succeeded", "unchanged"}

# Binary format dispatch by filename suffix. Each format's
# evidence lives under a snapshot subdirectory of the same
# name; a binary whose suffix names no format compares by
# content digest, like any other artifact.
FORMAT_SUFFIXES = (
    (".rpm", "rpm"),
    (".deb", "deb"),
    (".pkg.tar.zst", "arch"),
    (".pkg.tar.xz", "arch"),
    (".pkg.tar.gz", "arch"),
    (".flatpak", "flatpak"),
)
FORMATS = ("rpm", "deb", "arch", "flatpak")
# Metadata lines naming the build, not the package, dropped
# before comparison per format.
META_DROP_PREFIXES = {
    "rpm": (),
    "deb": ("Installed-Size:",),
    "arch": ("builddate =", "packager ="),
    "flatpak": (),
}
# A payload file past 2^63-1 bytes, or an evidence text
# past the cap, is malformed evidence a corpus package
# cannot carry: diff it instead of comparing or reading it
# whole into memory.
MAX_SIZE = 2**63 - 1
MAX_EVIDENCE_BYTES = 64 * 1024 * 1024
PAYLOAD_TYPES = {"f", "d", "l", "h", "p", "c", "b", "s"}


def binary_format(name):
    for suffix, fmt in FORMAT_SUFFIXES:
        if name.endswith(suffix):
            return fmt
    return None


RESULT_FIELDS = {
    "package",
    "result_code",
    "job_code",
    "exit_code",
    "binaries_list_ok",
    "log_ok",
    "requested_at",
    "job_endtime",
}
PACKAGE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")


def safe_binary_name(name):
    """A listed binary is a relative path inside the snapshot.

    Absolute names, empty or dot components, and control
    characters (tab/newline would also corrupt the tsv and
    verdict lines) escape or forge evidence and are rejected;
    the caller records them as a difference and never opens
    the path.
    """
    if not name or name.startswith("/"):
        return False
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in name):
        return False
    return all(part not in ("", ".", "..") for part in name.split("/"))


def is_ascii_digits(text):
    """ASCII digits only.

    str.isdigit admits unicode digits (superscript two) that
    int() then rejects, so isdigit alone is not validation for
    numeric evidence: the crash would escape to the
    unattributed backstop in main().
    """
    return bool(text) and all("0" <= char <= "9" for char in text)


def safe_lstat(path):
    """(lstat result, None) or (None, OSError); never raises.

    Path.is_symlink/is_file/exists suppress only some errnos
    and raise on others (permission), crashing comparison to
    the unattributed backstop. Every stat site goes through
    here and records the error as a difference instead.
    """
    try:
        return os.lstat(path), None
    except OSError as error:
        return None, error


def walk_snapshot(base, prefix, problems, allowed_dirs=()):
    """Relative paths of every non-directory entry under base.

    Own iterative scandir walk: Path.rglob suppresses
    permission errors, so unlisted evidence hidden in an
    unreadable subdirectory would compare clean. Here an
    unreadable directory or entry is recorded as a problem (a
    difference) and the walk continues with the rest of the
    snapshot. Symlinked directories are entries, never
    descended, so the walk cannot leave the snapshot.
    """
    found = []
    unreadable = []
    stack = [(base, prefix)]
    while stack:
        dir_path, dir_relative = stack.pop()
        try:
            with os.scandir(dir_path) as scan:
                entries = sorted(scan, key=lambda entry: entry.name)
        except OSError as error:
            unreadable.append((dir_relative, error))
            continue
        for entry in entries:
            relative = f"{dir_relative}/{entry.name}"
            info, error = safe_lstat(entry.path)
            if error is not None:
                unreadable.append((relative, error))
            elif stat.S_ISDIR(info.st_mode):
                if relative not in allowed_dirs:
                    problems.append(
                        f"unlisted snapshot directory {relative!r}"
                    )
                stack.append((Path(entry.path), relative))
            else:
                found.append(relative)
    for relative, error in sorted(unreadable, key=lambda item: item[0]):
        problems.append(f"unreadable snapshot entry {relative!r}: {error!r}")
    return sorted(found)


def _open_regular(path):
    """Open a regular non-symlink file, or raise.

    The one open every snapshot read goes through: O_NOFOLLOW
    refuses symlinks and O_NONBLOCK plus the fstat check refuse
    FIFOs, devices, and sockets without blocking on them, so
    malformed evidence diffs instead of hanging the comparator
    (and the report loop behind it) forever.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ValueError("is a symlink") from error
        raise
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("is not a regular file")
    except BaseException:
        os.close(fd)
        raise
    return fd


def is_readable_regular(path):
    """Openable regular non-symlink file; content not read.

    A listed binary whose content compares by metadata or
    presence (rpm, _buildenv) is still downloaded evidence:
    an unreadable file is malformed, never clean parity.
    """
    try:
        fd = _open_regular(path)
    except (OSError, ValueError):
        return False
    os.close(fd)
    return True


def read_regular_bytes(path):
    fd = _open_regular(path)
    try:
        if os.fstat(fd).st_size > MAX_EVIDENCE_BYTES:
            raise ValueError(
                f"evidence file exceeds {MAX_EVIDENCE_BYTES} bytes"
            )
        with os.fdopen(fd, "rb") as handle:
            fd = None
            return handle.read()
    finally:
        if fd is not None:
            os.close(fd)


def read_regular_text(path):
    return read_regular_bytes(path).decode("utf-8")


def load_snapshot(path):
    """Return (snapshot dict, [problems]); never raises on bad input.

    Every field is type-validated here and an invalid value is
    replaced with a neutral one, so downstream comparison only
    ever sees the declared types: a malformed field is a
    recorded difference, never a crash hiding the corpus.
    """
    problems = []
    snap = {"dir": Path(path)}
    result_path = snap["dir"] / "result.json"
    try:
        result = json.loads(read_regular_text(result_path))
        if not isinstance(result, dict):
            raise ValueError("result.json is not an object")
    except (OSError, ValueError, RecursionError) as error:
        problems.append(f"unreadable result.json: {error!r}")
        result = {}
    for field in sorted(RESULT_FIELDS - set(result)):
        problems.append(f"result.json lacks {field!r}")
    for field in sorted(set(result) - RESULT_FIELDS):
        problems.append(f"result.json carries unknown field {field!r}")
    package = result.get("package")
    if not isinstance(package, str) or not PACKAGE_RE.fullmatch(package):
        problems.append(f"result.json package is not a package name: {package!r}")
        result["package"] = None
    result_code = result.get("result_code")
    if not isinstance(result_code, str):
        problems.append(
            f"result.json result_code is not a string: {result_code!r}"
        )
        result["result_code"] = None
    job_code = result.get("job_code")
    if job_code is not None and not isinstance(job_code, str):
        problems.append(f"result.json job_code is not a string or null: {job_code!r}")
        result["job_code"] = None
    exit_code = result.get("exit_code")
    if exit_code is not None and (
        isinstance(exit_code, bool)
        or not isinstance(exit_code, int)
        or not 0 <= exit_code <= 255
    ):
        problems.append(
            f"result.json exit_code is not an exit code or null: {exit_code!r}"
        )
        result["exit_code"] = None
    for field in ("binaries_list_ok", "log_ok"):
        if not isinstance(result.get(field), bool):
            problems.append(
                f"result.json {field} is not a boolean: {result.get(field)!r}"
            )
            result[field] = False
    for field in ("requested_at", "job_endtime"):
        value = result.get(field)
        if value is not None and (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not EPOCH_MIN <= value <= EPOCH_MAX
        ):
            problems.append(
                f"result.json {field} is not an epoch or null: {value!r}"
            )
            result[field] = None
    snap["result"] = result
    for name in ("binaries.txt", "log.txt"):
        try:
            snap[name] = read_regular_text(snap["dir"] / name)
        except (OSError, ValueError) as error:
            problems.append(f"unreadable {name}: {error!r}")
            snap[name] = ""
    snap["binaries"] = [line for line in snap["binaries.txt"].splitlines() if line]
    for name in snap["binaries"]:
        if not safe_binary_name(name):
            problems.append(f"binary name is not a safe relative path: {name!r}")
    snap["binary_mtimes"] = {}
    snap["binary_sizes"] = {}
    try:
        tsv = read_regular_text(snap["dir"] / "binaries.tsv")
    except (OSError, ValueError) as error:
        problems.append(f"unreadable binaries.tsv: {error!r}")
        tsv = ""
    for line in tsv.splitlines():
        if not line:
            continue
        fields = line.split("\t")
        if (
            len(fields) != 3
            or not is_ascii_digits(fields[1])
            or not is_ascii_digits(fields[2])
            or len(fields[1]) > 20
            or len(fields[2]) > 20
        ):
            problems.append(f"binaries.tsv row is not name/size/mtime: {line!r}")
            continue
        if fields[0] in snap["binary_mtimes"]:
            problems.append(f"binaries.tsv duplicate row for {fields[0]!r}")
            continue
        snap["binary_sizes"][fields[0]] = int(fields[1])
        snap["binary_mtimes"][fields[0]] = int(fields[2])
        if not EPOCH_MIN <= snap["binary_mtimes"][fields[0]] <= EPOCH_MAX:
            problems.append(
                f"binaries.tsv mtime is not an epoch for "
                f"{fields[0]!r}: {snap['binary_mtimes'][fields[0]]!r}"
            )
    if sorted(snap["binary_mtimes"]) != snap["binaries"]:
        problems.append("binaries.tsv does not match binaries.txt")
    if snap["binaries"] != sorted(set(snap["binaries"])):
        problems.append("binaries.txt is not a sorted duplicate-free list")
    # Evidence the binary list does not name is not parity
    # evidence: an unlisted file in either snapshot diffs, so
    # a snapshot cannot carry extra output past the comparison.
    expected_files = {f"files/{name}" for name in snap["binaries"]}
    expected_files |= {
        f"{binary_format(name)}/{name}.{kind}"
        for name in snap["binaries"]
        if binary_format(name) is not None
        for kind in ("meta", "payload")
    }
    info, error = safe_lstat(snap["dir"])
    if error is not None:
        problems.append(f"snapshot directory is unreadable: {error!r}")
    elif stat.S_ISLNK(info.st_mode):
        problems.append("snapshot directory is a symlink")
    elif not stat.S_ISDIR(info.st_mode):
        problems.append("snapshot directory is not a directory")
    else:
        try:
            with os.scandir(snap["dir"]) as scan:
                entries = sorted(scan, key=lambda entry: entry.name)
        except OSError as error:
            problems.append(f"snapshot directory is unreadable: {error!r}")
        else:
            for entry in entries:
                if entry.name not in (
                    "result.json",
                    "binaries.txt",
                    "binaries.tsv",
                    "log.txt",
                    "files",
                ) + FORMATS:
                    problems.append(f"unlisted snapshot entry {entry.name!r}")
    for sub in ("files",) + FORMATS:
        base = snap["dir"] / sub
        info, error = safe_lstat(base)
        if error is not None:
            if error.errno in (errno.ENOENT, errno.ENOTDIR):
                # Only evidence the binary list names is required:
                # files/ for any binary, a format directory only
                # when a binary of that format is listed.
                needed = bool(snap["binaries"]) if sub == "files" else any(
                    binary_format(name) == sub for name in snap["binaries"]
                )
                if needed:
                    problems.append(f"{sub}/ is missing")
            else:
                problems.append(f"{sub}/ is unreadable: {error!r}")
            continue
        if stat.S_ISLNK(info.st_mode):
            problems.append(f"{sub}/ is a symlink")
            continue
        if not stat.S_ISDIR(info.st_mode):
            problems.append(f"{sub}/ is not a directory")
            continue
        allowed_dirs = {
            "/".join(expected.split("/")[:depth])
            for expected in expected_files
            if expected.startswith(f"{sub}/")
            for depth in range(2, len(expected.split("/")))
        }
        for relative in walk_snapshot(base, sub, problems, allowed_dirs):
            if relative not in expected_files:
                problems.append(f"unlisted snapshot file {relative!r}")
    return snap, problems


def exit_class(code):
    """0/2 success, other integers verbatim, null stays null."""
    if code is None:
        return None
    if isinstance(code, bool) or not isinstance(code, int):
        return f"invalid:{code!r}"
    if code in (0, 2):
        return "success"
    return code


def job_class(code):
    if isinstance(code, str) and code in SUCCESS_JOBS:
        return "success"
    return code


def statistics_shape(snap):
    """(shape, problem) for files/_statistics; absent is (None, None).

    OBS serves _statistics as buildstatistics XML written by the
    worker around the engine run. The shape is the element-path
    and attribute-key set; values (times, sizes, ids, host) are
    run-specific and ignored, except that time/size values must
    be numeric. The total time element must be present.
    """
    path = snap["dir"] / "files" / "_statistics"
    if "_statistics" not in snap["binaries"]:
        info, error = safe_lstat(path)
        if info is not None:
            return None, "_statistics downloaded but not in binary list"
        if error.errno not in (errno.ENOENT, errno.ENOTDIR):
            return None, f"_statistics presence is unreadable: {error!r}"
        return None, None
    try:
        data = read_regular_bytes(path)
    except ValueError as error:
        return None, f"_statistics {error}"
    except OSError as error:
        return None, f"_statistics listed but unreadable: {error!r}"
    if b"<!DOCTYPE" in data:
        return None, "_statistics carries a DOCTYPE"
    try:
        root = ET.fromstring(data)
    except ET.ParseError as error:
        return None, f"_statistics is not valid XML: {error!r}"
    if root.tag != "buildstatistics":
        return None, f"_statistics root is {root.tag!r}, not buildstatistics"
    shape = set()
    # Iterative walk with a depth cap: deeply nested XML is
    # malformed evidence, not a recursion crash.
    stack = [(root, "", 0)]
    while stack:
        element, prefix, depth = stack.pop()
        if depth > 64:
            return None, "_statistics nesting is too deep"
        path_name = f"{prefix}/{element.tag}" if prefix else element.tag
        shape.add(path_name)
        for key in element.attrib:
            shape.add(f"{path_name}@{key}")
        if element.tag in ("time", "size"):
            text = (element.text or "").strip()
            if not is_ascii_digits(text) or len(text) > 20:
                return None, f"_statistics {path_name!r} value is not numeric: {text!r}"
        for child in element:
            stack.append((child, path_name, depth + 1))
    if "buildstatistics/times/total/time" not in shape:
        return None, "_statistics lacks times/total/time"
    return shape, None


def decode_field(field):
    """Decoded percent-encoded row field, or None if not canonical.

    The extractor encodes every byte outside printable ASCII
    (plus `%` itself) as %XX of the UTF-8 form; anything else
    -- a raw space cannot appear, a lowercase or unnecessary
    escape, invalid UTF-8, a control character -- is not the
    canonical encoding and the row is malformed.
    """
    raw = bytearray()
    index = 0
    while index < len(field):
        char = field[index]
        if char == "%":
            escape = field[index + 1:index + 3]
            if len(escape) != 2 or any(
                digit not in "0123456789ABCDEF" for digit in escape
            ):
                return None
            raw.append(int(escape, 16))
            index += 3
        elif 0x21 <= ord(char) <= 0x7E:
            raw.append(ord(char))
            index += 1
        else:
            return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in text):
        return None
    # Canonical: re-encoding the decoded form is the field.
    encoded = "".join(
        chr(byte) if 0x21 <= byte <= 0x7E and chr(byte) != "%"
        else f"%{byte:02X}"
        for byte in text.encode("utf-8")
    )
    return text if encoded == field else None


def canonical_payload_path(path):
    """Normalized absolute path: no empty, `.`, or `..` part."""
    if path == "/":
        return True
    if not path.startswith("/") or path.endswith("/"):
        return False
    return all(part not in ("", ".", "..") for part in path[1:].split("/"))


def canonical_size(text):
    return (
        is_ascii_digits(text)
        and (text == "0" or not text.startswith("0"))
        and int(text) <= MAX_SIZE
    )


def payload_rows(text):
    """(rows, problems) for the rpm --dump payload shape.

    Rows are `path size mtime digest mode owner group
    isconfig isdoc rdev symlink-target` (digest absent on
    entries with no content); the mtime column is dropped
    from the compared row. A row that does not parse --
    traversal path, unicode-digit size, non-octal mode --
    is malformed evidence reported as a problem, never
    compared verbatim into a pass. Duplicate paths and an
    empty payload are malformed too: one path, one row, and
    a succeeded corpus package carries payload.
    """
    rows = []
    problems = []
    seen = set()
    for line in text.splitlines():
        fields = line.split()
        # Mode/owner/group/isconfig/isdoc/rdev/target are the
        # last seven fields whether or not digest is present.
        if (
            len(fields) not in (10, 11)
            or not canonical_payload_path(fields[0])
            or not canonical_size(fields[1])
            or not canonical_size(fields[2])
            or (
                len(fields) == 11
                and not (
                    len(fields[3]) in (32, 40, 64)
                    and all(
                        char in "0123456789abcdef" for char in fields[3]
                    )
                )
            )
            or len(fields[-7]) not in (6, 7)
            or any(char not in "01234567" for char in fields[-7])
            or fields[-4] not in ("0", "1")
            or fields[-3] not in ("0", "1")
            or not canonical_size(fields[-2])
        ):
            problems.append(f"payload row malformed: {line!r}")
            continue
        if fields[0] in seen:
            problems.append(f"payload duplicate path: {fields[0]!r}")
            continue
        seen.add(fields[0])
        rows.append(" ".join([fields[0], fields[1]] + fields[3:]))
    if not rows and not problems:
        problems.append("payload is empty")
    return rows, problems


def common_payload_rows(text):
    """(rows, problems) for the deb/arch/flatpak row shape.

    Rows are `path type size mode digest [target]` as
    snapshot-extract.py writes them: path/target
    percent-encoded, type one of f/d/l/h/p/c/b/s, mode four
    octal digits, digest sha256 hex for files and `-`
    otherwise, target the link target or device
    `major,minor`. Validation is total -- normalized
    absolute path, canonical encoding and size, and
    type-consistent size/digest/target -- so identical
    malformed rows in both arms diff instead of passing,
    and a type or device difference has a field to diff on.
    Duplicate paths, unsorted rows, and an empty payload
    are malformed too.
    """
    rows = []
    problems = []
    seen = set()
    lines = text.splitlines()
    for line in lines:
        fields = line.split()
        malformed = (
            len(fields) not in (5, 6)
            or fields[1] not in PAYLOAD_TYPES
            or not canonical_size(fields[2])
            or len(fields[3]) != 4
            or any(char not in "01234567" for char in fields[3])
            or not (
                fields[4] == "-"
                or (
                    len(fields[4]) == 64
                    and all(
                        char in "0123456789abcdef" for char in fields[4]
                    )
                )
            )
        )
        path = decode_field(fields[0]) if fields else None
        if path is None or not canonical_payload_path(path):
            malformed = True
        if not malformed:
            entry_type, size, digest = fields[1], int(fields[2]), fields[4]
            target = (
                decode_field(fields[5]) if len(fields) == 6 else None
            )
            if entry_type == "f":
                malformed = digest == "-" or len(fields) != 5
            elif entry_type in ("d", "p", "s"):
                malformed = (
                    size != 0 or digest != "-" or len(fields) != 5
                )
            elif entry_type in ("l", "h"):
                malformed = (
                    size != 0
                    or digest != "-"
                    or len(fields) != 6
                    or not target
                )
            else:  # c, b: target is major,minor
                parts = target.split(",") if target else []
                malformed = (
                    size != 0
                    or digest != "-"
                    or len(fields) != 6
                    or len(parts) != 2
                    or not all(canonical_size(part) for part in parts)
                    or any(int(part) > 2**32 - 1 for part in parts)
                )
        if malformed:
            problems.append(f"payload row malformed: {line!r}")
            continue
        if path in seen:
            problems.append(f"payload duplicate path: {path!r}")
            continue
        seen.add(path)
        rows.append(" ".join(fields))
    if lines != sorted(lines):
        problems.append("payload rows are not sorted")
    if not rows and not problems:
        problems.append("payload is empty")
    return rows, problems


def meta_identity_problems(fmt, name, text):
    """Identity problems for one binary's meta evidence.

    Identity values must be present exactly once, non-empty,
    and match the package/version/arch the binary filename
    names: identical empty, duplicated, or other-package
    meta in both arms is malformed evidence, never parity.
    """
    problems = []
    lines = text.splitlines()
    if fmt == "rpm":
        # The driver's query format leads with the identity
        # block; filename is name-version-release.arch.rpm
        # (version/release carry no hyphen, name may).
        stem = name[: -len(".rpm")]
        arch = stem.rsplit(".", 1)[-1] if "." in stem else ""
        rest = stem[: -len(arch) - 1] if arch else ""
        parts = rest.rsplit("-", 2)
        if len(parts) != 3 or not all(parts) or not arch:
            return [f"binary filename does not name an rpm identity: {name!r}"]
        expected = (
            ("NAME", parts[0]),
            ("VERSION", parts[1]),
            ("RELEASE", parts[2]),
            ("ARCH", arch),
        )
        for index, (key, value) in enumerate(expected):
            line = lines[index] if index < len(lines) else ""
            if line != f"{key} {value}":
                problems.append(
                    f"rpm meta identity {key} is not {value!r}: {line!r}"
                )
        return problems
    if fmt == "deb":
        stem = name[: -len(".deb")]
        parts = stem.rsplit("_", 2)
        if len(parts) != 3 or not all(parts):
            return [f"binary filename does not name a deb identity: {name!r}"]
        package, version, arch = parts
        fields = {}
        control_files = set()
        for line in lines:
            match = re.fullmatch(r"([A-Za-z][A-Za-z0-9-]*): ?(.*)", line)
            if match is None:
                if line[:1] in (" ", "\t"):
                    continue  # folded description continuation
                problems.append(f"deb meta line malformed: {line!r}")
                continue
            key, value = match.groups()
            if key == "Control-File":
                digest_match = re.fullmatch(
                    r"(\S+) ([0-9a-f]{64})", value
                )
                if digest_match is None:
                    problems.append(
                        f"deb meta Control-File line malformed: {line!r}"
                    )
                elif digest_match.group(1) in control_files:
                    problems.append(
                        "deb meta duplicate Control-File "
                        f"{digest_match.group(1)!r}"
                    )
                else:
                    control_files.add(digest_match.group(1))
                continue
            if key in fields:
                problems.append(f"deb meta duplicate field {key!r}")
                continue
            fields[key] = value.strip()
        # The filename version drops any epoch the control
        # Version carries.
        control_version = re.sub(r"^[0-9]+:", "", fields.get("Version", ""))
        for key, value in (
            ("Package", package),
            ("Version", version),
            ("Architecture", arch),
        ):
            actual = control_version if key == "Version" else fields.get(key)
            if actual != value:
                problems.append(
                    f"deb meta identity {key} is not {value!r}: "
                    f"{fields.get(key)!r}"
                )
        return problems
    if fmt == "arch":
        stem = name
        for suffix in (".pkg.tar.zst", ".pkg.tar.xz", ".pkg.tar.gz"):
            if stem.endswith(suffix):
                stem = stem[: -len(suffix)]
                break
        parts = stem.rsplit("-", 3)
        if len(parts) != 4 or not all(parts):
            return [
                f"binary filename does not name an arch identity: {name!r}"
            ]
        package, version, release, arch = parts
        fields = {}
        install_scripts = 0
        for line in lines:
            match = re.fullmatch(r"([a-z][a-z0-9]*) = (.*)", line)
            if match is None:
                problems.append(f"arch meta line malformed: {line!r}")
                continue
            key, value = match.groups()
            value = value.strip()
            if key == "install-script":
                install_scripts += 1
                if not re.fullmatch(r"[0-9a-f]{64}", value):
                    problems.append(
                        f"arch meta install-script malformed: {line!r}"
                    )
                continue
            if key in ("pkgname", "pkgver", "arch"):
                if key in fields:
                    problems.append(f"arch meta duplicate field {key!r}")
                    continue
                fields[key] = value
        if install_scripts > 1:
            problems.append("arch meta duplicate install-script")
        for key, value in (
            ("pkgname", package),
            ("pkgver", f"{version}-{release}"),
            ("arch", arch),
        ):
            if fields.get(key) != value:
                problems.append(
                    f"arch meta identity {key} is not {value!r}: "
                    f"{fields.get(key)!r}"
                )
        return problems
    # flatpak: filename is <app-id>.flatpak; meta leads with
    # the imported ref and carries the app metadata name.
    app_id = name[: -len(".flatpak")]
    refs = [line[4:] for line in lines if line.startswith("ref=")]
    names = [line[5:] for line in lines if line.startswith("name=")]
    if len(refs) != 1:
        problems.append(f"flatpak meta ref lines: {refs!r}")
    else:
        parts = refs[0].split("/")
        if (
            len(parts) != 4
            or parts[0] not in ("app", "runtime")
            or parts[1] != app_id
            or not parts[2]
            or not parts[3]
            or any(char.isspace() for char in refs[0])
        ):
            problems.append(
                f"flatpak meta ref does not name {app_id!r}: {refs[0]!r}"
            )
    if names != [app_id]:
        problems.append(
            f"flatpak meta identity name is not {app_id!r}: {names!r}"
        )
    return problems


def normalized_meta(fmt, text):
    """Meta text minus the format's build-specific lines."""
    drop = META_DROP_PREFIXES[fmt]
    return "\n".join(
        line
        for line in text.splitlines()
        if not any(line.startswith(prefix) for prefix in drop)
    )


def log_markers(text, package):
    """Canonical stage markers in order, timestamps stripped.

    The recipe name differs per backend (spec, .dsc, PKGBUILD,
    flatpak.yaml); an init refusal logs the generic recipe
    name before the recipe is resolved, and both spellings are
    the marker. Artifact markers cover each format's own
    completion line (rpm Wrote:, dpkg-deb building package,
    makepkg Finished making, flatpak Exporting).
    """
    recipes = (
        f"{package}.spec",
        f"{package}_1.0.dsc",
        "PKGBUILD",
        "flatpak.yaml",
        "recipe",
    )
    markers = []
    for raw in text.splitlines():
        # Strip the obs-build "[  123s] " elapsed prefix.
        line = re.sub(r"^\[\s*[0-9]+s\]\s?", "", raw)
        stage = None
        for recipe in recipes:
            for verb in ("started", "finished", "failed"):
                if f'{verb} "build {recipe}"' in line:
                    stage = verb
            if f"----- building {recipe}" in line:
                stage = "building"
        if stage:
            markers.append(stage)
            continue
        section = re.search(r"Executing\((%[a-z]+)\):", line)
        wrote = re.search(r"^Wrote:\s+(\S+)$", line.strip())
        deb = re.search(r"dpkg-deb: building package '([^']+)'", line)
        arch = re.search(r"Finished making:\s+(\S+)", line)
        flatpak = re.search(r"^Exporting\s+(\S+)", line.strip())
        if section:
            markers.append(f"section {section.group(1)}")
        elif wrote:
            markers.append(f"wrote {Path(wrote.group(1)).name}")
        elif deb:
            markers.append(f"wrote {deb.group(1)}")
        elif arch:
            markers.append(f"wrote {arch.group(1)}")
        elif flatpak:
            markers.append(f"wrote {flatpak.group(1)}")
        elif "RPM build errors:" in line:
            markers.append("rpm-build-errors")
    return markers


def file_digest(path):
    """Hex digest, or None when the file cannot be read."""
    digest = hashlib.sha256()
    try:
        with os.fdopen(_open_regular(path), "rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
    except (OSError, ValueError):
        return None
    return digest.hexdigest()


def compare(stock_dir, engine_dir):
    """Return the list of difference strings; empty means clean."""
    stock, stock_problems = load_snapshot(stock_dir)
    engine, engine_problems = load_snapshot(engine_dir)
    package = stock["result"].get("package") or engine["result"].get("package")
    if not package:
        # result.json unreadable in both arms: the driver layout
        # names the snapshot directory for the package, so the
        # verdict lines stay attributable to it. Validated like a
        # package name, so a crafted directory cannot forge one.
        for snap in (stock, engine):
            if PACKAGE_RE.fullmatch(snap["dir"].name):
                package = snap["dir"].name
                break
        else:
            package = "?"
    diffs = [f"stock snapshot: {p}" for p in stock_problems]
    diffs += [f"engine snapshot: {p}" for p in engine_problems]

    sres, eres = stock["result"], engine["result"]
    if sres.get("package") != eres.get("package"):
        diffs.append(
            f"package differs: stock {sres.get('package')!r} "
            f"engine {eres.get('package')!r}"
        )
    for label, snap in (("stock", stock), ("engine", engine)):
        code = snap["result"].get("result_code")
        if code not in CLAIMABLE_RESULTS:
            diffs.append(
                f"{label} result_code is not a claimable result: {code!r}"
            )
    if sres.get("result_code") != eres.get("result_code"):
        diffs.append(
            f"result differs: stock {sres.get('result_code')!r} "
            f"engine {eres.get('result_code')!r}"
        )
    if job_class(sres.get("job_code")) != job_class(eres.get("job_code")):
        diffs.append(
            f"job code differs: stock {sres.get('job_code')!r} "
            f"engine {eres.get('job_code')!r}"
        )
    if exit_class(sres.get("exit_code")) != exit_class(eres.get("exit_code")):
        diffs.append(
            f"engine exit differs: stock {sres.get('exit_code')!r} "
            f"engine {eres.get('exit_code')!r}"
        )
    # Result, job, and exit must agree inside each arm: a success
    # result backed by a failed job or exit is not evidence.
    for label, snap in (("stock", stock), ("engine", engine)):
        result = snap["result"]
        code, job, exit_code = (
            result.get("result_code"),
            result.get("job_code"),
            result.get("exit_code"),
        )
        if code == "succeeded" and (
            job_class(job) != "success" or exit_class(exit_code) != "success"
        ):
            diffs.append(
                f"{label} succeeded but job {job!r} exit {exit_code!r} disagree"
            )
        if code == "failed" and (
            job != "failed" or exit_class(exit_code) in (None, "success")
        ):
            diffs.append(
                f"{label} failed but job {job!r} exit {exit_code!r} disagree"
            )
        if code == "unresolvable" and (job is not None or exit_code is not None):
            diffs.append(
                f"{label} unresolvable but a job dispatched: "
                f"job {job!r} exit {exit_code!r}"
            )

    for label, snap in (("stock", stock), ("engine", engine)):
        # An unresolvable package dispatched no job and produced
        # no binaries; its binary list may legitimately 404.
        # The empty-list requirement below is the evidence.
        if (
            snap["result"].get("result_code") != "unresolvable"
            and snap["result"].get("binaries_list_ok") is not True
        ):
            diffs.append(f"{label} binary list request failed")
        if (
            snap["result"].get("result_code") == "unresolvable"
            and snap["binaries"]
        ):
            diffs.append(
                f"{label} unresolvable but binaries exist: "
                f"{snap['binaries']!r}"
            )
        # An unresolvable package has no log; every dispatched
        # package must have fetched one.
        if (
            snap["result"].get("result_code") != "unresolvable"
            and snap["result"].get("log_ok") is not True
        ):
            diffs.append(f"{label} log request failed")
    # Binaries predating the arm's rebuild request are the
    # previous arm's leftovers (OBS keeps the last successful
    # binaries listed after a failure), not this arm's output.
    # An unchanged job keeps its binaries legitimately. The
    # grace covers clock skew between the driver and OBS.
    for label, snap in (("stock", stock), ("engine", engine)):
        result = snap["result"]
        requested_at = result.get("requested_at")
        if not isinstance(requested_at, int) or isinstance(requested_at, bool):
            diffs.append(f"{label} result.json lacks a requested_at epoch")
            continue
        job_endtime = result.get("job_endtime")
        if result.get("result_code") == "unresolvable":
            if job_endtime is not None:
                diffs.append(
                    f"{label} unresolvable but job_endtime is {job_endtime!r}"
                )
            continue
        if not isinstance(job_endtime, int) or isinstance(job_endtime, bool):
            diffs.append(f"{label} result.json lacks a job_endtime epoch")
        elif job_endtime < requested_at - 5:
            # The job backing this result ended before the arm
            # asked for it: a previous run's job, not this
            # arm's evidence. Grace covers clock skew.
            diffs.append(
                f"{label} job ended before the rebuild request "
                f"(stale evidence)"
            )
        if job_class(result.get("job_code")) == "success" and result.get(
            "job_code"
        ) == "unchanged":
            continue
        for name, mtime in sorted(snap["binary_mtimes"].items()):
            if mtime < requested_at - 5:
                diffs.append(
                    f"{label} binary {name!r} predates the rebuild "
                    f"request (stale evidence)"
                )
    if stock["binaries"] != engine["binaries"]:
        only_stock = sorted(set(stock["binaries"]) - set(engine["binaries"]))
        only_engine = sorted(set(engine["binaries"]) - set(stock["binaries"]))
        diffs.append(
            f"binary list differs: only stock {only_stock!r} "
            f"only engine {only_engine!r}"
        )

    # Per-binary evidence for every name either arm produced.
    for name in sorted(set(stock["binaries"]) | set(engine["binaries"])):
        if not safe_binary_name(name):
            # Already a load problem in the arm listing it; the
            # path is never opened, so it cannot read evidence
            # from outside the snapshot.
            continue
        for label, snap in (("stock", stock), ("engine", engine)):
            if name not in snap["binaries"]:
                continue
            path = snap["dir"] / "files" / name
            info, error = safe_lstat(path)
            if error is not None or not stat.S_ISREG(info.st_mode):
                diffs.append(f"{label} binary {name!r} listed but not downloaded")
            elif not is_readable_regular(path):
                diffs.append(f"{label} binary {name!r} listed but unreadable")
            elif info.st_size != snap["binary_sizes"].get(name):
                diffs.append(
                    f"{label} binary {name!r} size {info.st_size} "
                    f"does not match the binary list "
                    f"{snap['binary_sizes'].get(name)}"
                )
        if name in PRESENCE_ONLY or name in SHAPE_ONLY:
            continue
        fmt = binary_format(name)
        if fmt is not None:
            for kind in ("meta", "payload"):
                texts = {}
                for label, snap in (("stock", stock), ("engine", engine)):
                    path = snap["dir"] / fmt / f"{name}.{kind}"
                    try:
                        texts[label] = read_regular_text(path)
                    except (OSError, ValueError):
                        texts[label] = None
                        if name in snap["binaries"]:
                            diffs.append(
                                f"{label} {fmt} {kind} missing for {name!r}"
                            )
                if kind == "meta":
                    for label in ("stock", "engine"):
                        if texts[label] is None:
                            continue
                        if not texts[label].strip():
                            diffs.append(
                                f"{label} {fmt} meta empty for {name!r}"
                            )
                        for problem in meta_identity_problems(
                            fmt, name, texts[label]
                        ):
                            diffs.append(f"{label} {problem} for {name!r}")
                if texts["stock"] is None or texts["engine"] is None:
                    continue
                if kind == "payload":
                    parse = (
                        payload_rows if fmt == "rpm"
                        else common_payload_rows
                    )
                    parsed = {}
                    for label in ("stock", "engine"):
                        rows, problems = parse(texts[label])
                        parsed[label] = rows
                        for problem in problems:
                            diffs.append(
                                f"{label} {fmt} {problem} for {name!r}"
                            )
                    same = parsed["stock"] == parsed["engine"]
                else:
                    same = normalized_meta(
                        fmt, texts["stock"]
                    ) == normalized_meta(fmt, texts["engine"])
                if not same:
                    diffs.append(f"{fmt} {kind} differs for {name!r}")
        else:
            digests = {}
            for label, snap in (("stock", stock), ("engine", engine)):
                path = snap["dir"] / "files" / name
                info, error = safe_lstat(path)
                if error is not None or not stat.S_ISREG(info.st_mode):
                    digests[label] = None
                    continue
                digests[label] = file_digest(path)
                if digests[label] is None and name in snap["binaries"]:
                    diffs.append(f"{label} binary {name!r} listed but unreadable")
            if (
                digests["stock"] is not None
                and digests["engine"] is not None
                and digests["stock"] != digests["engine"]
            ):
                diffs.append(f"artifact content differs for {name!r}")

    skeys, sproblem = statistics_shape(stock)
    ekeys, eproblem = statistics_shape(engine)
    if sproblem:
        diffs.append(f"stock {sproblem}")
    if eproblem:
        diffs.append(f"engine {eproblem}")
    if skeys != ekeys:
        diffs.append(
            f"_statistics shape differs: stock "
            f"{sorted(skeys) if skeys is not None else None!r} engine "
            f"{sorted(ekeys) if ekeys is not None else None!r}"
        )

    smarkers = log_markers(stock["log.txt"], package)
    emarkers = log_markers(engine["log.txt"], package)
    if sres.get("result_code") != "unresolvable" and not smarkers:
        diffs.append("stock log has no stage markers")
    if eres.get("result_code") != "unresolvable" and not emarkers:
        diffs.append("engine log has no stage markers")
    if smarkers != emarkers:
        diffs.append(
            f"log markers differ: stock {smarkers!r} engine {emarkers!r}"
        )
    # The terminal marker must agree with the result in each arm.
    for label, snap, markers in (
        ("stock", stock, smarkers),
        ("engine", engine, emarkers),
    ):
        code = snap["result"].get("result_code")
        if code == "succeeded" and "finished" not in markers:
            diffs.append(f"{label} succeeded but log lacks finished marker")
        if code == "failed" and "failed" not in markers:
            diffs.append(f"{label} failed but log lacks failed marker")

    return package, diffs


def main(argv):
    if len(argv) != 3:
        print(
            "usage: dualrun-compare.py <stock-snapshot> <engine-snapshot>",
            file=sys.stderr,
        )
        return 2
    try:
        package, diffs = compare(argv[1], argv[2])
    except Exception as error:  # noqa: BLE001 - verdict, never a crash
        # Total validation should make this unreachable; if an
        # unforeseen malformed shape still breaks comparison,
        # it is a difference with a verdict line, never a
        # traceback the report loop cannot attribute.
        print(f"dualrun: ?: comparator failed on malformed evidence: {error!r}")
        return 1
    for diff in diffs:
        print(f"dualrun: {package}: {diff}")
    if diffs:
        return 1
    print(f"dualrun: {package}: clean")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
