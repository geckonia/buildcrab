#!/usr/bin/env python3
"""Extract comparator evidence from one downloaded binary.

Usage: snapshot-extract.py <binary> <meta-out> <payload-out>

Format dispatch is by filename suffix, the same dispatch
dualrun-compare.py applies to the snapshot layout:

    .deb             ar archive; meta is the framed control
                     file plus a mode/owner/digest line per
                     other control member (maintainer
                     scripts, conffiles, md5sums) and a mode
                     line per ar member, payload rows from
                     the data tar
    .pkg.tar.zst     meta is the framed .PKGINFO plus a
    .pkg.tar.xz      mode/owner/digest line for .INSTALL
    .pkg.tar.gz      when present and a mode/owner/digest
                     line per .MTREE/.BUILDINFO member over
                     its normalized content (mtree mtimes
                     and uname/gname dropped, uid/gid
                     compared exact, the
                     .PKGINFO/.BUILDINFO rows kept minus
                     the digest that carries build-specific
                     lines; buildinfo build date,
                     directories, packager, and installed
                     list dropped, pkgver incarnation
                     normalized), payload rows from the tar
                     minus the metadata members. Both
                     members are required makepkg output.
    .apk             concatenated gzip tars (signature,
                     control, data); meta is the framed
                     .PKGINFO plus a mode/owner line for the
                     ephemeral signature member (its key
                     name and content are per-build signing
                     evidence, waived by name in the
                     comparator) and a mode/owner/digest
                     line per install script, payload rows
                     from the data members
    .flatpak         bundle imported into a throwaway ostree
                     repository; meta is the ref plus the app
                     metadata file, payload rows from
                     `ostree ls -R -C`

Container members are validated totally, never dropped
silently: a .deb is exactly debian-binary (content "2.0"),
one control.tar.*, and one data.tar.* ar member, with no
duplicate, extra, or trailing bytes; concatenated
compression streams and concatenated tar archives are
read whole (a later stream or archive member is evidence,
not a suffix to drop), and trailing garbage, a truncated
later stream, or non-zero tar padding refuses; sparse
members, unmodelled tar types, and pax keywords the
evidence does not carry refuse by name, and the raw
framing tarfile folds into a member is validated like a
global header's records (duplicate pax keywords, bytes
after a GNU longname/longlink NUL, repeated or competing
folded headers are hidden content, not scaffolding);
control/.PKGINFO entries are unique and regular files (a
symlinked maintainer script is a difference, not an
omission), and duplicate payload paths refuse. Anything
the extractor cannot encode in the evidence shape is a named refusal, so
an artifact differing from stock in a member the evidence
does not carry cannot compare clean.

Meta encoding is total at the boundary, shared by deb and
arch: the primary metadata file (control, .PKGINFO) is
framed by a header line carrying its byte length, mode,
uid/gid, and sha256, then its exact bytes (strict UTF-8;
invalid bytes refuse instead of collapsing through
replacement characters), then one evidence line per other
member with its percent-encoded name, mode, uid/gid, and
digest: metadata tar members carry ownership exact like
payload rows, so a build-user-owned control file is not
root-owned evidence. The length and digest anchor the
boundary, so a member name or a metadata line crafted
to look like an evidence line cannot collide with a different artifact's meta: names
with spaces or newlines percent-encode, and the primary
content cannot forge the lines after it. Flatpak meta is
the ref line plus the strict-UTF-8 app metadata; the
metadata file's mode and digest ride its payload row.

Payload rows are the common shape the comparator validates:
`path type size mode uid gid digest [target]`, path
absolute and normalized, type one of f (file), d
(directory), l (symlink), h (hardlink), p (fifo), c (char
device), b (block device), s (socket), size ASCII decimal,
mode four octal digits, uid/gid ASCII decimal, digest
sha256 hex for files and `-` for entries with no content.
The target field carries the symlink/hardlink target, or
`major,minor` for devices, so entry type and device
numbers diff like content does. Path and target are
percent-encoded UTF-8 (every byte outside printable
ASCII, plus `%` itself), so a path with spaces encodes
unambiguously instead of truncating or splitting the row.
Rows are sorted by path. Ownership is package content and
compares exact, as rpm payload owner/group does; only
mtimes never reach the rows, naming the build clock.

Every failure is a named error and a nonzero exit with no
partial evidence written: a malformed binary, an unsupported
compression, or a missing tool (zstd, flatpak, ostree) is
missing evidence the comparator diffs, never a fabricated
meta/payload pair. The binary is opened as a regular
non-symlink file without blocking (a FIFO named .deb
refuses, it does not hang the driver), decompression and
read errors are named, subprocesses run with a timeout,
every read is size-capped (the binary, the decompressed
tar, and tool output each refuse past the comparator's
64MiB evidence cap instead of loading whole into memory),
and the evidence pair is replaced both-or-neither: both
targets are preflighted, both temporaries are written
before either replace, and a failure at the second
replace rolls the first target back to its prior state.
"""

import bz2
import errno
import hashlib
import json
import lzma
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tar_model
from tar_model import (
    MAX_EVIDENCE_BYTES,
    MAX_SIZE,
    TAR_TYPES,
    normalize_payload_path,
    regular_member,
    tar_members,
)
from tar_model import ZERO_RUN  # xz stream padding scan


# Inside the driver's 60s budget cap for one extraction,
# so a hung tool surfaces as this named timeout, not a
# driver kill with no evidence verdict.
TIMEOUT_SECONDS = 50
# The one monotonic deadline for the whole extraction,
# set by extract(): every tool call draws from it, so a
# sequence of slow tools (flatpak runs five) cannot each
# take a fresh TIMEOUT_SECONDS and lose the named timeout
# to the driver's outer kill. None outside extract()
# (direct run_tool calls bound themselves).
_EXTRACTION_DEADLINE = None
# A flatpak bundle imports into a temporary ostree repo
# before its evidence reads: the bundle and the tool output
# are evidence-capped, but the imported expansion on disk
# was bounded only by the extraction deadline. The import
# watch kills the tool past this expansion bound, the same
# expanded bound the deb source-tarball reader judges.
MAX_OSTREE_IMPORT_BYTES = 512 * 1024 * 1024
# Decompressors are fed in bounded chunks and the stream
# offset is tracked in the original buffer, so a crafted
# artifact of many small concatenated streams costs linear
# work: feeding the whole remainder per stream copies the
# unconsumed tail (unused_data) every time, which is
# quadratic in the input size.
DECOMPRESS_CHUNK_BYTES = 4096


# One named-failure type across the evidence readers:
# tar validation failures are extraction failures.
ExtractError = tar_model.TarError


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


def mode_text(info):
    """Four octal permission digits for a tar member."""
    return f"{info.mode & 0o7777:04o}"


def owner_text(info, context):
    """uid/gid for a metadata tar member, bounds-checked.

    Payload rows refuse an out-of-range owner; a metadata
    member is the same evidence and refuses the same way
    instead of writing an owner the comparator rejects.
    """
    if not (0 <= info.uid <= 2**32 - 1
            and 0 <= info.gid <= 2**32 - 1):
        raise ExtractError(
            f"{context} member has invalid owner "
            f"{info.uid!r},{info.gid!r}"
        )
    return f"{info.uid} {info.gid}"


def decode_meta(data, context):
    """Primary meta text: strict UTF-8, non-empty, or refusal.

    Replacement decoding would collapse distinct invalid
    byte sequences into identical meta; a metadata file
    that is not UTF-8 text is evidence this shape cannot
    carry, so it refuses by name.
    """
    if not data:
        raise ExtractError(f"{context} is empty")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ExtractError(
            f"{context} is not valid UTF-8: {error!r}"
        ) from error


def meta_evidence(header, primary, context, extra):
    """Framed meta: header line, exact primary, evidence lines.

    The header carries the primary byte length, mode,
    uid/gid, and digest (built by the caller in the
    format's line syntax); the comparator slices the
    primary back out by length and verifies the digest,
    so primary content cannot forge or swallow the
    evidence lines after it.
    """
    text = decode_meta(primary, context)
    meta = header + "\n" + text
    if not text.endswith("\n"):
        meta += "\n"
    return meta + "".join(line + "\n" for line in extra)


def check_binary_size(path, size):
    if size > MAX_EVIDENCE_BYTES:
        raise ExtractError(
            f"{path.name!r} exceeds {MAX_EVIDENCE_BYTES} bytes"
        )


def read_binary(path):
    """Binary bytes, refusing non-regular files without hanging.

    O_NOFOLLOW refuses symlinks and O_NONBLOCK plus the
    fstat check refuse FIFOs, devices, and sockets before
    any read can block on them. The fstat size and the read
    itself are capped: a binary past the evidence cap
    refuses by name, and one that grows past it mid-read
    refuses instead of loading whole.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ExtractError(f"{path.name!r} is a symlink") from error
        raise ExtractError(f"{path.name!r} unreadable: {error!r}") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ExtractError(f"{path.name!r} is not a regular file")
        check_binary_size(path, info.st_size)
        with os.fdopen(fd, "rb") as handle:
            fd = None
            data = handle.read(MAX_EVIDENCE_BYTES + 1)
        check_binary_size(path, len(data))
        return data
    except OSError as error:
        raise ExtractError(f"{path.name!r} unreadable: {error!r}") from error
    finally:
        if fd is not None:
            os.close(fd)


def run_tool(argv, data=None, watch_dir=None, watch_cap=None):
    """Tool stdout, capped like every other evidence read.

    Stdout past the evidence cap kills the tool and refuses
    by name instead of collecting whole into memory (a zstd
    bomb decompresses through here); stderr is kept only as
    a bounded diagnostic prefix and drained past it, so a
    tool flooding either pipe cannot grow memory either.
    TIMEOUT_SECONDS bounds the whole call, the wait and the
    reader/writer joins together: a tool that exits leaving
    a grandchild holding a pipe open, or hangs with one, is
    a named timeout at the bound, not a hang past it. The
    threads are daemons so that refusal can actually exit
    while a pipe stays held. With watch_dir/watch_cap the
    tool's on-disk expansion under watch_dir is polled and
    the tool is killed past the cap, so an import that
    expands far past its evidence refuses by name instead
    of filling the temporary filesystem until the deadline.
    """
    deadline = time.monotonic() + TIMEOUT_SECONDS
    if _EXTRACTION_DEADLINE is not None:
        deadline = min(deadline, _EXTRACTION_DEADLINE)
    if deadline <= time.monotonic():
        raise ExtractError(
            f"tool {argv[0]!r} timed out after {TIMEOUT_SECONDS}s"
        )
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except FileNotFoundError as error:
        raise ExtractError(
            f"required tool {argv[0]!r} not found; "
            "evidence cannot be extracted"
        ) from error
    except OSError as error:
        raise ExtractError(
            f"required tool {argv[0]!r} cannot run: {error!r}; "
            "evidence cannot be extracted"
        ) from error
    chunks = {"stdout": [], "stderr": []}
    exceeded = []
    io_errors = []

    def reader(stream, key, cap):
        total = 0
        try:
            while True:
                chunk = stream.read1(65536)
                if not chunk:
                    return
                total += len(chunk)
                if total > cap:
                    if key == "stdout" and not exceeded:
                        exceeded.append(True)
                        proc.kill()
                    keep = cap - (total - len(chunk))
                    if keep > 0:
                        chunks[key].append(chunk[:keep])
                else:
                    chunks[key].append(chunk)
        except OSError as error:
            io_errors.append(error)

    def writer():
        try:
            if data:
                proc.stdin.write(data)
            proc.stdin.close()
        except OSError as error:
            # A broken pipe is the tool closing stdin early;
            # it is recorded like any other I/O failure and
            # judged below against the exit code, so a tool
            # that succeeds without consuming its input does
            # not pass with partial evidence.
            io_errors.append(error)

    watch_exceeded = []

    def watch_total():
        total = 0
        stack = [watch_dir]
        while stack and total <= watch_cap:
            try:
                entries = list(os.scandir(stack.pop()))
            except OSError:
                continue
            for entry in entries:
                try:
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(entry.path)
                    else:
                        total += entry.stat(
                            follow_symlinks=False).st_size
                except OSError:
                    continue
        return total

    def watcher():
        while proc.poll() is None:
            if watch_total() > watch_cap:
                watch_exceeded.append(True)
                proc.kill()
                return
            time.sleep(0.1)

    threads = [
        threading.Thread(
            target=reader,
            args=(proc.stdout, "stdout", MAX_EVIDENCE_BYTES),
            daemon=True,
        ),
        threading.Thread(
            target=reader, args=(proc.stderr, "stderr", 65536),
            daemon=True,
        ),
        threading.Thread(target=writer, daemon=True),
    ]
    if watch_dir is not None:
        threads.append(
            threading.Thread(target=watcher, daemon=True))
    for thread in threads:
        thread.start()

    def remaining():
        return max(0.0, deadline - time.monotonic())

    def timed_out():
        return ExtractError(
            f"tool {argv[0]!r} timed out after {TIMEOUT_SECONDS}s"
        )

    try:
        returncode = proc.wait(timeout=remaining())
    except subprocess.TimeoutExpired as error:
        proc.kill()
        try:
            # Bounded reap grace past the deadline: a killed
            # tool that cannot be reaped is still the named
            # timeout, never an unbounded wait.
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            pass
        raise timed_out() from error
    for thread in threads:
        thread.join(timeout=remaining())
    if any(thread.is_alive() for thread in threads):
        if proc.poll() is None:
            proc.kill()
        raise timed_out()
    if exceeded:
        raise ExtractError(
            f"tool {argv[0]!r} output exceeds "
            f"{MAX_EVIDENCE_BYTES} bytes"
        )
    # Retained expansion is judged after exit too: a tool
    # that crosses the cap and finishes between polls (or
    # before the first) must not pass on timing.
    if watch_dir is not None and not watch_exceeded \
            and watch_total() > watch_cap:
        watch_exceeded.append(True)
    if watch_exceeded:
        raise ExtractError(
            f"tool {argv[0]!r} expansion under {watch_dir!r} "
            f"exceeds {watch_cap} bytes"
        )
    if returncode != 0:
        detail = b"".join(chunks["stderr"]).decode(
            "utf-8", "replace"
        ).strip()
        raise ExtractError(
            f"tool {argv[0]!r} failed ({returncode}): {detail!r}"
        )
    if io_errors:
        raise ExtractError(
            f"tool {argv[0]!r} I/O failed: {io_errors[0]!r}"
        )
    return b"".join(chunks["stdout"])


def decompress_capped(name, data):
    """Decompressed tar bytes, capped at the evidence cap.

    Concatenated gzip/xz/bz2 streams are read whole: a
    fresh decompressor per stream is fed bounded chunks
    from a tracked offset (linear work however many small
    streams the artifact carries), the cap is cumulative
    across streams, and trailing garbage
    or a truncated later stream refuses instead of dropping
    whatever the later stream carried. The decompressor
    objects stop at cap+1 cumulative bytes, so a compression
    bomb refuses by name instead of expanding whole into
    memory; a stream that ends before its end-of-stream
    marker is truncated, not a short tar. Xz stream padding
    (a multiple of four zero bytes between or after streams)
    is format padding, not garbage; zero padding in the
    other formats is trailing garbage like any other bytes
    no stream claims. Zstd frames concatenate in the tool,
    under the same cumulative output cap, and its trailing
    garbage is a tool failure.
    """
    if name.endswith(".zst"):
        return run_tool(["zstd", "-dc", "-q"], data)
    if name.endswith((".gz", ".apk")):
        def make_decompressor():
            return zlib.decompressobj(31)
    elif name.endswith(".xz"):
        # The output cap does not bound decoder working
        # memory: cap the LZMA dictionary allocation at
        # the evidence bound, so an oversized declared
        # dictionary is unreadable evidence, not an OOM.
        def make_decompressor():
            return lzma.LZMADecompressor(
                format=lzma.FORMAT_XZ,
                memlimit=tar_model.MAX_LZMA_DECODER_BYTES)
    elif name.endswith(".bz2"):
        make_decompressor = bz2.BZ2Decompressor
    elif name.endswith(".lzma"):
        def make_decompressor():
            return lzma.LZMADecompressor(
                format=lzma.FORMAT_ALONE,
                memlimit=tar_model.MAX_LZMA_DECODER_BYTES)
    elif name.endswith(".tar"):
        if len(data) > MAX_EVIDENCE_BYTES:
            raise ExtractError(
                f"{name!r} exceeds {MAX_EVIDENCE_BYTES} bytes"
            )
        return data
    else:
        raise ExtractError(f"unsupported tar compression in {name!r}")
    chunks = []
    total = 0
    offset = 0
    streams = 0
    view = memoryview(data)
    while True:
        if streams and name.endswith(".xz"):
            match = ZERO_RUN.match(data, offset)
            if match is not None:
                padding = match.end() - offset
                if padding % 4:
                    raise ExtractError(
                        f"{name!r} is not a readable tar: "
                        "trailing garbage"
                    )
                offset = match.end()
                if offset >= len(data):
                    break
        decompressor = make_decompressor()
        while True:
            if offset >= len(data):
                raise ExtractError(
                    f"{name!r} is not a readable tar: truncated"
                )
            end = min(len(data), offset + DECOMPRESS_CHUNK_BYTES)
            try:
                chunk = decompressor.decompress(
                    view[offset:end], MAX_EVIDENCE_BYTES + 1 - total
                )
            except (OSError, EOFError, ValueError, OverflowError,
                    lzma.LZMAError, zlib.error) as error:
                raise ExtractError(
                    f"{name!r} is not a readable tar: {error!r}"
                ) from error
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_EVIDENCE_BYTES:
                raise ExtractError(
                    f"{name!r} decompressed exceeds "
                    f"{MAX_EVIDENCE_BYTES} bytes"
                )
            if decompressor.eof:
                # unused_data is the unconsumed tail of this
                # one bounded chunk; only its length matters,
                # the next stream is read from the original
                # buffer at the tracked offset, never from a
                # copy of the whole remainder.
                offset += (end - offset) - len(decompressor.unused_data)
                streams += 1
                break
            offset = end
        if offset >= len(data):
            break
    return b"".join(chunks)


# Apk payload members carry apk-tools' per-file SHA1 as a
# pax keyword. It is modelled, not dropped: extraction
# verifies it against the member content, whose SHA256
# the payload row already carries.
APK_PAX_MEMBER_KEYWORDS = tar_model.PAX_MEMBER_KEYWORDS | {
    "APK-TOOLS.checksum.SHA1",
}


def open_tar(name, data, member_keywords=None):
    """Decompress (capped) and validate a tar evidence blob."""
    return tar_model.open_tar(
        name, decompress_capped(name, data), member_keywords
    )


def payload_row(path, entry_type, size, mode, uid, gid,
                digest, target=None):
    row = (
        f"{encode_field(path)} {entry_type} {size} "
        f"{mode & 0o7777:04o} {uid} {gid} {digest}"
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
        if entry_type != "f" and (
                "APK-TOOLS.checksum.SHA1" in info.pax_headers):
            raise ExtractError(
                f"{context} entry {path!r} carries an "
                "APK-TOOLS checksum but is not a regular file"
            )
        if path == "/" and entry_type != "d":
            raise ExtractError(
                f"{context} root entry is not a directory: {name!r}"
            )
        if not (0 <= info.uid <= 2**32 - 1
                and 0 <= info.gid <= 2**32 - 1):
            raise ExtractError(
                f"{context} entry {path!r} has invalid owner "
                f"{info.uid!r},{info.gid!r}"
            )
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
            checksum = info.pax_headers.get(
                "APK-TOOLS.checksum.SHA1")
            if checksum is not None and checksum != (
                    hashlib.sha1(content).hexdigest()):
                raise ExtractError(
                    f"{context} entry {path!r} APK-TOOLS "
                    "checksum does not match its content"
                )
            digest = hashlib.sha256(content).hexdigest()
            rows.append(payload_row(path, "f", info.size, info.mode,
                                    info.uid, info.gid, digest))
        elif entry_type in ("l", "h"):
            if not info.linkname:
                raise ExtractError(
                    f"{context} link {path!r} has no target"
                )
            if any(
                ord(char) < 0x20 or ord(char) == 0x7F
                or 0xD800 <= ord(char) <= 0xDFFF
                for char in info.linkname
            ):
                raise ExtractError(
                    f"{context} link {path!r} target carries "
                    f"control characters: {info.linkname!r}"
                )
            rows.append(
                payload_row(path, entry_type, 0, info.mode,
                            info.uid, info.gid, "-",
                            info.linkname)
            )
        elif entry_type in ("c", "b"):
            if not (0 <= info.devmajor <= 2**32 - 1) \
                    or not (0 <= info.devminor <= 2**32 - 1):
                raise ExtractError(
                    f"{context} device {path!r} has invalid rdev "
                    f"{info.devmajor!r},{info.devminor!r}"
                )
            rows.append(
                payload_row(
                    path, entry_type, 0, info.mode,
                    info.uid, info.gid, "-",
                    f"{info.devmajor},{info.devminor}",
                )
            )
        else:
            rows.append(payload_row(path, entry_type, 0, info.mode,
                                    info.uid, info.gid, "-"))
    return sorted(rows)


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
            mode_field = header[40:48].decode("ascii").strip()
            size_text = header[48:58].decode("ascii").strip()
        except UnicodeDecodeError as error:
            raise ExtractError(
                f"{path.name!r} ar member header is not ASCII"
            ) from error
        if not size_text or any(
            char not in "0123456789" for char in size_text
        ):
            raise ExtractError(f"{path.name!r} ar member size malformed")
        if not mode_field or any(
            char not in "01234567" for char in mode_field
        ):
            raise ExtractError(
                f"{path.name!r} ar member {name!r} mode malformed: "
                f"{mode_field!r}"
            )
        size = int(size_text)
        if offset + 60 + size > len(data):
            raise ExtractError(f"{path.name!r} ar member {name!r} truncated")
        if name in members:
            raise ExtractError(f"{path.name!r} duplicate ar member: {name!r}")
        members[name] = (
            int(mode_field, 8),
            data[offset + 60:offset + 60 + size],
        )
        order.append(name)
        if size % 2:
            # Odd-sized members carry one newline pad
            # byte; a missing pad is truncation and any
            # other byte is corruption the next header
            # offset would silently step over.
            if offset + 60 + size >= len(data):
                raise ExtractError(
                    f"{path.name!r} ar member {name!r} truncated"
                )
            if data[offset + 60 + size] != 0x0A:
                raise ExtractError(
                    f"{path.name!r} ar member {name!r} pad "
                    "byte is not a newline"
                )
        offset += 60 + size + (size % 2)
    # Exactly the .deb member set: debian-binary first with
    # the 2.0 format version, one control tar, one data tar.
    # Extra members (signatures, _gpgorigin, a second control
    # tar under another compression) are artifact content the
    # evidence does not carry, so they refuse instead of
    # comparing clean.
    control_names = [n for n in order if n.startswith("control.tar")]
    data_names = [n for n in order if n.startswith("data.tar")]
    # Duplicate names already refused above, so exactly
    # three entries with debian-binary first, one control
    # tar, and one data tar is the whole member set; no
    # separate set equality adds an invariant.
    if (
        len(order) != 3
        or order[0] != "debian-binary"
        or len(control_names) != 1
        or len(data_names) != 1
    ):
        raise ExtractError(
            f"{path.name!r} ar members are not exactly "
            f"debian-binary/control.tar.*/data.tar.*: {order!r}"
        )
    if members["debian-binary"][1] != b"2.0\n":
        raise ExtractError(
            f"{path.name!r} debian-binary is not 2.0: "
            f"{members['debian-binary'][1]!r}"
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
        open_tar(control_name, members[control_name][1]), context
    )
    control = regular_member(control_members, "control", context)
    if control is None:
        raise ExtractError(f"{path.name!r} control tar lacks the control file")
    control_info, control_bytes = control
    # Ar member modes are container evidence (the ar
    # header uid/gid/mtime name the build user and clock,
    # not package content).
    extra = [
        f"Ar-Member: {encode_field(name)} {members[name][0] & 0o7777:04o}"
        for name in sorted(order)
    ]
    control_lines = []
    for name, info, content in control_members:
        if name == "control":
            continue
        if name == ".":
            if not info.isdir():
                # The control root is a directory or the
                # evidence is malformed, as for the payload
                # root: a regular root would digest as a
                # Control-File the comparator refuses.
                raise ExtractError(
                    f"{context} root entry is not a "
                    f"directory: {name!r}"
                )
            # The control tar root directory: mode and
            # ownership evidence, no content digest.
            control_lines.append(
                f"Control-File: . {mode_text(info)} "
                f"{owner_text(info, context)} -"
            )
            continue
        if not info.isfile():
            # A symlinked or device maintainer script is
            # package content; digesting only regular files
            # would drop it from the evidence.
            raise ExtractError(
                f"{context} member {name!r} is not a regular file"
            )
        digest = hashlib.sha256(content or b"").hexdigest()
        control_lines.append(
            f"Control-File: {encode_field(name)} "
            f"{mode_text(info)} {owner_text(info, context)} "
            f"{digest}"
        )
    extra += sorted(control_lines)
    header = (
        f"Control-Meta: {len(control_bytes)} "
        f"{mode_text(control_info)} "
        f"{owner_text(control_info, context)} "
        f"{hashlib.sha256(control_bytes).hexdigest()}"
    )
    meta = meta_evidence(
        header, control_bytes, f"{context} control file", extra
    )
    rows = payload_rows(
        tar_members(
            open_tar(data_name, members[data_name][1]),
            f"{path.name!r} data tar",
        ),
        f"{path.name!r} data tar",
    )
    return meta, rows



def normalized_mtree_digest(content, context):
    """Digest of .MTREE with build-specific fields dropped.

    makepkg gzips the mtree; plain text is the same shape
    uncompressed. Mtimes name the build clock and
    uname/gname are name resolution, so those fields
    drop. The .PKGINFO/.BUILDINFO rows digest files
    carrying build-specific lines, so only their digest
    drops with them: the row itself -- path, type, mode,
    size, uid/gid -- is installed-database evidence like
    every other row, and dropping it whole waived a
    metadata file the mtree names build-user-owned,
    differently moded, or differently sized than stock.
    uid/gid compare exact here as in the payload rows:
    the mtree can disagree with the tar payload
    ownership, so dropping it would waive that
    divergence. Every other row -- path, type, mode,
    size, sha256, link target -- is checksum evidence
    and compares.
    Garbage, an empty member, or a row shape this does
    not model refuses instead of waiving by mode alone.
    """
    if content.startswith(b"\x1f\x8b"):
        content = decompress_capped(".MTREE.gz", content)
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ExtractError(
            f"{context} .MTREE is not valid UTF-8: {error!r}"
        ) from error
    lines = []
    rows = 0
    dropped_rows = set()
    payload_rows = set()
    for line in text.splitlines():
        if not line.strip():
            continue
        if line == "#mtree":
            lines.append(line)
            continue
        tokens = line.split()
        shapes = {
            "time": r"[0-9]{1,19}(\.[0-9]+)?",
            "uid": r"[0-9]{1,19}",
            "gid": r"[0-9]{1,19}",
            "uname": r"[A-Za-z0-9_.-]+",
            "gname": r"[A-Za-z0-9_.-]+",
            "type": r"file|dir|link|char|block|fifo|socket",
            "mode": r"[0-7]{3,4}",
            "size": r"[0-9]{1,19}",
            "sha256digest": r"[0-9a-f]{64}",
            "nlink": r"[0-9]{1,19}",
            "flags": r"[A-Za-z0-9_,-]+",
            "link": r"[^\s\x00-\x1f\x7f]+",
        }
        if tokens[0] == "/unset":
            # /unset names keywords bare (/unset uid gid,
            # /unset all); key=value there is not the
            # directive. The names carry no value, so the
            # line compares as written; an unmodelled or
            # repeated name refuses like any other
            # unmodelled row.
            names = tokens[1:]
            if not names or len(set(names)) != len(names) \
                    or any(name not in shapes and name != "all"
                           for name in names):
                raise ExtractError(
                    f"{context} .MTREE row is not modelled: "
                    f"{line!r}"
                )
            lines.append(" ".join(tokens))
            continue
        # Dropped fields/rows are shape-validated before
        # dropping, like every other waiver: a garbage
        # time=/uid= value or a malformed dropped row is
        # unmodelled evidence, not build-specific state.
        seen_keys = set()
        for token in tokens[1:]:
            key, equals, value = token.partition("=")
            if key in seen_keys:
                raise ExtractError(
                    f"{context} .MTREE row repeats {key!r}: "
                    f"{line!r}")
            seen_keys.add(key)
            if equals != "=" or key not in shapes \
                    or not re.fullmatch(shapes[key], value):
                raise ExtractError(
                    f"{context} .MTREE row is not modelled: "
                    f"{line!r}"
                )
        if tokens[0] in ("/set", "/unset"):
            # /set defaults are evidence like the rows
            # they default: uid/gid compare, uname/gname
            # are name resolution.
            kept = [token for token in tokens
                    if not token.startswith(
                        ("uname=", "gname="))]
            lines.append(" ".join(kept))
            continue
        if not tokens[0].startswith("./"):
            raise ExtractError(
                f"{context} .MTREE row is not modelled: {line!r}"
            )
        if tokens[0] in ("./.PKGINFO", "./.BUILDINFO",
                         "./.MTREE"):
            if tokens[0] in dropped_rows:
                raise ExtractError(
                    f"{context} .MTREE repeats {tokens[0]!r}")
            dropped_rows.add(tokens[0])
            # Only the digest names build-specific content
            # (and the clock/name fields drop as on payload
            # rows); type/mode/size/uid/gid stay evidence.
            kept = [token for token in tokens
                    if not token.startswith(
                        ("sha256digest=", "time=",
                         "uname=", "gname="))]
            lines.append(" ".join(kept))
            continue
        if tokens[0] in payload_rows:
            raise ExtractError(
                f"{context} .MTREE repeats {tokens[0]!r}")
        payload_rows.add(tokens[0])
        kept = [token for token in tokens
                if not token.startswith(
                    ("time=", "uname=", "gname="))]
        rows += 1
        lines.append(" ".join(kept))
    if not lines or lines[0] != "#mtree" or not rows:
        raise ExtractError(
            f"{context} .MTREE carries no modelled rows"
        )
    if not {"./.PKGINFO", "./.BUILDINFO"} <= dropped_rows:
        raise ExtractError(
            f"{context} .MTREE lacks .PKGINFO/.BUILDINFO rows"
        )
    return hashlib.sha256(
        ("\n".join(lines) + "\n").encode()).hexdigest()


def normalized_buildinfo_digest(content, context):
    """Digest of .BUILDINFO with build-specific lines dropped.

    Build date, build/start directories, and packager name
    the build; the installed list is the build
    environment closure, which the arms legitimately
    resolve differently. pkgbuild_sha256sum hashes the
    staged PKGBUILD: the engine stamps the scheduler
    pkgrel into its staged copy while stock builds the
    plain recipe, so the hash necessarily differs between
    arms and recipe identity is pinned instead by the
    _buildenv srcmd5 comparison. Format, package identity
    (pkgver with its incarnation slot normalized),
    architecture, build tool, and buildenv/options are
    evidence and compare. A malformed or identity-less
    member refuses instead of waiving by mode alone.
    """
    text = decode_meta(content, f"{context} .BUILDINFO")
    drop = {"builddate", "builddir", "startdir", "packager",
            "installed", "pkgbuild_sha256sum"}
    repeatable = {"buildenv", "options", "installed"}
    seen = set()
    lines = []
    for line in text.splitlines():
        match = re.fullmatch(r"([a-z][a-z0-9_]*) = (.*)", line)
        if match is None:
            raise ExtractError(
                f"{context} .BUILDINFO line is not "
                f"modelled: {line!r}"
            )
        key, value = match.groups()
        if key in seen and key not in repeatable:
            raise ExtractError(
                f"{context} .BUILDINFO repeats {key!r}"
            )
        seen.add(key)
        if key in drop:
            # Dropped by shape, not by name alone, mirroring
            # the comparator's meta-drop waiver.
            if key == "builddate" and not re.fullmatch(
                    r"[0-9]{1,19}", value):
                raise ExtractError(
                    f"{context} .BUILDINFO builddate is "
                    f"malformed: {line!r}")
            if key == "packager" and (
                    not value or len(value) > 128
                    or value != value.strip()
                    or any(ord(char) < 0x20
                           or ord(char) == 0x7F
                           for char in value)):
                raise ExtractError(
                    f"{context} .BUILDINFO packager is "
                    f"malformed: {line!r}")
            if key == "installed" and not re.fullmatch(
                    r"[A-Za-z0-9][A-Za-z0-9@._+~:-]*", value):
                raise ExtractError(
                    f"{context} .BUILDINFO installed is "
                    f"malformed: {line!r}")
            if key == "pkgbuild_sha256sum" and not re.fullmatch(
                    r"[0-9a-f]{64}", value):
                raise ExtractError(
                    f"{context} .BUILDINFO pkgbuild_sha256sum "
                    f"is malformed: {line!r}")
            if key in ("builddir", "startdir") and (
                    not value.startswith("/")
                    or any(ord(char) < 0x20
                           or ord(char) == 0x7F
                           for char in value)):
                raise ExtractError(
                    f"{context} .BUILDINFO {key} is "
                    f"malformed: {line!r}")
            continue
        if key == "pkgver" and "-" in value:
            value = value.rpartition("-")[0] + "-incarnation"
            line = f"pkgver = {value}"
        lines.append(line)
    if not {"format", "pkgname", "pkgver", "pkgarch"} <= seen:
        raise ExtractError(
            f"{context} .BUILDINFO lacks format/pkgname/"
            "pkgver/pkgarch identity"
        )
    return hashlib.sha256(
        ("\n".join(lines) + "\n").encode()).hexdigest()


def extract_arch(path):
    context = f"{path.name!r}"
    members = tar_members(
        open_tar(path.name, read_binary(path)), context
    )
    pkginfo = regular_member(members, ".PKGINFO", context)
    if pkginfo is None:
        raise ExtractError(f"{path.name!r} lacks .PKGINFO")
    pkginfo_info, pkginfo_bytes = pkginfo
    install = regular_member(members, ".INSTALL", context)
    extra = []
    if install is not None:
        install_info, install_bytes = install
        digest = hashlib.sha256(install_bytes).hexdigest()
        extra.append(
            f"install-script = {mode_text(install_info)} "
            f"{owner_text(install_info, context)} {digest}"
        )
    payload = []
    seen_metadata = set()
    for name, info, content in members:
        if name in (".PKGINFO", ".INSTALL"):
            continue
        if name in (".MTREE", ".BUILDINFO"):
            if not info.isfile():
                raise ExtractError(
                    f"{context} member {name!r} is not a regular file"
                )
            seen_metadata.add(name)
            if name == ".MTREE":
                digest = normalized_mtree_digest(
                    content or b"", context)
                extra.append(
                    f"mtree = {mode_text(info)} "
                    f"{owner_text(info, context)} {digest}")
            else:
                digest = normalized_buildinfo_digest(
                    content or b"", context)
                extra.append(
                    f"buildinfo = {mode_text(info)} "
                    f"{owner_text(info, context)} {digest}")
            continue
        if name.startswith(".") and name != ".":
            # Any other dotfile member (.CHANGELOG, a second
            # metadata file) is package content the evidence
            # does not carry; refuse rather than encoding it
            # as payload or dropping it. The root entry `.`
            # is payload, like any directory.
            raise ExtractError(
                f"{path.name!r} carries unmodelled metadata member: {name!r}"
            )
        payload.append((name, info, content))
    if seen_metadata != {".MTREE", ".BUILDINFO"}:
        raise ExtractError(
            f"{path.name!r} lacks .MTREE/.BUILDINFO members: "
            f"{sorted(seen_metadata)!r}"
        )
    header = (
        f"pkginfo = {len(pkginfo_bytes)} "
        f"{mode_text(pkginfo_info)} "
        f"{owner_text(pkginfo_info, context)} "
        f"{hashlib.sha256(pkginfo_bytes).hexdigest()}"
    )
    meta = meta_evidence(
        header, pkginfo_bytes, f"{context} .PKGINFO", sorted(extra)
    )
    return meta, payload_rows(payload, context)


def extract_apk(path):
    context = f"{path.name!r}"
    members = tar_members(
        open_tar(path.name, read_binary(path),
                 APK_PAX_MEMBER_KEYWORDS), context
    )
    pkginfo = regular_member(members, ".PKGINFO", context)
    if pkginfo is None:
        raise ExtractError(f"{path.name!r} lacks .PKGINFO")
    pkginfo_info, pkginfo_bytes = pkginfo
    # The checksum keyword is accepted stream-wide, so it
    # is verified for every member before dispatch:
    # payload_rows alone would leave .PKGINFO, signatures,
    # and install scripts unverified.
    for name, info, content in members:
        checksum = info.pax_headers.get(
            "APK-TOOLS.checksum.SHA1")
        if checksum is None:
            continue
        if not info.isfile():
            raise ExtractError(
                f"{context} entry {name!r} carries an "
                "APK-TOOLS checksum but is not a regular file"
            )
        if checksum != hashlib.sha1(content or b"").hexdigest():
            raise ExtractError(
                f"{context} entry {name!r} APK-TOOLS "
                "checksum does not match its content"
            )
    extra = []
    signatures = 0
    payload = []
    for name, info, content in members:
        if name == ".PKGINFO":
            continue
        if name.startswith(".SIGN."):
            if not re.fullmatch(
                r"\.SIGN\.RSA\.(?:[A-Za-z0-9][A-Za-z0-9._@+-]*|-[0-9a-f]+)\.rsa\.pub",
                name,
            ):
                raise ExtractError(
                    f"{context} carries unmodelled signature "
                    f"member: {name!r}"
                )
            # The ephemeral per-build signing key names and
            # signs this member: its name and content differ
            # per arm by design and are waived by name in
            # the comparator. Presence, mode, and ownership
            # are evidence; a second signature member is not
            # the modelled shape.
            if not info.isfile() or not content:
                raise ExtractError(
                    f"{context} member {name!r} is not a "
                    "non-empty regular file"
                )
            signatures += 1
            extra.append(
                f"signature = {mode_text(info)} "
                f"{owner_text(info, context)}")
            continue
        if name.startswith(".") and name != ".":
            # Install scripts are package content: mode,
            # ownership, and digest evidence, like the arch
            # .INSTALL line.
            # Only the modelled abuild script names; any
            # other dot member is unmodelled control
            # content and refuses, like the arch sibling.
            if name not in (
                ".pre-install",
                ".post-install",
                ".pre-upgrade",
                ".post-upgrade",
                ".pre-deinstall",
                ".post-deinstall",
                ".trigger",
            ):
                raise ExtractError(
                    f"{context} carries unmodelled metadata "
                    f"member: {name!r}"
                )
            if not info.isfile():
                raise ExtractError(
                    f"{context} member {name!r} is not a regular file"
                )
            digest = hashlib.sha256(content or b"").hexdigest()
            extra.append(
                f"script = {encode_field(name)} "
                f"{mode_text(info)} {owner_text(info, context)} "
                f"{digest}"
            )
            continue
        payload.append((name, info, content))
    if signatures != 1:
        raise ExtractError(
            f"{path.name!r} carries {signatures} signature "
            "members, expected exactly one"
        )
    header = (
        f"pkginfo = {len(pkginfo_bytes)} "
        f"{mode_text(pkginfo_info)} "
        f"{owner_text(pkginfo_info, context)} "
        f"{hashlib.sha256(pkginfo_bytes).hexdigest()}"
    )
    meta = meta_evidence(
        header, pkginfo_bytes, f"{context} .PKGINFO", sorted(extra)
    )
    return meta, payload_rows(payload, context)


# ostree ls -R -C row: `<type><mode> uid gid size checksum
# [dirmeta-checksum] path[ -> target]`, type one of -, d, l,
# mode five octal digits (permission bits only). The path
# is the remainder of the line and may carry spaces; a
# symlink target follows the one ` -> ` separator. Numeric
# fields are bounded digit counts: an unbounded digit run
# is malformed evidence, not an int() crash.
# ostree pads the size column with spaces; fields are
# whitespace-separated, the path is the remainder.
OSTREE_ROW = re.compile(
    r"^([-dl])([0-7]{5}) +([0-9]{1,20}) +([0-9]{1,20}) +"
    r"([0-9]{1,20}) +([0-9a-f]{64}) +(.*)$"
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
        type_char, mode_digits, uid, gid, size_text, digest, rest = (
            match.groups()
        )
        mode = int(mode_digits, 8)
        size = int(size_text)
        if (
            mode > 0o7777
            or size > MAX_SIZE
            or int(uid) > 2**32 - 1
            or int(gid) > 2**32 - 1
            or any(
                text != str(int(text)) for text in (uid, gid, size_text)
            )
        ):
            raise ExtractError(f"ostree ls row malformed: {line!r}")
        entry_type = {"-": "f", "d": "d", "l": "l"}[type_char]
        target = None
        if entry_type == "d":
            # Directory rows carry a second (dirmeta) checksum
            # before the path; dirmeta names uid/gid/mode,
            # which the row carries exact, so the checksum
            # itself drops. The tree checksum
            # covers children and is likewise not row content.
            # Fields are whitespace-separated and the path is
            # the remainder, as on file/symlink rows: padding
            # between dirmeta and path is separator, not path.
            parts = rest.split(None, 1)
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
            if not target or any(
                ord(char) < 0x20 or ord(char) == 0x7F for char in target
            ):
                raise ExtractError(
                    f"ostree ls symlink row malformed: {line!r}"
                )
            size, digest = 0, "-"
        else:
            entry_path = rest
        if not entry_path.startswith("/"):
            raise ExtractError(f"ostree ls row path not absolute: {line!r}")
        path = normalize_payload_path(entry_path, "ostree ls")
        if path == "/" and entry_type != "d":
            raise ExtractError(
                f"ostree ls root entry is not a directory: {line!r}"
            )
        if path in seen:
            raise ExtractError(f"ostree ls duplicate path: {path!r}")
        seen.add(path)
        rows.append(payload_row(path, entry_type, size, mode,
                                int(uid), int(gid), digest, target))
    return sorted(rows)


class _RawFloat:
    """A JSON fractional number kept as its source lexeme.

    The default decoder rounds to a binary float, so
    distinct values (9007199254740992.0 beside
    9007199254740993.0) would produce identical evidence.
    The lexeme compares losslessly: distinct spellings are
    distinct evidence, never silently equal.
    """

    def __init__(self, lexeme):
        self.lexeme = lexeme


def _canonical_json(value):
    """Canonical JSON bytes for a parsed manifest value.

    Sorted keys, compact separators, strings as
    json.dumps spells them, integers exact, fractional
    numbers as their source lexeme (never rounded, and
    never colliding with the same digits as a string).
    """
    if value is None:
        return b"null"
    if value is True:
        return b"true"
    if value is False:
        return b"false"
    if isinstance(value, _RawFloat):
        return value.lexeme.encode("ascii")
    if isinstance(value, int):
        return str(value).encode("ascii")
    if isinstance(value, str):
        return json.dumps(
            value, ensure_ascii=False).encode("utf-8", "strict")
    if isinstance(value, list):
        return b"[" + b",".join(
            _canonical_json(item) for item in value) + b"]"
    if isinstance(value, dict):
        return b"{" + b",".join(
            json.dumps(key, ensure_ascii=False).encode(
                "utf-8", "strict")
            + b":" + _canonical_json(value[key])
            for key in sorted(value)) + b"}"
    raise ExtractError(
        f"flatpak manifest.json carries unmodelled value: {value!r}")


def _flatpak_app_id(metadata):
    """The [Application] name from flatpak /metadata text.

    None when absent or spelled two ways: no proven app
    identity means no builder-manifest waiver below, and
    the manifest row compares by its OSTree checksum.
    """
    section = None
    names = set()
    for line in metadata.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped[1:-1].strip()
        elif section == "Application" and "=" in stripped:
            key, _, value = stripped.partition("=")
            if key.strip() == "name":
                names.add(value.strip())
    if len(names) != 1:
        return None
    return names.pop() or None


def normalized_flatpak_manifest(manifest_bytes, app_id=None,
                                xattrs_text=""):
    """(size, digest) of the builder /files/manifest.json,
    or None for an ordinary payload file of that name.

    flatpak-builder stamps source-date-epoch with each
    arm's build time, so the builder manifest digest
    differs by incarnation alone. The waiver is gated on that
    builder context: a JSON object naming this bundle's
    app (the /metadata [Application] name) and carrying
    source-date-epoch. Anything else at that path is an
    ordinary payload file -- a JSON array, an object
    without the epoch, another app's manifest, non-JSON
    bytes -- and keeps its original OSTree row, compared
    byte-for-byte, never reserialized or refused here.
    A builder-shaped manifest that is malformed (duplicate
    keys, nonstandard constants, an epoch outside the
    accepted integer range 0..4102444800) refuses instead
    of comparing unmodelled bytes. The digest covers the
    canonical JSON with the epoch zeroed plus the file's
    extended attributes as ostree ls -X spells them: the
    OSTree checksum being replaced covered the xattrs, so
    the normalized evidence must too.
    """
    def no_duplicates(pairs):
        manifest = {}
        for key, value in pairs:
            if key in manifest:
                raise ValueError(f"duplicate key {key!r}")
            manifest[key] = value
        return manifest

    def no_constant(name):
        raise ValueError(f"nonstandard JSON constant {name!r}")

    try:
        manifest = json.loads(
            manifest_bytes.decode("utf-8", "strict"),
            object_pairs_hook=no_duplicates,
            parse_float=_RawFloat,
            parse_constant=no_constant,
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        # Not parseable as strict JSON: an ordinary payload
        # file unless it still claims the builder shape,
        # which unparsable bytes cannot prove. The OSTree
        # row compares it byte-for-byte. Duplicate keys and
        # nonstandard constants in an otherwise builder-
        # shaped object are caught by the shape check on
        # the lenient parse below.
        try:
            lenient = json.loads(
                manifest_bytes.decode("utf-8", "strict"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            return None
        if not _builder_manifest_shape(lenient, app_id):
            return None
        raise ExtractError(
            "flatpak manifest.json malformed: duplicate keys, "
            "nonstandard constants, or unmodelled numbers")
    if not _builder_manifest_shape(manifest, app_id):
        return None
    epoch = manifest["source-date-epoch"]
    if not isinstance(epoch, int) or isinstance(epoch, bool) \
            or not 0 <= epoch <= 4102444800:
        raise ExtractError(
            "flatpak manifest source-date-epoch is not an "
            "integer in the accepted range "
            f"0..4102444800: {epoch!r}"
        )
    manifest["source-date-epoch"] = 0
    try:
        canonical = _canonical_json(manifest)
    except (UnicodeEncodeError, RecursionError) as error:
        raise ExtractError(
            f"flatpak manifest.json malformed: {error}"
        ) from error
    digest = hashlib.sha256(
        canonical + b"\0" + xattrs_text.encode("utf-8", "strict")
    ).hexdigest()
    return len(canonical), digest


def _builder_manifest_shape(manifest, app_id):
    """The known builder-generated manifest context: an
    object naming this bundle's app and carrying the
    source-date-epoch stamp flatpak-builder adds."""
    if app_id is None or not isinstance(manifest, dict):
        return False
    if "source-date-epoch" not in manifest:
        return False
    return app_id in (manifest.get("id"), manifest.get("app-id"))


def _manifest_xattrs_text(listing):
    """The xattrs ostree ls -C -X spells for the manifest.

    Row shape: `-<mode> uid gid size <checksum> { <xattrs
    variant> } /files/manifest.json`. The variant text is
    evidence verbatim (both arms read it with the same
    ostree); an unrecognised row refuses instead of
    dropping the xattrs the checksum covered.
    """
    lines = [line for line in listing.splitlines() if line.strip()]
    if len(lines) != 1:
        raise ExtractError(
            f"ostree ls -X manifest listing malformed: {listing!r}")
    match = re.fullmatch(
        r"-[0-7]{5} +[0-9]{1,20} +[0-9]{1,20} +[0-9]{1,20} +"
        r"[0-9a-f]{64} \{ (.*) \} /files/manifest\.json",
        lines[0],
    )
    if match is None:
        raise ExtractError(
            f"ostree ls -X manifest row malformed: {lines[0]!r}")
    return match.group(1)


def extract_flatpak(path):
    # Refuse a non-regular bundle before handing the path to
    # flatpak, which would block opening a FIFO. The bytes
    # themselves are flatpak's to read.
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except OSError as error:
        raise ExtractError(f"{path.name!r} unreadable: {error!r}") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ExtractError(f"{path.name!r} is not a regular file")
        check_binary_size(path, info.st_size)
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
        run_tool(
            ["flatpak", "build-import-bundle", repo, str(path)],
            watch_dir=repo,
            watch_cap=MAX_OSTREE_IMPORT_BYTES,
        )
        # Strict UTF-8 throughout: replacement decoding would
        # collapse distinct invalid bytes in the ref, the
        # metadata, or a payload path into identical meta.
        refs_text = decode_meta(
            run_tool(["ostree", f"--repo={repo}", "refs"]),
            f"{path.name!r} imported refs",
        )
        refs = refs_text.split()
        if len(refs) != 1 or any(
            ord(char) < 0x20 or ord(char) == 0x7F for char in refs[0]
        ):
            raise ExtractError(
                f"{path.name!r} imported refs are not exactly one: {refs!r}"
            )
        ref = refs[0]
        metadata_bytes = run_tool(
            ["ostree", f"--repo={repo}", "cat", ref, "/metadata"]
        )
        metadata = decode_meta(
            metadata_bytes, f"{path.name!r} flatpak metadata"
        )
        listing = decode_meta(
            run_tool(
                ["ostree", f"--repo={repo}", "ls", "-R", "-C", ref]
            ),
            f"{path.name!r} ostree listing",
        )
        rows = flatpak_rows(listing)
        normalized = None
        if any(row.startswith("/files/manifest.json f ")
               for row in rows):
            manifest_bytes = run_tool(
                ["ostree", f"--repo={repo}", "cat", ref,
                 "/files/manifest.json"]
            )
            # Decide the builder context first: only the
            # builder-generated manifest (this app's id
            # plus the epoch stamp) is normalized; an
            # ordinary payload file at that path keeps its
            # OSTree row and needs no xattr query.
            app_id = _flatpak_app_id(metadata)
            if normalized_flatpak_manifest(
                    manifest_bytes, app_id) is not None:
                xattrs_listing = decode_meta(
                    run_tool(
                        ["ostree", f"--repo={repo}", "ls", "-C",
                         "-X", ref, "/files/manifest.json"]
                    ),
                    f"{path.name!r} ostree manifest xattrs",
                )
                normalized = normalized_flatpak_manifest(
                    manifest_bytes, app_id,
                    _manifest_xattrs_text(xattrs_listing))
    if normalized is not None:
        size, digest = normalized
        rows = [
            payload_row("/files/manifest.json", "f", size,
                        int(row.split(" ")[3], 8),
                        int(row.split(" ")[4]),
                        int(row.split(" ")[5]), digest)
            if row.startswith("/files/manifest.json f ")
            else row
            for row in rows
        ]
    if not any(row.startswith("/metadata f ") for row in rows):
        # The metadata file's mode and digest ride its
        # payload row; a listing without it leaves the meta
        # content unanchored.
        raise ExtractError(
            f"{path.name!r} ostree listing lacks a regular "
            "/metadata payload row"
        )
    meta = f"ref={ref}\n" + metadata
    if not meta.endswith("\n"):
        meta += "\n"
    return meta, rows



def _rpm_header_tags(data, offset, context):
    """(tag -> (type, store offset, count), store, end offset).

    One rpm header structure (signature or main): magic,
    index count, and store size are bounded and the whole
    structure must fit the file, or the package refuses
    instead of slicing a payload out of header bytes.
    """
    if offset + 16 > len(data) or \
            data[offset:offset + 3] != b"\x8e\xad\xe8":
        raise ExtractError(f"{context} rpm header is malformed")
    nindex = int.from_bytes(data[offset + 8:offset + 12], "big")
    hsize = int.from_bytes(data[offset + 12:offset + 16], "big")
    if nindex > 100000 or hsize > MAX_EVIDENCE_BYTES:
        raise ExtractError(f"{context} rpm header is over bounds")
    index_start = offset + 16
    store_start = index_start + nindex * 16
    end = store_start + hsize
    if end > len(data):
        raise ExtractError(f"{context} rpm header is truncated")
    tags = {}
    for index in range(nindex):
        entry = data[index_start + index * 16:
                     index_start + index * 16 + 16]
        tag, kind, store_offset, count = (
            int.from_bytes(entry[pos:pos + 4], "big")
            for pos in (0, 4, 8, 12))
        if tag in tags:
            raise ExtractError(
                f"{context} rpm header repeats tag {tag}")
        tags[tag] = (kind, store_offset, count)
    return tags, data[store_start:end], end


def _rpm_tag_string(tags, store, tag, context):
    if tag not in tags:
        return None
    kind, offset, count = tags[tag]
    if kind != 6 or count != 1 or offset >= len(store):
        raise ExtractError(
            f"{context} rpm header tag {tag} is malformed")
    end = store.find(b"\0", offset)
    if end < 0:
        raise ExtractError(
            f"{context} rpm header tag {tag} is malformed")
    try:
        return store[offset:end].decode("utf-8")
    except UnicodeDecodeError as error:
        raise ExtractError(
            f"{context} rpm header tag {tag} is not UTF-8"
        ) from error


def _rpm_tag_strings(tags, store, tag, context):
    if tag not in tags:
        return None
    kind, offset, count = tags[tag]
    if kind not in (6, 8, 9) or count > 100000 \
            or offset > len(store):
        raise ExtractError(
            f"{context} rpm header tag {tag} is malformed")
    values = []
    pos = offset
    for _index in range(count):
        end = store.find(b"\0", pos)
        if end < 0:
            raise ExtractError(
                f"{context} rpm header tag {tag} is malformed")
        try:
            values.append(store[pos:end].decode("utf-8"))
        except UnicodeDecodeError as error:
            raise ExtractError(
                f"{context} rpm header tag {tag} is not UTF-8"
            ) from error
        pos = end + 1
    return values


def _rpm_tag_ints(tags, store, tag, context, kinds):
    if tag not in tags:
        return None
    kind, offset, count = tags[tag]
    width = {3: 2, 4: 4, 5: 8}.get(kind)
    if kind not in kinds or width is None or count > 100000 \
            or offset + count * width > len(store):
        raise ExtractError(
            f"{context} rpm header tag {tag} is malformed")
    return [
        int.from_bytes(
            store[offset + index * width:
                  offset + (index + 1) * width], "big")
        for index in range(count)
    ]


def _rpm_header_files(tags, store, context):
    """Header file list by normalized path, or None.

    BASENAMES/DIRNAMES/DIRINDEXES (or the legacy
    FILENAMES) name every file the header claims,
    FILEFLAGS marks %ghost paths (flag 64) that ride
    the dump but not the payload, and the mode/size/
    link/digest arrays are the ghost metadata evidence
    the dump row is judged against. A partial or
    inconsistent list refuses instead of guessing
    which dump-only paths are ghosts.
    """
    basenames = _rpm_tag_strings(tags, store, 1117, context)
    if basenames is None:
        paths = _rpm_tag_strings(tags, store, 1027, context)
        if paths is None:
            return None
    else:
        dirnames = _rpm_tag_strings(tags, store, 1118, context)
        dirindexes = _rpm_tag_ints(
            tags, store, 1116, context, (4,))
        if dirnames is None or dirindexes is None \
                or len(dirindexes) != len(basenames):
            raise ExtractError(
                f"{context} rpm header file list is malformed")
        paths = []
        for basename, index in zip(basenames, dirindexes):
            if index >= len(dirnames):
                raise ExtractError(
                    f"{context} rpm header file list is "
                    "malformed")
            paths.append(dirnames[index] + basename)
    # FILEINODES (1096) is optional in the fabricated
    # shapes; when present it must line up, and the
    # hardlink judgement cross-checks it. Absent, the
    # cpio grouping alone carries the evidence.
    inodes = _rpm_tag_ints(tags, store, 1096, context, (4,))
    if inodes is not None and len(inodes) != len(paths):
        raise ExtractError(
            f"{context} rpm header file list is malformed")
    arrays = {
        "flags": _rpm_tag_ints(tags, store, 1037, context, (4,)),
        "mode": _rpm_tag_ints(tags, store, 1030, context, (3,)),
        "size": _rpm_tag_ints(tags, store, 1028, context, (4,)),
        "link": _rpm_tag_strings(tags, store, 1036, context),
        "digest": _rpm_tag_strings(tags, store, 1035, context),
        "rdev": _rpm_tag_ints(tags, store, 1033, context, (3,)),
    }
    for values in arrays.values():
        if values is None or len(values) != len(paths):
            raise ExtractError(
                f"{context} rpm header file list is malformed")
    files = {}
    for index, path in enumerate(paths):
        key = path.lstrip("/")
        if not key or key in files or any(
                ord(char) < 0x20 or ord(char) == 0x7F
                for char in key):
            raise ExtractError(
                f"{context} rpm header file list is malformed")
        files[key] = {
            name: values[index]
            for name, values in arrays.items()
        }
        files[key]["inode"] = (
            inodes[index] if inodes is not None else None)
    return files


def _cpio_entries(data, context):
    """Payload entries by normalized path, or refusal.

    Newc cpio only, bounded by the decompressed cap the
    caller applied: entry count and name length are
    capped, every header/data extent must fit, the
    trailer must terminate the archive, and only zero
    padding may follow it. Hardlink data rides one link;
    the group is resolved by the caller.
    """
    entries = {}
    offset = 0
    while True:
        if offset + 110 > len(data):
            raise ExtractError(
                f"{context} rpm payload cpio is truncated")
        header = data[offset:offset + 110]
        if header[:6] not in (b"070701", b"070702"):
            raise ExtractError(
                f"{context} rpm payload is not newc cpio")
        try:
            fields = [
                int(header[6 + index * 8:14 + index * 8], 16)
                for index in range(13)
            ]
        except ValueError as error:
            raise ExtractError(
                f"{context} rpm payload cpio header is "
                "malformed") from error
        (ino, mode, _uid, _gid, nlink, _mtime, size,
         _devmajor, _devminor, rdevmajor, rdevminor,
         namesize, _check) = fields
        if namesize < 1 or namesize > 4096 or size > MAX_SIZE:
            raise ExtractError(
                f"{context} rpm payload cpio entry is over "
                "bounds")
        name_start = offset + 110
        name_end = name_start + namesize
        data_start = name_start + -(-(110 + namesize) // 4) * 4 \
            - 110
        data_end = data_start + size
        if data_end > len(data):
            raise ExtractError(
                f"{context} rpm payload cpio is truncated")
        raw_name = data[name_start:name_end]
        if not raw_name.endswith(b"\0") or b"\0" in raw_name[:-1]:
            raise ExtractError(
                f"{context} rpm payload cpio name is malformed")
        try:
            name = raw_name[:-1].decode("utf-8")
        except UnicodeDecodeError as error:
            raise ExtractError(
                f"{context} rpm payload cpio name is not "
                "UTF-8") from error
        if any(data[name_end:data_start]) or any(
                data[data_end:data_start
                     + -(-size // 4) * 4]):
            raise ExtractError(
                f"{context} rpm payload cpio entry {name!r} "
                "carries non-zero padding")
        offset = data_start + -(-size // 4) * 4
        if name == "TRAILER!!!":
            if size:
                raise ExtractError(
                    f"{context} rpm payload cpio trailer "
                    "carries data")
            if any(data[offset:]):
                raise ExtractError(
                    f"{context} rpm payload cpio carries "
                    "bytes after its trailer")
            entries.pop(".", None)
            return entries
        if len(entries) >= 100000:
            raise ExtractError(
                f"{context} rpm payload cpio carries too "
                "many entries")
        while name.startswith("./"):
            name = name[2:]
        if name in ("", "."):
            # The payload root entry: only one size-0
            # directory with no device numbers is
            # modelled; data riding it is hidden content.
            if mode & 0o170000 != 0o040000 or size \
                    or rdevmajor or rdevminor \
                    or "." in entries:
                raise ExtractError(
                    f"{context} rpm payload cpio root entry "
                    "is not a single size-0 directory")
            entries["."] = None
            continue
        file_type = mode & 0o170000
        if file_type not in (0o100000, 0o120000) and size:
            raise ExtractError(
                f"{context} rpm payload cpio entry {name!r} "
                "is not a regular file or symlink but "
                "carries data")
        if file_type not in (0o020000, 0o060000) and \
                (rdevmajor or rdevminor):
            raise ExtractError(
                f"{context} rpm payload cpio entry {name!r} "
                "carries device numbers but is not a device")
        if any(ord(char) < 0x20 or ord(char) == 0x7F
               for char in name):
            raise ExtractError(
                f"{context} rpm payload cpio name carries "
                f"control characters: {name!r}")
        if name in entries:
            raise ExtractError(
                f"{context} rpm payload cpio repeats {name!r}")
        entries[name] = {
            "ino": ino, "mode": mode, "nlink": nlink,
            "size": size, "rdev": (rdevmajor, rdevminor),
            "content": data[data_start:data_end],
        }


def verify_rpm_payload(path, dump_text):
    """--dump rows verified against the payload content.

    The dump digests are header claims: a crafted header
    can name the stock digests over different payload
    bytes and compare clean, unlike the other backends
    whose payload digests are computed from content at
    extraction. Decompress the payload under the evidence
    cap, parse its cpio, and require the dump path set,
    modes, sizes, symlink targets, device numbers, and
    regular-file sha256 digests to match the content.
    %ghost paths (FILEFLAGS 64) ride the dump but not
    the payload: their dump metadata is judged against
    the header file list instead, and every non-ghost
    dump path must still be in the payload.
    Header/payload digest consistency itself is rpm -K's
    judgement in the driver; this is the file-digest
    half no rpm query verifies.

    Returns the dump with a twelfth hardlink field per
    row: `-`, or `h<link-count>:<canonical-path>` for a
    regular file whose cpio entry carries nlink > 1,
    canonical being the first dump path of its inode
    group. The eleven --dump fields cannot tell a
    hardlinked pair from identical copies; the grouping
    is judged here, where the cpio inodes are, and
    encoded for the comparator. A ghost regular file
    sharing a header FILEINODE with another path is
    refused: no payload entry carries its link count,
    so the grouping cannot be encoded honestly.
    """
    context = f"{path.name!r}"
    data = read_binary(path)
    if len(data) < 96 or data[:4] != b"\xed\xab\xee\xdb":
        raise ExtractError(f"{context} is not an rpm package")
    _tags, _store, sig_end = _rpm_header_tags(data, 96, context)
    # The signature header pads to an 8-byte boundary.
    main_start = 96 + -(-(sig_end - 96) // 8) * 8
    tags, store, payload_start = _rpm_header_tags(
        data, main_start, context)
    payload_format = _rpm_tag_string(tags, store, 1124, context)
    if payload_format not in (None, "cpio"):
        raise ExtractError(
            f"{context} rpm payload format is not cpio: "
            f"{payload_format!r}")
    compressor = _rpm_tag_string(tags, store, 1125, context)
    suffix = {
        None: ".tar", "gzip": ".gz", "xz": ".xz",
        "bzip2": ".bz2", "zstd": ".zst", "lzma": ".lzma",
    }.get(compressor)
    if suffix is None:
        raise ExtractError(
            f"{context} rpm payload compressor is not "
            f"modelled: {compressor!r}")
    if 5011 in tags:
        kind, offset, count = tags[5011]
        if kind != 4 or count != 1 or offset + 4 > len(store) \
                or int.from_bytes(
                    store[offset:offset + 4], "big",
                    signed=True) != 8:
            raise ExtractError(
                f"{context} rpm file digest algorithm is "
                "not sha256")
    payload = decompress_capped(
        f"{path.name}{suffix}", data[payload_start:])
    entries = _cpio_entries(payload, context)
    # Hardlink groups: data rides one link, every link
    # carries the group size and digest in the dump.
    # The group is one inode: members share the link
    # count, the count covers every member in the
    # payload (links outside the package only raise it),
    # and a zero inode groups nothing.
    groups = {}
    for name, entry in entries.items():
        if entry["mode"] & 0o170000 != 0o100000:
            continue
        if entry["nlink"] < 1:
            raise ExtractError(
                f"{context} rpm payload entry {name!r} "
                "carries no link count")
        if entry["nlink"] > 1:
            if not entry["ino"]:
                raise ExtractError(
                    f"{context} rpm payload hardlink entry "
                    f"{name!r} carries no inode")
            groups.setdefault(entry["ino"], []).append(
                (name, entry))
    hardlink_of = {}
    for group in groups.values():
        counts = {entry["nlink"] for _name, entry in group}
        if len(counts) != 1 or counts.pop() < len(group):
            raise ExtractError(
                f"{context} rpm payload hardlink group "
                "link count does not cover its links")
        bearing = [entry for _name, entry in group
                   if entry["size"]]
        if len(bearing) > 1:
            raise ExtractError(
                f"{context} rpm payload hardlink group "
                "carries data on multiple links")
        content = bearing[0]["content"] if bearing else b""
        for name, entry in group:
            entry["content"] = content
            entry["size"] = len(content)
            hardlink_of[name] = group
    rows = {}
    for line in dump_text.splitlines():
        fields = line.split()
        if len(fields) != 11:
            raise ExtractError(
                f"{context} rpm dump row is malformed: "
                f"{line!r}")
        rows[fields[0]] = fields
    if len(rows) != len(dump_text.splitlines()):
        raise ExtractError(f"{context} rpm dump repeats a path")
    # Dump paths are absolute for a binary rpm, relative
    # source names for an SRPM; cpio names are relative
    # either way.
    expected = {}
    for dump_path, fields in rows.items():
        key = dump_path.lstrip("/")
        if key in expected:
            raise ExtractError(
                f"{context} rpm dump paths collide after "
                f"normalization: {dump_path!r}")
        expected[key] = (dump_path, fields)
    header_files = _rpm_header_files(tags, store, context)
    if header_files is not None \
            and set(header_files) != set(expected):
        raise ExtractError(
            f"{context} rpm dump paths do not match the "
            f"header file list: dump-only "
            f"{sorted(set(expected) - set(header_files))!r} "
            f"header-only "
            f"{sorted(set(header_files) - set(expected))!r}")
    ghosts = {
        name for name, info in (header_files or {}).items()
        if info["flags"] & 64
    }
    if set(expected) - ghosts != set(entries):
        raise ExtractError(
            f"{context} rpm dump paths do not match the "
            f"payload: dump-only "
            f"{sorted(set(expected) - ghosts - set(entries))!r} "
            f"payload-only "
            f"{sorted(set(entries) - (set(expected) - ghosts))!r}")
    for name in sorted(ghosts):
        dump_path, fields = expected[name]
        info = header_files[name]
        _path, size, _mtime, digest, mode, _owner, _group, \
            _isconfig, _isdoc, rdev, symlink = fields
        try:
            dump_size = int(size)
            dump_mode = int(mode, 8)
            dump_rdev = int(rdev)
        except ValueError as error:
            raise ExtractError(
                f"{context} rpm dump row is malformed: "
                f"{dump_path!r}") from error
        problems = []
        file_type = dump_mode & 0o170000
        if file_type == 0o120000:
            if symlink == "X" or dump_size != len(
                    symlink.encode("utf-8")):
                problems.append("symlink target")
        elif file_type == 0o100000:
            # A ghost regular file carries its buildroot
            # size in header and dump (a log file shape);
            # only the header-size judgement below bounds
            # it. An %attr-only ghost is size 0, mode
            # 0100000.
            if symlink != "X":
                problems.append("link")
        elif file_type in (0o040000, 0o010000,
                           0o020000, 0o060000):
            # Ghost directory/fifo/device: no payload
            # content, size 0; a device retains its rdev.
            if dump_size != 0 or symlink != "X":
                problems.append("size/link")
        else:
            problems.append(f"file type {file_type:o}")
        if digest != "0" * 64:
            problems.append("digest")
        if info["rdev"] != dump_rdev:
            problems.append("header rdev")
        if info["mode"] != dump_mode:
            problems.append("header mode")
        if info["size"] != dump_size:
            problems.append("header size")
        if (info["link"] or "X") != symlink:
            problems.append("header link")
        if info["digest"] not in ("", "0" * 64):
            problems.append("header digest")
        if problems:
            raise ExtractError(
                f"{context} rpm ghost dump row for "
                f"{dump_path!r} is not modelled metadata: "
                f"{', '.join(problems)}")
    for name, entry in entries.items():
        dump_path, fields = expected[name]
        _path, size, _mtime, digest, mode, _owner, _group, \
            _isconfig, _isdoc, rdev, symlink = fields
        try:
            dump_size = int(size)
            dump_mode = int(mode, 8)
            dump_rdev = int(rdev)
        except ValueError as error:
            raise ExtractError(
                f"{context} rpm dump row is malformed: "
                f"{dump_path!r}") from error
        file_type = entry["mode"] & 0o170000
        problems = []
        if dump_mode != entry["mode"]:
            problems.append("mode")
        if file_type == 0o100000:
            if dump_size != entry["size"]:
                problems.append("size")
            if digest != hashlib.sha256(
                    entry["content"]).hexdigest():
                problems.append("digest")
            if symlink != "X" or dump_rdev != 0:
                problems.append("link/rdev")
        elif file_type == 0o120000:
            try:
                target = entry["content"].decode("utf-8")
            except UnicodeDecodeError:
                target = None
            if target != symlink or dump_size != entry["size"]:
                problems.append("symlink target")
            if digest != "0" * 64:
                problems.append("digest")
        elif file_type in (0o020000, 0o060000):
            major, minor = entry["rdev"]
            makedev = ((major & 0xFFFFF000) << 32) \
                | ((major & 0xFFF) << 8) \
                | ((minor & 0xFFFFFF00) << 12) | (minor & 0xFF)
            if dump_rdev != makedev or dump_size != 0:
                problems.append("device")
        elif file_type in (0o040000, 0o010000, 0o140000):
            if dump_size != 0 or digest != "0" * 64:
                problems.append("size/digest")
        else:
            problems.append(f"file type {file_type:o}")
        if problems:
            raise ExtractError(
                f"{context} rpm dump row for {dump_path!r} "
                f"does not match the payload content: "
                f"{', '.join(problems)}")
    # Cross-check the grouping against header FILEINODES
    # when the header carries them: cpio group mates
    # share a header inode, a header inode shared with
    # a path outside the group (a ghost link) refuses,
    # and an ungrouped payload file shares its header
    # inode with nobody.
    if header_files is not None and all(
            info["inode"] is not None
            for info in header_files.values()):
        # A zero header inode names no grouping (the
        # cpio grouping alone carries it); only nonzero
        # inodes cross-check.
        by_inode = {}
        for name, info in header_files.items():
            if info["inode"]:
                by_inode.setdefault(
                    info["inode"], []).append(name)
        for name, group in hardlink_of.items():
            if not header_files[name]["inode"]:
                continue
            mates = {mate for mate, _entry in group}
            if set(by_inode[header_files[name]["inode"]]) \
                    != mates:
                raise ExtractError(
                    f"{context} rpm hardlink group for "
                    f"{name!r} does not match the header "
                    "file inodes")
        for name in entries:
            if name not in hardlink_of \
                    and header_files[name]["inode"] and len(
                    by_inode[header_files[name]["inode"]]) > 1:
                raise ExtractError(
                    f"{context} rpm payload entry {name!r} "
                    "shares a header file inode outside a "
                    "hardlink group")
        for name in ghosts:
            if header_files[name]["inode"] and len(
                    by_inode[header_files[name]["inode"]]) > 1:
                raise ExtractError(
                    f"{context} rpm ghost {name!r} shares "
                    "a header file inode; its hardlink "
                    "grouping is not modelled")
    augmented = []
    for line in dump_text.splitlines():
        fields = line.split()
        key = fields[0].lstrip("/")
        group = hardlink_of.get(key)
        if group is None:
            augmented.append(line + " -")
        else:
            canonical = min(
                expected[mate][0] for mate, _entry in group)
            count = group[0][1]["nlink"]
            augmented.append(
                f"{line} h{count}:{canonical}")
    return "".join(row + "\n" for row in augmented)


def extract(path):
    global _EXTRACTION_DEADLINE
    previous = _EXTRACTION_DEADLINE
    _EXTRACTION_DEADLINE = time.monotonic() + TIMEOUT_SECONDS
    try:
        name = path.name
        if name.endswith(".deb"):
            return extract_deb(path)
        if name.endswith((".pkg.tar.zst", ".pkg.tar.xz", ".pkg.tar.gz")):
            return extract_arch(path)
        if name.endswith(".apk"):
            return extract_apk(path)
        if name.endswith(".flatpak"):
            return extract_flatpak(path)
        raise ExtractError(
            f"unsupported binary format {name!r}: "
            "no extractor for this suffix"
        )
    finally:
        # The deadline is this extraction's alone: leaving it
        # set would bound a later direct run_tool call (or a
        # nested extraction's caller) by a stale deadline.
        _EXTRACTION_DEADLINE = previous


def write_pair(meta_out, meta, payload_out, rows):
    """Write both evidence files or neither.

    Both targets are preflighted (distinct paths, existing
    parent directories, no directory/symlink/FIFO target)
    and both temporaries are written before either replace,
    so a payload path in a missing directory or naming a
    directory cannot leave a fresh meta beside a stale or
    absent payload. Existing targets are renamed aside
    first; a failure at either replace rolls every target
    back to its prior state (content restored, or absence
    restored) and removes temporaries and backups. A
    backup whose restore itself fails is the only
    remaining copy of the original: both cleanup passes
    preserve it and the error names its path. Every
    failure is a named ExtractError.
    """
    payload = "".join(row + "\n" for row in rows)
    targets = [(meta_out, meta), (payload_out, payload)]
    resolved = [out.resolve() for out, _text in targets]
    if resolved[0] == resolved[1]:
        raise ExtractError(
            f"evidence write failed: meta and payload outputs "
            f"are the same path: {meta_out!r}"
        )
    existing = []
    for out, _text in targets:
        parent_info, parent_error = _lstat(out.parent)
        if parent_error is not None or not stat.S_ISDIR(
            parent_info.st_mode
        ):
            raise ExtractError(
                f"evidence write failed: output directory "
                f"{out.parent!r} is not an existing directory"
            )
        info, error = _lstat(out)
        if error is not None:
            if error.errno not in (errno.ENOENT, errno.ENOTDIR):
                raise ExtractError(
                    f"evidence write failed: {out!r}: {error!r}"
                )
            existing.append(False)
        elif not stat.S_ISREG(info.st_mode):
            raise ExtractError(
                f"evidence write failed: output {out!r} exists "
                "and is not a regular file"
            )
        else:
            existing.append(True)
    if all(existing):
        first, second = (os.stat(out) for out, _text in targets)
        if (first.st_dev, first.st_ino) == (second.st_dev, second.st_ino):
            raise ExtractError(
                "evidence write failed: meta and payload outputs "
                "are the same file"
            )
    tmps = []
    backups = [None, None]
    placeholders = []
    replaced = [False, False]
    try:
        for out, text in targets:
            fd, tmp_name = tempfile.mkstemp(
                dir=out.parent, prefix=out.name + ".", suffix=".tmp"
            )
            tmps.append(Path(tmp_name))
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
        for index, (out, _text) in enumerate(targets):
            if existing[index]:
                fd, backup_name = tempfile.mkstemp(
                    dir=out.parent, prefix=out.name + ".", suffix=".bak"
                )
                os.close(fd)
                placeholder = Path(backup_name)
                placeholders.append(placeholder)
                # Record the backup only after the rename
                # succeeds: recording the empty placeholder
                # first makes rollback unlink the original
                # and restore the placeholder over it.
                os.replace(out, placeholder)
                backups[index] = placeholder
        for index, (out, _text) in enumerate(targets):
            os.replace(tmps[index], out)
            replaced[index] = True
    except OSError as error:
        rollback_errors = []
        for index, (out, _text) in enumerate(targets):
            try:
                if replaced[index] or backups[index] is not None:
                    try:
                        out.unlink()
                    except FileNotFoundError:
                        pass
                if backups[index] is not None:
                    os.replace(backups[index], out)
                    backups[index] = None
            except OSError as rollback_error:
                rollback_errors.append(repr(rollback_error))
        for tmp in tmps:
            try:
                tmp.unlink()
            except OSError:
                pass
        # A backup still recorded after rollback is a
        # failed restore: it is the only copy of that
        # original, so neither cleanup pass deletes it
        # (the placeholders list names the same path).
        preserved = [backup for backup in backups
                     if backup is not None]
        for placeholder in placeholders:
            # An unused placeholder (its rename never ran or
            # failed) is cleaned up separately; it is never
            # restored over a target, and a preserved
            # backup is never cleaned up at all.
            if placeholder in preserved:
                continue
            try:
                placeholder.unlink()
            except OSError:
                pass
        detail = f"evidence write failed: {error!r}"
        if rollback_errors:
            detail += f"; rollback also failed: {rollback_errors!r}"
        if preserved:
            detail += (
                "; original preserved at "
                + ", ".join(repr(path) for path in preserved)
            )
        raise ExtractError(detail) from error
    for backup in backups:
        if backup is not None:
            try:
                backup.unlink()
            except OSError:
                pass


def _lstat(path):
    """(lstat result, None) or (None, OSError); never raises."""
    try:
        return os.lstat(path), None
    except OSError as error:
        return None, error


def main(argv):
    if len(argv) == 4 and argv[1] == "--verify-rpm":
        binary, dump_out = Path(argv[2]), Path(argv[3])
        try:
            dump_text = decode_meta(
                read_binary(dump_out),
                f"{dump_out.name!r} rpm dump")
            augmented = verify_rpm_payload(binary, dump_text)
            # The payload evidence is the augmented dump:
            # replace it only once verification passed, so
            # a refused rpm leaves the raw dump for the
            # driver to drop, never half-encoded evidence.
            info, error = _lstat(dump_out)
            if error is not None or not stat.S_ISREG(
                    info.st_mode):
                raise ExtractError(
                    f"evidence write failed: {dump_out!r} "
                    "is not an existing regular file")
            fd, tmp_name = tempfile.mkstemp(
                dir=dump_out.parent,
                prefix=dump_out.name + ".", suffix=".tmp")
            try:
                with os.fdopen(fd, "w",
                               encoding="utf-8") as handle:
                    handle.write(augmented)
                os.chmod(tmp_name,
                         stat.S_IMODE(info.st_mode))
                os.replace(tmp_name, dump_out)
            except OSError as write_error:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise ExtractError(
                    f"evidence write failed: {dump_out!r}: "
                    f"{write_error!r}") from write_error
        except ExtractError as error:
            print(f"snapshot-extract: {error}", file=sys.stderr)
            return 1
        return 0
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
    except RecursionError as error:
        print(
            f"snapshot-extract: {binary}: unreadable archive: "
            f"{error!r}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
