#!/usr/bin/env python3
"""Extract comparator evidence from one downloaded binary.

Usage: snapshot-extract.py <binary> <meta-out> <payload-out>

Format dispatch is by filename suffix, the same dispatch
dualrun-compare.py applies to the snapshot layout:

    .deb             ar archive; meta is the framed control
                     file plus a mode/digest line per other
                     control member (maintainer scripts,
                     conffiles, md5sums) and a mode line per
                     ar member, payload rows from the data tar
    .pkg.tar.zst     meta is the framed .PKGINFO plus a
    .pkg.tar.xz      mode/digest line for .INSTALL when
    .pkg.tar.gz      present and a mode/digest line per
                     .MTREE/.BUILDINFO member over its
                     normalized content (mtree mtimes and
                     uid/gid dropped, the .PKGINFO/.BUILDINFO
                     rows whose digests carry build-specific
                     lines dropped; buildinfo build date,
                     directories, packager, and installed
                     list dropped, pkgver incarnation
                     normalized), payload rows from the tar
                     minus the metadata members. Both
                     members are required makepkg output.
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
and sha256, then its exact bytes (strict UTF-8; invalid
bytes refuse instead of collapsing through replacement
characters), then one evidence line per other member with
its percent-encoded name, mode, and digest. The length
and digest anchor the boundary, so a member name or a
metadata line crafted to look like an evidence line
cannot collide with a different artifact's meta: names
with spaces or newlines percent-encode, and the primary
content cannot forge the lines after it. Flatpak meta is
the ref line plus the strict-UTF-8 app metadata; the
metadata file's mode and digest ride its payload row.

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
import threading
import time
import zlib
from pathlib import Path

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
# Evidence a corpus package can carry: a payload file past
# 2^63-1 bytes is malformed evidence, not a size.
MAX_SIZE = 2**63 - 1
# The comparator's evidence cap, applied here to every read
# that feeds it: the binary itself, the decompressed tar,
# and tool output. A crafted or huge engine-arm artifact
# refuses by name past the cap instead of being read or
# decompressed whole into memory inside the driver budget.
MAX_EVIDENCE_BYTES = 64 * 1024 * 1024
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

_ZERO_RUN = re.compile(rb"\0+")
_PAX_LENGTH_PREFIX = re.compile(rb"([0-9]+) ")
_PAX_INTEGER = re.compile(r"[0-9]+")
_PAX_TIME = re.compile(r"-?[0-9]+(\.[0-9]+)?")

# Pax keywords the evidence carries or explicitly excludes.
# path/linkpath/size are modelled (name, link target, size
# reach the rows or the digest check); mtime/atime/ctime
# name the build clock and uid/gid/uname/gname the build
# user, the same exclusions payload rows make. Every other
# keyword (comment, SCHILY.xattr.*, hdrcharset, a custom
# keyword) is content the evidence does not carry, so it
# refuses instead of comparing clean. A global header may
# carry only the excluded-metadata subset: a modelled
# field set globally would fold into every following
# member instead of naming that member's own value.
PAX_MEMBER_KEYWORDS = {
    "path", "linkpath", "size",
    "mtime", "atime", "ctime",
    "uid", "gid", "uname", "gname",
}
PAX_GLOBAL_KEYWORDS = {
    "mtime", "atime", "ctime",
    "uid", "gid", "uname", "gname",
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


def mode_text(info):
    """Four octal permission digits for a tar member."""
    return f"{info.mode & 0o7777:04o}"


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

    The header carries the primary byte length, mode, and
    digest (built by the caller in the format's line
    syntax); the comparator slices the primary back out by
    length and verifies the digest, so primary content
    cannot forge or swallow the evidence lines after it.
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
    if name.endswith(".gz"):
        def make_decompressor():
            return zlib.decompressobj(31)
    elif name.endswith(".xz"):
        make_decompressor = lzma.LZMADecompressor
    elif name.endswith(".bz2"):
        make_decompressor = bz2.BZ2Decompressor
    elif name.endswith(".lzma"):
        def make_decompressor():
            return lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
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
            match = _ZERO_RUN.match(data, offset)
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


def _validate_pax_keywords(name, records, allowed, context):
    """Pax records carry only modelled or excluded fields.

    A keyword outside the allowed set, or a malformed
    numeric value for an allowed one, is content the
    evidence does not carry: it refuses by name instead of
    hiding in a header tarfile folds away. The same check
    serves member records (tarfile's pax_headers) and
    global records parsed from a gap.
    """
    for keyword, value in records.items():
        if keyword not in allowed:
            raise ExtractError(
                f"{name!r} tar {context} pax keyword {keyword!r} "
                "is not modelled evidence"
            )
        if keyword in ("size", "uid", "gid"):
            valid = (
                len(value) <= 32
                and _PAX_INTEGER.fullmatch(value) is not None
            )
        elif keyword in ("mtime", "atime", "ctime"):
            valid = (
                len(value) <= 32
                and _PAX_TIME.fullmatch(value) is not None
            )
        elif keyword in ("uname", "gname"):
            valid = not any(
                ord(char) < 0x20 or ord(char) == 0x7F
                or 0xD800 <= ord(char) <= 0xDFFF
                for char in value
            )
        else:
            valid = True
        if not valid:
            raise ExtractError(
                f"{name!r} tar {context} pax {keyword} "
                f"is malformed: {value!r}"
            )


def _parse_pax_records(name, data, context="pax global header"):
    """Pax records, strictly framed, or refusal.

    tarfile's ignore_zeros scan skips a global header whose
    records do not parse, so arbitrary bytes stashed in one
    would pass coverage as accounted padding; a member
    extended header folds into tarfile's pax_headers dict,
    where a duplicate keyword collapses to its last value
    and the overridden one hides. The records are parsed
    here instead, for both shapes: canonical length
    prefix, keyword=value framing, no duplicate keyword,
    and only zero bytes after the last record.
    """
    records = {}
    pos = 0
    while pos < len(data):
        if data[pos] == 0:
            if any(data[pos:]):
                raise ExtractError(
                    f"{name!r} tar {context} carries "
                    "bytes after its records"
                )
            break
        match = _PAX_LENGTH_PREFIX.match(data, pos)
        if match is None or len(match.group(1)) > 10:
            raise ExtractError(
                f"{name!r} tar {context} is not "
                "valid pax records"
            )
        length = int(match.group(1))
        if str(length).encode() != match.group(1) or length < 5 \
                or pos + length > len(data):
            raise ExtractError(
                f"{name!r} tar {context} is not "
                "valid pax records"
            )
        record = data[pos:pos + length]
        if not record.endswith(b"\n"):
            raise ExtractError(
                f"{name!r} tar {context} is not "
                "valid pax records"
            )
        body = record[len(match.group(1)) + 1:-1]
        keyword, equals, value = body.partition(b"=")
        if not keyword or equals != b"=":
            raise ExtractError(
                f"{name!r} tar {context} is not "
                "valid pax records"
            )
        keyword = keyword.decode("utf-8", "surrogateescape")
        if keyword in records:
            raise ExtractError(
                f"{name!r} tar {context} repeats "
                f"pax keyword {keyword!r}"
            )
        records[keyword] = value.decode("utf-8", "surrogateescape")
        pos += length
    return records


def _validate_tar_member_prefix(name, data, info):
    """Folded headers before a member, raw-framed, or refusal.

    tarfile folds a pax extended header (x, Solaris X) and
    GNU longname/longlink headers (L/K) into the following
    member: info.offset points at the first folded header
    and offset_data past the member header, so those blocks
    are neither gap nor member data and coverage alone
    never sees their bytes. A duplicate pax keyword
    collapses in pax_headers, a second folded header of
    the same kind is overridden by the first, a pax path
    beside a longname (or linkpath beside a longlink)
    hides whichever value loses, and longname bytes after
    the first NUL are dropped by tarfile's nts(). Every
    block between offset and the member header is therefore
    accounted here: at most one extended header, longname,
    and longlink, no modelled field carried twice, pax
    records strictly framed, a longname/longlink exactly
    name+NUL+zero padding, zero block padding, and a pax
    global header folded into the chain validated as a
    global header instead of merging unseen. The folded
    values must also match what tarfile kept, so an
    override this walk does not model refuses instead of
    comparing on the surviving value alone.
    """
    member_end = info.offset_data - 512
    if member_end < info.offset:
        raise ExtractError(
            f"{name!r} tar member {info.name!r} overlaps "
            "earlier tar content"
        )
    pos = info.offset
    pax_records = None
    longname = None
    longlink = None
    while pos < member_end:
        block = data[pos:pos + 512]
        try:
            header = tarfile.TarInfo.frombuf(
                block, "utf-8", "surrogateescape"
            )
        except (tarfile.TarError, ValueError, OverflowError):
            header = None
        if header is None or header.type not in (
            tarfile.XHDTYPE, tarfile.SOLARIS_XHDTYPE,
            tarfile.XGLTYPE, tarfile.GNUTYPE_LONGNAME,
            tarfile.GNUTYPE_LONGLINK,
        ) or header.size < 0:
            raise ExtractError(
                f"{name!r} tar member {info.name!r} carries "
                "an unaccounted tar header before its "
                "member header"
            )
        data_end = pos + 512 + header.size
        end = pos + 512 + -(-header.size // 512) * 512
        if end > member_end:
            raise ExtractError(
                f"{name!r} tar member {info.name!r} folded "
                "header overlaps its member header"
            )
        payload = data[pos + 512:data_end]
        if header.type in (
            tarfile.XHDTYPE, tarfile.SOLARIS_XHDTYPE,
        ):
            context = (
                f"member {info.name!r} pax extended header"
            )
            if pax_records is not None:
                raise ExtractError(
                    f"{name!r} tar member {info.name!r} "
                    "repeats pax extended header"
                )
            pax_records = _parse_pax_records(
                name, payload, context
            )
            _validate_pax_keywords(
                name, pax_records, PAX_MEMBER_KEYWORDS,
                f"member {info.name!r}",
            )
        elif header.type == tarfile.XGLTYPE:
            context = "pax global header"
            records = _parse_pax_records(name, payload)
            _validate_pax_keywords(
                name, records, PAX_GLOBAL_KEYWORDS, context
            )
        else:
            kind = (
                "longname"
                if header.type == tarfile.GNUTYPE_LONGNAME
                else "longlink"
            )
            context = f"member {info.name!r} GNU {kind}"
            if (longname if kind == "longname"
                    else longlink) is not None:
                raise ExtractError(
                    f"{name!r} tar member {info.name!r} "
                    f"repeats GNU {kind} header"
                )
            value, nul, rest = payload.partition(b"\0")
            if not value or nul != b"\0" or any(rest):
                raise ExtractError(
                    f"{name!r} tar member {info.name!r} GNU "
                    f"{kind} is not exactly "
                    "name+NUL+zero padding"
                )
            if kind == "longname":
                longname = value.decode(
                    "utf-8", "surrogateescape"
                )
            else:
                longlink = value.decode(
                    "utf-8", "surrogateescape"
                )
        if any(data[data_end:end]):
            raise ExtractError(
                f"{name!r} tar {context} padding is not zero"
            )
        pos = end
    if pos != member_end:
        raise ExtractError(
            f"{name!r} tar member {info.name!r} carries "
            "unaccounted bytes before its member header"
        )
    if pax_records is not None and "path" in pax_records \
            and longname is not None:
        raise ExtractError(
            f"{name!r} tar member {info.name!r} carries "
            "both a pax path and a GNU longname"
        )
    if pax_records is not None and "linkpath" in pax_records \
            and longlink is not None:
        raise ExtractError(
            f"{name!r} tar member {info.name!r} carries "
            "both a pax linkpath and a GNU longlink"
        )
    if longname is not None:
        folded = (
            longname.removesuffix("/")
            if info.isdir() else longname
        )
        if info.name != folded:
            raise ExtractError(
                f"{name!r} tar member {info.name!r} GNU "
                "longname does not match its folded name"
            )
    if longlink is not None and info.linkname != longlink:
        raise ExtractError(
            f"{name!r} tar member {info.name!r} GNU "
            "longlink does not match its folded target"
        )
    for keyword, value in (pax_records or {}).items():
        if info.pax_headers.get(keyword) != value:
            raise ExtractError(
                f"{name!r} tar member {info.name!r} pax "
                f"{keyword} does not match its folded value"
            )
    # tarfile normalizes a doubled separator out of the
    # member name it reports (//usr/x and usr/x// both
    # arrive as usr/x), so the empty component the
    # payload path model refuses is judged on the raw
    # spelling: the pax path or GNU longname when either
    # carries the name, else the member header's own
    # name/prefix fields.
    if pax_records is not None and "path" in pax_records:
        raw_name = pax_records["path"]
    elif longname is not None:
        raw_name = longname
    else:
        block = data[member_end:member_end + 512]
        raw_name = block[0:100].split(b"\0", 1)[0].decode(
            "utf-8", "surrogateescape"
        )
        if block[257:262] == b"ustar":
            prefix = block[345:500].split(b"\0", 1)[0].decode(
                "utf-8", "surrogateescape"
            )
            if prefix:
                raw_name = prefix + "/" + raw_name
    if "//" in raw_name:
        raise ExtractError(
            f"{name!r} tar member {raw_name!r} path is "
            "not normalized"
        )


def _validate_tar_gap(name, gap):
    """Bytes between tar members: zero padding or pax globals.

    A concatenated archive's end-marker and blocking zeros
    are padding. A pax global header is the one non-zero
    shape tarfile folds into the following members instead
    of listing, so it is accounted here by its own header
    and its records are parsed and validated like a
    member's: arbitrary bytes in a global header are
    hidden content, not padding. (A trailing global
    header with valid records never reaches here:
    tarfile refuses it as an end-of-file header.) Anything
    else in a gap is trailing or inter-member garbage
    tarfile's ignore_zeros scan would skip silently while
    hunting for the next header.
    """
    offset = 0
    while offset < len(gap):
        block = gap[offset:offset + 512]
        if not any(block):
            offset += len(block)
            continue
        if len(block) < 512:
            raise ExtractError(
                f"{name!r} tar has trailing garbage "
                f"({len(gap) - offset} bytes)"
            )
        try:
            header = tarfile.TarInfo.frombuf(
                block, "utf-8", "surrogateescape"
            )
        except (tarfile.TarError, ValueError, OverflowError):
            header = None
        if (
            header is None
            or header.type != tarfile.XGLTYPE
            or header.size < 0
        ):
            raise ExtractError(
                f"{name!r} tar has trailing garbage "
                f"({len(gap) - offset} bytes)"
            )
        end = offset + 512 + -(-header.size // 512) * 512
        if end > len(gap) or any(
            gap[offset + 512 + header.size:end]
        ):
            raise ExtractError(
                f"{name!r} tar has trailing garbage "
                f"({len(gap) - offset} bytes)"
            )
        records = _parse_pax_records(
            name, gap[offset + 512:offset + 512 + header.size]
        )
        _validate_pax_keywords(
            name, records, PAX_GLOBAL_KEYWORDS, "pax global header"
        )
        offset = end


def _validate_tar_coverage(name, data, members):
    """Every decompressed byte is member, padding, or refused.

    tarfile with ignore_zeros reads concatenated archives
    whole but skips invalid header blocks silently, so the
    member offsets must account for the whole buffer: gaps
    are zero padding or validated pax global headers, the
    folded pax/GNU headers before a member are raw-framed,
    member data padding is zero, and a non-regular member
    carrying data blocks (content no row encodes) refuses
    instead of dropping them. Member shapes the evidence
    cannot encode refuse here, at the shared layer, so
    metadata members are held to the same totality as
    payload: sparse members (their expanded size is not
    the stored extent, so coverage math on it would lie),
    unmodelled tar types, unmodelled pax keywords, mode
    bits past the permission bits, device numbers on a
    non-device, and a link target on a non-link.
    """
    cursor = 0
    for info in members:
        if info.offset < cursor or info.offset_data < info.offset:
            raise ExtractError(
                f"{name!r} tar member {info.name!r} overlaps "
                "earlier tar content"
            )
        _validate_tar_gap(name, data[cursor:info.offset])
        if (
            info.type == tarfile.GNUTYPE_SPARSE
            or getattr(info, "sparse", None)
            or any(
                keyword.startswith("GNU.sparse.")
                for keyword in info.pax_headers
            )
        ):
            raise ExtractError(
                f"{name!r} tar member {info.name!r} is a "
                "sparse tar member; sparse members are not "
                "modelled evidence"
            )
        _validate_tar_member_prefix(name, data, info)
        if info.type not in TAR_TYPES:
            raise ExtractError(
                f"{name!r} tar member {info.name!r} has "
                f"unsupported tar type {info.type!r}"
            )
        _validate_pax_keywords(
            name, info.pax_headers, PAX_MEMBER_KEYWORDS,
            f"member {info.name!r}",
        )
        if info.mode & ~0o7777:
            raise ExtractError(
                f"{name!r} tar member {info.name!r} mode "
                f"out of range: {info.mode!r}"
            )
        # The comparator bounds device components to
        # uint32; extraction enforces the same bound so
        # an out-of-range device refuses here instead of
        # emitting a row no comparator accepts.
        if not (0 <= info.devmajor <= 2**32 - 1) \
                or not (0 <= info.devminor <= 2**32 - 1):
            raise ExtractError(
                f"{name!r} tar member {info.name!r} device "
                f"numbers out of range: "
                f"{info.devmajor!r},{info.devminor!r}"
            )
        if info.type not in (tarfile.CHRTYPE, tarfile.BLKTYPE) \
                and (info.devmajor or info.devminor):
            raise ExtractError(
                f"{name!r} tar member {info.name!r} carries "
                "device numbers but is not a device"
            )
        if info.type not in (tarfile.SYMTYPE, tarfile.LNKTYPE) \
                and info.linkname:
            raise ExtractError(
                f"{name!r} tar member {info.name!r} carries "
                "a link target but is not a link"
            )
        if info.size < 0:
            raise ExtractError(
                f"{name!r} tar member {info.name!r} size "
                f"out of range: {info.size!r}"
            )
        if info.size and not info.isfile():
            raise ExtractError(
                f"{name!r} tar member {info.name!r} is not a "
                "regular file but carries data"
            )
        end = info.offset_data + -(-info.size // 512) * 512
        if end > len(data):
            raise ExtractError(
                f"{name!r} tar member {info.name!r} truncated"
            )
        if any(data[info.offset_data + info.size:end]):
            raise ExtractError(
                f"{name!r} tar member {info.name!r} padding "
                "is not zero"
            )
        cursor = end
    _validate_tar_gap(name, data[cursor:])


# One extended/longname header legitimately carries a
# name (<=1024), linkpath, and scalar fields; 1MiB is
# orders past that and bounds record-count parse
# amplification (a payload of tiny pax records expands
# to a dict far larger than the decompressed cap)
# before tarfile materializes the header.
MAX_TAR_HEADER_BYTES = 1024 * 1024


def _pax_records(payload):
    """PAX records by length framing, exact keywords.

    A regex over the payload reads record-shaped text
    inside a comment/path value as a record tarfile
    never applies (desyncing the header walk, or
    false-refusing a clean archive as sparse), so
    records are walked by their declared lengths
    exactly as tarfile frames them. Malformed framing
    returns None: tarfile refuses it before any
    sparse map parse.
    """
    records = []
    pos = 0
    while pos < len(payload) and payload[pos] != 0:
        space = payload.find(b" ", pos)
        if space < 0 or space - pos > 20 \
                or not payload[pos:space].isdigit():
            # tarfile caps the length token at 20
            # digits; an unbounded int() here would
            # raise on a crafted token instead of
            # refusing as malformed framing.
            return None
        length = int(payload[pos:space])
        if length < 5 or pos + length > len(payload) \
                or payload[pos + length - 1] != 0x0A:
            return None
        keyword, equals, value = payload[
            space + 1:pos + length - 1].partition(b"=")
        if not keyword or equals != b"=":
            return None
        records.append((keyword, value))
        pos += length
    return records


def _pax_pending_size(records, global_header):
    """Pending pax size from extended-header records.

    Returns the last size record's value (None when
    absent), parsed as tarfile parses it: malformed
    ASCII recalculates as 0, negative refuses. A size
    record in a global header refuses outright:
    tarfile copies it into the next extended header
    and recalculates that member's extent from it,
    whatever placement or later override, so no
    pending value here can mirror it. A non-ASCII
    size value refuses too: tarfile int()s the
    decoded string (Arabic-Indic digits parse),
    int(bytes) here would read 0 and desync.
    """
    sizes = [value for keyword, value in records or ()
             if keyword == b"size"]
    if not sizes:
        return None
    if global_header:
        raise ValueError(
            "pax global header carries a size record")
    if not sizes[-1].isascii():
        raise ValueError("pax size is not ASCII")
    try:
        pending = int(sizes[-1])
    except ValueError:
        pending = 0
    if pending < 0:
        raise ValueError("pax size is negative")
    return pending


def _refuse_sparse_tar(name, data):
    """Refuse sparse encoding before tarfile parses it.

    tarfile builds the GNU sparse map's integer/tuple
    lists from the member data area before yielding the
    member, so the post-parse sparse check in coverage
    validation refuses only after an allocation the
    decompressed-size cap does not bound (a few bytes
    per map entry amplify to a tuple of ints). Walk the
    true headers by declared sizes -- payload blocks
    are never mistaken for headers -- and refuse a
    GNU sparse header or GNU.sparse records in an
    extended header before getmembers() runs.
    """
    offset = 0
    # PAX size record pending for the next member, as
    # in the source-tarball walk: tarfile recalculates
    # the next-header offset from it (outermost
    # extended header wins; a global size record
    # refuses, _pax_pending_size), and supported
    # non-regular types carry no data blocks
    # whatever their size
    # field says. Mirroring that offset logic is what
    # keeps the walk synced to the sparse member.
    pending_size = None
    prev_extended = False
    # tarfile copies the global pax dict into every
    # following member and getmembers() retains them all,
    # so global records amplify quadratically before the
    # post-parse keyword validation runs. The walk
    # enforces the modelled keyword allowlists and a
    # record count per header, and charges global keys
    # against the members they fold into.
    global_key_union = set()
    global_charged = 0

    def charge_global_member():
        # tarfile retains the accumulated global dict in
        # every following member; charge the active key
        # union per member, cumulatively, so consecutive
        # or interleaved global headers cannot reset it.
        nonlocal global_charged
        global_charged += len(global_key_union)
        if global_charged > 200000:
            raise ExtractError(
                f"{name!r} tar global pax header folds "
                "into too many members")
    while offset + 512 <= len(data):
        block = data[offset:offset + 512]
        if not any(block):
            offset += 512
            pending_size = None
            prev_extended = False
            continue
        try:
            stored = tarfile.nti(block[148:156])
            size = tarfile.nti(block[124:136])
        except Exception:
            offset += 512
            pending_size = None
            prev_extended = False
            continue
        unsigned = sum(block[:148]) + 8 * 0x20 \
            + sum(block[156:512])
        # Signed checksum: each high byte counts 256
        # less than unsigned.
        signed = unsigned - 256 * len(re.findall(
            rb"[\x80-\xff]", block[:148] + block[156:512]))
        if stored not in (unsigned, signed) or size < 0:
            # Not a header tarfile accepts at this
            # offset; ignore_zeros hunts past it for
            # the next header, so the walk does too
            # rather than letting a sparse member
            # after garbage reach the map parse.
            offset += 512
            pending_size = None
            prev_extended = False
            continue
        typeflag = block[156:157]
        if typeflag == b"S":
            member = block[:100].split(b"\x00")[0].decode(
                "utf-8", "surrogateescape")
            raise ExtractError(
                f"{name!r} tar member {member!r} is a "
                "sparse tar member; sparse members are not "
                "modelled evidence"
            )
        if typeflag in b"xgLKX":
            if size > MAX_TAR_HEADER_BYTES:
                raise ExtractError(
                    f"{name!r} tar extended header exceeds "
                    f"{MAX_TAR_HEADER_BYTES} bytes"
                )
            if typeflag in b"xLKX" \
                    and pending_size is not None:
                # Chained extended/longname header under
                # a pending pax size: tarfile
                # recalculates from the inner header
                # offset, landing inside the declared
                # member data. Refuse fail-closed rather
                # than mirror that landing.
                raise ExtractError(
                    f"{name!r} tar chained extended "
                    "header under a pax size"
                )
            prev_extended = True
            if typeflag in b"xgX":
                # tarfile frames records across the full
                # padded block, so records hidden in the
                # padding (or spanning the declared-size
                # boundary) are judged here too, as the
                # block-rounded source/ccache readers do.
                payload = data[offset + 512:
                               offset + 512
                               + -(-size // 512) * 512]
                records = _pax_records(payload)
                if records is None:
                    # tarfile rescans past a malformed pax
                    # header with ignore_zeros, landing on
                    # blocks this walk would read as member
                    # data: a hidden global/sparse header
                    # there would reach the parse unbounded.
                    # Coverage strict-parses the records
                    # later anyway; refuse here, synced.
                    raise ExtractError(
                        f"{name!r} tar extended header "
                        "carries malformed pax records")
                if records and any(
                        keyword.startswith(b"GNU.sparse.")
                        for keyword, _ in records):
                    names = [value for keyword, value
                             in records
                             if keyword
                             == b"GNU.sparse.name"]
                    member = names[-1].decode(
                        "utf-8", "surrogateescape") \
                        if names else ""
                    raise ExtractError(
                        f"{name!r} tar member {member!r} "
                        "is a sparse tar member; sparse "
                        "members are not modelled evidence"
                    )
                try:
                    pending = _pax_pending_size(
                        records, typeflag == b"g")
                except ValueError as error:
                    raise ExtractError(
                        f"{name!r} tar {error}"
                    ) from error
                if records is not None:
                    allowed = PAX_GLOBAL_KEYWORDS \
                        if typeflag == b"g" \
                        else PAX_MEMBER_KEYWORDS
                    if len(records) > 64:
                        raise ExtractError(
                            f"{name!r} tar extended header "
                            f"carries {len(records)} pax "
                            "records; modelled headers carry "
                            "a handful")
                    for keyword, _value in records:
                        try:
                            keyword_text = keyword.decode(
                                "ascii")
                        except UnicodeDecodeError:
                            keyword_text = None
                        if keyword_text not in allowed:
                            raise ExtractError(
                                f"{name!r} tar pax keyword "
                                f"{keyword!r} is not "
                                "modelled evidence")
                    if typeflag == b"g":
                        global_key_union.update(
                            keyword for keyword, _ in records)
                if typeflag in b"xX" \
                        and pending_size is None:
                    pending_size = pending
            offset += 512 + -(-size // 512) * 512
        elif typeflag in b"123456" or (
                typeflag == b"\x00"
                and not prev_extended
                and block[:100].split(b"\x00")[0]
                .endswith(b"/")):
            # Supported non-regular types carry no data
            # blocks in tarfile offset logic; a top-level
            # AREGTYPE name ending in / transforms to a
            # directory the same way (after an extended
            # header tarfile does not transform it).
            offset += 512
            pending_size = None
            prev_extended = False
            charge_global_member()
        else:
            charge_global_member()
            effective = pending_size \
                if pending_size is not None else size
            offset += 512 + -(-effective // 512) * 512
            pending_size = None
            prev_extended = False


def open_tar(name, data):
    data = decompress_capped(name, data)
    _refuse_sparse_tar(name, data)
    try:
        # ignore_zeros reads a concatenated archive's later
        # members instead of stopping at the first end
        # marker; coverage validation then refuses the
        # garbage blocks that scan would otherwise skip.
        tar = tarfile.open(
            fileobj=io.BytesIO(data), mode="r:", ignore_zeros=True
        )
        members = tar.getmembers()
    except (tarfile.TarError, EOFError, OSError, ValueError,
            OverflowError, RecursionError, lzma.LZMAError,
            zlib.error) as error:
        # Malformed pax numeric fields escape tarfile as
        # ValueError/OverflowError, not TarError, and chained
        # GNU longname/PAX headers recurse in tarfile until
        # RecursionError; both are the same named refusal as
        # any unreadable tar.
        raise ExtractError(f"{name!r} is not a readable tar: {error!r}") from error
    _validate_tar_coverage(name, data, members)
    return tar


def normalize_payload_path(name, context):
    """Canonical absolute payload path, or a named refusal.

    Tar member names are relative (`./usr/...`, `usr/...`);
    the row path is absolute with no empty, `.`, or `..`
    component and no trailing slash (the root itself is
    `/`). A member that cannot normalize -- traversal,
    `//`, a NUL or control character -- refuses instead of
    encoding a path the comparator would have to guess at.
    """
    if any(
        ord(char) < 0x20 or ord(char) == 0x7F
        or 0xD800 <= ord(char) <= 0xDFFF
        for char in name
    ):
        raise ExtractError(
            f"{context} path carries control or non-UTF-8 "
            f"characters: {name!r}"
        )
    # A doubled separator is an empty component wherever
    # it stands -- leading, trailing, or after the tar ./
    # prefix -- and strip("/") would silently erase the
    # leading/trailing spellings. Refuse before any
    # stripping; the supported root (/, ./, .) and
    # directory (usr/x/) spellings carry no doubled
    # separator and survive.
    if "//" in name:
        raise ExtractError(
            f"{context} path is not normalized: {name!r}"
        )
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
        if path == "/" and entry_type != "d":
            raise ExtractError(
                f"{context} root entry is not a directory: {name!r}"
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
            digest = hashlib.sha256(content).hexdigest()
            rows.append(payload_row(path, "f", info.size, info.mode, digest))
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
                payload_row(path, entry_type, 0, info.mode, "-",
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
                    path, entry_type, 0, info.mode, "-",
                    f"{info.devmajor},{info.devminor}",
                )
            )
        else:
            rows.append(payload_row(path, entry_type, 0, info.mode, "-"))
    return sorted(rows)


def tar_members(tar, context):
    """(name, TarInfo, content|None) per member, total or refused.

    Names lose the leading `./` tar spelling; the root
    entry (`./` or `.`) is kept as `.` so its type and
    mode are evidence like any other member, never dropped
    as scaffolding. Every regular member's content is read
    and length-checked, including members the caller will
    not encode (arch .MTREE/.BUILDINFO): a truncated
    skipped member is container evidence, not an omission.
    Truncated or corrupt compression surfaces as a named
    ExtractError, never a traceback.
    """
    members = []
    seen = set()
    try:
        infos = tar.getmembers()
    except (tarfile.TarError, EOFError, OSError, ValueError,
            OverflowError, RecursionError, lzma.LZMAError,
            zlib.error) as error:
        raise ExtractError(
            f"{context} tar member list unreadable: {error!r}"
        ) from error
    for info in infos:
        name = info.name
        while name.startswith("./"):
            name = name[2:]
        if name in ("", "."):
            name = "."
        if name in seen:
            raise ExtractError(f"{context} duplicate tar member: {name!r}")
        seen.add(name)
        content = None
        if info.isfile():
            if info.size < 0:
                raise ExtractError(
                    f"{context} tar member {name!r} size "
                    f"out of range: {info.size!r}"
                )
            if info.size > MAX_EVIDENCE_BYTES:
                raise ExtractError(
                    f"{context} tar member {name!r} exceeds "
                    f"{MAX_EVIDENCE_BYTES} bytes"
                )
            try:
                handle = tar.extractfile(info)
                if handle is None:
                    raise ExtractError(f"{context} tar member {name!r} unreadable")
                content = handle.read(info.size + 1)
            except (tarfile.TarError, EOFError, OSError, ValueError,
                    OverflowError, RecursionError, lzma.LZMAError,
                    zlib.error) as error:
                raise ExtractError(
                    f"{context} tar member {name!r} unreadable: {error!r}"
                ) from error
            if len(content) != info.size:
                raise ExtractError(f"{context} tar member {name!r} truncated")
        members.append((name, info, content))
    return members


def regular_member(members, name, context):
    """The unique regular-file member `name` as (info, bytes), or None.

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
        found = (info, content or b"")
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
    # Ar member modes are container evidence (uid/gid/mtime
    # name the build user and clock, like payload rows).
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
            # The control tar root directory: mode evidence,
            # no content digest.
            control_lines.append(
                f"Control-File: . {mode_text(info)} -"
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
            f"{mode_text(info)} {digest}"
        )
    extra += sorted(control_lines)
    header = (
        f"Control-Meta: {len(control_bytes)} {mode_text(control_info)} "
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
    uncompressed. Mtimes and uid/gid name the build, and
    the .PKGINFO/.BUILDINFO rows digest files carrying
    build-specific lines, so those fields and rows drop.
    Every other row -- path, type, mode, size, sha256,
    link target -- is checksum evidence and compares.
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
            # directive. The waived ownership names carry
            # no build value, so the line compares as
            # written; an unmodelled or repeated name
            # refuses like any other unmodelled row.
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
        if tokens[0] == "/set":
            kept = [token for token in tokens
                    if not token.startswith(
                        ("uid=", "gid=", "uname=", "gname="))]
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
            continue
        kept = [token for token in tokens
                if not token.startswith(
                    ("time=", "uid=", "gid=", "uname=",
                     "gname="))]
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
    resolve differently. Format, package identity (pkgver
    with its incarnation slot normalized), architecture,
    build tool, and buildenv/options are evidence and
    compare. A malformed or identity-less member refuses
    instead of waiving by mode alone.
    """
    text = decode_meta(content, f"{context} .BUILDINFO")
    drop = {"builddate", "builddir", "startdir", "packager",
            "installed"}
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
            f"install-script = {mode_text(install_info)} {digest}"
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
                    f"mtree = {mode_text(info)} {digest}")
            else:
                digest = normalized_buildinfo_digest(
                    content or b"", context)
                extra.append(
                    f"buildinfo = {mode_text(info)} {digest}")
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
        f"pkginfo = {len(pkginfo_bytes)} {mode_text(pkginfo_info)} "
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
            or any(
                text != str(int(text)) for text in (uid, gid, size_text)
            )
        ):
            raise ExtractError(f"ostree ls row malformed: {line!r}")
        entry_type = {"-": "f", "d": "d", "l": "l"}[type_char]
        target = None
        if entry_type == "d":
            # Directory rows carry a second (dirmeta) checksum
            # before the path; dirmeta names uid/gid/mode, so
            # it is dropped like uids/gids. The tree checksum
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
    groups = {}
    for entry in entries.values():
        if entry["nlink"] > 1 and \
                entry["mode"] & 0o170000 == 0o100000:
            groups.setdefault(entry["ino"], []).append(entry)
    for group in groups.values():
        bearing = [entry for entry in group if entry["size"]]
        if len(bearing) > 1:
            raise ExtractError(
                f"{context} rpm payload hardlink group "
                "carries data on multiple links")
        content = bearing[0]["content"] if bearing else b""
        for entry in group:
            entry["content"] = content
            entry["size"] = len(content)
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
            verify_rpm_payload(binary, dump_text)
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
