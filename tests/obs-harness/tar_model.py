"""Bounded tar/PAX validation shared by the harness evidence
readers: snapshot-extract.py (binary payload evidence) and
dualrun-compare.py (archive evidence inside snapshots).

tarfile folds pax extended/global headers, GNU longname
and longlink records, sparse maps, and concatenated-archive
garbage into members or skips them; every such framing is
validated here against the raw blocks so content the
evidence does not carry refuses by name instead of
comparing clean. Reads are bounded by the comparator's
evidence cap. A format reader that needs tar members or
pax records uses this module's public seams
(parse_pax_records, pax_record_list, pax_pending_size,
validate_pax_keywords, validate_tar_coverage), never a
second parser.
"""

import io
import lzma
import re
import tarfile
import zlib

# Evidence a corpus package can carry: a payload file past
# 2^63-1 bytes is malformed evidence, not a size.
MAX_SIZE = 2**63 - 1
# The comparator's evidence cap, applied to every read
# that feeds it: the binary itself, the decompressed tar,
# and tool output. A crafted or huge engine-arm artifact
# refuses by name past the cap instead of being read or
# decompressed whole into memory inside the driver budget.
MAX_EVIDENCE_BYTES = 64 * 1024 * 1024
# Decoder working-memory bound for LZMA streams, fixed
# at the evidence cap: the output caps do not bound a
# declared dictionary allocation, and this bound does
# not follow a patched-down evidence cap (a stock xz
# dictionary is 8MiB, past any tiny test cap).
MAX_LZMA_DECODER_BYTES = MAX_EVIDENCE_BYTES


class TarError(Exception):
    """Named tar validation failure; the message is the verdict."""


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

# A run of NUL bytes: tar zero padding here, xz stream
# padding in snapshot-extract.py -- one spelling.
ZERO_RUN = re.compile(rb"\0+")
_PAX_LENGTH_PREFIX = re.compile(rb"([0-9]+) ")
_PAX_INTEGER = re.compile(r"[0-9]+")
_PAX_TIME = re.compile(r"-?[0-9]+(\.[0-9]+)?")

# Pax keywords the evidence carries or explicitly excludes.
# path/linkpath/size are modelled (name, link target, size
# reach the rows or the digest check) and uid/gid are
# modelled too: tarfile folds them into the member and
# the payload rows carry ownership exact. mtime/atime/
# ctime name the build clock and uname/gname are name
# resolution, the exclusions payload rows make. Every
# other keyword (comment, SCHILY.xattr.*, hdrcharset, a
# custom keyword) is content the evidence does not carry,
# so it refuses instead of comparing clean. A global
# header may carry only the defaulting subset
# (mtime/atime/ctime/uid/gid/uname/gname): tarfile folds
# those into every following member as defaults the rows
# still judge, while a global path/linkpath/size would
# rename or resize every member instead of naming that
# member's own value.
PAX_MEMBER_KEYWORDS = {
    "path", "linkpath", "size",
    "mtime", "atime", "ctime",
    "uid", "gid", "uname", "gname",
}
PAX_GLOBAL_KEYWORDS = {
    "mtime", "atime", "ctime",
    "uid", "gid", "uname", "gname",
}




def validate_pax_keywords(name, records, allowed, context):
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
            raise TarError(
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
        elif keyword == "APK-TOOLS.checksum.SHA1":
            valid = (
                len(value) == 40
                and all(char in "0123456789abcdef" for char in value)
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
            raise TarError(
                f"{name!r} tar {context} pax {keyword} "
                f"is malformed: {value!r}"
            )


def parse_pax_records(name, data, context="pax global header"):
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
                raise TarError(
                    f"{name!r} tar {context} carries "
                    "bytes after its records"
                )
            break
        match = _PAX_LENGTH_PREFIX.match(data, pos)
        if match is None or len(match.group(1)) > 10:
            raise TarError(
                f"{name!r} tar {context} is not "
                "valid pax records"
            )
        length = int(match.group(1))
        if str(length).encode() != match.group(1) or length < 5 \
                or pos + length > len(data):
            raise TarError(
                f"{name!r} tar {context} is not "
                "valid pax records"
            )
        record = data[pos:pos + length]
        if not record.endswith(b"\n"):
            raise TarError(
                f"{name!r} tar {context} is not "
                "valid pax records"
            )
        body = record[len(match.group(1)) + 1:-1]
        keyword, equals, value = body.partition(b"=")
        if not keyword or equals != b"=":
            raise TarError(
                f"{name!r} tar {context} is not "
                "valid pax records"
            )
        keyword = keyword.decode("utf-8", "surrogateescape")
        if keyword in records:
            raise TarError(
                f"{name!r} tar {context} repeats "
                f"pax keyword {keyword!r}"
            )
        records[keyword] = value.decode("utf-8", "surrogateescape")
        pos += length
    return records


def pax_record_list(payload):
    """PAX records by length framing, exact keywords.

    The streaming-reader shape of parse_pax_records: a
    list of (keyword, value) byte pairs in record order,
    duplicates kept (the last size record wins, as tarfile
    applies it), or None on malformed framing -- tarfile
    refuses that before any sparse map parse, so a reader
    scanning raw header blocks mirrors it instead of
    raising. A regex over the payload would read
    record-shaped text inside a comment/path value as a
    record tarfile never applies, desyncing the header
    walk or false-refusing a clean archive as sparse, so
    records are walked by their declared lengths exactly
    as tarfile frames them.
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


def pax_pending_size(records, global_header):
    """Pending pax size from extended-header records.

    `records` is a pax_record_list result. Returns the
    last size record's value (None when absent), parsed
    as tarfile parses it: malformed ASCII recalculates
    as 0, negative refuses. A size record in a global
    header refuses outright: tarfile copies it into the
    next extended header and recalculates that member's
    extent from it, whatever placement or later override,
    so no pending value here can mirror it. A non-ASCII
    size value refuses too: tarfile int()s the decoded
    string (Arabic-Indic digits parse), int(bytes) here
    would read 0 and desync.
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


def _validate_tar_member_prefix(name, data, info, member_keywords=None):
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
        raise TarError(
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
            raise TarError(
                f"{name!r} tar member {info.name!r} carries "
                "an unaccounted tar header before its "
                "member header"
            )
        data_end = pos + 512 + header.size
        end = pos + 512 + -(-header.size // 512) * 512
        if end > member_end:
            raise TarError(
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
                raise TarError(
                    f"{name!r} tar member {info.name!r} "
                    "repeats pax extended header"
                )
            pax_records = parse_pax_records(
                name, payload, context
            )
            validate_pax_keywords(
                name, pax_records,
                member_keywords or PAX_MEMBER_KEYWORDS,
                f"member {info.name!r}",
            )
        elif header.type == tarfile.XGLTYPE:
            context = "pax global header"
            records = parse_pax_records(name, payload)
            validate_pax_keywords(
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
                raise TarError(
                    f"{name!r} tar member {info.name!r} "
                    f"repeats GNU {kind} header"
                )
            value, nul, rest = payload.partition(b"\0")
            if not value or nul != b"\0" or any(rest):
                raise TarError(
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
            raise TarError(
                f"{name!r} tar {context} padding is not zero"
            )
        pos = end
    if pos != member_end:
        raise TarError(
            f"{name!r} tar member {info.name!r} carries "
            "unaccounted bytes before its member header"
        )
    if pax_records is not None and "path" in pax_records \
            and longname is not None:
        raise TarError(
            f"{name!r} tar member {info.name!r} carries "
            "both a pax path and a GNU longname"
        )
    if pax_records is not None and "linkpath" in pax_records \
            and longlink is not None:
        raise TarError(
            f"{name!r} tar member {info.name!r} carries "
            "both a pax linkpath and a GNU longlink"
        )
    if longname is not None:
        folded = (
            longname.removesuffix("/")
            if info.isdir() else longname
        )
        if info.name != folded:
            raise TarError(
                f"{name!r} tar member {info.name!r} GNU "
                "longname does not match its folded name"
            )
    if longlink is not None and info.linkname != longlink:
        raise TarError(
            f"{name!r} tar member {info.name!r} GNU "
            "longlink does not match its folded target"
        )
    for keyword, value in (pax_records or {}).items():
        if info.pax_headers.get(keyword) != value:
            raise TarError(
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
        raise TarError(
            f"{name!r} tar member {raw_name!r} path is "
            "not normalized"
        )


def _validate_tar_gap(name, gap, final=False):
    """Bytes between tar members: zero padding or pax globals.

    A concatenated archive's end-marker and blocking zeros
    are padding, but a zero run is an end-of-archive
    marker, not free padding: both zero blocks must be
    present before optional record padding, a following
    member or pax global, or the end of the data, so an
    archive (or concatenated segment) truncated between
    the two blocks, or inside the second, refuses by name
    instead of extracting the same members as a complete
    archive. The final gap must end in that marker: no
    zero run at all is a member stream cut off before its
    end blocks. A pax global header is the one non-zero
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
    zero_run = 0
    while offset < len(gap):
        block = gap[offset:offset + 512]
        if not any(block):
            zero_run += len(block)
            offset += len(block)
            continue
        if zero_run and zero_run < 1024:
            raise TarError(
                f"{name!r} tar ends before the second "
                "end-of-archive block"
            )
        zero_run = 0
        if len(block) < 512:
            raise TarError(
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
            raise TarError(
                f"{name!r} tar has trailing garbage "
                f"({len(gap) - offset} bytes)"
            )
        end = offset + 512 + -(-header.size // 512) * 512
        if end > len(gap) or any(
            gap[offset + 512 + header.size:end]
        ):
            raise TarError(
                f"{name!r} tar has trailing garbage "
                f"({len(gap) - offset} bytes)"
            )
        records = parse_pax_records(
            name, gap[offset + 512:offset + 512 + header.size]
        )
        validate_pax_keywords(
            name, records, PAX_GLOBAL_KEYWORDS, "pax global header"
        )
        offset = end
    if zero_run < 1024 and (final or zero_run):
        raise TarError(
            f"{name!r} tar ends before the second "
            "end-of-archive block"
        )


def validate_tar_coverage(name, data, members, member_keywords=None):
    """Every decompressed byte is member, padding, or refused.

    tarfile with ignore_zeros reads concatenated archives
    whole but skips invalid header blocks silently, so the
    member offsets must account for the whole buffer: gaps
    are end-of-archive zero blocks (both, before optional
    record padding) or validated pax global headers, the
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
            raise TarError(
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
            raise TarError(
                f"{name!r} tar member {info.name!r} is a "
                "sparse tar member; sparse members are not "
                "modelled evidence"
            )
        _validate_tar_member_prefix(name, data, info, member_keywords)
        if info.type not in TAR_TYPES:
            raise TarError(
                f"{name!r} tar member {info.name!r} has "
                f"unsupported tar type {info.type!r}"
            )
        validate_pax_keywords(
            name, info.pax_headers,
            member_keywords or PAX_MEMBER_KEYWORDS,
            f"member {info.name!r}",
        )
        if info.mode & ~0o7777:
            raise TarError(
                f"{name!r} tar member {info.name!r} mode "
                f"out of range: {info.mode!r}"
            )
        # The comparator bounds device components to
        # uint32; extraction enforces the same bound so
        # an out-of-range device refuses here instead of
        # emitting a row no comparator accepts.
        if not (0 <= info.devmajor <= 2**32 - 1) \
                or not (0 <= info.devminor <= 2**32 - 1):
            raise TarError(
                f"{name!r} tar member {info.name!r} device "
                f"numbers out of range: "
                f"{info.devmajor!r},{info.devminor!r}"
            )
        if info.type not in (tarfile.CHRTYPE, tarfile.BLKTYPE) \
                and (info.devmajor or info.devminor):
            raise TarError(
                f"{name!r} tar member {info.name!r} carries "
                "device numbers but is not a device"
            )
        if info.type not in (tarfile.SYMTYPE, tarfile.LNKTYPE) \
                and info.linkname:
            raise TarError(
                f"{name!r} tar member {info.name!r} carries "
                "a link target but is not a link"
            )
        if info.size < 0:
            raise TarError(
                f"{name!r} tar member {info.name!r} size "
                f"out of range: {info.size!r}"
            )
        if info.size and not info.isfile():
            raise TarError(
                f"{name!r} tar member {info.name!r} is not a "
                "regular file but carries data"
            )
        end = info.offset_data + -(-info.size // 512) * 512
        if end > len(data):
            raise TarError(
                f"{name!r} tar member {info.name!r} truncated"
            )
        if any(data[info.offset_data + info.size:end]):
            raise TarError(
                f"{name!r} tar member {info.name!r} padding "
                "is not zero"
            )
        cursor = end
    _validate_tar_gap(name, data[cursor:], final=True)


# One extended/longname header legitimately carries a
# name (<=1024), linkpath, and scalar fields; 1MiB is
# orders past that and bounds record-count parse
# amplification (a payload of tiny pax records expands
# to a dict far larger than the decompressed cap)
# before tarfile materializes the header.
MAX_TAR_HEADER_BYTES = 1024 * 1024


def _refuse_sparse_tar(name, data, member_keywords=None):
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
    # refuses, pax_pending_size), and supported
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
            raise TarError(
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
            raise TarError(
                f"{name!r} tar member {member!r} is a "
                "sparse tar member; sparse members are not "
                "modelled evidence"
            )
        if typeflag in b"xgLKX":
            if size > MAX_TAR_HEADER_BYTES:
                raise TarError(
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
                raise TarError(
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
                records = pax_record_list(payload)
                if records is None:
                    # tarfile rescans past a malformed pax
                    # header with ignore_zeros, landing on
                    # blocks this walk would read as member
                    # data: a hidden global/sparse header
                    # there would reach the parse unbounded.
                    # Coverage strict-parses the records
                    # later anyway; refuse here, synced.
                    raise TarError(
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
                    raise TarError(
                        f"{name!r} tar member {member!r} "
                        "is a sparse tar member; sparse "
                        "members are not modelled evidence"
                    )
                try:
                    pending = pax_pending_size(
                        records, typeflag == b"g")
                except ValueError as error:
                    raise TarError(
                        f"{name!r} tar {error}"
                    ) from error
                if records is not None:
                    allowed = PAX_GLOBAL_KEYWORDS \
                        if typeflag == b"g" \
                        else member_keywords or PAX_MEMBER_KEYWORDS
                    if len(records) > 64:
                        raise TarError(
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
                            raise TarError(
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


def open_tar(name, data, member_keywords=None):
    """Validated tar over already-decompressed `data`."""
    _refuse_sparse_tar(name, data, member_keywords)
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
        raise TarError(f"{name!r} is not a readable tar: {error!r}") from error
    validate_tar_coverage(name, data, members, member_keywords)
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
        raise TarError(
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
        raise TarError(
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
            raise TarError(
                f"{context} path is not normalized: {name!r}"
            )
    return "/" + "/".join(parts)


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
    TarError, never a traceback.
    """
    members = []
    seen = set()
    try:
        infos = tar.getmembers()
    except (tarfile.TarError, EOFError, OSError, ValueError,
            OverflowError, RecursionError, lzma.LZMAError,
            zlib.error) as error:
        raise TarError(
            f"{context} tar member list unreadable: {error!r}"
        ) from error
    for info in infos:
        name = info.name
        while name.startswith("./"):
            name = name[2:]
        if name in ("", "."):
            name = "."
        if name in seen:
            raise TarError(f"{context} duplicate tar member: {name!r}")
        seen.add(name)
        content = None
        if info.isfile():
            if info.size < 0:
                raise TarError(
                    f"{context} tar member {name!r} size "
                    f"out of range: {info.size!r}"
                )
            if info.size > MAX_EVIDENCE_BYTES:
                raise TarError(
                    f"{context} tar member {name!r} exceeds "
                    f"{MAX_EVIDENCE_BYTES} bytes"
                )
            try:
                handle = tar.extractfile(info)
                if handle is None:
                    raise TarError(f"{context} tar member {name!r} unreadable")
                content = handle.read(info.size + 1)
            except (tarfile.TarError, EOFError, OSError, ValueError,
                    OverflowError, RecursionError, lzma.LZMAError,
                    zlib.error) as error:
                raise TarError(
                    f"{context} tar member {name!r} unreadable: {error!r}"
                ) from error
            if len(content) != info.size:
                raise TarError(f"{context} tar member {name!r} truncated")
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
            raise TarError(f"{context} duplicate member: {name!r}")
        if not info.isfile():
            raise TarError(
                f"{context} member {name!r} is not a regular file"
            )
        found = (info, content or b"")
    return found
