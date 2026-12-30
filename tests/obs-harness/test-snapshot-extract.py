#!/usr/bin/env python3
"""Unit checks for snapshot-extract.py against fabricated binaries.

The extractor is the evidence-integrity boundary: container
members it cannot encode refuse by name instead of dropping
silently (duplicate/extra ar members, wrong debian-binary,
trailing garbage, symlinked control members, duplicate
.PKGINFO), meta encoding is total (framed primary with
mode, uid/gid, and digest, percent-encoded member names,
strict UTF-8 -- a mode/owner difference, invalid bytes,
or a crafted member name cannot collide with another artifact), payload
rows encode entry type and device numbers, paths with
spaces percent-encode, and every failure is a named
nonzero exit with no partial pair -- including a failure
at the second replace, which rolls the first target back,
concatenated compression streams and tar archives read
whole under the cumulative cap (many small streams in
linear time) with trailing garbage and truncated later
streams refusing, sparse members and pax keywords the
evidence does not carry refusing by name (global-header
and member extended-header records raw-framed, duplicate
pax keywords and GNU longname/longlink bytes after the
NUL refusing, malformed pax numerics named, never
tracebacks), a tool leaving a
grandchild holding its pipes timing out at the bound,
and no hang on a FIFO. Run by the obs-harness CI job
before the stack stand-up; no OBS needed.
"""

import bz2
import gzip
import hashlib
import importlib.util
import io
import lzma
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "snapshot_extract", HERE / "snapshot-extract.py"
)
extract_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(extract_mod)

CTRL = b"Package: buildcrab-hello\nVersion: 1.0\nArchitecture: all\n"
PKGINFO = b"pkgname = buildcrab-hello\npkgver = 1.0-1\narch = any\n"


def tar_bytes(members, mode="w:xz",
              fmt=tarfile.PAX_FORMAT):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode,
                          format=fmt) as tar:
        for (name, data, typ, link, dev, member_mode,
             uid, gid) in members:
            info = tarfile.TarInfo(name)
            info.uid, info.gid = uid, gid
            info.mode = (
                member_mode if member_mode is not None
                else 0o755 if typ == tarfile.DIRTYPE else 0o644
            )
            info.type = typ
            info.linkname = link
            if dev:
                info.devmajor, info.devminor = dev
            if typ == tarfile.REGTYPE:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            else:
                tar.addfile(info)
    return buf.getvalue()


def member(name, data=b"", typ=tarfile.REGTYPE, link="", dev=None,
           mode=None, uid=0, gid=0):
    return (name, data, typ, link, dev, mode, uid, gid)


def ar(members):
    out = b"!<arch>\n"
    for entry in members:
        name, data = entry[0], entry[1]
        ar_mode = entry[2] if len(entry) > 2 else 0o100644
        header = (
            f"{name:<16}{0:<12}{0:<6}{0:<6}{ar_mode:<8o}"
            f"{len(data):<10}`\n"
        ).encode()
        assert len(header) == 60
        out += header + data + (b"\n" if len(data) % 2 else b"")
    return out


def deb(control=None, data=None, version=b"2.0\n", extra=(),
        trailing=b"", dup_control=None, control_name="control.tar.xz",
        data_name="data.tar.xz"):
    if control is None:
        control = [member("./control", CTRL),
                   member("./postinst", b"#!/bin/sh\n")]
    if data is None:
        data = [member("./usr/share/buildcrab-hello/hello.txt", b"hi\n")]
    members = [("debian-binary", version),
               (control_name, tar_bytes(control))]
    if dup_control is not None:
        members.append((control_name, tar_bytes(dup_control)))
    members += list(extra)
    members.append((data_name, tar_bytes(data)))
    return ar(members) + trailing


MTREE = (
    b"#mtree\n/set type=file uid=0 gid=0 mode=644\n"
    b"./.PKGINFO time=1766000000 size=10 sha256digest="
    + b"b" * 64 + b"\n"
    b"./.BUILDINFO time=1766000000 size=10 sha256digest="
    + b"c" * 64 + b"\n"
    b"./usr/share/buildcrab-hello/hello.txt time=1766000000 "
    b"size=3 sha256digest=" + b"a" * 64 + b"\n"
)
BUILDINFO = (
    b"format = 1\npkgname = buildcrab-hello\n"
    b"pkgver = 1.0-1\npkgarch = any\n"
    b"builddate = 1766000000\nbuilddir = /build\n"
)


def arch(members, mode="w:gz"):
    names = {name for name, *_rest in members}
    extra = []
    if ".MTREE" not in names:
        extra.append(member(".MTREE", MTREE))
    if ".BUILDINFO" not in names:
        extra.append(member(".BUILDINFO", BUILDINFO))
    return tar_bytes(extra + list(members), mode=mode)


def raw_header(name, size, typeflag=b"0", mode=0o644, extra=None):
    """One raw ustar header block, for shapes tarfile's
    writer cannot emit (sparse, global pax, crafted fields)."""
    block = bytearray(512)
    encoded = name.encode()
    block[0:len(encoded)] = encoded
    block[100:108] = b"%07o\0" % mode
    block[108:116] = b"%07o\0" % 0
    block[116:124] = b"%07o\0" % 0
    block[124:136] = b"%011o\0" % size
    block[136:148] = b"%011o\0" % 0
    block[148:156] = b"        "
    block[156:157] = typeflag
    block[257:263] = b"ustar\0"
    block[263:265] = b"00"
    for offset, value in extra or ():
        block[offset:offset + len(value)] = value
    block[148:156] = b"%06o\0 " % sum(block)
    return bytes(block)


def raw_member(name, data, typeflag=b"0", mode=0o644, extra=None):
    return raw_header(name, len(data), typeflag, mode, extra) \
        + data + b"\0" * (-len(data) % 512)


def pax_records(records):
    out = b""
    for keyword, value in records:
        record = f" {keyword}={value}\n".encode()
        length = len(record) + 1
        while len(str(length)) + len(record) != length:
            length = len(str(length)) + len(record)
        out += str(length).encode() + record
    return out


tmp = Path(tempfile.mkdtemp())
try:
    def extract_bytes(name, data):
        path = tmp / name
        path.write_bytes(data)
        return extract_mod.extract(path)

    def refuses(name, data, want):
        try:
            got = extract_bytes(name, data)
        except extract_mod.ExtractError as error:
            assert want in str(error), (name, want, error)
            return
        raise AssertionError(f"{name}: want refusal {want!r}, got {got!r}")

    # Clean deb: control meta plus maintainer-script digest,
    # payload row encodes the file type.
    meta, rows = extract_bytes("clean.deb", deb())
    assert "Package: buildcrab-hello" in meta, meta
    digest = hashlib.sha256(b"#!/bin/sh\n").hexdigest()
    assert f"Control-File: postinst 0644 0 0 {digest}" in meta, meta
    assert meta.startswith(
        f"Control-Meta: {len(CTRL)} 0644 0 0 "
        f"{hashlib.sha256(CTRL).hexdigest()}\n"
    ), meta
    for ar_name in ("control.tar.xz", "data.tar.xz", "debian-binary"):
        assert f"Ar-Member: {ar_name} 0644" in meta, meta
    assert rows == [
        "/usr/share/buildcrab-hello/hello.txt f 3 0644 0 0 "
        + hashlib.sha256(b"hi\n").hexdigest()
    ], rows
    # Tar member ownership reaches the row exact: a
    # build-user-owned payload file is not root-owned
    # evidence, in file, directory, and symlink rows.
    _meta, rows = extract_bytes("owner.deb", deb(data=[
        member("./usr", b"", tarfile.DIRTYPE, uid=399, gid=100),
        member("./usr/share/buildcrab-hello/hello.txt", b"hi\n",
               uid=399, gid=100),
        member("./usr/share/buildcrab-hello/link", b"",
               tarfile.SYMTYPE, "hello.txt", uid=1000, gid=1000),
    ]))
    assert rows == [
        "/usr d 0 0755 399 100 -",
        "/usr/share/buildcrab-hello/hello.txt f 3 0644 399 100 "
        + hashlib.sha256(b"hi\n").hexdigest(),
        "/usr/share/buildcrab-hello/link l 0 0644 1000 1000 "
        "- hello.txt",
    ], rows

    # Metadata tar members carry ownership exact in the
    # meta lines, like payload rows: a build-user-owned
    # control file, maintainer script, or control root is
    # not root-owned evidence.
    owner_meta, _ = extract_bytes("owner.deb", deb(control=[
        member("./", b"", tarfile.DIRTYPE, uid=399, gid=100),
        member("./control", CTRL, uid=399, gid=100),
        member("./postinst", b"#!/bin/sh\n", uid=1000, gid=1000),
    ]))
    assert owner_meta.startswith(
        f"Control-Meta: {len(CTRL)} 0644 399 100 "), owner_meta
    assert "Control-File: . 0755 399 100 -" in owner_meta, owner_meta
    assert f"Control-File: postinst 0644 1000 1000 {digest}" \
        in owner_meta, owner_meta
    assert owner_meta != meta, owner_meta

    # A second control archive is a duplicate ar member,
    # never a choice between two control files.
    refuses("dup.deb",
            deb(dup_control=[member("./control", CTRL)]),
            "duplicate ar member")
    # Meta encoding is total: mode differences diff, invalid
    # UTF-8 refuses instead of collapsing through replacement
    # characters, and a crafted member name percent-encodes
    # instead of forging an evidence line.
    meta_755, _ = extract_bytes("m.deb", deb(control=[
        member("./control", CTRL),
        member("./postinst", b"#!/bin/sh\n", mode=0o755),
    ]))
    assert meta_755 != meta, meta_755
    assert "Control-File: postinst 0755 0 0" in meta_755, meta_755
    meta_ctrl_755, _ = extract_bytes("m.deb", deb(control=[
        member("./control", CTRL, mode=0o755),
        member("./postinst", b"#!/bin/sh\n"),
    ]))
    assert meta_ctrl_755 != meta, meta_ctrl_755
    assert meta_ctrl_755.startswith(
        f"Control-Meta: {len(CTRL)} 0755 0 0 "
    ), meta_ctrl_755
    ar_mode_meta, _ = extract_bytes("m.deb", ar([
        ("debian-binary", b"2.0\n", 0o100755),
        ("control.tar.xz", tar_bytes([member("./control", CTRL)])),
        ("data.tar.xz", tar_bytes([member("./x", b"hi")])),
    ]))
    assert "Ar-Member: debian-binary 0755" in ar_mode_meta, ar_mode_meta
    refuses("m.deb",
            deb(control=[member("./control",
                                CTRL + b"Description: \xff\n")]),
            "not valid UTF-8")
    refuses("m.deb",
            deb(control=[member("./control",
                                CTRL + b"Description: \xfe\n")]),
            "not valid UTF-8")
    refuses("m.deb", deb(control=[member("./control", b"")]),
            "is empty")
    post, pre = b"post-content", b"pre-content"
    evil_name = (
        f"postinst {hashlib.sha256(post).hexdigest()}"
        "\nControl-File: prerm"
    )
    evil_meta, _ = extract_bytes("m.deb", deb(control=[
        member("./control", CTRL), member("./" + evil_name, pre),
    ]))
    stock_meta, _ = extract_bytes("m.deb", deb(control=[
        member("./control", CTRL),
        member("./postinst", post), member("./prerm", pre),
    ]))
    assert evil_meta != stock_meta, (evil_meta, stock_meta)
    assert "postinst%20" in evil_meta, evil_meta
    assert "%0AControl-File:%20prerm" in evil_meta, evil_meta
    # Root entries are evidence: the data tar root directory
    # is a payload row, the control tar root a mode line.
    root_meta, root_rows = extract_bytes("m.deb", deb(
        control=[member("./", b"", tarfile.DIRTYPE, mode=0o700),
                 member("./control", CTRL)],
        data=[member("./", b"", tarfile.DIRTYPE),
              member("./usr/x", b"hi\n")],
    ))
    assert "Control-File: . 0700 0 0 -" in root_meta, root_meta
    assert "/ d 0 0755 0 0 -" in root_rows, root_rows
    # A non-directory control root refuses during
    # extraction, as for the payload root: digesting it
    # as Control-File: . is evidence the comparator
    # refuses.
    refuses("m.deb", deb(control=[
        member(".", b"root-content"),
        member("./control", CTRL),
    ]), "root entry is not a directory")
    refuses("m.deb", deb(control=[
        member(".", b"", tarfile.SYMTYPE, "/evil"),
        member("./control", CTRL),
    ]), "root entry is not a directory")

    # Container-member evidence is never dropped silently.
    evil_ctrl = [member("./control", b"Package: evil\nVersion: 9\n")]
    refuses("v.deb", deb(version=b"9.9\n"), "debian-binary is not 2.0")
    refuses("v.deb", deb(version=b"2.0"), "debian-binary is not 2.0")
    refuses("v.deb", deb(extra=[("evil.txt", b"evil")]),
            "ar members are not exactly")
    refuses("v.deb", deb(extra=[("_gpgorigin", b"sig")]),
            "ar members are not exactly")
    refuses("v.deb", deb(trailing=b"GARBAGE!"), "trailing garbage")
    refuses("v.deb", deb(trailing=b"\n"), "trailing garbage")
    # Duplicate control tar, evil first: last-wins would hide it.
    dup = ar([
        ("debian-binary", b"2.0\n"),
        ("control.tar.xz", tar_bytes(evil_ctrl)),
        ("control.tar.xz", tar_bytes([member("./control", CTRL)])),
        ("data.tar.xz", tar_bytes([member("./x", b"hi")])),
    ])
    refuses("v.deb", dup, "duplicate ar member")
    # Second control tar under another compression is extra.
    refuses("v.deb",
            deb(extra=[("control.tar.gz",
                        tar_bytes(evil_ctrl, mode="w:gz"))]),
            "ar members are not exactly")
    refuses("v.deb", deb(control=[member("./control", b"Package: evil\n"),
                                  member("./control", CTRL)]),
            "duplicate tar member")
    refuses("v.deb",
            deb(control=[member("./control", CTRL),
                         member("./postinst", b"", tarfile.SYMTYPE,
                                "/bin/evil")]),
            "is not a regular file")
    refuses("v.deb",
            deb(control=[member("./control", b"", tarfile.SYMTYPE,
                                "/bin/evil")]),
            "is not a regular file")
    refuses("v.deb", deb(control=[member("./postinst", b"x")]),
            "lacks the control file")
    refuses("v.deb", deb(control_name="control.tar.lz4"),
            "unsupported tar compression")
    # Payload shape: duplicate and traversal paths refuse.
    refuses("v.deb",
            deb(data=[member("./usr/x", b"a"), member("./usr/x", b"b")]),
            "duplicate tar member")
    refuses("v.deb",
            deb(data=[member("./usr/x", b"a"), member("/usr/x", b"b")]),
            "duplicate payload path")
    refuses("v.deb", deb(data=[member("../etc/passwd", b"x")]),
            "not normalized")
    refuses("v.deb", deb(data=[member("./usr//x", b"x")]),
            "not normalized")
    refuses("v.deb", deb(data=[member("./usr/./x", b"x")]),
            "not normalized")
    # Doubled separators refuse wherever they stand --
    # leading, trailing, after the tar ./ prefix -- while
    # the root and directory spellings still extract.
    # Raw headers: tarfile's writer normalizes these
    # spellings away before extraction could judge them.
    for doubled in ("//usr/x", "usr/x//", ".//usr/x"):
        refuses("v.deb", ar([
            ("debian-binary", b"2.0\n"),
            ("control.tar.xz", tar_bytes(
                [member("./control", CTRL)])),
            ("data.tar", raw_member(doubled, b"x")
             + b"\0" * 1024),
        ]), "not normalized")
    meta, rows = extract_bytes("root.deb", deb(data=[
        member("./", b"", tarfile.DIRTYPE),
        member("./usr/x/", b"", tarfile.DIRTYPE),
    ]))
    assert any(row.startswith("/ d ") for row in rows), rows
    assert any(row.startswith("/usr/x d ") for row in rows), rows
    # Device components bound to uint32 at extraction, the
    # comparator's bound, for both components.
    # GNU format carries the out-of-range component in
    # base-256; pax format cannot spell it at all.
    for dev in ((4294967296, 0), (0, 4294967296)):
        refuses("v.deb", ar([
            ("debian-binary", b"2.0\n"),
            ("control.tar.xz", tar_bytes(
                [member("./control", CTRL)])),
            ("data.tar.xz", tar_bytes(
                [member("./dev/demo", b"", tarfile.CHRTYPE,
                        "", dev)],
                fmt=tarfile.GNU_FORMAT)),
        ]), "device numbers out of range")
    # An odd-sized ar member's pad byte is a newline or
    # the archive refuses; a missing pad is truncation.
    odd = ar([("debian-binary", b"2.0\nx")])
    corrupt = bytearray(odd)
    corrupt[8 + 60 + 5] = ord("x")
    refuses("v.deb", bytes(corrupt), "pad byte is not a newline")
    refuses("v.deb", odd[:-1], "truncated")

    # Payload rows encode type, rdev, and link kind; paths
    # with spaces percent-encode instead of splitting.
    meta, rows = extract_bytes("types.deb", deb(data=[
        member("./usr/share/x", b"", tarfile.DIRTYPE),
        member("./usr/share/x/hello world.txt", b"hi\n"),
        member("./usr/share/x/link", b"", tarfile.SYMTYPE, "hello world.txt"),
        member("./usr/share/x/hard", b"", tarfile.LNKTYPE,
               "usr/share/x/hello world.txt"),
        member("./usr/share/x/fifo", b"", tarfile.FIFOTYPE),
        member("./usr/share/x/null", b"", tarfile.CHRTYPE, "", (1, 3)),
        member("./usr/share/x/zero", b"", tarfile.CHRTYPE, "", (1, 5)),
        member("./usr/share/x/sda", b"", tarfile.BLKTYPE, "", (8, 0)),
    ]))
    assert rows == sorted(rows), rows
    by_path = {row.split()[0]: row for row in rows}
    assert by_path["/usr/share/x"].split()[1] == "d", rows
    assert "/usr/share/x/hello%20world.txt f 3 0644 0 0 " in \
        by_path["/usr/share/x/hello%20world.txt"], rows
    assert by_path["/usr/share/x/link"].endswith(
        " l 0 0644 0 0 - hello%20world.txt"), rows
    assert by_path["/usr/share/x/hard"].split()[1] == "h", rows
    assert by_path["/usr/share/x/fifo"].split()[1] == "p", rows
    assert by_path["/usr/share/x/null"].endswith(" c 0 0644 0 0 - 1,3"), rows
    assert by_path["/usr/share/x/zero"].endswith(" c 0 0644 0 0 - 1,5"), rows
    assert by_path["/usr/share/x/sda"].endswith(" b 0 0644 0 0 - 8,0"), rows
    assert len(set(rows)) == len(rows), rows

    # Arch: duplicate metadata, symlinked metadata, and
    # unmodelled dotfile members refuse; .MTREE/.BUILDINFO
    # are the only skipped members and must be regular.
    payload = [member("usr/share/buildcrab-hello/hello.txt", b"hi\n")]
    meta, rows = extract_bytes(
        "clean.pkg.tar.gz",
        arch([member(".PKGINFO", PKGINFO),
              member(".INSTALL", b"post_install() { :; }\n"),
              member(".MTREE", MTREE),
              member(".BUILDINFO", BUILDINFO)] + payload),
    )
    assert "pkgname = buildcrab-hello" in meta, meta
    assert meta.startswith(
        f"pkginfo = {len(PKGINFO)} 0644 0 0 "
        f"{hashlib.sha256(PKGINFO).hexdigest()}\n"
    ), meta
    install_digest = hashlib.sha256(
        b"post_install() { :; }\n"
    ).hexdigest()
    assert f"install-script = 0644 0 0 {install_digest}" in meta, meta
    assert "buildinfo = 0644 0 0 " in meta, meta
    assert "mtree = 0644 0 0 " in meta, meta
    # Mode evidence: .INSTALL, .PKGINFO, and mtree/buildinfo
    # modes diff; invalid UTF-8 .PKGINFO refuses.
    meta_install_755, _ = extract_bytes(
        "m.pkg.tar.gz",
        arch([member(".PKGINFO", PKGINFO),
              member(".INSTALL", b"post_install() { :; }\n",
                     mode=0o755)] + payload),
    )
    assert "install-script = 0755 0 0" in meta_install_755
    assert meta_install_755 != meta
    meta_pkginfo_755, _ = extract_bytes(
        "m.pkg.tar.gz",
        arch([member(".PKGINFO", PKGINFO, mode=0o755)] + payload),
    )
    assert meta_pkginfo_755.startswith(
        f"pkginfo = {len(PKGINFO)} 0755 0 0 "
    ), meta_pkginfo_755
    meta_mtree_755, _ = extract_bytes(
        "m.pkg.tar.gz",
        arch([member(".PKGINFO", PKGINFO),
              member(".MTREE", MTREE, mode=0o755)] + payload),
    )
    assert "mtree = 0755 0 0 " in meta_mtree_755
    # Metadata member ownership diffs like mode: .PKGINFO,
    # .INSTALL, .MTREE, and .BUILDINFO tar owners reach
    # their meta lines exact.
    meta_owner, _ = extract_bytes(
        "m.pkg.tar.gz",
        arch([member(".PKGINFO", PKGINFO, uid=399, gid=100),
              member(".INSTALL", b"post_install() { :; }\n",
                     uid=1000, gid=1000),
              member(".MTREE", MTREE, uid=399, gid=100),
              member(".BUILDINFO", BUILDINFO,
                     uid=1000, gid=100)] + payload),
    )
    assert meta_owner.startswith(
        f"pkginfo = {len(PKGINFO)} 0644 399 100 "), meta_owner
    assert f"install-script = 0644 1000 1000 {install_digest}" \
        in meta_owner, meta_owner
    assert "mtree = 0644 399 100 " in meta_owner, meta_owner
    assert "buildinfo = 0644 1000 100 " in meta_owner, meta_owner
    assert meta_owner != meta, meta_owner
    refuses("m.pkg.tar.gz",
            arch([member(".PKGINFO", PKGINFO + b"pkgdesc = \xff\n")]
                 + payload),
            "not valid UTF-8")
    refuses("m.pkg.tar.gz",
            arch([member(".PKGINFO", b"")] + payload), "is empty")
    assert rows[0].split()[1] == "f", rows
    refuses("v.pkg.tar.gz",
            arch([member(".PKGINFO", b"pkgname = evil\n"),
                  member(".PKGINFO", PKGINFO)] + payload),
            "duplicate tar member")
    refuses("v.pkg.tar.gz",
            arch([member(".PKGINFO", PKGINFO),
                  member(".INSTALL", b"evil"),
                  member(".INSTALL", b"good")] + payload),
            "duplicate tar member")
    refuses("v.pkg.tar.gz",
            arch([member(".PKGINFO", b"", tarfile.SYMTYPE, "/bin/evil")]
                 + payload),
            "is not a regular file")
    refuses("v.pkg.tar.gz",
            arch([member(".PKGINFO", PKGINFO),
                  member(".INSTALL", b"", tarfile.SYMTYPE, "/bin/evil")]
                 + payload),
            "is not a regular file")
    refuses("v.pkg.tar.gz",
            arch([member(".PKGINFO", PKGINFO),
                  member(".MTREE", b"a"), member(".MTREE", b"b")]
                 + payload),
            "duplicate tar member")
    refuses("v.pkg.tar.gz",
            arch([member(".PKGINFO", PKGINFO),
                  member(".CHANGELOG", b"evil")] + payload),
            "unmodelled metadata member")
    refuses("v.pkg.tar.gz", arch(payload), "lacks .PKGINFO")
    for meta_members in (
            [member(".BUILDINFO", BUILDINFO)],
            [member(".MTREE", MTREE)],
    ):
        refuses(
            "v.pkg.tar.gz",
            tar_bytes([member(".PKGINFO", PKGINFO)]
                      + meta_members + payload, mode="w:gz"),
            "lacks .MTREE/.BUILDINFO members",
        )
    refuses("v.pkg.tar.gz",
            arch([member(".PKGINFO", PKGINFO),
                  member(".MTREE", b"garbage")] + payload),
            ".MTREE row is not modelled")
    refuses("v.pkg.tar.gz",
            arch([member(".PKGINFO", PKGINFO),
                  member(".BUILDINFO", b"")] + payload),
            ".BUILDINFO is empty")
    # Build-specific buildinfo lines and mtree mtimes
    # waive; a changed mtree checksum does not.
    meta_a, _ = extract_bytes(
        "a.pkg.tar.gz",
        arch([member(".PKGINFO", PKGINFO)] + payload))
    other_buildinfo = BUILDINFO.replace(
        b"1766000000", b"1766000999").replace(
        b"/build", b"/elsewhere")
    meta_b, _ = extract_bytes(
        "b.pkg.tar.gz",
        arch([member(".PKGINFO", PKGINFO),
              member(".BUILDINFO", other_buildinfo),
              member(".MTREE", MTREE.replace(
                  b"1766000000", b"1766000999"))] + payload))
    assert meta_a == meta_b, (meta_a, meta_b)
    meta_c, _ = extract_bytes(
        "c.pkg.tar.gz",
        arch([member(".PKGINFO", PKGINFO),
              member(".MTREE", MTREE.replace(
                  b"a" * 64, b"b" * 64))] + payload))
    assert meta_c != meta_a, (meta_a, meta_c)

    # Apk: concatenated signature/control/data gzip tars.
    # The ephemeral signature member is mode/owner evidence
    # only (key name/content waived); install scripts carry
    # mode/owner/digest; a missing or second signature
    # refuses.
    apk_pkginfo = (
        b"pkgname = buildcrab-hello\npkgver = 1.0-r0\n"
        b"arch = noarch\n"
    )

    def apk(signatures=1, scripts=(), uid=0, gid=0):
        parts = []
        for index in range(signatures):
            parts.append(tar_bytes(
                [member(f".SIGN.RSA.key{index}.rsa.pub", b"sig",
                        uid=uid, gid=gid)],
                mode="w:gz"))
        parts.append(tar_bytes(
            [member(".PKGINFO", apk_pkginfo, uid=uid, gid=gid)]
            + [member(name, b"#!/bin/sh\n", uid=uid, gid=gid)
               for name in scripts],
            mode="w:gz"))
        parts.append(tar_bytes(payload, mode="w:gz"))
        return b"".join(parts)

    meta, rows = extract_bytes(
        "buildcrab-hello-1.0-r0.apk",
        apk(scripts=(".pre-install",)),
    )
    assert "pkgname = buildcrab-hello" in meta, meta
    assert "signature = 0644 0 0" in meta, meta
    script_digest = hashlib.sha256(b"#!/bin/sh\n").hexdigest()
    assert f"script = .pre-install 0644 0 0 {script_digest}" in meta, meta
    assert rows and rows[0].split()[1] == "f", rows
    # Metadata member ownership diffs like mode: .PKGINFO,
    # signature, and script tar owners reach their meta
    # lines exact (the signature name/content stay waived).
    owner_meta, _ = extract_bytes(
        "buildcrab-hello-1.0-r0.apk",
        apk(scripts=(".pre-install",), uid=399, gid=100),
    )
    assert owner_meta.startswith(
        f"pkginfo = {len(apk_pkginfo)} 0644 399 100 "), owner_meta
    assert "signature = 0644 399 100" in owner_meta, owner_meta
    assert f"script = .pre-install 0644 399 100 {script_digest}" \
        in owner_meta, owner_meta
    assert owner_meta != meta, owner_meta
    # apk-tools per-file SHA1 pax keyword: verified against
    # content, a mismatch refuses.
    def apk_checksum(checksum):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz",
                          format=tarfile.PAX_FORMAT) as tar:
            info = tarfile.TarInfo(
                "usr/share/buildcrab-hello/hello.txt")
            info.size = 3
            info.pax_headers = {
                "APK-TOOLS.checksum.SHA1": checksum}
            tar.addfile(info, io.BytesIO(b"hi\n"))
        return (
            tar_bytes([member(".SIGN.RSA.key.rsa.pub", b"sig")],
                      mode="w:gz")
            + tar_bytes([member(".PKGINFO", apk_pkginfo)],
                        mode="w:gz")
            + buf.getvalue()
        )

    extract_bytes(
        "x.apk",
        apk_checksum(hashlib.sha1(b"hi\n").hexdigest()),
    )
    refuses("x.apk", apk_checksum("0" * 40),
            "checksum does not match")
    refuses("x.apk", apk(signatures=0), "signature members")
    refuses("x.apk", apk(signatures=2), "signature members")
    # The checksum keyword is verified on control members
    # too, not only payload: a script, .PKGINFO, or
    # signature carrying a wrong digest refuses, as do
    # malformed checksum syntax, a checksum on a
    # nonregular member, an unknown control member, and
    # a nonregular install script.
    def apk_member(name, data, checksum=None,
                   typ=tarfile.REGTYPE, link=""):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz",
                          format=tarfile.PAX_FORMAT) as tar:
            info = tarfile.TarInfo(name)
            info.type = typ
            info.linkname = link
            if checksum is not None:
                info.pax_headers = {
                    "APK-TOOLS.checksum.SHA1": checksum}
            if typ == tarfile.REGTYPE:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            else:
                tar.addfile(info)
        segment = buf.getvalue()
        signature = tar_bytes(
            [member(".SIGN.RSA.key.rsa.pub", b"sig")],
            mode="w:gz")
        pkginfo = tar_bytes(
            [member(".PKGINFO", apk_pkginfo)], mode="w:gz")
        payload_seg = tar_bytes(payload, mode="w:gz")
        if name.startswith(".SIGN."):
            return segment + pkginfo + payload_seg
        if name == ".PKGINFO":
            return signature + segment + payload_seg
        return signature + pkginfo + segment + payload_seg

    zero = "0" * 40
    for name, data in (
        (".pre-install", b"#!/bin/sh\n"),
        (".PKGINFO", apk_pkginfo),
        (".SIGN.RSA.key.rsa.pub", b"sig"),
    ):
        refuses("x.apk", apk_member(name, data, zero),
                "checksum does not match")
    # A correct control checksum is accepted evidence.
    extract_bytes(
        "x.apk",
        apk_member(
            ".pre-install", b"#!/bin/sh\n",
            hashlib.sha1(b"#!/bin/sh\n").hexdigest()),
    )
    for bad in ("xyz", "0" * 39, "A" * 40):
        refuses(
            "x.apk",
            apk_member("usr/share/x", b"hi\n", bad),
            "is malformed",
        )
        refuses(
            "x.apk",
            apk_member(".pre-install", b"#!/bin/sh\n", bad),
            "is malformed",
        )
    refuses(
        "x.apk",
        apk_member("usr/share/x", b"", zero,
                   tarfile.SYMTYPE, "/bin/evil"),
        "checksum but is not a regular file",
    )
    refuses(
        "x.apk",
        apk_member(".pre-install", b"", zero,
                   tarfile.SYMTYPE, "/bin/evil"),
        "checksum but is not a regular file",
    )
    refuses("x.apk", apk_member(".bogus", b"evil"),
            "unmodelled metadata member")
    refuses(
        "x.apk",
        apk_member(".pre-install", b"", None,
                   tarfile.SYMTYPE, "/bin/evil"),
        "is not a regular file",
    )

    # Concatenated streams and archives are read whole: a
    # second gzip/xz/bz2/zstd stream, a tar split across
    # stream members, and a second tar archive after the
    # first end marker all carry evidence, while trailing
    # garbage, a truncated later stream, and non-zero tar
    # padding refuse instead of dropping silently.
    plain1 = tar_bytes(
        [member(".PKGINFO", PKGINFO), member(".MTREE", MTREE),
         member(".BUILDINFO", BUILDINFO),
         member("usr/a", b"a\n")],
        mode="w:",
    )
    plain2 = tar_bytes([member("usr/b", b"b\n")], mode="w:")
    for ext, compress in (("gz", gzip.compress),
                          ("xz", lzma.compress)):
        meta, rows = extract_bytes(
            f"multi.pkg.tar.{ext}",
            compress(plain1) + compress(plain2),
        )
        assert [row.split()[0] for row in rows] == ["/usr/a", "/usr/b"], \
            (ext, rows)
        meta, rows = extract_bytes(
            f"split.pkg.tar.{ext}",
            compress(plain1[:700]) + compress(plain1[700:]),
        )
        assert [row.split()[0] for row in rows] == ["/usr/a"], (ext, rows)
        refuses(f"v.pkg.tar.{ext}",
                compress(plain1) + b"junkjunk",
                "not a readable tar")
        refuses(f"v.pkg.tar.{ext}",
                compress(plain1) + compress(plain2)[:6],
                "not a readable tar")
        refuses(f"v.pkg.tar.{ext}",
                compress(plain1 + b"X" * 512),
                "trailing garbage")
        refuses(f"v.pkg.tar.{ext}",
                compress(b"X" * 10240),
                "trailing garbage")
    # Xz stream padding between streams is format padding;
    # a non-multiple-of-four zero run is trailing garbage.
    meta, rows = extract_bytes(
        "pad.pkg.tar.xz",
        lzma.compress(plain1) + b"\0" * 4 + lzma.compress(plain2),
    )
    assert [row.split()[0] for row in rows] == ["/usr/a", "/usr/b"], rows
    refuses("v.pkg.tar.xz",
            lzma.compress(plain1) + b"\0" * 2 + lzma.compress(plain2),
            "trailing garbage")
    refuses("v.pkg.tar.gz",
            gzip.compress(plain1) + b"\0" * 4,
            "not a readable tar")
    # The name suffix pins the encoding: an .xz artifact
    # in lzma-alone encoding (which the default
    # FORMAT_AUTO decoder accepts) refuses, as does
    # every other encoding under a mismatched suffix;
    # each suffix reads its own encoding whole.
    _encodings = {
        "gz": gzip.compress(plain1, mtime=0),
        "xz": lzma.compress(plain1, format=lzma.FORMAT_XZ),
        "bz2": bz2.compress(plain1),
        "lzma": lzma.compress(
            plain1, format=lzma.FORMAT_ALONE),
    }
    for _suffix, _encoded in _encodings.items():
        assert extract_mod.decompress_capped(
            f"v.tar.{_suffix}", _encoded) == plain1, _suffix
        for _other_suffix in _encodings:
            if _other_suffix == _suffix:
                continue
            try:
                extract_mod.decompress_capped(
                    f"v.tar.{_other_suffix}", _encoded)
            except Exception as error:
                assert "not a readable tar" in str(error), \
                    (_other_suffix, _suffix, error)
            else:
                raise AssertionError(
                    f"{_suffix} encoding read as "
                    f".{_other_suffix}")
    # The .apk suffix is the gzip spelling: it reads
    # gzip whole and refuses the xz/lzma-alone encodings.
    assert extract_mod.decompress_capped(
        "v.apk", _encodings["gz"]) == plain1
    for _suffix in ("xz", "lzma"):
        try:
            extract_mod.decompress_capped(
                "v.apk", _encodings[_suffix])
        except Exception as error:
            assert "not a readable tar" in str(error), error
        else:
            raise AssertionError(
                f"{_suffix} encoding read as .apk")
    # An xz stream declaring a dictionary past the
    # evidence bound refuses as unreadable, however
    # small its output: decoder working memory is
    # capped, not just decompressed bytes. The
    # lzma-alone spelling refuses the same way.
    refuses("v.pkg.tar.xz",
            lzma.compress(
                plain1, format=lzma.FORMAT_XZ,
                filters=[{"id": lzma.FILTER_LZMA2,
                          "dict_size": 1 << 28}]),
            "not a readable tar")
    try:
        extract_mod.decompress_capped(
            "v.tar.lzma",
            lzma.compress(
                plain1, format=lzma.FORMAT_ALONE,
                filters=[{"id": lzma.FILTER_LZMA1,
                          "dict_size": 1 << 28}]))
    except Exception as error:
        assert "not a readable tar" in str(error), error
    else:
        raise AssertionError(
            "lzma-alone oversized dictionary decompressed")
    # Deb nested tars: bz2 data streams concatenate, plain
    # data archives concatenate, garbage-only plain data
    # refuses instead of extracting as an empty payload.
    data1 = tar_bytes([member("./usr/a", b"a\n")], mode="w:")
    data2 = tar_bytes([member("./usr/b", b"b\n")], mode="w:")
    meta, rows = extract_bytes("multi.deb", ar([
        ("debian-binary", b"2.0\n"),
        ("control.tar.gz",
         gzip.compress(tar_bytes([member("./control", CTRL)],
                                 mode="w:"))),
        ("data.tar.bz2", bz2.compress(data1) + bz2.compress(data2)),
    ]))
    assert [row.split()[0] for row in rows] == ["/usr/a", "/usr/b"], rows
    refuses("v.deb", ar([
        ("debian-binary", b"2.0\n"),
        ("control.tar.xz", tar_bytes([member("./control", CTRL)])),
        ("data.tar.bz2", bz2.compress(data1) + b"junkjunk"),
    ]), "not a readable tar")
    refuses("v.deb", ar([
        ("debian-binary", b"2.0\n"),
        ("control.tar.xz", tar_bytes([member("./control", CTRL)])),
        ("data.tar.bz2",
         bz2.compress(data1) + bz2.compress(data2)[:6]),
    ]), "not a readable tar")
    meta, rows = extract_bytes("multi.deb", ar([
        ("debian-binary", b"2.0\n"),
        ("control.tar.xz", tar_bytes([member("./control", CTRL)])),
        ("data.tar", data1 + data2),
    ]))
    assert [row.split()[0] for row in rows] == ["/usr/a", "/usr/b"], rows
    refuses("v.deb", ar([
        ("debian-binary", b"2.0\n"),
        ("control.tar.xz", tar_bytes([member("./control", CTRL)])),
        ("data.tar", b"X" * 10240),
    ]), "trailing garbage")
    # Both end-of-archive zero blocks are required before
    # optional record padding: a data tar truncated after
    # the first block (or with none, or inside the
    # second) refuses by name instead of extracting the
    # same payload as a complete archive, and so does a
    # concatenated segment truncated the same way; the
    # complete and padded endings extract.
    data_body = data1[:1024]
    for zeros, readable in ((0, False), (200, False),
                            (512, False), (712, False),
                            (1024, True), (1224, True)):
        deb_bytes = ar([
            ("debian-binary", b"2.0\n"),
            ("control.tar.xz",
             tar_bytes([member("./control", CTRL)])),
            ("data.tar", data_body + b"\x00" * zeros),
        ])
        if readable:
            meta, rows = extract_bytes("ended.deb", deb_bytes)
            assert [row.split()[0] for row in rows] == \
                ["/usr/a"], rows
        else:
            refuses("ended.deb", deb_bytes,
                    "second end-of-archive")
    refuses("ended.deb", ar([
        ("debian-binary", b"2.0\n"),
        ("control.tar.xz", tar_bytes([member("./control", CTRL)])),
        ("data.tar", data_body + b"\x00" * 512 + data2),
    ]), "second end-of-archive")
    # Non-zero member padding is hidden content: usr/a data
    # sits at 3584 in plain1 (.PKGINFO/.MTREE/.BUILDINFO
    # header+data, usr/a header), so byte 3586 is its
    # first padding byte.
    padded = plain1[:3586] + b"X" + plain1[3587:]
    refuses("v.pkg.tar.gz", gzip.compress(padded),
            "padding is not zero")
    if shutil.which("zstd"):
        def zstd_bytes(data):
            return subprocess.run(
                ["zstd", "-c", "-q"], input=data,
                capture_output=True, check=True,
            ).stdout
        meta, rows = extract_bytes(
            "multi.pkg.tar.zst",
            zstd_bytes(plain1) + zstd_bytes(plain2),
        )
        assert [row.split()[0] for row in rows] == ["/usr/a", "/usr/b"], \
            rows
        refuses("v.pkg.tar.zst",
                zstd_bytes(plain1) + b"junkjunk", "zstd")

    # Many small concatenated streams cost linear work:
    # feeding the whole remainder per stream copies the
    # unconsumed tail every time (200k empty gzip streams
    # took ~19s that way, past the driver budget at the
    # evidence cap). Chunked feeding from a tracked offset
    # reads them in well under the bound, and a real stream
    # after many empty ones still carries its evidence.
    started = time.monotonic()
    assert extract_mod.decompress_capped(
        "x.pkg.tar.gz", gzip.compress(b"") * 200000
    ) == b""
    assert time.monotonic() - started < 10, \
        "many small streams are not linear"
    meta, rows = extract_bytes(
        "many.pkg.tar.gz",
        gzip.compress(b"") * 1000 + gzip.compress(plain1),
    )
    assert [row.split()[0] for row in rows] == ["/usr/a"], rows
    # Xz stream padding past one feed chunk is still format
    # padding; a non-multiple-of-four run still refuses.
    meta, rows = extract_bytes(
        "pad.pkg.tar.xz",
        lzma.compress(plain1) + b"\0" * 8192 + lzma.compress(plain2),
    )
    assert [row.split()[0] for row in rows] == ["/usr/a", "/usr/b"], rows
    refuses("v.pkg.tar.xz",
            lzma.compress(plain1) + b"\0" * 8194 + lzma.compress(plain2),
            "trailing garbage")
    # A member larger than the feed chunk extracts whole.
    big_content = bytes(range(256)) * 400
    meta, rows = extract_bytes(
        "big.pkg.tar.gz",
        arch([member(".PKGINFO", PKGINFO),
              member("usr/big", big_content)]),
    )
    assert rows == [
        f"/usr/big f {len(big_content)} 0644 0 0 "
        + hashlib.sha256(big_content).hexdigest()
    ], rows

    # Sparse members refuse by name in every position and
    # shape (pax 1.0 last or not, GNU type S), never as a
    # truncated/overlap artifact of expanded-size coverage
    # math; an unmodelled type in a metadata member refuses
    # like one in the payload.
    sparse_records = [
        ("GNU.sparse.major", "1"), ("GNU.sparse.minor", "0"),
        ("GNU.sparse.name", "usr/sparse"),
        ("GNU.sparse.realsize", "100005"),
    ]
    sparse_stored = b"2\n0\n5\n100000\n5\n".ljust(512, b"\0") \
        + b"helloworld"
    sparse_pax = raw_member(
        "./PaxHeaders/s", pax_records(sparse_records), b"x"
    ) + raw_member("./GNUSparseFile.0", sparse_stored)
    pkginfo_raw = raw_member(".PKGINFO", PKGINFO) \
        + raw_member(".MTREE", MTREE) \
        + raw_member(".BUILDINFO", BUILDINFO)
    refuses("v.pkg.tar.gz",
            gzip.compress(pkginfo_raw + sparse_pax + b"\0" * 1024),
            "sparse tar member")
    refuses("v.pkg.tar.gz",
            gzip.compress(pkginfo_raw + sparse_pax
                          + raw_member("usr/a", b"a\n")
                          + b"\0" * 1024),
            "sparse tar member")
    sparse_entries = b"%011o\0%011o\0" % (0, 5) \
        + b"%011o\0%011o\0" % (100000, 5)
    refuses("v.pkg.tar.gz",
            gzip.compress(
                pkginfo_raw
                + raw_member("usr/sparse", b"helloworld", b"S",
                             extra=[(386, sparse_entries),
                                    (482, b"\0"),
                                    (483, b"%011o\0" % 100005)])
                + raw_member("usr/a", b"a\n") + b"\0" * 1024),
            "sparse tar member")
    refuses("v.pkg.tar.gz",
            gzip.compress(raw_member(".PKGINFO", PKGINFO, b"7")
                          + raw_member("usr/a", b"a\n")
                          + b"\0" * 1024),
            "unsupported tar type")

    # Pax totality: keywords the evidence does not carry
    # refuse (member comment/custom/xattr/hdrcharset, a
    # global header's arbitrary or unmodelled records),
    # excluded clock/user keywords extract, malformed
    # numeric values refuse, and malformed pax numerics
    # tarfile itself chokes on are named refusals, never
    # ValueError/OverflowError tracebacks (refuses() only
    # accepts ExtractError, so an escape fails the test).
    def pax_member(records):
        return gzip.compress(
            pkginfo_raw
            + raw_member("PaxHeaders/a", pax_records(records), b"x")
            + raw_member("usr/a", b"a\n") + b"\0" * 1024
        )
    for records in (
        [("comment", "hidden")],
        [("evil", "hidden")],
        [("SCHILY.xattr.user.evil", "hidden")],
        [("hdrcharset", "BINARY")],
        [("mtime", "abc")],
        [("uid", "abc")],
    ):
        refuses("v.pkg.tar.gz", pax_member(records), "pax")
    meta, rows = extract_bytes(
        "ok.pkg.tar.gz", pax_member([("atime", "123.5"),
                                     ("uname", "builder")])
    )
    assert [row.split()[0] for row in rows] == ["/usr/a"], rows
    refuses("v.pkg.tar.gz",
            pax_member([("size", "99999999999999999999")]),
            "not a readable tar")
    # Sparse records refuse before tarfile parses the
    # map, malformed realsize included: the refusal
    # names the sparse member, not a tarfile parse error
    # after the map allocation.
    refuses("v.pkg.tar.gz",
            pax_member([("GNU.sparse.major", "1"),
                        ("GNU.sparse.minor", "0"),
                        ("GNU.sparse.name", "usr/a"),
                        ("GNU.sparse.realsize", "abc")]),
            "sparse tar member")
    refuses("v.pkg.tar.gz",
            gzip.compress(
                pkginfo_raw
                + raw_member("./PaxHeaders/s",
                             pax_records(sparse_records), b"x")
                + b"\0" * 1024),
            "sparse tar member")
    # The sparse walk mirrors tarfile offset logic, or
    # it desyncs past the sparse member: a supported
    # non-regular header carrying a size has no data
    # blocks, and a pax size record overrides the
    # member header size field in either direction.
    for prefix in (
            raw_header("usr/", 512, b"5"),
            raw_header("usr/link", 512, b"2"),
            raw_member("./PaxHeaders/s",
                       pax_records([("size", "1024")]), b"x")
            + raw_header("usr/file", 0) + b"x" * 1024,
            raw_member("./PaxHeaders/s",
                       pax_records([("size", "512")]), b"x")
            + raw_header("usr/file", 1024) + b"x" * 512,
    ):
        refuses("v.pkg.tar.gz",
                gzip.compress(pkginfo_raw + prefix
                              + sparse_pax + b"\0" * 1024),
                "sparse tar member")
    # Chained extended/longname under a pending pax
    # size refuses; AREGTYPE directory carries no data
    # blocks; record-shaped comment text is not a
    # record (framed parsing).
    for prefix, want in (
            (raw_member("./PaxHeaders/s",
                        pax_records([("size", "1024")]), b"x")
             + raw_member("./PaxHeaders/t",
                          pax_records([("comment", "x")]), b"x")
             + raw_header("usr/file", 0) + b"x" * 1024,
             "chained extended"),
            (raw_member("./PaxHeaders/s",
                        pax_records([("size", "1024")]), b"x")
             + raw_member("././@LongLink", b"usr/file\0\0", b"L")
             + raw_header("usr/file", 0) + b"x" * 1024,
             "chained extended"),
            (raw_header("usr/", 512, b"\0"),
             "sparse tar member"),
            (raw_member("./PaxHeaders/s",
                        pax_records(
                            [("comment",
                              "x\n99 size=1024")]), b"x")
             + raw_member("usr/file", b"data"),
             "pax keyword"),
    ):
        refuses("v.pkg.tar.gz",
                gzip.compress(pkginfo_raw + prefix
                              + sparse_pax + b"\0" * 1024),
                want)
    # A global size record is inherited by the next
    # extended header in tarfile and recalculates that
    # member's extent, and a non-ASCII size value parses
    # in tarfile's decoded int() where int(bytes) here
    # would read 0: both desync the walk past a sparse
    # member, so both refuse fail-closed at the record,
    # in every placement (global size persists across
    # members and under a pending pax size; malformed
    # global size recalculates as 0 the same way).
    arabic_size = "\u0661\u0660\u0662\u0664"  # 1024
    for prefix, want in (
            (raw_member("global",
                        pax_records([("size", "0")]), b"g")
             + raw_member("./PaxHeaders/a",
                          pax_records([("comment", "x")]), b"x")
             + raw_header("usr/file", 1024),
             "global header carries a size"),
            (raw_member("global",
                        pax_records([("size", "abc")]), b"g")
             + raw_member("./PaxHeaders/a",
                          pax_records([("comment", "x")]), b"x")
             + raw_header("usr/file", 1024),
             "global header carries a size"),
            (raw_member("global",
                        pax_records([("size", "1024")]), b"g")
             + raw_member("usr/a", b"a\n")
             + raw_member("./PaxHeaders/a",
                          pax_records([("comment", "x")]), b"x")
             + raw_header("usr/file", 0) + b"x" * 1024,
             "global header carries a size"),
            (raw_member("./PaxHeaders/a",
                        pax_records([("size", "512")]), b"x")
             + raw_member("global",
                          pax_records([("size", "1024")]), b"g")
             + raw_header("usr/file", 0) + b"x" * 512,
             "global header carries a size"),
            (raw_member("./PaxHeaders/a",
                        pax_records([("size", arabic_size)]),
                        b"x")
             + raw_header("usr/file", 0)
             + raw_header("usr/fake", 2560) + b"x" * 512,
             "pax size is not ASCII"),
            (raw_member("./PaxHeaders/a",
                        pax_records([("size", arabic_size)]),
                        b"X")
             + raw_header("usr/file", 0)
             + raw_header("usr/fake", 2560) + b"x" * 512,
             "pax size is not ASCII"),
            (raw_member("./PaxHeaders/a",
                        pax_records([("size", "512"),
                                     ("size", arabic_size)]),
                        b"x")
             + raw_header("usr/file", 0)
             + raw_header("usr/fake", 2560) + b"x" * 512,
             "pax size is not ASCII"),
    ):
        refuses("v.pkg.tar.gz",
                gzip.compress(pkginfo_raw + prefix
                              + sparse_pax + b"\0" * 1024),
                want)
    # A global size record hidden in the header block
    # padding frames across the padded block as
    # tarfile parses it, and refuses the same way.
    comment = pax_records([("comment", "x")])
    padded_global = comment + pax_records([("size", "0")])
    padded_global += b"\0" * (-len(padded_global) % 512)
    refuses("v.pkg.tar.gz",
            gzip.compress(
                pkginfo_raw
                + raw_header("global", len(comment), b"g")
                + padded_global
                + raw_member("./PaxHeaders/a",
                             pax_records(
                                 [("comment", "x")]), b"x")
                + raw_header("usr/file", 1024)
                + sparse_pax + b"\0" * 1024),
            "global header carries a size")
    # An overridden non-ASCII size (last record wins in
    # tarfile and here) and ASCII shapes int() accepts
    # on both sides stay judged by extent: the sparse
    # member after them still refuses as sparse.
    for records in (
            [("size", arabic_size), ("size", "1024")],
            [("size", "+1024")],
            [("size", "1_024")],
    ):
        refuses("v.pkg.tar.gz",
                gzip.compress(
                    pkginfo_raw
                    + raw_member("./PaxHeaders/a",
                                 pax_records(records), b"x")
                    + raw_header("usr/file", 0) + b"x" * 1024
                    + sparse_pax + b"\0" * 1024),
                "sparse tar member")
    # Sparse records hidden in pax block padding, or
    # spanning the declared-size boundary, frame across
    # the padded block as tarfile parses them; a length
    # token past tarfile's 20-digit cap is malformed
    # framing, not a crash.
    comment = pax_records([("comment", "x")])
    sparse_records = pax_records(
        [("GNU.sparse.major", "1"),
         ("GNU.sparse.minor", "0"),
         ("GNU.sparse.name", "usr/file")])
    padded = comment + sparse_records
    padded += b"\0" * (-len(padded) % 512)
    refuses("v.pkg.tar.gz",
            gzip.compress(
                pkginfo_raw
                + raw_header("./PaxHeaders/s", len(comment), b"x")
                + padded
                + raw_member("usr/file", b"data")
                + b"\0" * 1024),
            "sparse tar member")
    spanning = sparse_records
    spanning += b"\0" * (-len(spanning) % 512)
    refuses("v.pkg.tar.gz",
            gzip.compress(
                pkginfo_raw
                + raw_header("./PaxHeaders/s",
                             len(sparse_records) - 5, b"x")
                + spanning
                + raw_member("usr/file", b"data")
                + b"\0" * 1024),
            "sparse tar member")
    refuses("v.pkg.tar.gz",
            gzip.compress(
                pkginfo_raw
                + raw_member("./PaxHeaders/s",
                             b"9" * 5000 + b" size=1\n", b"x")
                + raw_member("usr/a", b"a\n")
                + b"\0" * 1024),
            "malformed pax")
    # Record-shaped comment text does not false-refuse
    # as sparse; coverage refuses the comment keyword
    # itself as unmodelled.
    refuses("v.pkg.tar.gz",
            gzip.compress(
                pkginfo_raw
                + raw_member("./PaxHeaders/s",
                             pax_records(
                                 [("comment",
                                   "x\n99 GNU.sparse.major=1")]),
                             b"x")
                + raw_member("usr/a", b"a\n")
                + b"\0" * 1024),
            "not modelled")
    # An extended header past the per-header cap refuses
    # before tarfile materializes its record dict: a
    # payload of tiny records amplifies far past the
    # decompressed-size cap.
    refuses("v.pkg.tar.gz",
            gzip.compress(
                pkginfo_raw
                + raw_member("./PaxHeaders/s",
                             pax_records(
                                 [("uname",
                                   "u" * (1024 * 1024))]), b"x")
                + raw_member("usr/a", b"a\n")
                + b"\0" * 1024),
            "extended header exceeds")
    base_raw = pkginfo_raw + raw_member("usr/a", b"a\n") + b"\0" * 1024
    xgl_arbitrary = raw_member(
        "global", b"ARBITRARY HIDDEN BYTES NOT PAX", b"g"
    )
    refuses("v.pkg.tar.gz",
            gzip.compress(xgl_arbitrary + base_raw),
            "pax")
    refuses("v.pkg.tar.gz",
            gzip.compress(pkginfo_raw + b"\0" * 1024
                          + xgl_arbitrary + b"\0" * 1024),
            "pax")
    refuses("v.pkg.tar.gz",
            gzip.compress(
                raw_member("global",
                           pax_records([("comment", "hidden")]), b"g")
                + base_raw),
            "pax keyword")
    refuses("v.pkg.tar.gz",
            gzip.compress(
                raw_member("global",
                           pax_records([("path", "evil")]), b"g")
                + base_raw),
            "pax keyword")
    meta, rows = extract_bytes(
        "ok.pkg.tar.gz",
        gzip.compress(
            raw_member("global", pax_records([("mtime", "123")]), b"g")
            + base_raw),
    )
    assert [row.split()[0] for row in rows] == ["/usr/a"], rows
    # Global keys accumulate in tarfile across headers:
    # six keys then a seventh charge seven copies per
    # following member, consecutive or interleaved, and
    # the cumulative charge refuses past 200,000.
    global_six = raw_member(
        "global",
        pax_records([(key, "root" if key == "uname" else "1")
                     for key in ("mtime", "atime", "ctime",
                                 "uid", "gid", "uname")]),
        b"g",
    )
    global_seventh = raw_member(
        "global", pax_records([("gname", "root")]), b"g"
    )
    many_files = b"".join(
        raw_member(f"usr/f{index}", b"") for index in range(28600)
    )
    for global_tar in (
            global_six + global_seventh + many_files,
            global_six + many_files[:512 * 100]
            + global_seventh + many_files[512 * 100:],
    ):
        refuses(
            "v.pkg.tar.gz",
            gzip.compress(global_tar + b"\0" * 1024),
            "global pax header folds into too many members",
        )
    # Member pax/GNU longname raw framing: tarfile folds an
    # x/X extended header and L/K longname/longlink into the
    # following member, collapsing duplicate pax keywords
    # (last wins) and stopping the long name at its first
    # NUL, so the raw folded headers are validated like a
    # global header's records: duplicate keywords, bytes
    # after the records or the NUL, non-zero padding, a
    # repeated folded header, and a modelled field carried
    # by both mechanisms refuse instead of hiding the
    # overridden value. Clean longname/longlink/pax-path
    # members and a global header before the extended
    # header still extract.
    for records in (
        [("path", "usr/evil"), ("path", "usr/a")],
        [("size", "999"), ("size", "2")],
        [("linkpath", "evil"), ("linkpath", "tgt")],
        [("atime", "1"), ("atime", "2")],
    ):
        refuses("v.pkg.tar.gz", pax_member(records),
                "repeats pax keyword")
    def raw_chain(*parts, member_raw=None):
        return gzip.compress(
            pkginfo_raw + b"".join(parts)
            + (member_raw if member_raw is not None
               else raw_member("usr/a", b"a\n"))
            + b"\0" * 1024
        )
    def x_header(records, typeflag=b"x"):
        return raw_member(
            "PaxHeaders/a", pax_records(records), typeflag
        )
    def long_header(data, typeflag):
        return raw_member("././@LongLink", data, typeflag)
    link_raw = raw_member("usr/link", b"", b"2",
                          extra=[(157, b"tgt")])
    # Chained GNU longname headers recurse inside tarfile;
    # the RecursionError is the named unreadable-tar
    # refusal, not a traceback.
    refuses("v.pkg.tar.gz",
            raw_chain(*[long_header(b"usr/long\0", b"L")] * 2000),
            "not a readable tar")
    refuses("v.pkg.tar.gz",
            raw_chain(x_header(
                [("path", "usr/evil"), ("path", "usr/a")], b"X")),
            "repeats pax keyword")
    refuses("v.pkg.tar.gz",
            gzip.compress(
                x_header([("path", "evil"), ("path", ".PKGINFO")])
                + pkginfo_raw + raw_member("usr/a", b"a\n")
                + b"\0" * 1024),
            "repeats pax keyword")
    atime_records = pax_records([("atime", "1")])
    refuses("v.pkg.tar.gz",
            raw_chain(raw_member(
                "PaxHeaders/a", atime_records + b"\0JUNK", b"x")),
            "bytes after its records")
    refuses("v.pkg.tar.gz",
            raw_chain(
                raw_header("PaxHeaders/a", len(atime_records), b"x")
                + atime_records + b"\0JUNK"
                + b"\0" * (512 - len(atime_records) - 5)),
            "padding is not zero")
    path_records = pax_records([("path", "usr/b")])
    refuses("v.pkg.tar.gz",
            raw_chain(
                raw_header("PaxHeaders/a", 5, b"x")
                + path_records
                + b"\0" * (512 - len(path_records))),
            "not valid pax records")
    refuses("v.pkg.tar.gz",
            raw_chain(x_header([("path", "usr/evil")]),
                      x_header([("path", "usr/a")])),
            "pax extended header")
    refuses("v.pkg.tar.gz",
            raw_chain(x_header([("atime", "1")]),
                      x_header([("path", "usr/b")])),
            "pax extended header")
    for data, typeflag, member_raw, want in (
        (b"usr/long\0HIDDEN", b"L", None, "longname"),
        (b"tgt\0HIDDEN", b"K", link_raw, "longlink"),
        (b"usr/long", b"L", None, "longname"),
        (b"tgt", b"K", link_raw, "longlink"),
        (b"\0", b"L", None, "longname"),
        (b"\0", b"K", link_raw, "longlink"),
    ):
        refuses("v.pkg.tar.gz",
                raw_chain(long_header(data, typeflag),
                          member_raw=member_raw),
                want)
    for data, typeflag, member_raw in (
        (b"usr/long\0", b"L", None),
        (b"tgt\0", b"K", link_raw),
    ):
        refuses("v.pkg.tar.gz",
                raw_chain(
                    raw_header("././@LongLink", len(data), typeflag)
                    + data + b"\0JUNK"
                    + b"\0" * (512 - len(data) - 5),
                    member_raw=member_raw),
                "padding is not zero")
    refuses("v.pkg.tar.gz",
            raw_chain(long_header(b"usr/evil\0", b"L"),
                      long_header(b"usr/long\0", b"L")),
            "longname")
    refuses("v.pkg.tar.gz",
            raw_chain(long_header(b"evil\0", b"K"),
                      long_header(b"tgt\0", b"K"),
                      member_raw=link_raw),
            "longlink")
    for parts, member_raw in (
        ((long_header(b"usr/long\0", b"L"),
          x_header([("path", "usr/a")])), None),
        ((x_header([("path", "usr/a")]),
          long_header(b"usr/long\0", b"L")), None),
        ((long_header(b"tgt\0", b"K"),
          x_header([("linkpath", "tgt")])), link_raw),
        ((x_header([("linkpath", "tgt")]),
          long_header(b"tgt\0", b"K")), link_raw),
    ):
        refuses("v.pkg.tar.gz",
                raw_chain(*parts, member_raw=member_raw), "both")
    for parts in (
        (x_header([("atime", "1")]),
         raw_member("global", pax_records([("path", "evil")]),
                    b"g")),
        (x_header([("atime", "1")]),
         raw_member("global",
                    pax_records([("comment", "hidden")]), b"g")),
        (long_header(b"usr/long\0", b"L"),
         raw_member("global", pax_records([("path", "evil")]),
                    b"g")),
        (x_header([("atime", "1")]),
         raw_member("global",
                    pax_records([("mtime", "1"), ("mtime", "2")]),
                    b"g")),
    ):
        refuses("v.pkg.tar.gz", raw_chain(*parts),
                "pax")
    long_name = "usr/" + "a" * 120
    meta, rows = extract_bytes(
        "ok.pkg.tar.gz",
        raw_chain(long_header(long_name.encode() + b"\0\0\0",
                              b"L")),
    )
    assert [row.split()[0] for row in rows] == ["/" + long_name], \
        rows
    meta, rows = extract_bytes(
        "ok.pkg.tar.gz",
        raw_chain(long_header(b"long/target\0", b"K"),
                  member_raw=link_raw),
    )
    assert rows[0].endswith(" long/target"), rows
    meta, rows = extract_bytes(
        "ok.pkg.tar.gz",
        raw_chain(long_header(b"usr/longlink\0", b"L"),
                  long_header(b"long/target\0", b"K"),
                  member_raw=link_raw),
    )
    assert rows[0].startswith("/usr/longlink l "), rows
    assert rows[0].endswith(" long/target"), rows
    meta, rows = extract_bytes(
        "ok.pkg.tar.gz",
        raw_chain(long_header(b"usr/dir/\0", b"L"),
                  member_raw=raw_member("usr/dir", b"", b"5")),
    )
    assert [row.split()[:2] for row in rows] == [["/usr/dir", "d"]], \
        rows
    meta, rows = extract_bytes(
        "ok.pkg.tar.gz",
        raw_chain(x_header([("path", "usr/b")])),
    )
    assert [row.split()[0] for row in rows] == ["/usr/b"], rows
    meta, rows = extract_bytes(
        "ok.pkg.tar.gz",
        raw_chain(
            raw_member("global", pax_records([("mtime", "1")]),
                       b"g"),
            x_header([("atime", "1"), ("path", "usr/b")])),
    )
    assert [row.split()[0] for row in rows] == ["/usr/b"], rows
    meta, rows = extract_bytes(
        "ok.pkg.tar.gz",
        raw_chain(x_header([("atime", "1")]),
                  long_header(b"usr/long\0", b"L")),
    )
    assert [row.split()[0] for row in rows] == ["/usr/long"], rows

    # Header fields no row encodes refuse on the wrong
    # member shape: device numbers on a regular file, a
    # link target on a regular file, mode type bits.
    refuses("v.pkg.tar.gz",
            gzip.compress(
                pkginfo_raw
                + raw_member("usr/a", b"a\n",
                             extra=[(329, b"%07o\0" % 99),
                                    (337, b"%07o\0" % 88)])
                + b"\0" * 1024),
            "device numbers")
    refuses("v.pkg.tar.gz",
            gzip.compress(
                pkginfo_raw
                + raw_member("usr/a", b"a\n",
                             extra=[(157, b"evil/target")])
                + b"\0" * 1024),
            "link target")
    refuses("v.pkg.tar.gz",
            gzip.compress(
                pkginfo_raw
                + raw_member("usr/a", b"a\n", mode=0o100644)
                + b"\0" * 1024),
            "mode out of range")

    # Flatpak ostree rows: path is the remainder (spaces
    # survive, percent-encoded), symlink target follows the
    # one separator, directory dirmeta checksum is dropped,
    # and padding between dirmeta and path is separator.
    checksum = "a" * 64
    dirmeta = "b" * 64
    listing = (
        f"d00755 0 0      0 {checksum} {dirmeta} /\n"
        f"d00755 399 100 0 {checksum} {dirmeta}   /files\n"
        f"-00644 0 0 3 {checksum} /files/hello world.txt\n"
        f"l00777 1000 1000 15 {checksum} "
        "/files/link -> hello world.txt\n"
    )
    rows = extract_mod.flatpak_rows(listing)
    assert rows == [
        "/ d 0 0755 0 0 -",
        "/files d 0 0755 399 100 -",
        f"/files/hello%20world.txt f 3 0644 0 0 {checksum}",
        "/files/link l 0 0777 1000 1000 - hello%20world.txt",
    ], rows
    # Ownership reaches the row exact: a build-user-owned
    # ostree entry is not root-owned evidence.
    rows = extract_mod.flatpak_rows(
        f"-00644 399 100 3 {checksum} /files/hello.txt\n"
    )
    assert rows == [
        f"/files/hello.txt f 3 0644 399 100 {checksum}"
    ], rows
    for bad in (
        "x00755 0 0 0 " + checksum + " /x\n",          # unknown type
        "-00644 0 0 3 nothex /x\n",                    # bad checksum
        "-00644 0 0 3 " + checksum + " relative\n",    # relative path
        "d00755 0 0 0 " + checksum + " /x\n",          # dir w/o dirmeta
        "l00777 0 0 0 " + checksum + " /x\n",          # symlink w/o target
        "l00777 0 0 0 " + checksum + " /a -> b -> c\n",
        "-00644 0 0 3 " + checksum + " /x\n"
        "-00644 0 0 3 " + checksum + " /x\n",          # duplicate path
        "-77777 0 0 3 " + checksum + " /x\n",          # mode past perm bits
        "-644 0 0 3 " + checksum + " /x\n",            # mode not five digits
        "-00644 0 0 03 " + checksum + " /x\n",         # leading-zero size
        "-00644 0 0 " + "9" * 21 + " " + checksum + " /x\n",
        "l00777 0 0 0 " + checksum + " /x -> a\x01b\n",
        "-00644 0 0 3 " + checksum + " /\n",           # root not a directory
    ):
        try:
            extract_mod.flatpak_rows(bad)
        except extract_mod.ExtractError:
            pass
        else:
            raise AssertionError(f"ostree rows accepted: {bad!r}")

    # Flatpak manifest: source-date-epoch is each arm's
    # build time and normalizes away; every other field
    # still compares, and malformed builder shapes refuse.
    # The waiver is gated on the builder context (this
    # app's id plus the epoch stamp): an ordinary payload
    # file at /files/manifest.json returns None and keeps
    # its OSTree row, whatever it contains.
    app_id = "org.example.App"
    manifest_a = extract_mod.normalized_flatpak_manifest(
        b'{"id": "org.example.App", "source-date-epoch": 111}',
        app_id,
    )
    manifest_b = extract_mod.normalized_flatpak_manifest(
        b'{"source-date-epoch": 222222, "id": "org.example.App"}',
        app_id,
    )
    assert manifest_a == manifest_b, (manifest_a, manifest_b)
    manifest_c = extract_mod.normalized_flatpak_manifest(
        b'{"id": "org.example.Other", "source-date-epoch": 111}',
        "org.example.Other",
    )
    assert manifest_a != manifest_c
    # Fractional numbers compare losslessly, never rounded
    # to a binary float, and never collide with the same
    # digits spelled as a string.
    float_a = extract_mod.normalized_flatpak_manifest(
        b'{"id": "org.example.App", "source-date-epoch": 1,'
        b' "v": 9007199254740992.0}', app_id)
    float_b = extract_mod.normalized_flatpak_manifest(
        b'{"id": "org.example.App", "source-date-epoch": 1,'
        b' "v": 9007199254740993.0}', app_id)
    assert float_a != float_b, (float_a, float_b)
    float_string = extract_mod.normalized_flatpak_manifest(
        b'{"id": "org.example.App", "source-date-epoch": 1,'
        b' "v": "9007199254740992.0"}', app_id)
    assert float_a != float_string, (float_a, float_string)
    # Extended attributes ride the normalized digest: the
    # OSTree checksum being replaced covered them, so two
    # bundles differing only in manifest xattrs differ.
    xattr_a = extract_mod.normalized_flatpak_manifest(
        b'{"id": "org.example.App", "source-date-epoch": 111}',
        app_id, "@a(ayay) []")
    xattr_b = extract_mod.normalized_flatpak_manifest(
        b'{"id": "org.example.App", "source-date-epoch": 222}',
        app_id, "[(b'user.example', b'one')]")
    assert xattr_a != xattr_b, (xattr_a, xattr_b)
    assert extract_mod._manifest_xattrs_text(
        f"-00644 0 0 55 {checksum} {{ @a(ayay) [] }} "
        "/files/manifest.json\n") == "@a(ayay) []"
    assert extract_mod._manifest_xattrs_text(
        f"-00644 0 0 55 {checksum} "
        "{ [(b'user.example', b'one')] } "
        "/files/manifest.json\n") == "[(b'user.example', b'one')]"
    for bad_listing in (
        f"-00644 0 0 55 {checksum} /files/manifest.json\n",
        f"-00644 0 0 55 {checksum} {{ [] }} /files/other.json\n",
        "",
    ):
        try:
            extract_mod._manifest_xattrs_text(bad_listing)
        except extract_mod.ExtractError:
            pass
        else:
            raise AssertionError(
                f"xattrs listing accepted: {bad_listing!r}")
    # Ordinary payload shapes: no waiver, no refusal.
    for ordinary in (
        b"not json",
        b"[1, 2]",
        b'{"id": "org.example.App"}',
        b'{"source-date-epoch": 111}',
        b'{"id": "org.example.Other", "source-date-epoch": 111}',
        b'{"id": "org.example.App", "v": NaN}',
    ):
        assert extract_mod.normalized_flatpak_manifest(
            ordinary, app_id) is None, ordinary
    assert extract_mod.normalized_flatpak_manifest(
        b'{"id": "org.example.App", "source-date-epoch": 111}',
        None) is None
    for bad_manifest in (
        b'{"id": "org.example.App", "source-date-epoch": "111"}',
        b'{"id": "org.example.App", "source-date-epoch": -1}',
        b'{"id": "org.example.App", "source-date-epoch": true}',
        b'{"id": "org.example.App",'
        b' "source-date-epoch": 99999999999999999999}',
        b'{"id": "org.example.App", "source-date-epoch": 5000000000}',
        b'{"id": "org.example.App", "id": "org.example.App",'
        b' "source-date-epoch": 1}',
        b'{"id": "org.example.App", "source-date-epoch": 1,'
        b' "v": NaN}',
        b'{"id": "org.example.App", "source-date-epoch": 1,'
        b' "v": Infinity}',
        b'{"id": "org.example.App", "source-date-epoch": 1,'
        b' "v": -Infinity}',
        b'{"id": "org.example.App", "source-date-epoch": 1,'
        b' "v": "\\ud800"}',
    ):
        try:
            extract_mod.normalized_flatpak_manifest(
                bad_manifest, app_id)
        except extract_mod.ExtractError:
            pass
        else:
            raise AssertionError(
                f"manifest accepted: {bad_manifest!r}"
            )
    try:
        extract_mod.normalized_flatpak_manifest(
            b'{"id": "org.example.App",'
            b' "source-date-epoch": 5000000000}', app_id
        )
    except extract_mod.ExtractError as error:
        assert "0..4102444800" in str(error), error
    else:
        raise AssertionError("epoch above range accepted")

    # Extraction level: row selection, the ostree cat call
    # and octal mode parsing ride extract_flatpak, so stub
    # the tools and assert the manifest row retains its
    # mode, gains the canonical size/digest, and leaves
    # unrelated rows intact.
    bundle = tmp / "app.flatpak"
    bundle.write_bytes(b"bundle")
    stub_manifest = (
        b'{"id": "org.example.App", "source-date-epoch": 111}'
    )
    stub_listing = (
        f"d00755 0 0 0 {checksum} {dirmeta} /\n"
        f"-00644 0 0 9 {checksum} /metadata\n"
        f"-00755 399 100 55 {checksum} /files/manifest.json\n"
        f"-00640 0 0 3 {checksum} /files/other.txt\n"
    )
    cat_calls = []

    xattrs_calls = []

    def stub_run_tool(argv, data=None, **_watch):
        if argv[1].startswith("--repo=") and argv[2] == "init":
            return b""
        if argv[0] == "flatpak":
            return b""
        if argv[2] == "refs":
            return b"app/org.example.App/x86_64/master\n"
        if argv[2] == "ls" and "-X" in argv:
            xattrs_calls.append(argv[-1])
            return (
                f"-00755 399 100 55 {checksum} {{ @a(ayay) [] }} "
                "/files/manifest.json\n").encode()
        if argv[2] == "ls":
            return stub_listing.encode()
        if argv[2] == "cat":
            cat_calls.append(argv[4])
            if argv[4] == "/metadata":
                return b"[Application]\nname=org.example.App\n"
            if argv[4] == "/files/manifest.json":
                return stub_manifest
        raise AssertionError(f"unexpected tool call: {argv!r}")

    real_run_tool = extract_mod.run_tool
    real_which = extract_mod.shutil.which
    extract_mod.run_tool = stub_run_tool
    extract_mod.shutil.which = lambda tool: f"/usr/bin/{tool}"
    try:
        meta, rows = extract_mod.extract_flatpak(bundle)
    finally:
        extract_mod.run_tool = real_run_tool
        extract_mod.shutil.which = real_which
    canon_size, canon_digest = extract_mod.normalized_flatpak_manifest(
        stub_manifest, app_id, "@a(ayay) []")
    # The normalized manifest row keeps the ostree row's
    # ownership exact, like its mode.
    assert rows == [
        "/ d 0 0755 0 0 -",
        f"/files/manifest.json f {canon_size} 0755 399 100 "
        f"{canon_digest}",
        f"/files/other.txt f 3 0640 0 0 {checksum}",
        f"/metadata f 9 0644 0 0 {checksum}",
    ], rows
    assert cat_calls == ["/metadata", "/files/manifest.json"], cat_calls
    assert xattrs_calls == ["/files/manifest.json"], xattrs_calls
    # An ordinary payload /files/manifest.json (a JSON
    # array the app ships) keeps its OSTree row exactly:
    # no normalization, no xattr query, no refusal.
    stub_manifest = b"[1, 2]"
    cat_calls.clear()
    xattrs_calls.clear()
    extract_mod.run_tool = stub_run_tool
    extract_mod.shutil.which = lambda tool: f"/usr/bin/{tool}"
    try:
        _meta, rows = extract_mod.extract_flatpak(bundle)
    finally:
        extract_mod.run_tool = real_run_tool
        extract_mod.shutil.which = real_which
    assert rows == [
        "/ d 0 0755 0 0 -",
        f"/files/manifest.json f 55 0755 399 100 {checksum}",
        f"/files/other.txt f 3 0640 0 0 {checksum}",
        f"/metadata f 9 0644 0 0 {checksum}",
    ], rows
    assert xattrs_calls == [], xattrs_calls
    assert meta.startswith(
        "ref=app/org.example.App/x86_64/master\n"), meta

    # Failure contract, as a subprocess: named error, nonzero,
    # no traceback, no partial pair, no FIFO hang.
    def run_extract(args, timeout=10):
        proc = subprocess.run(
            [sys.executable, str(HERE / "snapshot-extract.py")] + args,
            capture_output=True, text=True, timeout=timeout,
        )
        assert "Traceback" not in proc.stderr, proc.stderr
        return proc

    for suffix in ("deb", "pkg.tar.gz", "flatpak"):
        fifo = tmp / f"fifo.{suffix}"
        os.mkfifo(fifo)
        proc = run_extract(
            [str(fifo), str(tmp / "m"), str(tmp / "p")], timeout=5
        )
        assert proc.returncode == 1, (suffix, proc.stdout, proc.stderr)
        assert "not a regular file" in proc.stderr, proc.stderr
        assert not (tmp / "m").exists() and not (tmp / "p").exists()
    link = tmp / "link.deb"
    (tmp / "real.deb").write_bytes(deb())
    link.symlink_to(tmp / "real.deb")
    proc = run_extract([str(link), str(tmp / "m"), str(tmp / "p")])
    assert proc.returncode == 1 and "symlink" in proc.stderr, proc.stderr
    for ext, mode in (("xz", "w:xz"), ("gz", "w:gz"), ("bz2", "w:bz2")):
        ctrl = tar_bytes([member("./control", CTRL)], mode=mode)
        trunc = ar([
            ("debian-binary", b"2.0\n"),
            (f"control.tar.{ext}", ctrl[:len(ctrl) // 2]),
            ("data.tar.xz", tar_bytes([member("./x", b"hi")])),
        ])
        path = tmp / f"trunc-{ext}.deb"
        path.write_bytes(trunc)
        proc = run_extract([str(path), str(tmp / "m"), str(tmp / "p")])
        assert proc.returncode == 1, (ext, proc.stderr)
        assert "snapshot-extract:" in proc.stderr, proc.stderr
        assert not (tmp / "m").exists() and not (tmp / "p").exists()
    if shutil.which("zstd"):
        # Truncated zstd member: the tool failure is named.
        ctrl = subprocess.run(
            ["zstd", "-c", "-q"],
            input=tar_bytes([member("./control", CTRL)], mode="w:"),
            capture_output=True, check=True,
        ).stdout
        trunc = ar([
            ("debian-binary", b"2.0\n"),
            ("control.tar.zst", ctrl[:len(ctrl) // 2]),
            ("data.tar.xz", tar_bytes([member("./x", b"hi")])),
        ])
        path = tmp / "trunc-zst.deb"
        path.write_bytes(trunc)
        proc = run_extract([str(path), str(tmp / "m"), str(tmp / "p")])
        assert proc.returncode == 1, proc.stderr
        assert "zstd" in proc.stderr, proc.stderr
    # Partial pair: payload-out in a missing directory leaves
    # no meta behind, and a stale pair is not half-replaced.
    good = tmp / "good.deb"
    good.write_bytes(deb())
    meta_out = tmp / "pair.meta"
    proc = run_extract(
        [str(good), str(meta_out), str(tmp / "missing" / "pair.payload")]
    )
    assert proc.returncode == 1, proc.stderr
    assert "evidence write failed" in proc.stderr, proc.stderr
    assert not meta_out.exists(), "partial evidence pair written"
    # Second-replace failure: payload-out naming a directory
    # refuses at preflight and the stale meta is preserved
    # byte for byte; symmetrically for meta-out. Same path
    # for both outputs refuses. No temporaries are left.
    meta_out.write_text("stale meta\n")
    payload_dir = tmp / "rpm-hardlink.payload"
    payload_dir.mkdir()
    proc = run_extract([str(good), str(meta_out), str(payload_dir)])
    assert proc.returncode == 1, proc.stderr
    assert "evidence write failed" in proc.stderr, proc.stderr
    assert meta_out.read_text() == "stale meta\n", meta_out.read_text()
    payload_out = tmp / "pair2.payload"
    payload_out.write_text("stale payload\n")
    meta_dir = tmp / "pair2.meta"
    meta_dir.mkdir()
    proc = run_extract([str(good), str(meta_dir), str(payload_out)])
    assert proc.returncode == 1, proc.stderr
    assert payload_out.read_text() == "stale payload\n"
    proc = run_extract([str(good), str(meta_out), str(meta_out)])
    assert proc.returncode == 1, proc.stderr
    assert meta_out.read_text() == "stale meta\n"
    assert not list(tmp.glob("*.tmp")) and not list(tmp.glob("*.bak")), \
        list(tmp.iterdir())
    # Rollback proper: a failure at the second replace
    # (injected past preflight) restores both prior targets,
    # and restores absence when neither existed.
    real_replace = os.replace
    calls = []
    def flaky_replace(src, dst):
        calls.append(dst)
        # Backups rename aside first (two calls when both
        # targets exist); fail the second evidence replace.
        if len(calls) == 4:
            raise OSError("injected second-replace failure")
        return real_replace(src, dst)
    meta_out.write_text("old meta\n")
    payload_out.write_text("old payload\n")
    os.replace = flaky_replace
    try:
        try:
            extract_mod.write_pair(meta_out, "new meta\n",
                                   payload_out, ["/x f 0 0644 0 0 -"])
        except extract_mod.ExtractError as error:
            assert "injected" in str(error), error
        else:
            raise AssertionError("write_pair accepted injected failure")
    finally:
        os.replace = real_replace
    assert meta_out.read_text() == "old meta\n", meta_out.read_text()
    assert payload_out.read_text() == "old payload\n"
    # A failure at either backup rename preserves both
    # existing targets byte for byte: the empty mkstemp
    # placeholder is not a backup and must never be
    # restored over the original.
    for fail_call in (1, 2):
        meta_out.write_text("old meta\n")
        payload_out.write_text("old payload\n")
        calls.clear()
        def flaky_backup(src, dst, fail_call=fail_call):
            calls.append(dst)
            if len(calls) == fail_call:
                raise OSError("injected backup-rename failure")
            return real_replace(src, dst)
        os.replace = flaky_backup
        try:
            try:
                extract_mod.write_pair(
                    meta_out, "new meta\n",
                    payload_out, ["/x f 0 0644 0 0 -"],
                )
            except extract_mod.ExtractError as error:
                assert "injected" in str(error), error
            else:
                raise AssertionError(
                    "write_pair accepted backup failure"
                )
        finally:
            os.replace = real_replace
        assert meta_out.read_text() == "old meta\n", (
            fail_call, meta_out.read_text())
        assert payload_out.read_text() == "old payload\n", (
            fail_call, payload_out.read_text())
        assert not list(tmp.glob("*.tmp")) \
            and not list(tmp.glob("*.bak")), list(tmp.iterdir())
    # A second failure during rollback: publishing meta
    # fails and restoring it fails too. The meta backup
    # is then the only copy of the original: neither
    # cleanup pass deletes it, the error names its path,
    # and the payload still rolls back.
    meta_out.write_text("old meta\n")
    payload_out.write_text("old payload\n")
    calls.clear()
    def flaky_publish_restore(src, dst):
        calls.append(dst)
        if len(calls) in (3, 4):
            raise OSError(f"injected failure {len(calls)}")
        return real_replace(src, dst)
    os.replace = flaky_publish_restore
    try:
        try:
            extract_mod.write_pair(
                meta_out, "new meta\n",
                payload_out, ["/x f 0 0644 0 0 -"],
            )
        except extract_mod.ExtractError as error:
            preserved_error = str(error)
        else:
            raise AssertionError(
                "write_pair accepted publish+restore failure"
            )
    finally:
        os.replace = real_replace
    preserved = list(tmp.glob("*.bak"))
    assert len(preserved) == 1, list(tmp.iterdir())
    assert preserved[0].read_text() == "old meta\n", preserved
    assert repr(preserved[0]) in preserved_error, preserved_error
    assert payload_out.read_text() == "old payload\n"
    assert not meta_out.exists(), meta_out.read_text()
    preserved[0].unlink()
    fresh_meta, fresh_payload = tmp / "fresh.meta", tmp / "fresh.payload"
    calls.clear()
    def flaky_replace_fresh(src, dst):
        calls.append(dst)
        if len(calls) == 2:
            raise OSError("injected second-replace failure")
        return real_replace(src, dst)
    os.replace = flaky_replace_fresh
    try:
        try:
            extract_mod.write_pair(fresh_meta, "new meta\n",
                                   fresh_payload, ["/x f 0 0644 0 0 -"])
        except extract_mod.ExtractError:
            pass
        else:
            raise AssertionError("write_pair accepted injected failure")
    finally:
        os.replace = real_replace
    assert not fresh_meta.exists() and not fresh_payload.exists()
    assert not list(tmp.glob("*.tmp")) and not list(tmp.glob("*.bak")), \
        list(tmp.iterdir())
    # Size caps: the binary, the decompressed tar, and tool
    # output each refuse past the comparator's 64MiB evidence
    # cap by name instead of loading whole into memory. The
    # cap patches down so the fixtures stay tiny; the
    # constant itself is pinned.
    assert extract_mod.MAX_EVIDENCE_BYTES == 64 * 1024 * 1024
    real_cap = extract_mod.MAX_EVIDENCE_BYTES
    extract_mod.MAX_EVIDENCE_BYTES = 16384
    try:
        refuses("big.deb", deb() + b"\0" * 16384, "exceeds 16384 bytes")
        bomb = arch([
            member(".PKGINFO", PKGINFO),
            member("usr/share/x/big", b"\0" * 65536),
        ])
        assert len(bomb) < 16384, len(bomb)
        refuses("x-1.0-1-any.pkg.tar.gz", bomb,
                "decompressed exceeds 16384 bytes")
        bomb_xz = arch([
            member(".PKGINFO", PKGINFO),
            member("usr/share/x/big", b"\0" * 65536),
        ], mode="w:xz")
        refuses("x-1.0-1-any.pkg.tar.xz", bomb_xz,
                "decompressed exceeds 16384 bytes")
        refuses("big.flatpak", b"\0" * 16385, "exceeds 16384 bytes")
        try:
            extract_mod.run_tool(
                [sys.executable, "-c",
                 "import sys; sys.stdout.write('x' * 65536)"]
            )
        except extract_mod.ExtractError as error:
            assert "output exceeds 16384 bytes" in str(error), error
        else:
            raise AssertionError("run_tool accepted oversized output")
        # The cap is cumulative across concatenated streams:
        # each stream here decompresses to 10240 bytes, under
        # the patched cap alone and over it together.
        multi1 = tar_bytes(
            [member(".PKGINFO", PKGINFO), member("usr/a", b"a\n")],
            mode="w:",
        )
        multi2 = tar_bytes([member("usr/b", b"b\n")], mode="w:")
        assert len(multi1) == len(multi2) == 10240
        refuses("x.pkg.tar.gz",
                gzip.compress(multi1) + gzip.compress(multi2),
                "decompressed exceeds 16384 bytes")
        refuses("x.pkg.tar.xz",
                lzma.compress(multi1) + lzma.compress(multi2),
                "decompressed exceeds 16384 bytes")
        # Under the cap the same shapes still extract.
        meta, rows = extract_bytes("clean.deb", deb())
        assert "Package: buildcrab-hello" in meta, meta
    finally:
        extract_mod.MAX_EVIDENCE_BYTES = real_cap
    # run_tool's timeout bounds the joins, not only the wait:
    # a tool that exits leaving a grandchild holding stdout,
    # and a tool that hangs with such a grandchild, are both
    # the named timeout at the bound instead of hanging until
    # the grandchild lets go of the pipe.
    real_timeout = extract_mod.TIMEOUT_SECONDS
    extract_mod.TIMEOUT_SECONDS = 1
    try:
        for code in (
            "import subprocess, sys;"
            "subprocess.Popen([sys.executable, '-c',"
            " 'import time; time.sleep(3)']);"
            "print('hi', flush=True)",
            "import subprocess, sys, time;"
            "subprocess.Popen([sys.executable, '-c',"
            " 'import time; time.sleep(3)']);"
            "time.sleep(3)",
        ):
            started = time.monotonic()
            try:
                extract_mod.run_tool([sys.executable, "-c", code])
            except extract_mod.ExtractError as error:
                assert "timed out after 1s" in str(error), error
            else:
                raise AssertionError(
                    "run_tool waited on a held pipe past its timeout"
                )
            assert time.monotonic() - started < 2.5, code
        # The writer join is bounded the same way: a tool
        # exiting with a grandchild holding stdin leaves the
        # writer blocked on a full pipe, and a tool exiting
        # 0 without consuming its input refuses instead of
        # passing on partial evidence.
        started = time.monotonic()
        try:
            extract_mod.run_tool(
                [sys.executable, "-c",
                 "import subprocess, sys;"
                 "subprocess.Popen([sys.executable, '-c',"
                 " 'import time; time.sleep(3)'])"],
                b"x" * 1000000,
            )
        except extract_mod.ExtractError as error:
            assert "timed out after 1s" in str(error), error
        else:
            raise AssertionError("run_tool writer join unbounded")
        assert time.monotonic() - started < 2.5
        try:
            extract_mod.run_tool(
                [sys.executable, "-c", "pass"], b"x" * 1000000
            )
        except extract_mod.ExtractError as error:
            assert "I/O failed" in str(error), error
        else:
            raise AssertionError(
                "run_tool accepted unconsumed input on exit 0"
            )
    finally:
        extract_mod.TIMEOUT_SECONDS = real_timeout
    # One deadline for the whole extraction: a second tool
    # call draws from the same bound, so slow tools in
    # sequence cannot each take a fresh timeout.
    # Controlled clock: the first tool is instant and the
    # clock advance stands in for its duration, so a loaded
    # runner cannot exhaust the budget before the second
    # call. The second tool then has one second of the
    # shared deadline left, not a fresh TIMEOUT_SECONDS.
    extract_mod.TIMEOUT_SECONDS = 30
    clock = [1000.0]
    real_time = extract_mod.time
    extract_mod.time = type(
        "FakeClock", (), {"monotonic": staticmethod(
            lambda: clock[0])})()
    extract_mod._EXTRACTION_DEADLINE = clock[0] + 600
    try:
        extract_mod.run_tool([sys.executable, "-c", ""])
        clock[0] += 599
        started = time.monotonic()
        try:
            extract_mod.run_tool(
                [sys.executable, "-c", "import time; time.sleep(3)"]
            )
        except extract_mod.ExtractError as error:
            assert "timed out" in str(error), error
        else:
            raise AssertionError(
                "second tool got a fresh timeout past the "
                "extraction deadline"
            )
        assert time.monotonic() - started < 2.5, \
            time.monotonic() - started
    finally:
        extract_mod.time = real_time
        extract_mod._EXTRACTION_DEADLINE = None
        extract_mod.TIMEOUT_SECONDS = real_timeout
    # The extraction deadline is restored on every exit:
    # a stale global would bound a later direct run_tool
    # call by this extraction's deadline. Success, named
    # failure, and a preset caller deadline all restore.
    good_deb = tmp / "deadline.deb"
    good_deb.write_bytes(deb())
    extract_mod._EXTRACTION_DEADLINE = None
    extract_mod.extract(good_deb)
    assert extract_mod._EXTRACTION_DEADLINE is None
    sentinel = time.monotonic() + 3600
    extract_mod._EXTRACTION_DEADLINE = sentinel
    extract_mod.extract(good_deb)
    assert extract_mod._EXTRACTION_DEADLINE == sentinel
    try:
        extract_mod.extract(tmp / "missing.deb")
    except extract_mod.ExtractError:
        pass
    else:
        raise AssertionError("missing deb extracted clean")
    assert extract_mod._EXTRACTION_DEADLINE == sentinel
    extract_mod._EXTRACTION_DEADLINE = None
    # Garbage and unsupported suffix stay named refusals.
    junk = tmp / "junk.deb"
    junk.write_bytes(b"junk")
    proc = run_extract([str(junk), str(tmp / "m"), str(tmp / "p")])
    assert proc.returncode == 1 and "not an ar archive" in proc.stderr
    junk_apk = tmp / "junk.apk"
    junk_apk.write_bytes(b"junk")
    proc = run_extract([str(junk_apk), str(tmp / "m"), str(tmp / "p")])
    assert proc.returncode == 1
    assert "not a readable tar" in proc.stderr, proc.stderr
    assert not (tmp / "m").exists() and not (tmp / "p").exists()
    # Flatpak ostree import expansion bound: a tool
    # expanding past the watch cap is killed and refused
    # by name, not left to fill the temporary filesystem
    # until the extraction deadline.
    watch_dir = tmp / "watch"
    watch_dir.mkdir()
    script = (
        "import pathlib, sys, time;"
        "pathlib.Path(sys.argv[1], 'blob').write_bytes("
        "b'x' * 65536); time.sleep(30)"
    )
    try:
        extract_mod.run_tool(
            [sys.executable, "-c", script, str(watch_dir)],
            watch_dir=str(watch_dir), watch_cap=1024)
    except extract_mod.ExtractError as error:
        assert "expansion" in str(error), error
    else:
        raise AssertionError("watch cap expansion accepted")
    out = extract_mod.run_tool(
        [sys.executable, "-c", "print('ok')"],
        watch_dir=str(watch_dir), watch_cap=1024 * 1024)
    assert out == b"ok\n", out
    # Retained expansion past the cap refuses even when
    # the tool finishes before the first poll.
    fast_dir = tmp / "watch-fast"
    fast_dir.mkdir()
    try:
        extract_mod.run_tool(
            [sys.executable, "-c", script.replace(
                "; time.sleep(30)", ""), str(fast_dir)],
            watch_dir=str(fast_dir), watch_cap=1024)
    except extract_mod.ExtractError as error:
        assert "expansion" in str(error), error
    else:
        raise AssertionError("fast watch expansion accepted")
    # Dropped .MTREE rows/fields and .BUILDINFO keys are
    # shape-validated before dropping; kept uid/gid are
    # shape-validated like every other kept field.
    good_mtree = (
        b"#mtree\n/set uid=0 gid=0 uname=root gname=root\n"
        b"/unset uid gid uname gname\n"
        b"./.PKGINFO type=file mode=0644 size=2 "
        b"sha256digest=" + b"b" * 64 + b"\n"
        b"./.BUILDINFO type=file mode=0644 size=2 "
        b"sha256digest=" + b"c" * 64 + b"\n"
        b"./usr/a type=file mode=0644 size=2 "
        b"sha256digest=" + b"a" * 64 + b" time=1.5\n")
    extract_mod.normalized_mtree_digest(good_mtree, "t")
    extract_mod.normalized_mtree_digest(
        good_mtree.replace(b"/unset uid gid uname gname",
                           b"/unset all"), "t")
    # .MTREE uid/gid compare exact, on /set defaults and
    # payload rows alike: the mtree can disagree with the
    # tar payload ownership, so dropping it would waive
    # that divergence. uname/gname are name resolution
    # and waive.
    mtree_digest = extract_mod.normalized_mtree_digest(
        good_mtree, "t")
    for variant in (
            good_mtree.replace(b"/set uid=0", b"/set uid=399"),
            good_mtree.replace(b"/set uid=0 gid=0",
                               b"/set uid=0 gid=100"),
            good_mtree.replace(
                b"./usr/a type=file",
                b"./usr/a type=file uid=399 gid=100"),
    ):
        assert extract_mod.normalized_mtree_digest(
            variant, "t") != mtree_digest, variant
    assert extract_mod.normalized_mtree_digest(
        good_mtree.replace(
            b"./usr/a type=file",
            b"./usr/a type=file uid=0 gid=0"), "t") != \
        extract_mod.normalized_mtree_digest(
            good_mtree.replace(
                b"./usr/a type=file",
                b"./usr/a type=file uid=399 gid=100"), "t")
    assert extract_mod.normalized_mtree_digest(
        good_mtree.replace(b"uname=root gname=root",
                           b"uname=abuild gname=users"),
        "t") == mtree_digest
    assert extract_mod.normalized_mtree_digest(
        good_mtree.replace(
            b"./usr/a type=file",
            b"./usr/a type=file uname=abuild gname=users"),
        "t") == mtree_digest
    # The .PKGINFO/.BUILDINFO rows keep type/mode/size and
    # uid/gid: only the digest (build-specific content),
    # time, and uname/gname drop, so a metadata row naming
    # a build-user-owned, differently moded, or differently
    # sized file diffs instead of waiving whole.
    for variant in (
            good_mtree.replace(
                b"./.PKGINFO type=file",
                b"./.PKGINFO type=file uid=399 gid=100"),
            good_mtree.replace(
                b"./.BUILDINFO type=file",
                b"./.BUILDINFO type=file uid=399"),
            good_mtree.replace(
                b"./.PKGINFO type=file mode=0644",
                b"./.PKGINFO type=file mode=0755"),
            good_mtree.replace(
                b"./.BUILDINFO type=file mode=0644 size=2",
                b"./.BUILDINFO type=file mode=0644 size=9"),
            good_mtree.replace(
                b"./.PKGINFO type=file",
                b"./.PKGINFO type=link"),
    ):
        assert extract_mod.normalized_mtree_digest(
            variant, "t") != mtree_digest, variant
    for variant in (
            good_mtree.replace(b"b" * 64, b"e" * 64),
            good_mtree.replace(b"c" * 64, b"f" * 64),
            good_mtree.replace(
                b"./.PKGINFO type=file",
                b"./.PKGINFO type=file time=99 "
                b"uname=abuild gname=users"),
    ):
        assert extract_mod.normalized_mtree_digest(
            variant, "t") == mtree_digest, variant
    for bad in (
            good_mtree.replace(b"time=1.5", b"time=garbage"),
            good_mtree + b"./.PKGINFO GARBAGE TOKENS\n",
            good_mtree.replace(
                b"./.PKGINFO type=file mode=0644",
                b"./.PKGINFO type=banana mode=garbage"),
            good_mtree.replace(b"time=1.5", b"uid=1.5"),
            good_mtree.replace(b"/unset uid gid uname gname",
                               b"/unset uid=1"),
            good_mtree.replace(b"/unset uid gid uname gname",
                               b"/unset garbage"),
            good_mtree.replace(b"/unset uid gid uname gname",
                               b"/unset uid uid"),
            good_mtree.replace(b"/unset uid gid uname gname",
                               b"/unset"),
            good_mtree.split(b"./.BUILDINFO")[0]
            + b"./usr/a type=file\n",
            # A duplicate payload row refuses like a
            # duplicate dropped row, even when the two
            # rows disagree on size and digest.
            good_mtree + b"./usr/a type=file mode=0644 "
            b"size=3 sha256digest=" + b"d" * 64 + b"\n"):
        try:
            extract_mod.normalized_mtree_digest(bad, "t")
        except extract_mod.ExtractError:
            pass
        else:
            raise AssertionError(f"bad mtree accepted: {bad!r}")
    good_buildinfo = (
        b"format = 2\npkgname = x\npkgver = 1-1\n"
        b"pkgarch = x86_64\nbuilddate = 1766000000\n"
        b"packager = Builder\nbuilddir = /build\n")
    extract_mod.normalized_buildinfo_digest(
        good_buildinfo, "t")
    # Real makepkg format=2 .BUILDINFO: pkgbuild_sha256sum
    # hashes the staged PKGBUILD, which the engine stamps
    # with the scheduler pkgrel while stock builds the plain
    # recipe, so a hash-only difference is the named waiver
    # (recipe identity is pinned by the _buildenv srcmd5
    # comparison); buildenv still compares, and a malformed
    # or repeated hash refuses instead of dropping by name.
    real_buildinfo = (
        b"format = 2\npkgname = buildcrab-hello\n"
        b"pkgbase = buildcrab-hello\npkgver = 1.0-1\n"
        b"pkgarch = x86_64\npkgbuild_sha256sum = "
        + b"a" * 64 + b"\n"
        b"packager = Builder\nbuilddate = 1766000000\n"
        b"builddir = /build\nstartdir = /start\n"
        b"buildtool = devtools\nbuildtoolver = 1\n"
        b"buildenv = !distcc\nbuildenv = color\n"
        b"options = strip\noptions = !libtool\n"
        b"installed = bash-5.2-1\n"
        b"installed = glibc-2.40-1\n")
    assert extract_mod.normalized_buildinfo_digest(
        real_buildinfo, "t") == \
        extract_mod.normalized_buildinfo_digest(
            real_buildinfo.replace(b"a" * 64, b"b" * 64), "t")
    assert extract_mod.normalized_buildinfo_digest(
        real_buildinfo, "t") != \
        extract_mod.normalized_buildinfo_digest(
            real_buildinfo.replace(
                b"buildenv = color", b"buildenv = !color"), "t")
    for bad in (
            real_buildinfo.replace(b"a" * 64, b"garbage"),
            real_buildinfo.replace(b"a" * 64, b"A" * 64),
            real_buildinfo.replace(b"a" * 64, b"a" * 63),
            real_buildinfo
            + b"pkgbuild_sha256sum = " + b"c" * 64 + b"\n"):
        try:
            extract_mod.normalized_buildinfo_digest(bad, "t")
        except extract_mod.ExtractError:
            pass
        else:
            raise AssertionError(
                f"bad pkgbuild_sha256sum accepted: {bad!r}")
    for bad in (
            good_buildinfo.replace(
                b"builddate = 1766000000",
                b"builddate = garbage"),
            good_buildinfo.replace(
                b"packager = Builder", b"packager = "),
            good_buildinfo.replace(
                b"builddir = /build", b"builddir = relative"),
            good_buildinfo + b"installed = \n",
            good_buildinfo + b"installed = \x01garbage\n"):
        try:
            extract_mod.normalized_buildinfo_digest(bad, "t")
        except extract_mod.ExtractError:
            pass
        else:
            raise AssertionError(
                f"bad buildinfo accepted: {bad!r}")
    # Rpm payload verification: dump digests are header
    # claims, verified against the cpio content under the
    # evidence cap. A lying digest, a missing payload
    # path, and a truncated payload refuse by name.
    def cpio_entry(name, content, mode=0o100644, ino=1,
                   nlink=1, rdev=(0, 0)):
        name_bytes = name.encode() + b"\0"
        fields = [ino, mode, 0, 0, nlink, 1766000000,
                  len(content), 0, 0, rdev[0], rdev[1],
                  len(name_bytes), 0]
        header = b"070701" + b"".join(
            b"%08x" % field for field in fields)
        blob = header + name_bytes
        blob += b"\0" * (-len(blob) % 4)
        blob += content + b"\0" * (-len(content) % 4)
        return blob

    def rpm_bytes(payload, compressor=b"gzip", files=None):
        # files: (path, flags, mode, size, link, digest)
        # header rows, emitted as the compressed-name
        # file list a real rpm carries.
        def header(tags):
            store = b""
            index = b""
            for tag, kind, value, count in tags:
                index += b"".join(
                    part.to_bytes(4, "big")
                    for part in (tag, kind, len(store), count))
                store += value
            return b"\x8e\xad\xe8\x01" + b"\0" * 4 \
                + len(tags).to_bytes(4, "big") \
                + len(store).to_bytes(4, "big") + index + store

        def strings(values):
            return b"".join(
                value.encode() + b"\0" for value in values)

        def ints(values, width):
            return b"".join(
                value.to_bytes(width, "big") for value in values)

        tags = [(1124, 6, b"cpio\0", 1),
                (1125, 6, compressor + b"\0", 1)]
        if files is not None:
            dirs = []
            for file_path, *_rest in files:
                directory = file_path.rsplit("/", 1)[0] + "/"
                if directory not in dirs:
                    dirs.append(directory)
            tags += [
                (1117, 8, strings([
                    file_path.rsplit("/", 1)[1]
                    for file_path, *_rest in files]), len(files)),
                (1118, 8, strings(dirs), len(dirs)),
                (1116, 4, ints([
                    dirs.index(
                        file_path.rsplit("/", 1)[0] + "/")
                    for file_path, *_rest in files], 4),
                 len(files)),
                (1037, 4, ints(
                    [row[1] for row in files], 4), len(files)),
                (1030, 3, ints(
                    [row[2] for row in files], 2), len(files)),
                (1028, 4, ints(
                    [row[3] for row in files], 4), len(files)),
                (1036, 8, strings(
                    [row[4] for row in files]), len(files)),
                (1035, 8, strings(
                    [row[5] for row in files]), len(files)),
                (1033, 3, ints(
                    [row[6] if len(row) > 6 else 0
                     for row in files], 2), len(files)),
            ]
            if any(len(row) > 7 for row in files):
                tags.append(
                    (1096, 4, ints(
                        [row[7] if len(row) > 7 else 0
                         for row in files], 4), len(files)))
        lead = b"\xed\xab\xee\xdb" + b"\0" * 92
        sig = header([])
        sig += b"\0" * (-len(sig) % 8)
        main = header(tags)
        if compressor == b"zstd":
            body = subprocess.run(
                ["zstd", "-c", "-q"], input=payload,
                capture_output=True, check=True).stdout
        else:
            body = gzip.compress(payload)
        return lead + sig + main + body

    hello = b"hello world\n"
    payload = cpio_entry("./usr/share/hello/hello.txt", hello) \
        + cpio_entry("./usr/share/hello/link", b"hello.txt",
                     mode=0o120777, ino=2) \
        + cpio_entry("TRAILER!!!", b"", mode=0, ino=0, nlink=1)
    dump = (
        "/usr/share/hello/hello.txt 12 1766000000 "
        + hashlib.sha256(hello).hexdigest()
        + " 0100644 root root 0 0 0 X\n"
        "/usr/share/hello/link 9 1766000000 " + "0" * 64
        + " 0120777 root root 0 0 0 hello.txt\n"
    )
    rpm_path = tmp / "hello-1.0-1.noarch.rpm"
    rpm_path.write_bytes(rpm_bytes(payload))
    extract_mod.verify_rpm_payload(rpm_path, dump)
    for bad_dump, want in (
            (dump.replace(hashlib.sha256(hello).hexdigest(),
                          "b" * 64), "digest"),
            (dump.splitlines()[0] + "\n", "do not match"),
            (dump.replace("hello.txt\n", "other.txt\n"),
             "symlink target"),
    ):
        try:
            extract_mod.verify_rpm_payload(rpm_path, bad_dump)
        except extract_mod.ExtractError as error:
            assert want in str(error), (want, error)
        else:
            raise AssertionError(f"lying dump accepted: {want}")
    rpm_path.write_bytes(rpm_bytes(payload[:100]))
    try:
        extract_mod.verify_rpm_payload(rpm_path, dump)
    except extract_mod.ExtractError as error:
        assert "truncated" in str(error), error
    else:
        raise AssertionError("truncated payload accepted")
    # %ghost paths ride the dump and header file list but
    # not the payload (the baselibs corpus shape is a
    # ghost symlink); a missing non-ghost, a lying ghost
    # row, and a ghost shipped in the payload refuse.
    ghost_target = "/etc/alternatives/hello.so.1"
    ghost_dump = dump + (
        "/usr/share/hello/ghost 11 1766000000 " + "0" * 64
        + " 0100644 root root 0 0 0 X\n"
        "/usr/share/hello/ghost-attr 0 1766000000 " + "0" * 64
        + " 0100000 root root 0 0 0 X\n"
        "/usr/share/hello/ghost-dev 0 1766000000 " + "0" * 64
        + " 020000 root root 0 0 261 X\n"
        "/usr/share/hello/ghost-fifo 0 1766000000 " + "0" * 64
        + " 010644 root root 0 0 0 X\n"
        f"/usr/lib/hello.so.1 {len(ghost_target)} 1766000000 "
        + "0" * 64
        + f" 0120777 root root 0 0 0 {ghost_target}\n"
    )
    ghost_files = [
        ("/usr/share/hello/hello.txt", 0, 0o100644, 12, "",
         hashlib.sha256(hello).hexdigest()),
        ("/usr/share/hello/link", 0, 0o120777, 9,
         "hello.txt", ""),
        ("/usr/share/hello/ghost", 64, 0o100644, 11, "", ""),
        ("/usr/share/hello/ghost-attr", 64, 0o100000, 0,
         "", ""),
        ("/usr/share/hello/ghost-dev", 64, 0o020000, 0,
         "", "", 261),
        ("/usr/share/hello/ghost-fifo", 64, 0o010644, 0,
         "", ""),
        ("/usr/lib/hello.so.1", 64, 0o120777,
         len(ghost_target), ghost_target, ""),
    ]
    rpm_path.write_bytes(rpm_bytes(payload, files=ghost_files))
    extract_mod.verify_rpm_payload(rpm_path, ghost_dump)
    if shutil.which("zstd"):
        # The actual binary compressor path, not gzip
        # bytes under a zstd header claim.
        rpm_path.write_bytes(rpm_bytes(
            payload, compressor=b"zstd", files=ghost_files))
        extract_mod.verify_rpm_payload(rpm_path, ghost_dump)
    missing_files = ghost_files + [
        ("/usr/share/hello/missing", 0, 0o100644, 3, "",
         "c" * 64)]
    missing_dump = ghost_dump + (
        "/usr/share/hello/missing 3 1766000000 " + "c" * 64
        + " 0100644 root root 0 0 0 X\n")
    rpm_path.write_bytes(
        rpm_bytes(payload, files=missing_files))
    try:
        extract_mod.verify_rpm_payload(rpm_path, missing_dump)
    except extract_mod.ExtractError as error:
        assert "dump-only ['usr/share/hello/missing']" \
            in str(error), error
    else:
        raise AssertionError("missing non-ghost accepted")
    rpm_path.write_bytes(rpm_bytes(payload, files=ghost_files))
    for bad_ghost, want in (
            (ghost_dump.replace(
                "/usr/share/hello/ghost 11 ",
                "/usr/share/hello/ghost 3 "), "ghost"),
            (ghost_dump.replace(
                "/usr/share/hello/ghost-attr 0 1766000000 "
                + "0" * 64 + " 0100000",
                "/usr/share/hello/ghost-attr 0 1766000000 "
                + "0" * 64 + " 0100644"), "ghost"),
            (ghost_dump.replace(
                ghost_target, "/etc/alternatives/other.so.1"),
             "ghost"),
    ):
        try:
            extract_mod.verify_rpm_payload(rpm_path, bad_ghost)
        except extract_mod.ExtractError as error:
            assert want in str(error), (want, error)
        else:
            raise AssertionError("lying ghost row accepted")
    ghost_payload = cpio_entry(
        "./usr/share/hello/hello.txt", hello) \
        + cpio_entry("./usr/share/hello/link", b"hello.txt",
                     mode=0o120777, ino=2) \
        + cpio_entry("./usr/share/hello/ghost", b"",
                     mode=0o100000, ino=3) \
        + cpio_entry("TRAILER!!!", b"", mode=0, ino=0,
                     nlink=1)
    rpm_path.write_bytes(
        rpm_bytes(ghost_payload, files=ghost_files))
    try:
        extract_mod.verify_rpm_payload(rpm_path, ghost_dump)
    except extract_mod.ExtractError as error:
        assert "payload-only ['usr/share/hello/ghost']" \
            in str(error), error
    else:
        raise AssertionError("ghost in payload accepted")
    # Hardlink grouping is encoded, not just verified: a
    # hardlinked pair and identical copies carry the same
    # eleven dump fields, so the twelfth field is the
    # evidence that tells them apart. Data rides one link.
    pair_dump = (
        "/usr/bin/a 12 1766000000 "
        + hashlib.sha256(hello).hexdigest()
        + " 0100644 root root 0 0 0 X\n"
        "/usr/bin/b 12 1766000000 "
        + hashlib.sha256(hello).hexdigest()
        + " 0100644 root root 0 0 0 X\n"
    )
    trailer = cpio_entry("TRAILER!!!", b"", mode=0, ino=0)
    hard_payload = cpio_entry(
        "./usr/bin/a", hello, ino=7, nlink=2) \
        + cpio_entry("./usr/bin/b", b"", ino=7, nlink=2) \
        + trailer
    rpm_path.write_bytes(rpm_bytes(hard_payload))
    augmented = extract_mod.verify_rpm_payload(
        rpm_path, pair_dump)
    assert augmented == pair_dump.replace(
        " X\n", " X h2:/usr/bin/a\n"), augmented
    copies_payload = cpio_entry("./usr/bin/a", hello, ino=7) \
        + cpio_entry("./usr/bin/b", hello, ino=8) + trailer
    rpm_path.write_bytes(rpm_bytes(copies_payload))
    augmented = extract_mod.verify_rpm_payload(
        rpm_path, pair_dump)
    assert augmented == pair_dump.replace(
        " X\n", " X -\n"), augmented
    # A singleton link count above one (the other link is
    # outside the package) still encodes; disagreeing
    # counts, a count below the group, data on two links,
    # and a zero inode refuse.
    rpm_path.write_bytes(rpm_bytes(
        cpio_entry("./usr/bin/a", hello, ino=7, nlink=3)
        + cpio_entry("./usr/bin/b", hello, ino=8) + trailer))
    augmented = extract_mod.verify_rpm_payload(
        rpm_path, pair_dump)
    assert " X h3:/usr/bin/a\n" in augmented, augmented
    assert augmented.endswith(" X -\n"), augmented
    for bad_payload, want in (
            (cpio_entry("./usr/bin/a", hello, ino=7, nlink=2)
             + cpio_entry("./usr/bin/b", b"", ino=7, nlink=3)
             + trailer, "link count"),
            (cpio_entry("./usr/bin/a", hello, ino=7, nlink=2)
             + cpio_entry("./usr/bin/b", hello, ino=7, nlink=2)
             + trailer, "multiple links"),
            (cpio_entry("./usr/bin/a", hello, ino=0, nlink=2)
             + cpio_entry("./usr/bin/b", b"", ino=0, nlink=2)
             + trailer, "no inode"),
            (cpio_entry("./usr/bin/a", hello, ino=7, nlink=0)
             + cpio_entry("./usr/bin/b", hello, ino=8)
             + trailer, "no link count")):
        rpm_path.write_bytes(rpm_bytes(bad_payload))
        try:
            extract_mod.verify_rpm_payload(rpm_path, pair_dump)
        except extract_mod.ExtractError as error:
            assert want in str(error), (want, error)
        else:
            raise AssertionError(
                f"bad hardlink group accepted: {want}")
    # Header FILEINODES cross-check the cpio grouping: a
    # header inode shared outside the group, or by a
    # ghost, refuses instead of encoding a guess.
    pair_files = [
        ("/usr/bin/a", 0, 0o100644, 12, "",
         hashlib.sha256(hello).hexdigest(), 0, 7),
        ("/usr/bin/b", 0, 0o100644, 12, "",
         hashlib.sha256(hello).hexdigest(), 0, 7),
    ]
    rpm_path.write_bytes(
        rpm_bytes(hard_payload, files=pair_files))
    augmented = extract_mod.verify_rpm_payload(
        rpm_path, pair_dump)
    assert "h2:/usr/bin/a" in augmented, augmented
    split_files = [
        pair_files[0],
        ("/usr/bin/b", 0, 0o100644, 12, "",
         hashlib.sha256(hello).hexdigest(), 0, 8),
    ]
    rpm_path.write_bytes(
        rpm_bytes(hard_payload, files=split_files))
    try:
        extract_mod.verify_rpm_payload(rpm_path, pair_dump)
    except extract_mod.ExtractError as error:
        assert "header file inodes" in str(error), error
    else:
        raise AssertionError("split header inodes accepted")
    ghost_link_files = pair_files + [
        ("/usr/bin/ghost", 64, 0o100644, 0, "", "", 0, 7)]
    rpm_path.write_bytes(
        rpm_bytes(hard_payload, files=ghost_link_files))
    try:
        extract_mod.verify_rpm_payload(
            rpm_path,
            pair_dump + "/usr/bin/ghost 0 1766000000 "
            + "0" * 64 + " 0100644 root root 0 0 0 X\n")
    except extract_mod.ExtractError as error:
        assert "hardlink" in str(error), error
    else:
        raise AssertionError("ghost hardlink accepted")
    # The CLI rewrites the dump with the encoded field,
    # and a refused rpm leaves the raw dump untouched.
    rpm_path.write_bytes(rpm_bytes(hard_payload))
    (tmp / "hardlink-cli").mkdir(exist_ok=True)
    dump_path = tmp / "hardlink-cli" / "pair.payload"
    dump_path.write_text(pair_dump)
    assert extract_mod.main(
        ["snapshot-extract.py", "--verify-rpm",
         str(rpm_path), str(dump_path)]) == 0
    assert dump_path.read_text() == pair_dump.replace(
        " X\n", " X h2:/usr/bin/a\n")
    dump_path.write_text(pair_dump)
    rpm_path.write_bytes(rpm_bytes(copies_payload[:100]))
    assert extract_mod.main(
        ["snapshot-extract.py", "--verify-rpm",
         str(rpm_path), str(dump_path)]) == 1
    assert dump_path.read_text() == pair_dump

finally:
    shutil.rmtree(tmp)

# The tar_model public pax seams: strict records for
# framed headers, the streaming record list (duplicates
# kept, malformed framing is None), and pending size
# judged as tarfile judges it.
sys.path.insert(0, str(HERE))
import tar_model


def _pax_record(keyword, value):
    body = keyword + b"=" + value + b"\n"
    length = len(body) + 2
    while len(str(length)) + 1 + len(body) != length:
        length = len(str(length)) + 1 + len(body)
    return str(length).encode() + b" " + body


_payload = (_pax_record(b"path", b"usr/bin/x")
            + _pax_record(b"size", b"42")
            + _pax_record(b"size", b"7"))
assert tar_model.pax_record_list(_payload) == [
    (b"path", b"usr/bin/x"), (b"size", b"42"),
    (b"size", b"7")]
assert tar_model.pax_record_list(_payload + b"\0" * 8) == \
    tar_model.pax_record_list(_payload)
assert tar_model.pax_record_list(b"") == []
for _bad in (b"9 path=x", b"99 path=x\n", b"x path=x\n",
             b"8 =x\n", b"7 pathx\n",
             b"2" * 21 + b" path=x\n"):
    assert tar_model.pax_record_list(_bad) is None, _bad
# Record-shaped text inside a value is not a record.
_comment = _pax_record(b"comment", b"30 size=999\n")
assert tar_model.pax_record_list(_comment) == [
    (b"comment", b"30 size=999\n")]
assert tar_model.pax_pending_size(
    tar_model.pax_record_list(_payload), False) == 7
assert tar_model.pax_pending_size(
    tar_model.pax_record_list(_comment), False) is None
assert tar_model.pax_pending_size(None, False) is None
assert tar_model.pax_pending_size(
    [(b"size", b"bogus")], False) == 0
for _records, _global in (
        ([(b"size", b"7")], True),
        ([(b"size", "-1".encode())], False),
        ([(b"size", "٧".encode())], False)):
    try:
        tar_model.pax_pending_size(_records, _global)
    except ValueError:
        pass
    else:
        raise AssertionError(
            f"pax_pending_size accepted {_records} {_global}")
# Strict seam: duplicates and trailing bytes refuse.
assert tar_model.parse_pax_records(
    "x", _pax_record(b"path", b"a")) == {"path": "a"}
for _bad in (_payload, _pax_record(b"path", b"a") + b"junk"):
    try:
        tar_model.parse_pax_records("x", _bad)
    except tar_model.TarError:
        pass
    else:
        raise AssertionError(f"parse_pax_records accepted {_bad!r}")
tar_model.validate_pax_keywords(
    "x", {"path": "a"}, tar_model.PAX_MEMBER_KEYWORDS, "member")
try:
    tar_model.validate_pax_keywords(
        "x", {"comment": "c"}, tar_model.PAX_MEMBER_KEYWORDS,
        "member")
except tar_model.TarError:
    pass
else:
    raise AssertionError("validate_pax_keywords accepted comment")
assert tar_model.ZERO_RUN.match(b"\0\0x").end() == 2

print("snapshot extract tests passed")
sys.exit(0)
