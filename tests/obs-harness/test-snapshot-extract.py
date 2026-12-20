#!/usr/bin/env python3
"""Unit checks for snapshot-extract.py against fabricated binaries.

The extractor is the evidence-integrity boundary: container
members it cannot encode refuse by name instead of dropping
silently (duplicate/extra ar members, wrong debian-binary,
trailing garbage, symlinked control members, duplicate
.PKGINFO), payload rows encode entry type and device
numbers, paths with spaces percent-encode, and every
failure is a named nonzero exit with no partial pair and
no hang on a FIFO. Run by the obs-harness CI job before
the stack stand-up; no OBS needed.
"""

import hashlib
import importlib.util
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "snapshot_extract", HERE / "snapshot-extract.py"
)
extract_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(extract_mod)

CTRL = b"Package: buildcrab-hello\nVersion: 1.0\nArchitecture: all\n"
PKGINFO = b"pkgname = buildcrab-hello\npkgver = 1.0-1\narch = any\n"


def tar_bytes(members, mode="w:xz"):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as tar:
        for name, data, typ, link, dev in members:
            info = tarfile.TarInfo(name)
            info.mode = 0o755 if typ == tarfile.DIRTYPE else 0o644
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


def member(name, data=b"", typ=tarfile.REGTYPE, link="", dev=None):
    return (name, data, typ, link, dev)


def ar(members):
    out = b"!<arch>\n"
    for name, data in members:
        header = (
            f"{name:<16}{0:<12}{0:<6}{0:<6}{0o100644:<8}"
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


def arch(members, mode="w:gz"):
    return tar_bytes(members, mode=mode)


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
    assert f"Control-File: postinst {digest}" in meta, meta
    assert rows == [
        "/usr/share/buildcrab-hello/hello.txt f 3 0644 "
        + hashlib.sha256(b"hi\n").hexdigest()
    ], rows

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
    assert "/usr/share/x/hello%20world.txt f 3 0644 " in \
        by_path["/usr/share/x/hello%20world.txt"], rows
    assert by_path["/usr/share/x/link"].endswith(
        " l 0 0644 - hello%20world.txt"), rows
    assert by_path["/usr/share/x/hard"].split()[1] == "h", rows
    assert by_path["/usr/share/x/fifo"].split()[1] == "p", rows
    assert by_path["/usr/share/x/null"].endswith(" c 0 0644 - 1,3"), rows
    assert by_path["/usr/share/x/zero"].endswith(" c 0 0644 - 1,5"), rows
    assert by_path["/usr/share/x/sda"].endswith(" b 0 0644 - 8,0"), rows
    assert len(set(rows)) == len(rows), rows

    # Arch: duplicate metadata, symlinked metadata, and
    # unmodelled dotfile members refuse; .MTREE/.BUILDINFO
    # are the only skipped members and must be regular.
    payload = [member("usr/share/buildcrab-hello/hello.txt", b"hi\n")]
    meta, rows = extract_bytes(
        "clean.pkg.tar.gz",
        arch([member(".PKGINFO", PKGINFO),
              member(".INSTALL", b"post_install() { :; }\n"),
              member(".MTREE", b"#mtree"),
              member(".BUILDINFO", b"builddir = /x")] + payload),
    )
    assert "pkgname = buildcrab-hello" in meta, meta
    assert "install-script = " in meta, meta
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

    # Flatpak ostree rows: path is the remainder (spaces
    # survive, percent-encoded), symlink target follows the
    # one separator, directory dirmeta checksum is dropped.
    checksum = "a" * 64
    dirmeta = "b" * 64
    listing = (
        f"d00755 0 0 0 {checksum} {dirmeta} /\n"
        f"d00755 0 0 0 {checksum} {dirmeta} /files\n"
        f"-00644 0 0 3 {checksum} /files/hello world.txt\n"
        f"l00777 0 0 15 {checksum} /files/link -> hello world.txt\n"
    )
    rows = extract_mod.flatpak_rows(listing)
    assert rows == [
        "/ d 0 0755 -",
        "/files d 0 0755 -",
        f"/files/hello%20world.txt f 3 0644 {checksum}",
        "/files/link l 0 0777 - hello%20world.txt",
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
    ):
        try:
            extract_mod.flatpak_rows(bad)
        except extract_mod.ExtractError:
            pass
        else:
            raise AssertionError(f"ostree rows accepted: {bad!r}")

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
    # Garbage and unsupported suffix stay named refusals.
    junk = tmp / "junk.deb"
    junk.write_bytes(b"junk")
    proc = run_extract([str(junk), str(tmp / "m"), str(tmp / "p")])
    assert proc.returncode == 1 and "not an ar archive" in proc.stderr
    junk_apk = tmp / "junk.apk"
    junk_apk.write_bytes(b"junk")
    proc = run_extract([str(junk_apk), str(tmp / "m"), str(tmp / "p")])
    assert proc.returncode == 1
    assert "unsupported binary format" in proc.stderr, proc.stderr
    assert not (tmp / "m").exists() and not (tmp / "p").exists()
finally:
    shutil.rmtree(tmp)

print("snapshot extract tests passed")
sys.exit(0)
