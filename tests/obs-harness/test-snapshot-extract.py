#!/usr/bin/env python3
"""Unit checks for snapshot-extract.py against fabricated binaries.

The extractor is the evidence-integrity boundary: container
members it cannot encode refuse by name instead of dropping
silently (duplicate/extra ar members, wrong debian-binary,
trailing garbage, symlinked control members, duplicate
.PKGINFO), meta encoding is total (framed primary with
mode and digest, percent-encoded member names, strict
UTF-8 -- a mode difference, invalid bytes, or a crafted
member name cannot collide with another artifact), payload
rows encode entry type and device numbers, paths with
spaces percent-encode, and every failure is a named
nonzero exit with no partial pair -- including a failure
at the second replace, which rolls the first target back
-- and no hang on a FIFO. Run by the obs-harness CI job
before the stack stand-up; no OBS needed.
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
        for name, data, typ, link, dev, member_mode in members:
            info = tarfile.TarInfo(name)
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
           mode=None):
    return (name, data, typ, link, dev, mode)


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
    assert f"Control-File: postinst 0644 {digest}" in meta, meta
    assert meta.startswith(
        f"Control-Meta: {len(CTRL)} 0644 "
        f"{hashlib.sha256(CTRL).hexdigest()}\n"
    ), meta
    for ar_name in ("control.tar.xz", "data.tar.xz", "debian-binary"):
        assert f"Ar-Member: {ar_name} 0644" in meta, meta
    assert rows == [
        "/usr/share/buildcrab-hello/hello.txt f 3 0644 "
        + hashlib.sha256(b"hi\n").hexdigest()
    ], rows

    # Meta encoding is total: mode differences diff, invalid
    # UTF-8 refuses instead of collapsing through replacement
    # characters, and a crafted member name percent-encodes
    # instead of forging an evidence line.
    meta_755, _ = extract_bytes("m.deb", deb(control=[
        member("./control", CTRL),
        member("./postinst", b"#!/bin/sh\n", mode=0o755),
    ]))
    assert meta_755 != meta, meta_755
    assert "Control-File: postinst 0755" in meta_755, meta_755
    meta_ctrl_755, _ = extract_bytes("m.deb", deb(control=[
        member("./control", CTRL, mode=0o755),
        member("./postinst", b"#!/bin/sh\n"),
    ]))
    assert meta_ctrl_755 != meta, meta_ctrl_755
    assert meta_ctrl_755.startswith(
        f"Control-Meta: {len(CTRL)} 0755 "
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
    assert "Control-File: . 0700 -" in root_meta, root_meta
    assert "/ d 0 0755 -" in root_rows, root_rows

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
    assert meta.startswith(
        f"pkginfo = {len(PKGINFO)} 0644 "
        f"{hashlib.sha256(PKGINFO).hexdigest()}\n"
    ), meta
    install_digest = hashlib.sha256(
        b"post_install() { :; }\n"
    ).hexdigest()
    assert f"install-script = 0644 {install_digest}" in meta, meta
    assert "skipped-member = .BUILDINFO 0644" in meta, meta
    assert "skipped-member = .MTREE 0644" in meta, meta
    # Mode evidence: .INSTALL, .PKGINFO, and skipped-member
    # modes diff; invalid UTF-8 .PKGINFO refuses.
    meta_install_755, _ = extract_bytes(
        "m.pkg.tar.gz",
        arch([member(".PKGINFO", PKGINFO),
              member(".INSTALL", b"post_install() { :; }\n",
                     mode=0o755)] + payload),
    )
    assert "install-script = 0755" in meta_install_755
    assert meta_install_755 != meta
    meta_pkginfo_755, _ = extract_bytes(
        "m.pkg.tar.gz",
        arch([member(".PKGINFO", PKGINFO, mode=0o755)] + payload),
    )
    assert meta_pkginfo_755.startswith(
        f"pkginfo = {len(PKGINFO)} 0755 "
    ), meta_pkginfo_755
    meta_mtree_755, _ = extract_bytes(
        "m.pkg.tar.gz",
        arch([member(".PKGINFO", PKGINFO),
              member(".MTREE", b"#mtree", mode=0o755)] + payload),
    )
    assert "skipped-member = .MTREE 0755" in meta_mtree_755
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
    payload_dir = tmp / "pair.payload"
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
                                   payload_out, ["/x f 0 0644 -"])
        except extract_mod.ExtractError as error:
            assert "injected" in str(error), error
        else:
            raise AssertionError("write_pair accepted injected failure")
    finally:
        os.replace = real_replace
    assert meta_out.read_text() == "old meta\n", meta_out.read_text()
    assert payload_out.read_text() == "old payload\n"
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
                                   fresh_payload, ["/x f 0 0644 -"])
        except extract_mod.ExtractError:
            pass
        else:
            raise AssertionError("write_pair accepted injected failure")
    finally:
        os.replace = real_replace
    assert not fresh_meta.exists() and not fresh_payload.exists()
    assert not list(tmp.glob("*.tmp")) and not list(tmp.glob("*.bak")), \
        list(tmp.iterdir())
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
