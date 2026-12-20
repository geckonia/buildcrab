#!/usr/bin/env python3
"""Regenerate or check the deb corpus .dsc + native tarball pairs.

Each corpus/deb/<package>/ holds the source tree under src/
and the checked-in upload pair <package>_1.0.dsc +
<package>_1.0.tar.xz beside it. The tarball is deterministic
(sorted entries, uid/gid 0, mtime 0) so regeneration is a
no-op diff when the source tree is unchanged, and the .dsc
checksums always name the tarball beside it. Editing a
source tree without regenerating is caught by --check,
which test-shims.sh runs: a stale .dsc would provision a
different corpus than the tree in review.

Usage: make-dsc.py [--check] [package ...]
With no packages, every corpus/deb/buildcrab-* directory.
Exit 0 when every pair is current (or was regenerated),
1 naming each stale or malformed pair otherwise.
"""

import hashlib
import io
import re
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERSION = "1.0"
PACKAGE_RE = re.compile(r"buildcrab-[a-z0-9-]+")


def tarball_bytes(src):
    """Deterministic .tar.xz of src/, entries under src/."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:xz", preset=6) as tar:
        entries = sorted(
            [src] + [path for path in src.rglob("*")],
            key=lambda path: path.relative_to(src.parent).as_posix(),
        )
        for path in entries:
            info = tar.gettarinfo(
                path, arcname=path.relative_to(src.parent).as_posix()
            )
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = 0
            # Modes normalized, not inherited from the checkout
            # umask: only the executable bit is corpus content
            # (debian/rules, maintainer scripts).
            if info.isdir():
                info.mode = 0o755
            elif info.isfile():
                info.mode = 0o755 if info.mode & 0o111 else 0o644
            info.pax_headers = {}
            info.linkname = ""
            if not (info.isdir() or info.isfile()):
                # A symlink/fifo/device in the source tree has
                # no deterministic corpus form; refuse by name
                # instead of embedding its link target or mode.
                raise ValueError(
                    f"source entry is not a regular file or "
                    f"directory: {path}"
                )
            if info.isfile():
                with open(path, "rb") as handle:
                    tar.addfile(info, handle)
            else:
                tar.addfile(info)
    return buffer.getvalue()


def control_fields(src):
    """(source fields, [(binary, architecture), ...]) from control."""
    text = (src / "debian" / "control").read_text()
    source = {}
    binaries = []
    paragraph = {}
    for line in text.splitlines() + [""]:
        if not line.strip():
            if "Source" in paragraph:
                source = paragraph
            elif "Package" in paragraph:
                binaries.append(
                    (paragraph["Package"], paragraph.get("Architecture", "all"))
                )
            paragraph = {}
        elif line[0] in " \t":
            continue
        elif ":" in line:
            key, value = line.split(":", 1)
            paragraph[key.strip()] = value.strip()
    if not source or not binaries:
        raise ValueError("debian/control lacks Source or Package paragraph")
    return source, binaries


def dsc_text(package, src, tarball):
    source, binaries = control_fields(src)
    if source["Source"] != package:
        raise ValueError(
            f"debian/control Source {source['Source']!r} != {package!r}"
        )
    name = f"{package}_{VERSION}.tar.xz"
    lines = [
        "Format: 3.0 (native)",
        f"Source: {package}",
        "Binary: " + ", ".join(binary for binary, _ in binaries),
        "Architecture: "
        + " ".join(sorted({arch for _, arch in binaries})),
        f"Version: {VERSION}",
        f"Maintainer: {source['Maintainer']}",
        f"Standards-Version: {source['Standards-Version']}",
        f"Build-Depends: {source['Build-Depends']}",
        "Package-List:",
    ]
    for binary, arch in binaries:
        lines.append(f" {binary} deb misc optional arch={arch}")
    for label, digest in (
        ("Checksums-Sha1", hashlib.sha1(tarball).hexdigest()),
        ("Checksums-Sha256", hashlib.sha256(tarball).hexdigest()),
        ("Files", hashlib.md5(tarball).hexdigest()),
    ):
        lines.append(f"{label}:")
        lines.append(f" {digest} {len(tarball)} {name}")
    return "\n".join(lines) + "\n"


def process(package, check):
    directory = HERE / package
    src = directory / "src"
    if directory.is_symlink() or src.is_symlink():
        print(f"make-dsc: {package}: corpus path is a symlink",
              file=sys.stderr)
        return False
    if not src.is_dir():
        print(f"make-dsc: {package}: no src/ tree", file=sys.stderr)
        return False
    try:
        tarball = tarball_bytes(src)
        dsc = dsc_text(package, src, tarball)
    except (OSError, ValueError, KeyError) as error:
        print(f"make-dsc: {package}: {error!r}", file=sys.stderr)
        return False
    tarball_path = directory / f"{package}_{VERSION}.tar.xz"
    dsc_path = directory / f"{package}_{VERSION}.dsc"
    if check:
        ok = True
        for path, want in ((tarball_path, tarball), (dsc_path, dsc.encode())):
            try:
                have = path.read_bytes()
            except OSError as error:
                print(f"make-dsc: {package}: {path.name} unreadable: {error!r}",
                      file=sys.stderr)
                ok = False
                continue
            if have != want:
                print(
                    f"make-dsc: {package}: {path.name} is stale; "
                    "rerun corpus/deb/make-dsc.py",
                    file=sys.stderr,
                )
                ok = False
        return ok
    tarball_path.write_bytes(tarball)
    dsc_path.write_text(dsc)
    print(f"make-dsc: {package}: wrote {dsc_path.name} + {tarball_path.name}")
    return True


def main(argv):
    check = False
    packages = []
    for arg in argv[1:]:
        if arg == "--check":
            check = True
        elif arg.startswith("-") or not PACKAGE_RE.fullmatch(arg):
            # Package names are path components under corpus/deb;
            # anything but a corpus name could write the pair
            # outside the tree in regenerate mode.
            print(f"make-dsc: not a corpus package name: {arg!r}",
                  file=sys.stderr)
            return 1
        else:
            packages.append(arg)
    if not packages:
        packages = sorted(
            path.name
            for path in HERE.glob("buildcrab-*")
            if path.is_dir() and not path.is_symlink()
        )
    if not packages:
        print("make-dsc: no deb corpus packages found", file=sys.stderr)
        return 1
    return 0 if all([process(package, check) for package in packages]) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
