#!/usr/bin/env python3
"""Regenerate or check the debtransform corpus tarballs.

Each buildcrab-transform-* package holds its upstream tree
under src/ and, for the quilt form, the debian archive tree
under debian-src/. The checked-in upload tarballs are
deterministic (sorted entries, uid/gid 0, mtime 0), so
regeneration is a no-op diff when a tree is unchanged and
--check catches a tree edited without regenerating, which
would provision a different corpus than the tree in review.
The template .dsc and overlay siblings are checked in
directly; make-dsc.py owns the native pairs only.

Usage: make-transform.py [--check] [package ...]
Exit 0 when every tarball is current (or was regenerated),
1 naming each stale or malformed package otherwise.
"""

import gzip
import io
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
# package -> [(tree, tarball, top directory in the tarball)]
PACKAGES = {
    "buildcrab-transform-diff": [
        ("src", "buildcrab-transform-diff-1.0.tar.gz",
         "buildcrab-transform-diff-1.0"),
    ],
    "buildcrab-transform-quilt": [
        ("src", "buildcrab-transform-quilt-1.0.tar.gz",
         "buildcrab-transform-quilt-1.0"),
        ("debian-src", "debian.tar.gz", None),
    ],
    "buildcrab-transform-archive": [
        ("src", "buildcrab-transform-archive-1.0.tar.gz",
         "buildcrab-transform-archive-1.0"),
    ],
}


def tarball_bytes(tree, top):
    """Deterministic .tar.gz of tree/, entries under top/.

    A top of None keeps the tree's own top-level entries
    (the debian archive carries debian/ itself).
    """
    buffer = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buffer,
                       mtime=0, compresslevel=6) as gz:
        with tarfile.open(fileobj=gz, mode="w") as tar:
            entries = sorted(
                [tree] + list(tree.rglob("*")),
                key=lambda path: path.relative_to(tree).as_posix(),
            )
            for path in entries:
                rel = path.relative_to(tree).as_posix()
                if top is None:
                    if rel == ".":
                        continue
                    arcname = rel
                else:
                    arcname = top if rel == "." else f"{top}/{rel}"
                info = tar.gettarinfo(path, arcname=arcname)
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                info.mtime = 0
                if info.isdir():
                    info.mode = 0o755
                elif info.isfile():
                    info.mode = 0o755 if info.mode & 0o111 else 0o644
                info.pax_headers = {}
                info.linkname = ""
                if not (info.isdir() or info.isfile()):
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


def process(package, check):
    directory = HERE / package
    if directory.is_symlink() or not directory.is_dir():
        print(f"make-transform: {package}: no package directory",
              file=sys.stderr)
        return False
    ok = True
    for tree_name, tarball_name, top in PACKAGES[package]:
        tree = directory / tree_name
        tarball_path = directory / tarball_name
        if tree.is_symlink() or not tree.is_dir():
            print(f"make-transform: {package}: no {tree_name}/ tree",
                  file=sys.stderr)
            ok = False
            continue
        if tarball_path.is_symlink() or (
            tarball_path.exists() and not tarball_path.is_file()
        ):
            print(f"make-transform: {package}: {tarball_name} is "
                  "not a regular file", file=sys.stderr)
            ok = False
            continue
        try:
            want = tarball_bytes(tree, top)
        except (OSError, ValueError) as error:
            print(f"make-transform: {package}: {error!r}",
                  file=sys.stderr)
            ok = False
            continue
        if check:
            try:
                have = tarball_path.read_bytes()
            except OSError as error:
                print(f"make-transform: {package}: {tarball_name} "
                      f"unreadable: {error!r}", file=sys.stderr)
                ok = False
                continue
            if have != want:
                print(f"make-transform: {package}: {tarball_name} "
                      "is stale; rerun corpus/deb/make-transform.py",
                      file=sys.stderr)
                ok = False
        else:
            tarball_path.write_bytes(want)
            print(f"make-transform: {package}: wrote {tarball_name}")
    return ok


def main(argv):
    check = False
    packages = []
    for arg in argv[1:]:
        if arg == "--check":
            check = True
        elif arg in PACKAGES:
            packages.append(arg)
        else:
            print(f"make-transform: not a transform corpus "
                  f"package: {arg!r}", file=sys.stderr)
            return 1
    if not packages:
        packages = sorted(PACKAGES)
    return 0 if all([process(p, check) for p in packages]) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
