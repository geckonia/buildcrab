#!/usr/bin/env python3
"""Regenerate or check the stock-shape deb corpus packages.

Each package holds its source tree under src/ and the
checked-in upload set beside it: the quilt orig/debian
tarballs, the quilt component orig tarball set, the 1.0
orig tarball plus diff, the clearsigned
native pair, and the native pairs the build.script and
baselibs-deb.conf siblings sit beside. Archives are
deterministic (sorted entries, uid/gid 0, mtime 0) so
regeneration is a no-op diff when a source tree is
unchanged, and the .dsc checksums always name the files
beside it. Editing a source tree without regenerating is
caught by --check, which test-shims.sh runs.

Usage: make-stock.py [--check] [package ...]
Exit 0 when every upload set is current (or was
regenerated), 1 naming each stale or malformed set.
"""

import difflib
import gzip
import hashlib
import io
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

# package -> (format, version)
SHAPES = {
    "buildcrab-quilt": ("3.0 (quilt)", "1.0-1"),
    "buildcrab-component": ("3.0 (quilt)", "1.0-1"),
    "buildcrab-diff": ("1.0", "1.0-1"),
    "buildcrab-clearsigned": ("3.0 (native)", "1.0"),
    "buildcrab-buildscript": ("3.0 (native)", "1.0"),
    "buildcrab-baselibs": ("3.0 (native)", "1.0"),
}


def tarball_bytes(entries, mode):
    """Deterministic tarball of (arcname, path) entries.

    A path of None is a directory entry. Modes keep only
    the executable bit, as in make-dsc.py.
    """
    buffer = io.BytesIO()
    # Gzip through gzip_bytes (mtime 0): tarfile's w:gz
    # stamps the wall clock into the header, so the
    # checked-in set could never pass --check twice.
    tar_mode = "w" if mode == "w:gz" else mode
    with tarfile.open(fileobj=buffer, mode=tar_mode) as tar:
        for arcname, path in sorted(entries):
            info = tarfile.TarInfo(arcname)
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = 0
            if path is None:
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                tar.addfile(info)
            else:
                data = path.read_bytes()
                info.size = len(data)
                info.mode = 0o755 if path.stat().st_mode & 0o111 else 0o644
                tar.addfile(info, io.BytesIO(data))
    if mode == "w:gz":
        return gzip_bytes(buffer.getvalue())
    return buffer.getvalue()


def gzip_bytes(data):
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", mtime=0) as stream:
        stream.write(data)
    return buffer.getvalue()


def tree_entries(src, prefix, skip_debian=False):
    entries = [(prefix, None)]
    for path in sorted(src.rglob("*")):
        relative = path.relative_to(src).as_posix()
        if skip_debian and (relative == "debian" or relative.startswith("debian/")):
            continue
        entries.append(
            (f"{prefix}/{relative}", path if path.is_file() else None)
        )
    return entries


def control_fields(src):
    """(source fields, binary names) from debian/control."""
    text = (src / "debian" / "control").read_text()
    paragraphs = text.strip().split("\n\n")
    source = {}
    for line in paragraphs[0].splitlines():
        key, _, value = line.partition(":")
        source[key.strip()] = value.strip()
    binaries = []
    for paragraph in paragraphs[1:]:
        for line in paragraph.splitlines():
            if line.startswith("Package:"):
                binaries.append(line.partition(":")[2].strip())
    return source, binaries


def dsc_text(package, src, format_name, version, files):
    source, binaries = control_fields(src)
    if source.get("Source") != package or not binaries:
        raise ValueError(f"debian/control does not name {package}")
    lines = [
        f"Format: {format_name}",
        f"Source: {package}",
        "Binary: " + ", ".join(binaries),
        "Architecture: all",
        f"Version: {version}",
        f"Maintainer: {source['Maintainer']}",
        f"Standards-Version: {source['Standards-Version']}",
        f"Build-Depends: {source['Build-Depends']}",
        "Package-List:",
    ]
    for binary in binaries:
        lines.append(f" {binary} deb misc optional arch=all")
    for label, digest in (
        ("Checksums-Sha1", hashlib.sha1),
        ("Checksums-Sha256", hashlib.sha256),
        ("Files", hashlib.md5),
    ):
        lines.append(f"{label}:")
        for name, data in files:
            lines.append(f" {digest(data).hexdigest()} {len(data)} {name}")
    return "\n".join(lines) + "\n"


def upload_set(package):
    """(filename, bytes) list for the package upload set."""
    format_name, version = SHAPES[package]
    src = HERE / package / "src"
    if not src.is_dir():
        raise ValueError("no src/ tree")
    changelog = (src / "debian" / "changelog").read_text().splitlines()[0]
    if not changelog.startswith(f"{package} ({version}) "):
        raise ValueError(f"debian/changelog does not name {package} {version}")
    upstream = version.rsplit("-", 1)[0]
    if format_name == "3.0 (quilt)":
        # The component package carries its data/ tree in
        # the component orig tarball, not the main orig:
        # dpkg-source extracts it into data/ beside the
        # main tree, so the source tree on disk is the
        # extracted shape and the upload set splits it.
        component = package == "buildcrab-component"
        orig_entries = [
            entry
            for entry in tree_entries(
                src, f"{package}-{upstream}", skip_debian=True
            )
            if not component
            or not (
                entry[0] == f"{package}-{upstream}/data"
                or entry[0].startswith(
                    f"{package}-{upstream}/data/"
                )
            )
        ]
        orig = tarball_bytes(orig_entries, "w:gz")
        debian = tarball_bytes(
            tree_entries(src / "debian", "debian"), "w:gz"
        )
        files = [(f"{package}_{upstream}.orig.tar.gz", orig)]
        if component:
            files.append(
                (
                    f"{package}_{upstream}.orig-data.tar.gz",
                    tarball_bytes(
                        tree_entries(src / "data", "data"), "w:gz"
                    ),
                )
            )
        files.append(
            (f"{package}_{version}.debian.tar.gz", debian)
        )
    elif format_name == "1.0":
        orig = tarball_bytes(
            tree_entries(src, f"{package}-{upstream}", skip_debian=True), "w:gz"
        )
        diff_lines = []
        for path in sorted((src / "debian").rglob("*")):
            if not path.is_file():
                continue
            relative = path.relative_to(src).as_posix()
            body = path.read_text().splitlines(keepends=True)
            diff_lines.extend(
                difflib.unified_diff(
                    [],
                    body,
                    fromfile=f"{package}-{upstream}.orig/{relative}",
                    tofile=f"{package}-{upstream}/{relative}",
                )
            )
        files = [
            (f"{package}_{upstream}.orig.tar.gz", orig),
            (
                f"{package}_{version}.diff.gz",
                gzip_bytes("".join(diff_lines).encode()),
            ),
        ]
    else:
        tarball = tarball_bytes(tree_entries(src, "src"), "w:xz")
        files = [(f"{package}_{version}.tar.xz", tarball)]
    dsc = dsc_text(package, src, format_name, version, files)
    if package == "buildcrab-clearsigned":
        dsc = (
            "-----BEGIN PGP SIGNED MESSAGE-----\n"
            "Hash: SHA256\n"
            "\n"
            + dsc
            + "-----BEGIN PGP SIGNATURE-----\n"
            "\n"
            "iQEcBAABCgAGBQJexample\n"
            "=abcd\n"
            "-----END PGP SIGNATURE-----\n"
        )
    return [(f"{package}_1.0.dsc", dsc.encode())] + files


def process(package, check):
    directory = HERE / package
    try:
        files = upload_set(package)
    except (OSError, ValueError, KeyError) as error:
        print(f"make-stock: {package}: {error!r}", file=sys.stderr)
        return False
    ok = True
    for name, want in files:
        path = directory / name
        if path.is_symlink() or (path.exists() and not path.is_file()):
            print(
                f"make-stock: {package}: {name} is not a regular file",
                file=sys.stderr,
            )
            return False
        if check:
            have = path.read_bytes() if path.exists() else None
            if have != want:
                print(
                    f"make-stock: {package}: {name} is stale; "
                    "rerun corpus/deb/make-stock.py",
                    file=sys.stderr,
                )
                ok = False
        else:
            path.write_bytes(want)
            print(f"make-stock: {package}: wrote {name}")
    return ok


def main(argv):
    check = False
    packages = []
    for arg in argv[1:]:
        if arg == "--check":
            check = True
        elif arg in SHAPES:
            packages.append(arg)
        else:
            print(f"make-stock: not a stock-shape package: {arg!r}", file=sys.stderr)
            return 1
    if not packages:
        packages = sorted(SHAPES)
    return 0 if all([process(package, check) for package in packages]) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
