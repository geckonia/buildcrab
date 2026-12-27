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
# Stock-shape packages owned by make-stock.py.
STOCK_SHAPES = {
    "buildcrab-quilt",
    "buildcrab-component",
    "buildcrab-diff",
    "buildcrab-clearsigned",
    "buildcrab-buildscript",
    "buildcrab-baselibs",
}
PACKAGE_RE = re.compile(r"buildcrab-[a-z0-9-]+")
# Tokens interpolated into the .dsc Package-List/Binary/
# Architecture lines: one validated token each, so a
# space or punctuation in control cannot forge extra
# Package-List fields or a second architecture.
BINARY_PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9+.-]*")
SECTION_RE = re.compile(r"(?:[a-z][a-z0-9-]*/)?[a-z0-9][a-z0-9-]*")
PRIORITIES = {"required", "important", "standard", "optional",
              "extra"}
ARCHITECTURE_RE = re.compile(r"[a-z0-9][a-z0-9-]*")
FIELD_RE = re.compile(r"[A-Za-z][A-Za-z0-9-]*")
# Debian field names are case-insensitive; the canonical
# spelling is the one mapping duplicate detection,
# paragraph classification, and validation all share, so
# a lowercase section: cannot hide beside Section:.
CANONICAL_FIELDS = {
    "source": "Source",
    "package": "Package",
    "maintainer": "Maintainer",
    "standards-version": "Standards-Version",
    "build-depends": "Build-Depends",
    "build-depends-indep": "Build-Depends-Indep",
    "build-depends-arch": "Build-Depends-Arch",
    "section": "Section",
    "priority": "Priority",
    "architecture": "Architecture",
    "description": "Description",
    "homepage": "Homepage",
}


def canonical_field(key):
    """Canonical Debian field name for key, or None."""
    if not FIELD_RE.fullmatch(key):
        return None
    return CANONICAL_FIELDS.get(
        key.lower(),
        "-".join(
            part[:1].upper() + part[1:].lower()
            for part in key.split("-")
        ),
    )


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
    """(source fields, [binary fields, ...]) from control.

    Folded continuation lines unfold into their field
    (whitespace collapsed): dropping them silently omits
    folded Build-Depends from the uploaded .dsc. Duplicate
    fields and malformed lines refuse instead of one
    spelling silently winning.
    """
    text = (src / "debian" / "control").read_text()
    source = {}
    binaries = []
    paragraph = {}
    last_key = None
    for line in text.splitlines() + [""]:
        if line.startswith("#"):
            # A column-one comment is not a field, however
            # many colons it carries, and not a paragraph
            # break either: continuation context survives
            # it, as dpkg's parser keeps it.
            continue
        if not line.strip():
            if "Source" in paragraph and "Package" in paragraph:
                # A paragraph naming both is neither shape:
                # classifying it as the source paragraph
                # silently drops the Package field from the
                # .dsc instead of refusing the malformed
                # control.
                raise ValueError(
                    "debian/control paragraph carries both "
                    "Source and Package"
                )
            if "Source" in paragraph:
                if source:
                    raise ValueError(
                        "debian/control has two Source paragraphs"
                    )
                source = paragraph
            elif "Package" in paragraph:
                binaries.append(paragraph)
            elif paragraph:
                raise ValueError(
                    "debian/control paragraph lacks Source/Package"
                )
            paragraph = {}
            last_key = None
        elif line[0] in " \t":
            if last_key is None:
                raise ValueError(
                    "debian/control continuation without a field"
                )
            paragraph[last_key] = " ".join(
                (paragraph[last_key] + " " + line.strip()).split()
            )
        elif ":" in line:
            raw_key, value = line.split(":", 1)
            key = canonical_field(raw_key.strip())
            if key is None or key in paragraph:
                raise ValueError(
                    "debian/control duplicate or malformed "
                    f"field {raw_key.strip()!r}"
                )
            paragraph[key] = value.strip()
            last_key = key
        else:
            raise ValueError(f"debian/control malformed line {line!r}")
    if not source or not binaries:
        raise ValueError("debian/control lacks Source or Package paragraph")
    names = [binary["Package"] for binary in binaries]
    if len(set(names)) != len(names):
        raise ValueError(
            f"debian/control duplicate binary paragraph: {names!r}"
        )
    for paragraph in [source] + binaries:
        section = paragraph.get("Section")
        if section is not None and not SECTION_RE.fullmatch(section):
            raise ValueError(
                f"debian/control Section is not one token: "
                f"{section!r}"
            )
        priority = paragraph.get("Priority")
        if priority is not None and priority not in PRIORITIES:
            raise ValueError(
                f"debian/control Priority is not a Debian "
                f"priority: {priority!r}"
            )
    for binary in binaries:
        if not BINARY_PACKAGE_RE.fullmatch(binary["Package"]):
            raise ValueError(
                f"debian/control Package is not one token: "
                f"{binary['Package']!r}"
            )
        architecture = binary.get("Architecture", "all")
        tokens = architecture.split(" ")
        if not tokens or any(
            not ARCHITECTURE_RE.fullmatch(token) for token in tokens
        ) or len(set(tokens)) != len(tokens):
            raise ValueError(
                f"debian/control Architecture is not a token "
                f"list: {architecture!r}"
            )
    return source, binaries


def changelog_version(package, src):
    """The version debian/changelog names for this package.

    The pair filenames and corpus.sh recipe names carry
    VERSION, so a changelog naming another version is
    drift to reject by name, never a pair regenerated
    with contradictory metadata.
    """
    text = (src / "debian" / "changelog").read_text()
    first = text.splitlines()[0] if text.splitlines() else ""
    match = re.fullmatch(
        r"([a-z0-9][a-z0-9+.-]*) \(([^()\s]+)\) \S+; urgency=\S+",
        first,
    )
    if match is None:
        raise ValueError(
            f"debian/changelog first line malformed: {first!r}"
        )
    name, version = match.groups()
    if name != package:
        raise ValueError(
            f"debian/changelog source {name!r} != {package!r}"
        )
    if version != VERSION:
        raise ValueError(
            f"debian/changelog version {version!r} != corpus "
            f"version {VERSION!r}; update VERSION, corpus.sh "
            "recipe/file names, and the pair together"
        )
    return version


def dsc_text(package, src, tarball):
    # The pair is a native archive and descriptor: a
    # source format naming another shape (3.0 (quilt))
    # is drift to refuse, never a native .dsc emitted
    # over it.
    format_text = (
        src / "debian" / "source" / "format"
    ).read_text().strip()
    if format_text != "3.0 (native)":
        raise ValueError(
            f"debian/source/format {format_text!r} is not "
            "'3.0 (native)'"
        )
    source, binaries = control_fields(src)
    # Every source field the .dsc carries is validated
    # before it is indexed: a missing or empty one is a
    # named refusal naming debian/control and the field,
    # never a bare KeyError or an empty .dsc line.
    for field in ("Source", "Maintainer",
                  "Standards-Version", "Build-Depends"):
        if not source.get(field):
            raise ValueError(
                f"debian/control source paragraph lacks "
                f"required field {field}"
            )
    if source["Source"] != package:
        raise ValueError(
            f"debian/control Source {source['Source']!r} != {package!r}"
        )
    version = changelog_version(package, src)
    name = f"{package}_{version}.tar.xz"
    lines = [
        "Format: 3.0 (native)",
        f"Source: {package}",
        "Binary: " + ", ".join(b["Package"] for b in binaries),
        "Architecture: "
        + " ".join(sorted({
            token
            for b in binaries
            for token in b.get("Architecture", "all").split(" ")
        })),
        f"Version: {version}",
        f"Maintainer: {source['Maintainer']}",
        f"Standards-Version: {source['Standards-Version']}",
        f"Build-Depends: {source['Build-Depends']}",
        "Package-List:",
    ]
    for binary in binaries:
        # Section/Priority: the binary paragraph overrides
        # the source paragraph; neither is hardcoded.
        section = binary.get("Section", source.get("Section"))
        priority = binary.get("Priority", source.get("Priority"))
        if not section or not priority:
            raise ValueError(
                f"debian/control binary {binary['Package']!r} "
                "lacks Section/Priority in its paragraph and "
                "the source paragraph"
            )
        # Package-List arch is one field: a multi-arch
        # stanza encodes comma-separated, never a second
        # space-separated field.
        arch_value = ",".join(
            binary.get("Architecture", "all").split(" ")
        )
        lines.append(
            f" {binary['Package']} deb {section} {priority} "
            f"arch={arch_value}"
        )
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
    # The pair is checked-in regular files: a symlinked (or
    # otherwise non-regular) pair path is refused before
    # either mode touches it, so regeneration never writes
    # through a link outside the corpus tree and --check
    # never passes on a target's content.
    for path in (tarball_path, dsc_path):
        if path.is_symlink() or (path.exists()
                                 and not path.is_file()):
            print(f"make-dsc: {package}: {path.name} is not "
                  "a regular file", file=sys.stderr)
            return False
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
        elif arg.startswith("buildcrab-transform-"):
            # Owned by make-transform.py; refuse by name
            # instead of judging a template as a native pair.
            print(f"make-dsc: {arg!r} is a debtransform "
                  "package; use make-transform.py",
                  file=sys.stderr)
            return 1
        elif arg in STOCK_SHAPES:
            # Owned by make-stock.py; refuse by name instead
            # of judging a stock shape as a native pair.
            print(f"make-dsc: {arg!r} is a stock-shape "
                  "package; use make-stock.py",
                  file=sys.stderr)
            return 1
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
        # The debtransform packages carry a template .dsc
        # and sibling overlays, not a native pair;
        # make-transform.py owns their tarballs. The
        # stock-shape packages are make-stock.py's.
        packages = sorted(
            path.name
            for path in HERE.glob("buildcrab-*")
            if path.is_dir() and not path.is_symlink()
            and not path.name.startswith("buildcrab-transform-")
            and path.name not in STOCK_SHAPES
        )
    if not packages:
        print("make-dsc: no deb corpus packages found", file=sys.stderr)
        return 1
    return 0 if all([process(package, check) for package in packages]) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
