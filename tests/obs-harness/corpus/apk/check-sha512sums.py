#!/usr/bin/env python3
"""Check the apk corpus APKBUILD sha512sums for drift.

Each corpus/apk/<package>/APKBUILD embeds a SHA512 for
every local source beside it; install scripts are sources
too, as abuild refuses a sha512sums entry missing from
$source. Editing
a file without refreshing its digest provisions a corpus
abuild refuses at checksum verification, discovered only
by a live build; this catches the stale digest locally,
the same stale-pair shape make-dsc.py --check catches
for deb and check-srcinfo.py for arch. Only the corpus
shape is modelled (plain source=/install=/sha512sums=
assignments naming local files); anything else fails
closed naming the piece.

Usage: check-sha512sums.py [--check] [package ...]
With no packages, every corpus/apk/buildcrab-* directory.
Exit 0 when every digest agrees, 1 naming each drift.
"""

import hashlib
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PACKAGE_RE = re.compile(r"buildcrab-[a-z0-9-]+")
ASSIGNMENT_RE = re.compile(
    r'^(source|install|sha512sums)="([^"]*)"$', re.MULTILINE
)
ENTRY_RE = re.compile(r"([0-9a-f]{128})  (\S+)")


def check(package):
    directory = HERE / package
    apkbuild = directory / "APKBUILD"
    if directory.is_symlink() or not apkbuild.is_file():
        print(f"check-sha512sums: {package}: no APKBUILD",
              file=sys.stderr)
        return False
    text = apkbuild.read_text()
    fields = {}
    ok = True
    for key, value in ASSIGNMENT_RE.findall(text):
        if key in fields:
            print(
                f"check-sha512sums: {package}: duplicate "
                f"{key} assignment",
                file=sys.stderr,
            )
            ok = False
        fields[key] = value
    for key in ("source", "sha512sums"):
        if key not in fields:
            print(
                f"check-sha512sums: {package}: no modelled "
                f"{key} assignment",
                file=sys.stderr,
            )
            ok = False
    if not ok:
        return False
    named = fields["source"].split()
    install = fields.get("install", "").split()
    for name in named + install:
        if "://" in name or "/" in name or name in (".", ".."):
            print(
                f"check-sha512sums: {package}: unmodelled "
                f"source/install name {name!r}",
                file=sys.stderr,
            )
            ok = False
    for name in sorted(
        {name for name in named if named.count(name) > 1}
    ):
        print(
            f"check-sha512sums: {package}: duplicate "
            f"source entry {name}",
            file=sys.stderr,
        )
        ok = False
    for name in sorted(set(install) - set(named)):
        print(
            f"check-sha512sums: {package}: install "
            f"script {name} is not in source",
            file=sys.stderr,
        )
        ok = False
    entries = {}
    for line in fields["sha512sums"].splitlines():
        if not line.strip():
            continue
        match = ENTRY_RE.fullmatch(line.strip())
        if match is None:
            print(
                f"check-sha512sums: {package}: malformed "
                f"sha512sums entry {line.strip()!r}",
                file=sys.stderr,
            )
            ok = False
            continue
        digest, name = match.groups()
        if name in entries:
            print(
                f"check-sha512sums: {package}: duplicate "
                f"sha512sums entry for {name}",
                file=sys.stderr,
            )
            ok = False
        entries[name] = digest
    for name in sorted(set(named) - set(entries)):
        print(
            f"check-sha512sums: {package}: {name} has no "
            "sha512sums entry",
            file=sys.stderr,
        )
        ok = False
    for name in sorted(set(entries) - set(named)):
        print(
            f"check-sha512sums: {package}: sha512sums "
            f"entry {name} is not a source file",
            file=sys.stderr,
        )
        ok = False
    for name, digest in sorted(entries.items()):
        path = directory / name
        if path.is_symlink() or not path.is_file():
            print(
                f"check-sha512sums: {package}: {name} is "
                "not a regular file beside APKBUILD",
                file=sys.stderr,
            )
            ok = False
            continue
        actual = hashlib.sha512(path.read_bytes()).hexdigest()
        if actual != digest:
            print(
                f"check-sha512sums: {package}: {name} "
                "sha512 drift: APKBUILD digest does not "
                "match the file",
                file=sys.stderr,
            )
            ok = False
    return ok


def main(argv):
    packages = []
    for arg in argv[1:]:
        if arg == "--check":
            continue
        if arg.startswith("-") or not PACKAGE_RE.fullmatch(arg):
            print(
                f"check-sha512sums: not a corpus package "
                f"name: {arg!r}",
                file=sys.stderr,
            )
            return 1
        packages.append(arg)
    if not packages:
        packages = sorted(
            path.name
            for path in HERE.glob("buildcrab-*")
            if path.is_dir() and not path.is_symlink()
        )
    if not packages:
        print("check-sha512sums: no apk corpus packages found",
              file=sys.stderr)
        return 1
    return 0 if all([check(p) for p in packages]) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
