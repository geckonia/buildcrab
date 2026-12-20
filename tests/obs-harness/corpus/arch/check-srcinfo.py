#!/usr/bin/env python3
"""Check the arch corpus PKGBUILD/.SRCINFO pairs for drift.

Each corpus/arch/<package>/ holds a PKGBUILD (what makepkg
builds from) and a .SRCINFO (what the OBS scheduler reads
deps/arch from). Editing one without the other provisions
scheduler metadata that does not match the reviewed recipe,
the same stale-pair shape make-dsc.py --check catches for
deb. This compares every field the corpus relies on --
pkgbase, pkgname, pkgver, pkgrel, arch, makedepends,
install, backup, and any other header assignment either
file carries -- without executing the PKGBUILD: header
assignments are parsed, and a shape the parser cannot read
(variable expansion, per-package .SRCINFO overrides) fails
closed naming the piece instead of passing unchecked.

Usage: check-srcinfo.py [--check] [package ...]
With no packages, every corpus/arch/buildcrab-* directory.
Exit 0 when every pair agrees, 1 naming each drift.
"""

import re
import shlex
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PACKAGE_RE = re.compile(r"buildcrab-[a-z0-9-]+")


def pkgbuild_fields(text, package):
    """Header assignments of a PKGBUILD as {key: [values]}.

    Only the assignment block before the first function is
    corpus metadata; package()/build() bodies are recipe
    code the scheduler never reads. Values are literal:
    a `$` expansion cannot be checked without executing
    bash, so it refuses by name.
    """
    fields = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if re.match(r"[A-Za-z_][A-Za-z0-9_-]*\(\)\s*\{", stripped):
            break
        match = re.fullmatch(r"([a-z_][a-z0-9_]*)=(.*)", stripped)
        if match is None:
            raise ValueError(
                f"PKGBUILD header line is not an assignment: {line!r}"
            )
        key, raw = match.groups()
        if key in fields:
            raise ValueError(f"PKGBUILD duplicate assignment {key!r}")
        if raw.startswith("(") and raw.endswith(")"):
            values = shlex.split(raw[1:-1])
        else:
            values = shlex.split(raw)
            if len(values) != 1:
                raise ValueError(
                    f"PKGBUILD {key} is not a scalar or array: {raw!r}"
                )
        if any("$" in value for value in values):
            raise ValueError(
                f"PKGBUILD {key} carries a variable expansion "
                f"the drift check cannot evaluate: {raw!r}"
            )
        fields[key] = values
    if "pkgname" not in fields:
        raise ValueError("PKGBUILD lacks pkgname")
    # makepkg defaults pkgbase to the first pkgname.
    fields.setdefault("pkgbase", fields["pkgname"][:1])
    return fields


def srcinfo_fields(text):
    """(base fields, [pkgname, ...]) from a .SRCINFO.

    Base fields are the tab-indented block after pkgbase;
    each `pkgname =` section names one split package.
    Per-package fields in a section are overrides the
    PKGBUILD header does not carry, so they refuse by name
    rather than passing unchecked.
    """
    base = {}
    packages = []
    current = None
    for line in text.splitlines():
        if not line.strip():
            continue
        if line.startswith("\t"):
            match = re.fullmatch(r"\t([a-z_][a-z0-9_]*) = (.*)", line)
            if match is None:
                raise ValueError(f".SRCINFO line malformed: {line!r}")
            key, value = match.groups()
            if current is not None:
                raise ValueError(
                    f".SRCINFO per-package field {key!r} for "
                    f"{current!r} is not modelled by the drift check"
                )
            base.setdefault(key, []).append(value.strip())
            continue
        match = re.fullmatch(r"(pkgbase|pkgname) = (.*)", line)
        if match is None:
            raise ValueError(f".SRCINFO line malformed: {line!r}")
        key, value = match.groups()
        if key == "pkgbase":
            if "pkgbase" in base or packages:
                raise ValueError(".SRCINFO duplicate or late pkgbase")
            base["pkgbase"] = [value.strip()]
            current = None
        else:
            packages.append(value.strip())
            current = value.strip()
    if "pkgbase" not in base or not packages:
        raise ValueError(".SRCINFO lacks pkgbase or pkgname")
    return base, packages


def check(package):
    directory = HERE / package
    try:
        pkgbuild = pkgbuild_fields(
            (directory / "PKGBUILD").read_text(), package
        )
        base, packages = srcinfo_fields(
            (directory / ".SRCINFO").read_text()
        )
    except (OSError, ValueError) as error:
        print(f"check-srcinfo: {package}: {error!r}", file=sys.stderr)
        return False
    ok = True
    if pkgbuild["pkgname"] != packages:
        print(
            f"check-srcinfo: {package}: pkgname drift: PKGBUILD "
            f"{pkgbuild['pkgname']!r} != .SRCINFO {packages!r}",
            file=sys.stderr,
        )
        ok = False
    # Every other field either file carries must agree:
    # a field added to one side only is drift, whichever
    # side the scheduler or the build reads it from.
    for key in sorted((set(pkgbuild) | set(base)) - {"pkgname"}):
        if pkgbuild.get(key, []) != base.get(key, []):
            print(
                f"check-srcinfo: {package}: {key} drift: PKGBUILD "
                f"{pkgbuild.get(key, [])!r} != .SRCINFO "
                f"{base.get(key, [])!r}",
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
                f"check-srcinfo: not a corpus package name: {arg!r}",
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
        print("check-srcinfo: no arch corpus packages found",
              file=sys.stderr)
        return 1
    return 0 if all([check(package) for package in packages]) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
