#!/usr/bin/env python3
"""Check the arch corpus PKGBUILD/.SRCINFO pairs for drift.

Each corpus/arch/<package>/ holds a PKGBUILD (what makepkg
builds from) and a .SRCINFO (what the OBS scheduler reads
deps/arch from). Editing one without the other provisions
scheduler metadata that does not match the reviewed recipe,
the same stale-pair shape make-dsc.py --check catches for
deb. This compares every field the corpus relies on --
pkgbase, pkgname, pkgver, pkgrel, arch, makedepends,
install, backup, and any other assignment either file
carries -- without executing the PKGBUILD.

Makepkg sources the whole PKGBUILD, so the parser reads
the whole file: top-level assignments after a function
override the header exactly as sourcing would, and a
metadata assignment inside package()/package_<name>()
is the split-package override .SRCINFO carries in that
package's section (depends and friends), compared
against that section; a redefined package function
replaces the earlier body whole, as sourcing does. A
shape the parser cannot read -- variable expansion, a
metadata assignment in build() or nested in a
conditional, a quoted or eval'd assignment, dynamic
execution (eval/source/.), a top-level command, a
per-package section with no matching override -- fails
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
# Every assignment key that is package metadata, wherever
# it appears. An assignment to one of these is never mere
# recipe code: top-level it is header metadata, inside
# package()/package_<name>() it is a per-package override
# for the overridable subset, and anywhere else it is a
# shape this check cannot model and refuses by name.
METADATA_KEYS = {
    "pkgbase", "pkgname", "pkgver", "pkgrel", "epoch",
    "pkgdesc", "arch", "url", "license", "groups",
    "depends", "optdepends", "makedepends", "checkdepends",
    "provides", "conflicts", "replaces", "backup",
    "options", "install", "changelog", "source",
    "noextract", "validpgpkeys", "md5sums", "sha1sums",
    "sha224sums", "sha256sums", "sha384sums", "sha512sums",
    "b2sums",
}
# The keys makepkg lets package()/package_<name>()
# override per split package; .SRCINFO carries them in
# the package's own section.
OVERRIDABLE_KEYS = {
    "pkgdesc", "arch", "url", "license", "groups",
    "depends", "optdepends", "provides", "conflicts",
    "replaces", "backup", "options", "install", "changelog",
}
ASSIGNMENT_RE = re.compile(r"([a-z_][a-z0-9_]*)(\+?)=([\s\S]*)")
# A definition is name() or function name, immediately:
# depends=() is an assignment, never a function named
# depends, so the () must follow the name with nothing
# but whitespace between, and no = may intervene.
FUNCTION_RE = re.compile(
    r"(?:function\s+([A-Za-z_][A-Za-z0-9_-]*)\s*"
    r"(?:\(\s*\))?|([A-Za-z_][A-Za-z0-9_-]*)\s*\(\s*\))"
    r"\s*(\{)?\s*([\s\S]*)"
)
HEREDOC_RE = re.compile(r"<<(-?)\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2")


# A # starts a comment only where a word can start: line
# start or after whitespace or a metacharacter, as in
# bash. `echo a#b; depends=(evil)` keeps its # inside
# the word, and the depends assignment after the ;
# executes; truncating at any # would hide it.
COMMENT_BOUNDARY = " \t;|&()<>"

# Commands that execute text the line parser cannot read:
# eval/source/. inside a function can assign any metadata
# unseen, quoted or constructed, so they refuse by name.
# The search is not anchored to command position: a
# redirection prefix (>/dev/null source ./evil), a
# backslash or empty-quote spelling (\printf, prin''tf,
# ''eval) reaches the same command, so the word refuses
# wherever it stands as a token on the normalized line.
DYNAMIC_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])['\"]?(eval|source|\.)['\"]?"
    r"(?=\s|$|[;|&])"
)


# Builtins that write a variable named by a bare argument:
# printf -v, read, mapfile, unset, a for/select loop
# variable, getopts, or a nameref target (declare -n
# r=key) assign metadata where no key= spelling appears.
# Same unanchored token search as DYNAMIC_RE.
ASSIGN_BUILTIN_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])['\"]?(?:printf|read|mapfile"
    r"|readarray|unset|declare|local|export|typeset|for"
    r"|select|getopts)['\"]?(?=\s|$|[;|&])"
)

# An indirect assignment target: the variable name itself
# is an expansion (printf -v "$x", declare "$x=evil",
# read "$x"), so no bare metadata key appears to mention.
INDIRECT_TARGET_RE = re.compile(
    r"(?:-v\s*['\"]?\$\{?[A-Za-z_]"
    r"|['\"]\$\{?[A-Za-z_][A-Za-z0-9_]*\}?="
    r"|\b(?:read|mapfile|readarray|unset|getopts)\b"
    r"[^;|&]*['\"]?\$\{?[A-Za-z_])"
)


def normalize_search(line):
    """Line with command-word spellings folded.

    Empty quote pairs and a backslash before a letter are
    how bash spells the same command word (prin''tf,
    \\printf); folding them lets the token searches above
    see the word makepkg runs.
    """
    folded = line
    while "''" in folded or '""' in folded:
        folded = folded.replace("''", "").replace('""', "")
    return re.sub(r"\\([A-Za-z])", r"\1", folded)


def dynamic_command(uncommented):
    """The dynamic-execution word a line carries, or None."""
    match = DYNAMIC_RE.search(normalize_search(uncommented))
    return match.group(1) if match is not None else None


def unread_assignment(uncommented):
    """Metadata key a line assigns unreadably, or None.

    Covers key=/key+=/key[subscript]= spellings and the
    assignment builtins naming a bare metadata key. A
    plain key= assignment is returned too; callers that
    model plain assignments compare against it.
    """
    # The subscript may itself carry a subscript
    # (depends[a[0]]=evil); one nesting level is modelled
    # in the mention.
    mentioned = [
        key for key in sorted(METADATA_KEYS)
        if re.search(
            rf"(?<![A-Za-z0-9_]){key}"
            rf"(?:\[(?:[^\[\]]|\[[^\[\]]*\])*\])?\+?=",
            uncommented)
    ]
    if mentioned:
        return mentioned
    normalized = normalize_search(uncommented)
    if ASSIGN_BUILTIN_RE.search(normalized):
        bare = [
            key for key in sorted(METADATA_KEYS)
            if re.search(
                rf"(?<![A-Za-z0-9_$]){key}(?![A-Za-z0-9_])",
                normalized)
        ]
        if bare:
            return bare
        if INDIRECT_TARGET_RE.search(normalized):
            return ["indirect"]
    return []


def scrub(line):
    """Line with quoted spans and comments blanked.

    Brace counting and heredoc search must not see braces
    inside a string or comment. Single-quoted spans have
    no escapes; double-quoted spans honour backslash; a
    backslash outside quotes escapes the next character
    (an escaped space does not make the # after it a
    comment). An unterminated quote blanks the rest of
    the line, which the assignment parser then refuses
    as a shape it cannot read.
    """
    out = []
    index = 0
    while index < len(line):
        char = line[index]
        if char == "\\" and index + 1 < len(line):
            # Placeholder, not the escaped character: an
            # escaped brace is not a brace, and the pair
            # is not a comment boundary.
            out.append("xx")
            index += 2
            continue
        if char == "#" and (
            not out or out[-1][-1] in COMMENT_BOUNDARY
        ):
            break
        if char in ("'", '"'):
            quote = char
            start = index
            index += 1
            while index < len(line):
                if quote == '"' and line[index] == "\\":
                    index += 2
                    continue
                if line[index] == quote:
                    index += 1
                    break
                index += 1
            content = line[start + 1:index - 1]
            # A heredoc delimiter survives scrubbing so the
            # caller can skip the heredoc body; every other
            # quoted span blanks.
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", content) and (
                "".join(out).rstrip().endswith("<<")
                or "".join(out).rstrip().endswith("<<-")
            ):
                out.append(quote + content + quote)
            else:
                out.append("''")
            continue
        out.append(char)
        index += 1
    return "".join(out)


def strip_comment(line):
    """Line without its trailing comment, quotes honoured.

    A # starts a comment only at a word boundary (see
    COMMENT_BOUNDARY), as in bash: a value like a#b
    keeps its #, and an escaped space before a # keeps
    it inside the word. Quoted spans keep theirs.
    """
    index = 0
    boundary = True
    while index < len(line):
        char = line[index]
        if char == "\\" and index + 1 < len(line):
            index += 2
            boundary = False
            continue
        if char in ("'", '"'):
            quote = char
            index += 1
            while index < len(line):
                if quote == '"' and line[index] == "\\":
                    index += 2
                    continue
                if line[index] == quote:
                    index += 1
                    break
                index += 1
            boundary = False
            continue
        if char == "#" and boundary:
            return line[:index].rstrip()
        boundary = char in COMMENT_BOUNDARY
        index += 1
    return line


def assignment_values(key, raw, where):
    """Literal values of one assignment right-hand side.

    Scalar or parenthesised array, possibly spanning the
    lines the caller joined. A `$` expansion cannot be
    checked without executing bash, so it refuses by name.
    """
    raw = raw.strip()
    if raw.startswith("("):
        if not raw.endswith(")"):
            raise ValueError(
                f"PKGBUILD {where} {key} array is not closed: {raw!r}"
            )
        values = shlex.split(raw[1:-1], comments=False)
    else:
        values = shlex.split(raw, comments=False)
        if len(values) != 1:
            raise ValueError(
                f"PKGBUILD {where} {key} is not a scalar or array: "
                f"{raw!r}"
            )
    if any("$" in value for value in values):
        raise ValueError(
            f"PKGBUILD {where} {key} carries a variable expansion "
            f"the drift check cannot evaluate: {raw!r}"
        )
    return values


def join_assignment(lines, index):
    """(joined line, next index) for a possibly multi-line array.

    An assignment whose array parentheses do not balance on
    one line continues until they do; running off the end
    of the file is a shape the parser cannot read.
    """
    # Comments strip per physical line before balancing:
    # scrubbing the joined text stops at the first # and
    # loses every later line's parentheses, and a trailing
    # comment after a closed array is not part of the
    # assignment.
    joined = strip_comment(lines[index])
    while True:
        scrubbed = scrub(joined)
        if scrubbed.count("(") <= scrubbed.count(")"):
            return joined, index + 1
        index += 1
        if index >= len(lines):
            raise ValueError(
                f"PKGBUILD assignment array is not closed: {joined!r}"
            )
        joined += "\n" + strip_comment(lines[index])


def pkgbuild_fields(text):
    """(header fields, per-package overrides) from a PKGBUILD.

    Header fields are {key: [values]} after sourcing the
    whole file in order: a top-level assignment after a
    function overrides the header value, and a top-level
    `key+=(...)` appends, exactly as makepkg would see
    them. Per-package overrides are
    {pkgname: {key: [values]}} from metadata assignments
    directly inside package()/package_<name>() bodies.
    Function bodies are otherwise recipe code, tracked by
    brace depth outside quotes, comments, and heredocs so
    assignments after the closing brace are read as
    top-level again. Anything unreadable refuses by name.
    """
    fields = {}
    overrides = {}
    lines = text.splitlines()
    index = 0
    function = None  # name of the function being read
    depth = 0  # brace depth inside that function
    block_depth = 0  # if/for/while/case nesting in the body
    pending_function = None  # definition seen, brace not yet
    heredoc = None  # (delimiter, strip-tabs) being skipped
    while index < len(lines):
        line = lines[index]
        index += 1
        stripped = line.strip()
        if heredoc is not None:
            delimiter, strip_tabs = heredoc
            candidate = line.lstrip("\t") if strip_tabs else line
            if candidate.strip() == delimiter:
                heredoc = None
            continue
        if not stripped or stripped.startswith("#"):
            continue
        scrubbed = scrub(stripped)
        heredoc_match = HEREDOC_RE.search(scrubbed)
        if pending_function is not None:
            if scrubbed != "{":
                raise ValueError(
                    f"PKGBUILD function {pending_function!r} body "
                    f"does not open with a brace: {line!r}"
                )
            function, pending_function, depth, block_depth = (
                pending_function, None, 1, 0
            )
            continue
        if function is None:
            match = FUNCTION_RE.fullmatch(scrubbed)
            if match is not None:
                name = match.group(1) or match.group(2)
                # A redefined package function replaces the
                # earlier definition whole in bash: overrides
                # the first body assigned are stale and must
                # not merge into the second body's.
                if name == "package":
                    overrides.pop("", None)
                elif name.startswith("package_"):
                    overrides.pop(name[len("package_"):], None)
                brace, body = match.group(3), match.group(4)
                if not brace and body.strip():
                    raise ValueError(
                        f"PKGBUILD function {name!r} definition "
                        f"is not modelled by the drift check: "
                        f"{line!r}"
                    )
                if brace:
                    function, depth, block_depth = name, 1, 0
                    # One-line body: whatever follows the
                    # opening brace on this line is recipe
                    # code the line parser cannot attribute;
                    # a metadata assignment there refuses
                    # instead of passing unread.
                    if body.strip() not in ("", "}"):
                        uncommented = strip_comment(stripped)
                        dynamic = dynamic_command(uncommented)
                        if dynamic is not None:
                            raise ValueError(
                                f"PKGBUILD {dynamic} in "
                                f"one-line function {name!r} is "
                                "not modelled by the drift check"
                            )
                        for key in unread_assignment(uncommented):
                            raise ValueError(
                                f"PKGBUILD {key} assignment in "
                                f"one-line function {name!r} is "
                                "not modelled by the drift check"
                            )
                        depth += body.count("{") - body.count("}")
                        if depth <= 0:
                            function, depth, block_depth = None, 0, 0
                    elif body.strip() == "}":
                        function, depth, block_depth = None, 0, 0
                else:
                    pending_function = name
                if heredoc_match is not None and function is not None:
                    heredoc = (
                        heredoc_match.group(3),
                        heredoc_match.group(1) == "-",
                    )
                continue
            # Top level: only assignments are readable. A
            # command here runs when makepkg sources the
            # file and can change any field unseen.
            joined, index = join_assignment(lines, index - 1)
            match = ASSIGNMENT_RE.fullmatch(joined.strip())
            if match is None:
                raise ValueError(
                    f"PKGBUILD top-level line is not an assignment "
                    f"or function: {line!r}"
                )
            key, append, raw = match.groups()
            values = assignment_values(key, raw, "top-level")
            if append:
                if key not in fields:
                    raise ValueError(
                        f"PKGBUILD top-level {key} appends to an "
                        "unset field"
                    )
                fields[key] = fields[key] + values
            else:
                # Reassignment overrides, before or after a
                # function: sourcing order is the semantics.
                fields[key] = values
            continue
        # Inside a function body.
        line_depth = depth
        line_block_depth = block_depth
        if re.match(r"(fi|done|esac)(\s|;|$)", scrubbed):
            line_block_depth = max(0, block_depth - 1)
            block_depth = line_block_depth
        if re.match(
            r"(if|for|while|until|case|select)(\s|;|$)", scrubbed
        ):
            block_depth += 1
        depth += scrubbed.count("{") - scrubbed.count("}")
        if depth < 0:
            raise ValueError(
                f"PKGBUILD function {function!r} closes too many "
                f"braces: {line!r}"
            )
        # A metadata assignment anywhere in the body must
        # be the whole line directly in a package function
        # to be modelled; nested, compound, prefixed
        # (local/export), or in another function it refuses.
        # The search reads the uncommented raw line, not
        # the scrubbed one: a quoted assignment executed
        # by eval/declare (`eval "depends=(evil)"`) is
        # still an assignment makepkg runs, and scrubbing
        # the quotes would pass it unread. Dynamic
        # execution (eval/source/.) refuses outright: its
        # text can be constructed past any spelling search.
        uncommented = strip_comment(stripped)
        dynamic = dynamic_command(uncommented)
        if dynamic is not None:
            raise ValueError(
                f"PKGBUILD {dynamic} inside "
                f"{function}() is not modelled by the drift "
                f"check: {line!r}"
            )
        assignment = ASSIGNMENT_RE.fullmatch(uncommented)
        mentioned = unread_assignment(uncommented)
        if mentioned:
            if assignment is None or assignment.group(1) not in mentioned:
                raise ValueError(
                    f"PKGBUILD {mentioned[0]} assignment inside "
                    f"{function}() is not a plain assignment the "
                    f"drift check can model: {line!r}"
                )
            key, append, raw = assignment.groups()
            if line_depth != 1 or line_block_depth != 0:
                raise ValueError(
                    f"PKGBUILD {key} assignment nested inside "
                    f"{function}() is not modelled by the drift check"
                )
            if append:
                raise ValueError(
                    f"PKGBUILD {key} append inside {function}() is "
                    "not modelled by the drift check"
                )
            if function == "package":
                target = None  # resolved against pkgname below
            elif function.startswith("package_"):
                target = function[len("package_"):]
            else:
                raise ValueError(
                    f"PKGBUILD {key} assignment inside {function}() "
                    "is not a per-package override the drift check "
                    "can model"
                )
            if key not in OVERRIDABLE_KEYS:
                raise ValueError(
                    f"PKGBUILD {key} assignment inside {function}() "
                    "is not an overridable per-package field"
                )
            joined, index = join_assignment(lines, index - 1)
            joined_match = ASSIGNMENT_RE.fullmatch(joined.strip())
            values = assignment_values(
                key, joined_match.group(3), f"{function}()"
            )
            # package() resolves after the whole file is
            # read (pkgname may be reassigned after it);
            # record it under the empty key until then.
            overrides.setdefault(target or "", {})[key] = values
        if heredoc_match is not None and depth > 0:
            heredoc = (
                heredoc_match.group(3),
                heredoc_match.group(1) == "-",
            )
        if depth == 0:
            function = None
            block_depth = 0
    if heredoc is not None:
        raise ValueError(
            f"PKGBUILD heredoc {heredoc[0]!r} is not terminated"
        )
    if pending_function is not None or function is not None:
        raise ValueError(
            f"PKGBUILD function {pending_function or function!r} "
            "is not closed"
        )
    if "pkgname" not in fields:
        raise ValueError("PKGBUILD lacks pkgname")
    # makepkg defaults pkgbase to the first pkgname.
    fields.setdefault("pkgbase", fields["pkgname"][:1])
    # Resolve package() overrides and validate every
    # override target names a real split package.
    resolved = {}
    for target, values in overrides.items():
        if target == "":
            if len(fields["pkgname"]) != 1:
                raise ValueError(
                    "PKGBUILD package() carries per-package "
                    "overrides but pkgname is a split package; "
                    "use package_<name>() per package"
                )
            target = fields["pkgname"][0]
        elif target not in fields["pkgname"]:
            raise ValueError(
                f"PKGBUILD package_{target}() overrides metadata "
                f"for a package pkgname does not name: "
                f"{fields['pkgname']!r}"
            )
        resolved.setdefault(target, {}).update(values)
    return fields, resolved


def srcinfo_fields(text):
    """(base fields, packages, per-package fields) from .SRCINFO.

    Base fields are the tab-indented block after pkgbase;
    each `pkgname =` section names one split package and
    its tab-indented fields are that package's overrides,
    compared against the PKGBUILD package function.
    """
    base = {}
    packages = []
    per_package = {}
    current = None
    for line in text.splitlines():
        if not line.strip():
            continue
        if line.startswith("\t"):
            match = re.fullmatch(r"\t([a-z_][a-z0-9_]*) = (.*)", line)
            if match is None:
                raise ValueError(f".SRCINFO line malformed: {line!r}")
            key, value = match.groups()
            target = base if current is None else per_package[current]
            target.setdefault(key, []).append(value.strip())
            continue
        match = re.fullmatch(r"(pkgbase|pkgname) = (.*)", line)
        if match is None:
            raise ValueError(f".SRCINFO line malformed: {line!r}")
        key, value = match.groups()
        value = value.strip()
        if key == "pkgbase":
            if "pkgbase" in base or packages:
                raise ValueError(".SRCINFO duplicate or late pkgbase")
            base["pkgbase"] = [value]
            current = None
        else:
            if value in per_package:
                raise ValueError(
                    f".SRCINFO duplicate pkgname section {value!r}"
                )
            packages.append(value)
            per_package[value] = {}
            current = value
    if "pkgbase" not in base or not packages:
        raise ValueError(".SRCINFO lacks pkgbase or pkgname")
    return base, packages, per_package


def check(package):
    directory = HERE / package
    # The pair is checked-in regular files: a symlinked
    # directory or pair file would compare content
    # outside the reviewed tree and pass on it.
    for path in (directory, directory / "PKGBUILD",
                 directory / ".SRCINFO"):
        if path.is_symlink() or not path.exists() or (
            path != directory and not path.is_file()
        ):
            print(
                f"check-srcinfo: {package}: {path.name} is "
                "not a regular file",
                file=sys.stderr,
            )
            return False
    try:
        pkgbuild, overrides = pkgbuild_fields(
            (directory / "PKGBUILD").read_text()
        )
        base, packages, per_package = srcinfo_fields(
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
    # Every other base field either file carries must
    # agree: a field added to one side only is drift,
    # whichever side the scheduler or the build reads it
    # from.
    for key in sorted((set(pkgbuild) | set(base)) - {"pkgname"}):
        if pkgbuild.get(key, []) != base.get(key, []):
            print(
                f"check-srcinfo: {package}: {key} drift: PKGBUILD "
                f"{pkgbuild.get(key, [])!r} != .SRCINFO "
                f"{base.get(key, [])!r}",
                file=sys.stderr,
            )
            ok = False
    # Per-package sections must carry exactly the overrides
    # the package functions assign: an override .SRCINFO
    # omits provisions the scheduler with the base deps,
    # and a section field with no override is drift the
    # other way.
    for name in sorted(set(packages) | set(overrides)):
        expected = overrides.get(name, {})
        actual = per_package.get(name, {})
        for key in sorted(set(expected) | set(actual)):
            if expected.get(key, []) != actual.get(key, []):
                print(
                    f"check-srcinfo: {package}: {name} {key} drift: "
                    f"PKGBUILD package function "
                    f"{expected.get(key, [])!r} != .SRCINFO section "
                    f"{actual.get(key, [])!r}",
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
