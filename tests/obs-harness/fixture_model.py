"""Modelled fixture content for the OBS harness.

One validator shared by provision-fixture.sh (the fixture
files it uploads and the evidence model it judges with),
run-harness.sh (the modelled arches its stock-shape checks
derive) and dualrun-compare.py (the modelled arches its
filename and meta domains judge), so fixture content is
modelled whole by the same rules in every consumer and
cannot drift apart. Every document is judged whole: a
second or conditional identity beside the expected one, a
directive outside the config grammar, a changelog header
that is not a real date with a body entry, or an arch set
that is not exactly the modelled domain is a problem,
never partial validity. The evidence model itself is
probed in both directions: parsers that accept everything
and parsers that refuse everything are both wrong-content
models, caught before any upload.
"""

import contextlib
import datetime
import os
import platform
import re
import subprocess
import tempfile

# The modelled arch domain, single-sourced: obs_model
# re-exports it as ARCHES and every consumer validates the
# value it actually holds against this exact set, so a
# string, an extra arch (banana, src), or a missing arch
# fails closed instead of widening a check. noarch is a
# binary-rpm arch; src is not modelled here at all (the
# SRPM arch is named separately where it belongs).
MODELLED_ARCHES = frozenset({
    "noarch", "x86_64", "aarch64", "i386", "i486", "i586",
    "i686", "armv6l", "armv7l", "ppc64", "ppc64le", "s390",
    "s390x", "riscv64", "loongarch64",
})

_PACKAGE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
_VERSION_RE = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._+~^]*[A-Za-z0-9]|[A-Za-z0-9]")


def validated_arches(value):
    """The modelled arch set, or None.

    The value a consumer holds must be a set, frozenset,
    list, or tuple of strings naming exactly the modelled
    domain: a bare string (whose characters would become
    an alternation, and whose membership test is a
    substring test), duplicates, non-strings, extras, and
    omissions all refuse.
    """
    if not isinstance(value, (set, frozenset, list, tuple)):
        return None
    if not all(isinstance(arch, str) for arch in value):
        return None
    if len(set(value)) != len(value):
        return None
    if set(value) != MODELLED_ARCHES:
        return None
    return MODELLED_ARCHES


def _printable(text):
    return bool(text) and not any(
        (ord(char) < 0x20 and char not in "\t\n")
        or ord(char) == 0x7F for char in text)


def _version_ok(text):
    return (
        len(text) <= 64
        and bool(_VERSION_RE.fullmatch(text))
        and any("0" <= char <= "9" for char in text)
    )


# Spec identity is judged by rpmspec, the system parser,
# never a hand tag grammar: rpmspec honours spellings a
# regex misses (lowercase, indented, space-before-colon
# tags) and refuses parse-invalid content (bad Epoch,
# missing License, unknown tag, junk dependencies) that
# a required-tag scan cannot see. The narrow modelled
# core on top, judged before rpmspec runs so validation
# never executes spec content: no conditional construct
# anywhere in any spelling (%if, %{?...}, %{!?...} -- a
# conditional identity is not the declared one, and the
# OBS config macros rpmspec here does not see could
# select the other branch), and no parse-time executable
# construct (%{lua:...}, %(shell), %include/%load --
# rpmspec would run or read them on the validator host).
# That scan is an allowlist of the plain macro
# references and directives the corpus uses, because
# RPM builtin spellings (colon, space, unbraced,
# braced, unanchored) defeat enumeration. The one
# permitted macro definition is a single exact
# %define flavor line: a %define anywhere else, even
# mid-line after other text, redefines a modelled
# macro for every later tag. Directives are modelled
# only at line start, outside the free text of a
# %description or %changelog section where rpmspec
# reads them as text; a directive mid-line in a tag
# value is not a section rpmspec honours, and a
# second parser honouring it would judge a different
# document. Identity and arch/OS buildability
# tags carry literals only, in every section, except the
# one modelled flavor Name form
# (`Name: <base>%{?flavor:-%{flavor}}` beside the exact
# flavor define line, judged in spec_problems): a
# plain macro there expands to the literal define
# this parse sees, while OBS @BUILD_FLAVOR@
# substitution changes the value the build
# carries, so the judged identity or buildability
# would differ from the built one; rpmspec
# accepts the @ token outright in an arch/OS
# list, so the literal rule is the modelled
# core, not the parser. Dependency tags refuse
# the flavor macro for the same reason: rpmspec
# refuses the @ token at the start of a
# dependency name but accepts it embedded
# (pkg-@BUILD_FLAVOR@), while plain identity
# macros there (a subpackage self-Requires on
# %{name} = %{version}-%{release}) expand to
# literal identity and stay modelled. Escaped
# %% in a literal tag is literal text at this
# layer; rpmspec still refuses the percent it
# expands to in a Version or Release. The flavor
# macro and the literal substitution tokens
# (@BUILD_FLAVOR@ and @OBS_PACKAGE@, the tokens
# recipe substitution replaces textually over the
# whole recipe) are modelled only in section body
# lines, beside the exact
# %define flavor @BUILD_FLAVOR@ line: in every
# metadata position -- a tag-shaped line anywhere,
# a directive line (a section, scriptlet, trigger,
# or %files attribute line carrying arguments), or
# a preamble line, the subpackage preamble
# included -- substitution makes the built value
# differ from the literal value this parse judges,
# so the macro and both literal tokens refuse
# there as a class, not tag by tag. A plain body
# line keeps them: build and scriptlet bodies, a
# plain %files path, and a free-text mention in
# %description or %changelog are content, while a
# tag-shaped or directive-shaped line in that free
# text refuses like anywhere else.
# Then a main %description with a body, the parsed main
# package naming the fixture package, and every parsed
# package sharing its name prefix and EVR (a %package
# -n rename or a subpackage Version override is another
# identity). Escaped %% is literal text, not a construct.
_SPEC_SECTION_RE = re.compile(
    r"%(description|prep|build|install|check|clean|files|"
    r"package|changelog|pre|post|preun|postun|pretrans|"
    r"posttrans|verifyscript|trigger\w*|filetrigger\w*|"
    r"transfiletrigger\w*|generate_buildrequires)\b")
_SPEC_CONDITIONAL_RE = re.compile(
    r"%(if|ifarch|ifnarch|elif|else|endif)\b")
# A Name-tag-shaped line outside the preamble, in any
# spelling rpmspec honours in a preamble: modelled
# corpus descriptions carry no such line, and refusing
# it keeps a second identity from hiding in a section.
_SPEC_NAME_TAG_RE = re.compile(
    r"[ \t]*name[ \t]*:", re.IGNORECASE)
# A literal-only tag in any spelling rpmspec honours
# in a preamble (lowercase, indented, space before
# the colon), anywhere in the document: a
# subpackage section can carry a Version override,
# and a description line shaped like one refuses
# too -- corpus descriptions carry no such macro
# line, and fail-closed is the modelled core. A
# dependency tag in any such spelling (including
# Requires(qualifier)) refuses the flavor macro
# the same way, anywhere in the document.
_SPEC_LITERAL_TAG_RE = re.compile(
    r"[ \t]*(?:name|version|release|epoch|"
    r"excludearch|exclusivearch|excludeos|"
    r"exclusiveos|buildarchitectures|buildarch)"
    r"[ \t]*:(.*)$",
    re.IGNORECASE)
# A URL-quoted percent sequence in a dependency tag
# value (the stock product cpeid/label provides shape).
_SPEC_URL_QUOTED_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_SPEC_DEPENDENCY_TAG_RE = re.compile(
    r"[ \t]*(?:buildrequires|buildconflicts|"
    r"orderwithrequires|requires(?:\([^)]*\))?|"
    r"prereq|provides|obsoletes|conflicts|"
    r"recommends|suggests|supplements|enhances)"
    r"[ \t]*:(.*)$",
    re.IGNORECASE)
# Any tag-shaped line, in the spellings rpmspec
# honours in a preamble (indented, space before the
# colon, a parenthesised qualifier), and any
# directive line: the flavor token refuses on both
# anywhere, and on preamble lines generally.
_SPEC_TAG_RE = re.compile(
    r"[ \t]*[A-Za-z][A-Za-z0-9_]*[ \t]*"
    r"(?:\([^)]*\))?[ \t]*:")
_SPEC_DIRECTIVE_LINE_RE = re.compile(
    r"%([A-Za-z_][A-Za-z0-9_]*)")
_SPEC_FLAVOR_TOKENS = frozenset({"%{flavor}", "%flavor"})
# Every token recipe substitution replaces textually
# over the whole recipe (the engine's
# substitute_recipe_tokens, mirroring stock
# substitutedeps): a literal token in a metadata
# position changes the built value exactly as the
# flavor macro does, so both refuse there too.
_SPEC_SUBSTITUTION_TOKENS = ("@BUILD_FLAVOR@", "@OBS_PACKAGE@")
# Sections whose body is free text: a directive token
# there is text rpmspec reads literally (the failing
# corpus package names %build in its description),
# not a section marker. Everywhere else a directive
# is modelled only at line start.
_SPEC_FREE_TEXT_SECTIONS = frozenset({
    "description", "changelog",
})

# The modelled macro surface is an allowlist, not an
# enumeration of refused builtins: RPM parametric
# builtins accept colon, space, unbraced, braced, and
# unanchored spellings, so enumerating conditional or
# executable forms loses to the next spelling. Every
# % construct in a corpus spec is a section directive,
# a %files attribute, the literal flavor definition,
# or a plain reference to a modelled macro; anything
# else -- conditional, executable, synthesis, or
# simply unmodelled -- refuses before rpmspec runs.
_SPEC_PLAIN_MACROS = frozenset({
    "buildroot", "name", "version", "release", "epoch",
    "flavor", "optflags", "__cc", "_bindir", "_datadir",
    "_includedir", "_prefix", "_sysconfdir", "_libdir",
    "_libexecdir", "_mandir", "_docdir",
})
_SPEC_DIRECTIVES = frozenset({
    "description", "prep", "build", "install", "check",
    "clean", "files", "package", "changelog", "pre",
    "post", "preun", "postun", "pretrans", "posttrans",
    "verifyscript", "generate_buildrequires", "dir",
    "doc", "license", "config", "ghost", "attr",
    "defattr", "verify", "exclude", "missingok",
})
_SPEC_TOKEN_RE = re.compile(
    r"%\{[^}]*\}?|%[A-Za-z_][A-Za-z0-9_]*|%.|%",
    re.DOTALL)
_SPEC_FLAVOR_DEFINE_RE = re.compile(
    r"%define flavor [A-Za-z0-9@][A-Za-z0-9._+@-]*")
# The one modelled macro-bearing Name form: the fixture
# package name carrying the multibuild flavor segment.
# spec_problems binds the literal to the fixture package
# and requires the exact flavor define line beside it;
# every other macro in a Name tag refuses.
_SPEC_FLAVOR_NAME_RE = re.compile(
    r"[ \t]*name[ \t]*:[ \t]*"
    r"([A-Za-z0-9][A-Za-z0-9._+-]*)"
    r"%\{\?flavor:-%\{flavor\}\}[ \t]*",
    re.IGNORECASE)


def _spec_preparse_problems(text):
    """Constructs refused before rpmspec ever runs.

    Conditional macro expansion can select another
    identity under OBS config macros this parse does not
    carry; lua, shell expansion, and include/load would
    execute or read validator-host files during the
    parse itself; expand/define/global synthesis
    re-expands escaped or deferred text past any scan.
    The single exact %define flavor line is masked out
    of the token scan; every other %define token, at
    line start or mid-line, refuses, and a second exact
    flavor define refuses as the redefinition it is.
    Only the exact %define flavor @BUILD_FLAVOR@ line
    is exempt from the substitution-token rule: a
    flavor define carrying a substitution token in any
    other shape refuses.
    %% is an escaped literal percent and starts no
    construct; %%%{ is a literal percent followed by a
    real construct and still refuses.
    """
    unescaped = text.replace("%%", "\x00")
    # URL-quoted percent sequences (%3A, %2F, %2D) in a
    # dependency tag value are literal text, not macro
    # constructs: stock release specs spell the product
    # cpeid/label provides that way, and rpmspec leaves
    # the sequence unexpanded. Mask them on dependency
    # tag lines only; a %XX anywhere else still refuses,
    # and a non-hex % construct on the tag still does.
    unescaped = "\n".join(
        _SPEC_URL_QUOTED_RE.sub("\x00", line)
        if _SPEC_DEPENDENCY_TAG_RE.match(line) else line
        for line in unescaped.split("\n"))
    flavor_defines = 0
    flavor_names = 0
    section = None
    for line in unescaped.splitlines():
        stripped = line.strip()
        if _SPEC_FLAVOR_NAME_RE.fullmatch(line):
            flavor_names += 1
            if flavor_names > 1:
                return ["unmodelled macro construct in spec: "
                        + stripped]
            continue
        if _SPEC_FLAVOR_DEFINE_RE.fullmatch(stripped):
            if stripped != "%define flavor @BUILD_FLAVOR@" \
                    and any(token in stripped
                            for token in _SPEC_SUBSTITUTION_TOKENS):
                return ["unmodelled macro construct in spec: "
                        + stripped.replace("\x00", "%%")]
            flavor_defines += 1
            if flavor_defines > 1:
                return ["unmodelled macro construct in "
                        "spec: " + stripped]
            continue
        if any(token in line
               for token in _SPEC_SUBSTITUTION_TOKENS) \
                or any(token.group(0) in _SPEC_FLAVOR_TOKENS
                       for token in _SPEC_TOKEN_RE.finditer(line)):
            directive = _SPEC_DIRECTIVE_LINE_RE.match(
                stripped)
            if section is None or section == "package" \
                    or _SPEC_TAG_RE.match(line) \
                    or (directive and (
                        directive.group(1)
                        in _SPEC_DIRECTIVES
                        or directive.group(1).startswith(
                            ("trigger", "filetrigger",
                             "transfiletrigger")))):
                return ["unmodelled macro construct in spec: "
                        + stripped.replace("\x00", "%%")]
        literal = _SPEC_LITERAL_TAG_RE.match(line)
        if literal and "%" in literal.group(1):
            return ["unmodelled macro construct in spec: "
                    + stripped.replace("\x00", "%%")]
        dependency = _SPEC_DEPENDENCY_TAG_RE.match(line)
        if dependency and "%{flavor}" in dependency.group(1):
            return ["unmodelled macro construct in spec: "
                    + stripped.replace("\x00", "%%")]
        indent = len(line) - len(line.lstrip(" \t"))
        for token in _SPEC_TOKEN_RE.finditer(line):
            word = token.group(0)
            if word.startswith("%{") and word.endswith("}"):
                if word[2:-1] in _SPEC_PLAIN_MACROS:
                    continue
            elif word[1:] in _SPEC_DIRECTIVES \
                    or word[1:].startswith(
                        ("trigger", "filetrigger",
                         "transfiletrigger")):
                if section in _SPEC_FREE_TEXT_SECTIONS \
                        or token.start() == indent:
                    continue
            return ["unmodelled macro construct in spec: "
                    + word.replace("\x00", "%%")]
        section_match = _SPEC_SECTION_RE.match(stripped)
        if section_match:
            section = section_match.group(1)
    return []


def _url_quoted_warning(line):
    """rpmspec's possible-unexpanded-macro warning for a
    dependency tag whose percent sequences are all
    URL-quoted (%XX): the stock release-spec product
    cpeid/label shape, left unexpanded by rpmspec. Any
    other diagnostic, or a percent that is not a quoted
    sequence, is not this warning."""
    prefix = "warning: "
    marker = ": Possible unexpanded macro in: "
    if not line.startswith(prefix) or marker not in line:
        return False
    tag_line = line.split(marker, 1)[1]
    if not _SPEC_DEPENDENCY_TAG_RE.match(tag_line):
        return False
    return "%" not in _SPEC_URL_QUOTED_RE.sub("", tag_line)


@contextlib.contextmanager
def _temp_text_file(suffix):
    """(stream, path) for a temp text file, closed and
    removed on every exit: a failure acquiring or writing
    a later temp file never leaks an earlier descriptor
    or file, and a failure opening the stream closes the
    descriptor mkstemp handed over."""
    handle, path = tempfile.mkstemp(suffix=suffix)
    stream = None
    try:
        stream = os.fdopen(handle, "w", encoding="utf-8")
        with stream:
            yield stream, path
    except BaseException:
        if stream is None:
            try:
                os.close(handle)
            except OSError:
                pass
        raise
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _rpmspec_packages(text):
    """Parsed (name, version, release, epoch, summary)
    rows, or a problem string. Any rpmspec diagnostic
    refuses, bar the URL-quoted dependency warning
    above: duplicate Name entries exit 0 with an error
    on stderr and the second identity parsed, so stderr
    is evidence, not noise. A missing rpmspec fails
    closed; the harness installs rpm before judging."""
    # Identity judgement is host-independent: a corpus
    # spec naming BuildArch: x86_64 (the flatpak runtime
    # pair) must parse on an aarch64/arm64 validator host
    # exactly as on x86_64, or stubbed provision success
    # depends on the machine running the suite. The
    # rcfile grants the host build arch compatibility
    # with every modelled arch and nothing else; the
    # grant is one line from the host arch, never a cycle
    # among modelled arches (rpmspec does not terminate
    # on cyclic compat). Arch legality for a leg is
    # judged by the fixture identity and host guards,
    # not by this parse.
    host_arch = {"arm64": "aarch64", "amd64": "x86_64"}.get(
        platform.machine(), platform.machine())
    try:
        with _temp_text_file(".spec") as (spec, path), \
                _temp_text_file(".rpmrc") as (rc, rc_path):
            spec.write(text)
            spec.flush()
            rc.write(
                f"buildarch_compat: {host_arch}: "
                f"{' '.join(sorted(MODELLED_ARCHES))}\n")
            rc.flush()
            result = subprocess.run(
                ["rpmspec", "-q", "--rcfile", rc_path,
                 "--queryformat",
                 "%{NAME}\x1f%{VERSION}\x1f%{RELEASE}\x1f"
                 "%{EPOCH}\x1f%{SUMMARY}\n", path],
                capture_output=True, text=True, timeout=10,
                env=dict(os.environ, LC_ALL="C"))
    except (OSError, subprocess.TimeoutExpired) as error:
        return f"rpmspec cannot parse spec: {error}"
    diagnostic = result.stderr.strip()
    if result.returncode or (
            diagnostic and not all(
                _url_quoted_warning(line)
                for line in diagnostic.splitlines())):
        first = diagnostic.splitlines()[:1]
        return f"rpmspec refuses spec: {first!r}"
    rows = [tuple(line.split("\x1f"))
            for line in result.stdout.splitlines()]
    if not rows or any(len(row) != 5 for row in rows):
        return "rpmspec parses no package from spec"
    return rows


def spec_problems(text, base):
    """Problems with a corpus spec naming `base`, whole.

    rpmspec parses the document; the parsed main package
    is `base` with a modelled Version/Release and a
    non-empty Summary, every parsed package shares the
    name prefix and EVR, no conditional construct appears
    anywhere, and a main %description carries a body.
    """
    if not isinstance(text, str) or not _printable(text) \
            or not _PACKAGE_RE.fullmatch(base or ""):
        return ["spec is not printable text for a package"]
    problems = _spec_preparse_problems(text)
    if problems:
        return problems
    description_bodies = []
    current_description = None
    in_preamble = True
    for line in text.splitlines():
        stripped = line.strip()
        if _SPEC_CONDITIONAL_RE.match(stripped):
            problems.append(
                f"conditional construct in spec: {stripped}")
            current_description = None
            continue
        if not in_preamble and _SPEC_NAME_TAG_RE.match(line):
            problems.append(
                f"Name tag outside the preamble: {stripped}")
        section = _SPEC_SECTION_RE.match(stripped)
        if section:
            in_preamble = False
            if section.group(1) == "description" \
                    and stripped == "%description":
                current_description = []
                description_bodies.append(current_description)
            else:
                current_description = None
            continue
        if current_description is not None and stripped \
                and not stripped.startswith("#"):
            current_description.append(stripped)
    if len(description_bodies) != 1 \
            or not description_bodies[0]:
        problems.append(
            "spec carries no main %description with a body")
    # The modelled flavor Name form binds its literal to
    # the fixture package and requires the exact flavor
    # define line: without it the segment expands from
    # whatever config defines flavor, not the dispatched
    # multibuild flavor. rpmspec cannot parse the literal
    # @BUILD_FLAVOR@ token in a Name, so the parse below
    # substitutes a placeholder flavor value for the exact
    # define line and judges the resulting identity shape;
    # the dispatched flavor value itself is the multibuild
    # declaration's, checked beside this.
    flavor_names = [
        match.group(1)
        for line in text.splitlines()
        if (match := _SPEC_FLAVOR_NAME_RE.fullmatch(line))]
    expected_name = base
    parse_text = text
    if flavor_names:
        defines = [
            line for line in text.splitlines()
            if line.strip() == "%define flavor @BUILD_FLAVOR@"]
        if flavor_names != [base] or len(defines) != 1:
            problems.append(
                "modelled flavor Name does not name the "
                f"fixture package {base!r} beside the exact "
                "flavor define line")
            return problems
        expected_name = base + "-flavor"
        parse_text = text.replace(
            "%define flavor @BUILD_FLAVOR@",
            "%define flavor flavor", 1)
    rows = _rpmspec_packages(parse_text)
    if isinstance(rows, str):
        problems.append(rows)
        return problems
    name, version, release, epoch, summary = rows[0]
    if name != expected_name:
        problems.append(
            f"spec parses as {name!r}, want {expected_name!r}")
    for label, value in (("Version", version),
                         ("Release", release)):
        if not _version_ok(value):
            problems.append(
                f"spec {label} is not a version: {value!r}")
    if not summary.strip():
        problems.append("spec Summary is empty")
    for row in rows:
        if row[0] != expected_name \
                and not row[0].startswith(expected_name + "-"):
            problems.append(
                f"spec parses package {row[0]!r} outside "
                f"the {expected_name!r} identity")
        if row[1:4] != (version, release, epoch):
            problems.append(
                f"spec package {row[0]!r} carries EVR "
                f"{row[1:4]!r}, want "
                f"{(version, release, epoch)!r}")
        if not row[4].strip():
            problems.append(
                f"spec package {row[0]!r} Summary is empty")
    return problems


_CHANGES_HEADER_RE = re.compile(
    r"(Mon|Tue|Wed|Thu|Fri|Sat|Sun) "
    r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) "
    r"(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\S+) (\d{4}) - (.+)")

# A changes header names a real timezone: UTC/GMT/Z, a
# common zone abbreviation, or a numeric offset inside
# the real range. A garbage token is not a date/time.
_TIMEZONES = frozenset({
    "UTC", "GMT", "Z", "UT", "CET", "CEST", "EET", "EEST",
    "EST", "EDT", "CST", "CDT", "MST", "MDT", "PST", "PDT",
    "AKST", "AKDT", "HST", "BST", "IST", "JST", "KST",
    "AEST", "AEDT", "ACST", "ACDT", "AWST", "NZST", "NZDT",
    "MSK", "SAST", "ART", "BRT",
})
_OFFSET_RE = re.compile(r"([+-])(\d{2})(\d{2})")


def _timezone_ok(tz):
    if tz in _TIMEZONES:
        return True
    match = _OFFSET_RE.fullmatch(tz)
    if not match:
        return False
    hours, minutes = int(match.group(2)), int(match.group(3))
    return minutes < 60 and (hours < 14
                             or (hours == 14 and minutes == 0))


def _changes_header_ok(line):
    match = _CHANGES_HEADER_RE.fullmatch(line)
    if not match:
        return False
    weekday, month, day, hour, minute, second, tz, year, \
        author = match.groups()
    if not _timezone_ok(tz):
        return False
    if not author.strip() or not _printable(author):
        return False
    try:
        moment = datetime.datetime.strptime(
            f"{month} {day} {year} {hour}:{minute}:{second}",
            "%b %d %Y %H:%M:%S")
    except ValueError:
        return False
    return moment.strftime("%a") == weekday


def changes_problems(text):
    """Problems with a .changes document, whole.

    Every entry block carries a separator, a header naming
    a real date and time on the weekday it claims (the
    entry is the corpus SOURCE_DATE_EPOCH), and at least
    one body entry. A shape-only header over no body is
    not a changelog entry.
    """
    if not isinstance(text, str) or not _printable(text):
        return ["changes is not printable text"]
    lines = text.splitlines()
    blocks = []
    current = None
    for line in lines:
        if len(line) >= 3 and set(line) == {"-"}:
            current = []
            blocks.append(current)
        elif current is None:
            if line.strip():
                return ["changes content before the first "
                        "entry separator"]
        else:
            current.append(line)
    if not blocks:
        return ["changes carries no entry block"]
    problems = []
    for block in blocks:
        content = [line for line in block if line.strip()]
        if not content or not _changes_header_ok(content[0]):
            problems.append(
                "changes entry header is not a valid "
                f"date/time header: {content[:1]!r}")
            continue
        if not any(line.startswith("- ")
                   and line[2:].strip()
                   for line in content[1:]):
            problems.append(
                "changes entry carries no body entry")
    return problems


# The OBS project-config directive grammar: known
# directives whose values are modelled where the domain
# is narrow (arch names, build type, package-name
# tokens, release shape), a Macros section of macro
# assignments that must close, macro definitions, and
# conditionals that carry an argument, name modelled
# arches, and balance with at most one %else each. Any
# other non-comment line, a known directive with an
# unmodelled value, or an unbalanced section is garbage
# that would upload as _config and degrade only
# downstream. Wide-domain directives (BuildFlags,
# Optflags, URLs, filters) keep any non-empty value:
# modelling their full grammar here would be a second
# OBS config parser, not a fixture check.
_CONFIG_DIRECTIVES = frozenset({
    "arch", "binarytype", "buildarch", "buildengine",
    "buildflags",
    "buildrequires", "buildtype", "cbpreinstall",
    "cbinstall", "conflict", "constraint", "debuginfo",
    "excludebuild", "expandflags", "exportfilter",
    "fileprovides", "hostarch", "ignore", "keep", "order",
    "optflags", "patterntype", "preinstall", "prefer",
    "publishflags", "registryurl", "release", "repotype",
    "repourl", "required", "runscripts", "substitute",
    "support", "target", "type", "vminstall",
})
# Arch names OBS configs name, wider than the modelled
# binary domain: historical and auxiliary arches appear
# in %ifarch and Target lines of real configs. A name
# outside this set (banana) is unmodelled, not an arch.
_CONFIG_ARCHES = MODELLED_ARCHES | frozenset({
    "armv6hl", "armv7hl", "ia64", "ppc", "riscv", "sparc",
    "sparc64", "sparcv9", "src",
})
_CONFIG_TYPES = frozenset({
    "apk", "arch", "deb", "docker", "dsc", "flatpak",
    "helm", "kiwi", "mkosi", "preinstallimage", "productcompose",
    "rpm",
})
_CONFIG_PACKAGE_DIRECTIVES = frozenset({
    "buildrequires", "cbpreinstall", "cbinstall",
    "conflict", "ignore", "keep", "prefer", "preinstall",
    "required", "substitute", "support", "vminstall",
})
_CONFIG_ARCH_DIRECTIVES = frozenset({
    "arch", "buildarch", "hostarch",
})
_CONFIG_DIRECTIVE_RE = re.compile(
    r"([A-Za-z][A-Za-z0-9]*):[ \t]*(.*)$")
_CONFIG_MACRO_RE = re.compile(
    r"%([A-Za-z_][A-Za-z0-9_]*)(\([^)]*\))?[ \t]+(.+)$")
_CONFIG_DEFINE_RE = re.compile(
    r"%(define|global)[ \t]+([A-Za-z_][A-Za-z0-9_]*)"
    r"([ \t]+.*)?$")
_CONFIG_UNDEFINE_RE = re.compile(
    r"%undefine[ \t]+([A-Za-z_][A-Za-z0-9_]*)$")
_CONFIG_CONDITIONAL_RE = re.compile(
    r"%(if|ifarch|ifnarch)(?:[ \t]+(.+))?$")
# Package tokens as real configs write them: names with
# :qualifiers, (capability) suffixes, comma lists,
# embedded macros, and ! negation (Prefer/Support/
# Substitute exclusion, as the Leap config writes it).
# Other junk punctuation (#) never matches.
_CONFIG_PACKAGE_TOKEN_RE = re.compile(
    r"!?-?[A-Za-z0-9%][A-Za-z0-9._+,:(){}%-]*")
_CONFIG_MACRO_TOKEN_RE = re.compile(
    r"%\{?[A-Za-z_][A-Za-z0-9_]*\}?")
# A release value or template: a concrete release, or the
# scheduler placeholders a project config stamps from
# (`<CI_CNT>.<B_CNT>`, `1.<CI_CNT>`).
_CONFIG_RELEASE_RE = re.compile(
    r"(?:[A-Za-z0-9]|<CI_CNT>|<B_CNT>)"
    r"[A-Za-z0-9._+~^%{}<>-]*")


def _config_value_ok(name, value):
    tokens = value.split()
    if not tokens:
        return False
    if name in _CONFIG_ARCH_DIRECTIVES:
        return all(token in _CONFIG_ARCHES
                   for token in tokens)
    if name in ("type", "binarytype"):
        return len(tokens) == 1 \
            and tokens[0] in _CONFIG_TYPES
    if name in _CONFIG_PACKAGE_DIRECTIVES:
        return all(
            _CONFIG_PACKAGE_TOKEN_RE.fullmatch(token)
            or _CONFIG_MACRO_TOKEN_RE.fullmatch(token)
            or token.startswith("%{")
            for token in tokens)
    if name == "release":
        # The release template, optionally with the spec:
        # qualifier Leap writes beside it.
        return bool(_CONFIG_RELEASE_RE.fullmatch(tokens[0])) and (
            len(tokens) == 1
            or (len(tokens) == 2
                and tokens[1].startswith("spec:")
                and bool(_CONFIG_RELEASE_RE.fullmatch(
                    tokens[1][len("spec:"):]))))
    return True


def config_problems(text):
    """Problems with a project config, whole.

    Every non-comment line is a known directive with a
    modelled value, a macro assignment inside a Macros
    section that closes, a macro definition, or a
    balanced conditional carrying an argument (modelled
    arches for %ifarch/%ifnarch, at most one %else); a
    line continued with a trailing backslash carries its
    continuation with it. At least one directive or macro
    definition must be present: a comment-only config
    configures nothing.
    """
    if not isinstance(text, str) or not _printable(text):
        return ["config is not printable text"]
    problems = []
    directives = 0
    in_macros = False
    conditional_stack = []
    continued = False
    for line in text.splitlines():
        stripped = line.strip()
        if continued:
            continued = stripped.endswith("\\")
            continue
        if not stripped or stripped.startswith("#"):
            continue
        continued = stripped.endswith("\\")
        if stripped == "Macros:":
            if in_macros:
                problems.append("nested Macros section")
            in_macros = True
            continue
        if stripped == ":Macros":
            if not in_macros:
                problems.append(":Macros without Macros:")
            in_macros = False
            continue
        conditional = _CONFIG_CONDITIONAL_RE.match(stripped)
        if conditional:
            argument = (conditional.group(2) or "").strip()
            if not argument:
                problems.append(
                    f"config conditional carries no "
                    f"argument: {stripped!r}")
            elif conditional.group(1) in ("ifarch", "ifnarch") \
                    and not all(
                        token in _CONFIG_ARCHES
                        or _CONFIG_MACRO_TOKEN_RE.fullmatch(
                            token)
                        for token in argument.split()):
                problems.append(
                    f"config conditional names an "
                    f"unmodelled arch: {stripped!r}")
            conditional_stack.append(False)
            continue
        if stripped == "%else":
            if not conditional_stack:
                problems.append("%else without %if")
            elif conditional_stack[-1]:
                problems.append("second %else in one %if")
            else:
                conditional_stack[-1] = True
            continue
        if stripped == "%endif":
            if not conditional_stack:
                problems.append("%endif without %if")
            else:
                conditional_stack.pop()
            continue
        if _CONFIG_DEFINE_RE.match(stripped) \
                or _CONFIG_UNDEFINE_RE.match(stripped):
            directives += 1
            continue
        if in_macros and _CONFIG_MACRO_RE.match(stripped):
            directives += 1
            continue
        directive = _CONFIG_DIRECTIVE_RE.match(stripped)
        if not in_macros and directive \
                and directive.group(1).lower() \
                in _CONFIG_DIRECTIVES \
                and _config_value_ok(
                    directive.group(1).lower(),
                    directive.group(2).strip()):
            directives += 1
            continue
        problems.append(
            f"config line is not a directive: {stripped!r}")
    if conditional_stack:
        problems.append("config conditional is not closed")
    if in_macros:
        problems.append("config Macros section is not closed")
    if not directives:
        problems.append("config carries no directive")
    return problems


def arch_identity_problems(text):
    """Problems with a config's arch identity proof.

    At least one of Type:/Binarytype: names arch, each
    directive appears at most once (the engine rejects a
    duplicate Type:/Binarytype:), every one present
    agrees, and the proof is unconditional: a directive
    inside a Macros section or a conditional is not the
    config identity.
    """
    if not isinstance(text, str) or not _printable(text):
        return ["config is not printable text"]
    problems = []
    counts = {}
    present = False
    in_macros = False
    conditional = 0
    continued = False
    for line in text.splitlines():
        stripped = line.strip()
        if continued:
            continued = stripped.endswith("\\")
            continue
        if not stripped or stripped.startswith("#"):
            continue
        continued = stripped.endswith("\\")
        if stripped == "Macros:":
            in_macros = True
            continue
        if stripped == ":Macros":
            in_macros = False
            continue
        if _CONFIG_CONDITIONAL_RE.match(stripped):
            conditional += 1
            continue
        if stripped == "%endif":
            conditional = max(0, conditional - 1)
            continue
        directive = _CONFIG_DIRECTIVE_RE.match(stripped)
        if not directive:
            continue
        name = directive.group(1).lower()
        if name not in ("type", "binarytype"):
            continue
        present = True
        if in_macros or conditional:
            problems.append(
                f"config {name}: directive is not "
                f"unconditional: {stripped!r}")
            continue
        counts[name] = counts.get(name, 0) + 1
        if counts[name] > 1:
            problems.append(
                f"duplicate {directive.group(1)}: "
                "directive in arch config")
        if directive.group(2).split() != ["arch"]:
            problems.append(
                f"config {name}: does not name arch: "
                f"{stripped!r}")
    # Missing is its own diagnostic: a directive that is
    # present but conditional, in Macros, duplicated, or
    # naming another backend already carries its specific
    # problem above and is never also reported missing.
    if not present:
        problems.append(
            "config carries no Type/Binarytype: arch proof")
    return problems


def debian_identity_problems(text, debian="13",
                             debian_version="1300"):
    """Problems with a config's Debian identity proof.

    The deb leg's release is the variant's own: Type
    dsc, Binarytype deb, Repotype debian exactly once
    each, and every debian/debian_version definition
    naming the variant release. The proof is unconditional logical lines,
    as the arch proof: a directive inside a Macros
    section or a conditional, or a macro definition
    inside a conditional, is not the config identity,
    and a conditional or parametric definition or an
    undefine beside the proof is another identity, not
    noise. Macro definitions inside a Macros section
    are the stock prjconf shape and count when
    unconditional. A piece present but invalid is
    never also reported missing.
    """
    if not isinstance(text, str) or not _printable(text):
        return ["config is not printable text"]
    problems = []
    counts = {}
    present = set()
    in_macros = False
    conditional = 0
    continued = False
    wanted_directives = {
        "type": "dsc", "binarytype": "deb",
        "repotype": "debian",
    }
    wanted_macros = {"debian": debian,
                     "debian_version": debian_version}
    for line in text.splitlines():
        stripped = line.strip()
        if continued:
            continued = stripped.endswith("\\")
            continue
        if not stripped or stripped.startswith("#"):
            continue
        continued = stripped.endswith("\\")
        if stripped == "Macros:":
            in_macros = True
            continue
        if stripped == ":Macros":
            in_macros = False
            continue
        if _CONFIG_CONDITIONAL_RE.match(stripped):
            conditional += 1
            continue
        if stripped == "%endif":
            conditional = max(0, conditional - 1)
            continue
        directive = _CONFIG_DIRECTIVE_RE.match(stripped)
        if directive and directive.group(1).lower() \
                in wanted_directives:
            name = directive.group(1).lower()
            present.add(name)
            if in_macros or conditional:
                problems.append(
                    f"config {name}: directive is not "
                    f"unconditional: {stripped!r}")
                continue
            counts[name] = counts.get(name, 0) + 1
            if counts[name] > 1:
                problems.append(
                    f"duplicate {directive.group(1)}: "
                    "directive in deb config")
            if directive.group(2).split() != [
                    wanted_directives[name]]:
                problems.append(
                    f"config {name}: does not name "
                    f"{wanted_directives[name]}: "
                    f"{stripped!r}")
            continue
        # Macro definitions in either spelling, parametric
        # forms and undefines included: each must name
        # the wanted release, unconditionally.
        tokens = stripped.split()
        macro_name = None
        macro_value = None
        if tokens[0] in ("%define", "%global") \
                and len(tokens) >= 2:
            macro_name = tokens[1].split("(", 1)[0]
            if len(tokens) == 3 and "(" not in tokens[1]:
                macro_value = tokens[2]
        elif tokens[0] == "%undefine" and len(tokens) >= 2:
            macro_name = tokens[1].split("(", 1)[0]
        elif tokens[0].startswith("%"):
            macro_name = tokens[0][1:].split("(", 1)[0]
            if len(tokens) == 2 and "(" not in tokens[0]:
                macro_value = tokens[1]
        if macro_name not in wanted_macros:
            continue
        present.add(macro_name)
        if conditional:
            problems.append(
                f"config %{macro_name} definition is not "
                f"unconditional: {stripped!r}")
        elif macro_value != wanted_macros[macro_name]:
            problems.append(
                f"config %{macro_name} does not name "
                f"{wanted_macros[macro_name]}: "
                f"{stripped!r}")
    for name in ("type", "binarytype", "repotype",
                 "debian", "debian_version"):
        if name not in present:
            problems.append(
                f"config carries no {name} proof for the "
                f"Debian {debian} dsc tuple")
    return problems


def multibuild_problems(data, flavors, parse_xml_document):
    """Problems with a _multibuild document, whole.

    The document, modelled whole by the shared XML parser,
    declares exactly the selected flavors: no extra,
    duplicate, or unmodelled construct beside them.
    """
    try:
        root, problem = parse_xml_document(data)
    except Exception:  # noqa: BLE001 - a raising parser refuses
        return ["_multibuild parser raised"]
    if problem is not None or root is None \
            or root.tag != "multibuild" \
            or root.attrib or (root.text or "").strip():
        return ["_multibuild is not a modelled document"]
    declared = []
    for child in root:
        if child.tag != "flavor" or child.attrib \
                or len(child) or (child.tail or "").strip():
            return ["_multibuild carries an unmodelled "
                    "construct"]
        declared.append((child.text or "").strip())
    if sorted(declared) != sorted(flavors):
        return [f"_multibuild declares {declared!r}, "
                f"want {sorted(flavors)!r}"]
    return []


def model_problems(model, arch):
    """Problems with the evidence model module, probed both
    ways.

    The model must provide the evidence parsers, name
    exactly the modelled arches (the fixture arch among
    them, never noarch or src), reject an unmodelled
    document and accept a modelled one, report a ready
    payload ready and a waiting payload waiting (an
    inverse stub that always waits or never models fails
    here, before any upload, not after partial
    provisioning), and model a buildinfo carrying the
    expected identity while refusing one that does not.
    """
    problems = []
    for name in ("parse_xml_document", "dod_waiting",
                 "buildinfo_modelled"):
        if not callable(getattr(model, name, None)):
            problems.append(f"model lacks {name}")
    if problems:
        return problems
    arches = validated_arches(getattr(model, "ARCHES", None))
    if arches is None:
        problems.append("model ARCHES is not exactly the "
                        "modelled arch domain")
    elif arch not in arches or arch in ("noarch", "src"):
        problems.append(
            f"fixture arch {arch!r} is not a modelled "
            "binary arch")
    expect = dict(project="p", repository="r", arch="x86_64")
    try:
        _root, problem = model.parse_xml_document(
            b"<resultlist>")
        if type(problem) is not str or not problem:
            problems.append("model accepts a malformed "
                            "document")
        ready_root, problem = model.parse_xml_document(
            b"<resultlist><result project='p' "
            b"repository='r' arch='x86_64'>"
            b"<status package='pkg' code='succeeded'/>"
            b"</result></resultlist>")
        if problem is not None or ready_root is None:
            problems.append("model rejects a modelled "
                            "result list")
            return problems
        if model.dod_waiting(ready_root, ["pkg"],
                             expect) != []:
            problems.append("model does not report a ready "
                            "payload ready")
        waiting_root, problem = model.parse_xml_document(
            b"<resultlist><result project='p' "
            b"repository='r' arch='x86_64'/></resultlist>")
        if problem is not None or waiting_root is None:
            problems.append("model rejects an empty "
                            "modelled result list")
        else:
            waiting = model.dod_waiting(
                waiting_root, ["pkg"], expect)
            if type(waiting) is not list or not waiting \
                    or not all(type(reason) is str
                               for reason in waiting):
                problems.append("model does not report a "
                                "waiting payload waiting")
            if model.buildinfo_modelled(
                    waiting_root,
                    dict(expect, package="pkg",
                         backend="rpm")) is not False:
                problems.append("model models a result list "
                                "as buildinfo")
        bi_root, problem = model.parse_xml_document(
            b"<buildinfo project='p' repository='r' "
            b"package='pkg'><arch>x86_64</arch>"
            b"</buildinfo>")
        if problem is not None or bi_root is None:
            problems.append("model rejects a modelled "
                            "buildinfo document")
        elif model.buildinfo_modelled(
                bi_root, dict(expect, package="pkg",
                              backend="rpm")) is not True:
            problems.append("model does not model a "
                            "buildinfo carrying the "
                            "expected identity")
        elif model.buildinfo_modelled(
                bi_root, dict(expect, package="other",
                              backend="rpm")) is not False:
            problems.append("model models a buildinfo for "
                            "another package")
    except Exception:  # noqa: BLE001 - a raising model refuses
        problems.append("model probe raised")
    return problems
