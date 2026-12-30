"""Modelled OBS XML evidence for the harness parsers.

One schema model shared by run-harness.sh (obs_xml),
provision-fixture.sh (dod_payload_state, buildinfo_resolved)
and dualrun-compare.py (the _statistics and _buildenv
snapshot evidence), so the result, job-history, binary-list,
download-on-demand, buildinfo and statistics documents are
judged by the same byte, construct and value domains in
every parser and cannot drift apart. Every document is
modelled whole: unknown elements or attributes, duplicated
entries, nested evidence, and values outside their domain
are schema drift and fail closed (None), never partial
evidence. Identity is part of the model, not a caller
option: every parser takes the expected
project/repository/arch/package it is evidence for, the
document must carry that identity exactly (absence defeats
the expectation), and an empty or out-of-domain expectation
fails closed instead of judging unscoped evidence.
"""

import io
import os
import re
import sys
import xml.etree.ElementTree as ET

# The modelled arch domain is single-sourced in
# fixture_model, beside this module however it was loaded;
# consumers validate the ARCHES value they hold against
# that exact domain before judging with it.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fixture_model import MODELLED_ARCHES

ARCHES = MODELLED_ARCHES
# Bdep arch spellings are a wider domain than the OBS host
# arch: a deb bdep carries amd64/all, an arch bdep
# x86_64/any, an apk bdep x86_64/noarch, and a
# productcompose buildinfo carries its linked content
# package once as a src bdep beside the binary one. They
# widen only the bdep arch attribute, never ARCHES itself.
BDEP_ARCHES = ARCHES | {"amd64", "arm64", "all", "any", "src"}
# Package status codes (status code in a result list): the
# scheduler packstatus values, with a scheduled package
# mapped through its job status to dispatching, building,
# signing, or finished.
PACKAGE_CODES = {
    "blocked", "broken", "building", "disabled", "dispatching",
    "excluded", "failed", "finished", "locked", "scheduled",
    "signing", "succeeded", "unknown", "unresolvable",
}
# Repository state codes (result code/state in a result
# list): the scheduler repository state, with a finished
# repository mapped through the publisher state. This is a
# different domain from the package codes: a repository is
# never succeeded and a package is never unpublished.
REPO_CODES = {
    "blocked", "broken", "building", "disabled", "excluded",
    "finished", "published", "publishing", "publishfailed",
    "scheduling", "unknown", "unpublished",
}
JOB_CODES = {"succeeded", "failed", "unchanged"}
# Result codes that prove nothing about the download-on-demand
# payload: the package is not scheduled, or the scheduler has
# not computed it, so its status cannot show the payload
# landed.
NON_PROVING_CODES = {"disabled", "excluded", "unknown"}

_PACKAGE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+:/@%~-]*")
_MD5_RE = re.compile(r"[0-9a-f]{32}")
# A version component never carries a hyphen: rpm forbids
# it, and evr_ok's one hyphen is the version/release
# separator. The exception is a deb/arch/apk bdep version or
# release, where the scheduler prints the Debian upstream
# spelling (4.16.0-2+really2.41.5) beside the separate
# release; that scope is the bdep domain in
# buildinfo_modelled, keyed on the expected backend.
_VERSION_RE = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._+~^]*[A-Za-z0-9]|[A-Za-z0-9]")
_BDEP_VERSION_RE = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._+~^-]*[A-Za-z0-9]|[A-Za-z0-9]")
BACKENDS = {"rpm", "deb", "arch", "flatpak", "apk", "kiwi",
            "preinstallimage", "docker", "productcompose"}
_FILE_COMPONENT_RE = re.compile(r"[A-Za-z0-9._+-]+")


def canonical_int(text, low, high):
    """Canonical decimal int in range, or None.

    OBS prints integers canonically: leading zeros, signs,
    and out-of-range magnitudes are shaped garbage, not
    values.
    """
    if not text or not text.isascii() or not text.isdigit():
        return None
    if len(text) > 19 or (len(text) > 1 and text.startswith("0")):
        return None
    value = int(text)
    return value if low <= value <= high else None


def version_ok(text, allow_hyphen=False):
    """A version or release: alnum-led, digit-bearing.

    allow_hyphen is the deb/arch/apk bdep scope only (see
    _BDEP_VERSION_RE); every rpm-shaped caller stays strict.
    """
    pattern = _BDEP_VERSION_RE if allow_hyphen else _VERSION_RE
    return (
        isinstance(text, str)
        and len(text) <= 64
        and bool(pattern.fullmatch(text))
        and any("0" <= char <= "9" for char in text)
    )


def evr_ok(text):
    """[epoch:]version[-release] with plausible components."""
    if not text or len(text) > 128:
        return False
    epoch, colon, rest = text.partition(":")
    if colon:
        if canonical_int(epoch, 0, 2**31 - 1) is None:
            return False
        text = rest
    version, dash, release = text.rpartition("-")
    if dash:
        return version_ok(version) and version_ok(release)
    return version_ok(text)


def versrel_ok(text, backend):
    """A versrel value for the expected backend.

    Ordinarily an EVR. A versionless preinstallimage recipe
    has no version for the scheduler to stamp, so stock
    prints unknown-<vrev> (the source counter) instead;
    that exact shape -- canonical counter, nothing else --
    is modelled for preinstallimage only. evr_ok itself
    does not relax: every other EVR surface, and every
    other backend's versrel, stays strict.
    """
    if not isinstance(text, str):
        return False
    if evr_ok(text):
        return True
    return (
        backend == "preinstallimage"
        and text.startswith("unknown-")
        and canonical_int(
            text[len("unknown-"):], 1, 10**6) is not None
    )


def project_path_ok(text):
    """An OBS project path: colon-separated name segments."""
    return bool(text) and all(
        _PACKAGE_RE.fullmatch(segment)
        for segment in text.split(":")
    )


def _printable(text, limit=4096):
    return (
        0 < len(text) <= limit
        and any(char.isalnum() for char in text)
        and not any(ord(char) < 0x20 or ord(char) == 0x7F
                    for char in text)
    )


def _free_text(text):
    return (
        0 < len(text.strip())
        and len(text) <= 2000000
        and any(char.isalnum() for char in text)
        and not any(
            (ord(char) < 0x20 and char not in "\n\t")
            or ord(char) == 0x7F
            for char in text
        )
    )


def _file_ok(text):
    return (
        0 < len(text) <= 512
        and not text.startswith("/")
        and all(
            component not in ("", ".", "..")
            and _FILE_COMPONENT_RE.fullmatch(component)
            and any(char.isalnum() or char == "_"
                    for char in component)
            for component in text.split("/")
        )
    )


def _dep_name_ok(name):
    """A dependency capability name in its plausible domain."""
    if name.startswith("/"):
        return _file_ok(name[1:])
    if name.startswith("rpmlib("):
        return bool(re.fullmatch(r"rpmlib\([A-Za-z][A-Za-z0-9]*\)",
                                 name))
    if not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._+~^_-]*"
        # Namespace punctuation as in the comparator's
        # dep_name_ok: perl(:MODULE_COMPAT_5.38.2),
        # mimehandler(application/pdf), font(:lang=en).
        r"(?:\([A-Za-z0-9._+~^:_/=@,\[\]-]*\))?"
        r"(?:\([A-Za-z0-9]+\))?",
        name,
    ):
        return False
    return all(
        not inner or any(char.isalnum() for char in inner)
        for inner in re.findall(r"\(([^()]*)\)", name)
    )


def _dep_ok(text):
    """A dep/pdep entry: a capability, optionally versioned."""
    parts = text.split(" ")
    if len(parts) == 1:
        return _dep_name_ok(parts[0])
    return (
        len(parts) == 3
        and _dep_name_ok(parts[0])
        and parts[1] in ("<", "<=", "=", ">=", ">", "!=")
        and evr_ok(parts[2])
    )


def _domain(kind, value, allow_hyphen=False, backend=None):
    if kind == "token":
        return len(value) <= 512 and bool(_TOKEN_RE.fullmatch(value))
    if kind == "package":
        return len(value) <= 256 and bool(
            _PACKAGE_RE.fullmatch(value))
    if kind == "obs_package":
        # An OBS build identity: a source package, or a
        # multibuild flavor of one (package:flavor). Binary
        # package and repository names stay "package".
        return len(value) <= 256 and bool(value) and all(
            _PACKAGE_RE.fullmatch(segment)
            for segment in value.split(":")) and value.count(":") <= 1
    if kind == "project":
        return len(value) <= 512 and project_path_ok(value)
    if kind == "arch":
        return value in ARCHES
    if kind == "bdep_arch":
        return value in BDEP_ARCHES
    if kind == "backend":
        return value in BACKENDS
    if kind == "version":
        return version_ok(value)
    if kind == "bdep_version":
        return version_ok(value, allow_hyphen=allow_hyphen)
    if kind == "evr":
        return evr_ok(value)
    if kind == "versrel":
        return versrel_ok(value, backend)
    if kind == "md5":
        return bool(_MD5_RE.fullmatch(value))
    if kind == "int":
        return canonical_int(value, 0, 9999999999) is not None
    if kind == "epoch":
        return canonical_int(value, 0, 2**31 - 1) is not None
    if kind == "bcnt":
        return canonical_int(value, 1, 10**6) is not None
    if kind == "bool":
        return value in ("0", "1")
    if kind == "file":
        return _file_ok(value)
    if kind == "dep":
        return _dep_ok(value)
    if kind == "printable":
        return _printable(value)
    if kind == "free":
        return _free_text(value)
    if kind == "error":
        return _printable(value.strip())
    return False


def _attrs_modelled(element, modelled, required,
                    allow_hyphen=False, backend=None):
    if not set(element.attrib) <= set(modelled):
        return False
    if not required <= set(element.attrib):
        return False
    return all(
        _domain(modelled[name], value,
                allow_hyphen=allow_hyphen, backend=backend)
        for name, value in element.attrib.items())


def _text_free(element):
    """No text or tail outside whitespace."""
    return not (element.text or "").strip() and not (
        element.tail or "").strip()


_IDENTITY_DOMAINS = {
    "project": "project", "repository": "package",
    "arch": "arch", "package": "obs_package",
    "backend": "backend",
}


def package_name_ok(name):
    """An OBS package identity in its plausible domain."""
    return isinstance(name, str) and _domain("obs_package", name)


def _expect_ok(expect, keys):
    """The expected identity is complete and in domain.

    Exactly the named identity fields, each a non-empty
    string in its domain: a missing, extra, or garbage
    expectation is a caller bug and fails closed, never an
    unscoped parse.
    """
    return (
        isinstance(expect, dict)
        and set(expect) == set(keys)
        and all(
            isinstance(expect[key], str)
            and _domain(_IDENTITY_DOMAINS[key], expect[key])
            for key in keys
        )
    )


# The one strict XML byte/construct model every evidence
# document is parsed through, comparator and shell parsers
# alike. OBS writes UTF-8 (with an optional leading
# declaration naming it, as the job-history endpoint does)
# or plain ASCII-shaped UTF-8 with no declaration; anything
# else is unmodelled evidence, however well a lenient parser
# could decode it: UTF-16/32 with or without a BOM, a
# declaration naming another encoding, bytes that are not
# valid UTF-8, an XML 1.1 or standalone declaration, and
# the constructs the element/text/attribute schemas do not
# model -- DOCTYPE, comments, processing instructions,
# CDATA sections, other markup declarations, and namespace
# declarations or prefixed names (including xml:lang).
# Refusing them at the byte layer matters: a UTF-16 or
# ISO-8859-1 document hides its constructs from byte scans
# while the parser silently decodes, drops or merges them
# (comments and instructions dropped, CDATA merged into
# text, unused namespace declarations invisible in the
# tree), so shaped garbage would judge as modelled
# evidence.
_UTF8_BOM = b"\xef\xbb\xbf"
_NON_UTF8_BOMS = (
    b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff",
    b"\xff\xfe", b"\xfe\xff",
)
# The modelled declaration: version 1.0, optionally naming
# UTF-8 (either quote, any case). Standalone, another
# version or another encoding is unmodelled.
_XML_DECL_RE = re.compile(
    r"<\?xml[ \t\r\n]+version[ \t\r\n]*=[ \t\r\n]*"
    r"(?:\"1\.0\"|'1\.0')"
    r"(?:[ \t\r\n]+encoding[ \t\r\n]*=[ \t\r\n]*"
    r"(?:\"[Uu][Tt][Ff]-8\"|'[Uu][Tt][Ff]-8'))?"
    r"[ \t\r\n]*\?>"
)
_XML_DECL_START_RE = re.compile(r"<\?xml(?=[ \t\r\n?])")
_XML_ENCODING_RE = re.compile(
    r"encoding[ \t\r\n]*=[ \t\r\n]*"
    r"(?:\"([^\"]*)\"|'([^']*)')"
)


def parse_xml_document(data):
    """(root, problem) for one XML evidence document.

    Problem is None for a modelled document, else the
    refusal phrase (callers prefix their evidence label).
    The construct scans run on the decoded text: a literal
    "<" cannot occur in attribute values or character data
    (both must escape it), so every "<" starts markup and
    the scans cannot fire on modelled content. Namespace
    declarations are caught through start-ns events, the
    one place an unused declaration is still visible, and
    prefixed names through the tree (a namespaced tag or
    attribute carries its "{uri}" form; xml:lang included).
    Nesting past the modelled depth refuses iteratively, so
    a deep tree is a difference, not a recursion crash.
    """
    if not isinstance(data, bytes) or not data:
        return None, "is not valid XML: empty document"
    if data.startswith(_NON_UTF8_BOMS):
        return None, "encoding is unmodelled"
    # A NUL byte is never modelled evidence: it is how
    # UTF-16/32 without a BOM presents its markup, and the
    # character itself is outside XML 1.0.
    if b"\x00" in data:
        return None, "encoding is unmodelled"
    body = data[len(_UTF8_BOM):] if data.startswith(
        _UTF8_BOM) else data
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return None, "encoding is unmodelled"
    if any(
        (ord(char) < 0x20 and char not in "\t\n\r")
        or ord(char) in (0xFFFE, 0xFFFF)
        for char in text
    ):
        return None, "is not valid XML: invalid character"
    declaration = _XML_DECL_RE.match(text)
    if declaration:
        text = text[declaration.end():]
    elif _XML_DECL_START_RE.match(text):
        end = text.find("?>")
        head = text if end == -1 else text[:end]
        encoding = _XML_ENCODING_RE.search(head)
        if encoding and (
            encoding.group(1) or encoding.group(2) or ""
        ).lower() != "utf-8":
            return None, "encoding is unmodelled"
        return None, "XML declaration is unmodelled"
    if "<!DOCTYPE" in text:
        return None, "carries a DOCTYPE"
    if "<![CDATA[" in text:
        return None, "carries a CDATA section"
    if "<!--" in text:
        return None, "carries a comment"
    if "<?" in text:
        return None, "carries a processing instruction"
    if "<!" in text:
        return None, "carries a markup declaration"
    parser = ET.XMLParser(
        target=ET.TreeBuilder(
            insert_comments=True, insert_pis=True))
    try:
        events = ET.iterparse(
            io.BytesIO(data), events=("start-ns",),
            parser=parser)
        for _event, _namespace in events:
            return None, "carries a namespace declaration"
    except ET.ParseError as error:
        return None, f"is not valid XML: {error!r}"
    root = events.root
    stack = [(root, 0)]
    while stack:
        element, depth = stack.pop()
        if depth > 64:
            return None, "nesting is too deep"
        if not isinstance(element.tag, str):
            return None, (
                "carries a comment or processing instruction")
        if "{" in element.tag or ":" in element.tag or any(
            "{" in name or ":" in name
            or name == "xmlns" or name.startswith("xmlns:")
            for name in element.attrib
        ):
            return None, "carries a namespace declaration"
        stack.extend((child, depth + 1) for child in element)
    return root, None


# Modelled OBS buildinfo schema (BSXML $buildinfo): the
# scheduler document carries far more than the error or the
# bdeps -- arch, srcmd5, verifymd5, rev, specfile, file,
# versrel, bcnt, release, debuginfo and a schema tail
# (subpack/path/...). Every child must be a known field with
# a value in its domain, singletons must not repeat, and
# repeatable entries must not duplicate; an unknown field is
# schema drift and fails closed, never silently ignored
# evidence.
_BI_SINGLETON = {
    "job": "token", "arch": "arch", "hostarch": "arch",
    "crossarch": "arch", "error": "error", "srcmd5": "md5",
    "verifymd5": "md5", "rev": "int", "vcs": "token",
    "disturl": "token", "reason": "free", "needed": "int",
    "revtime": "int", "readytime": "int", "buildtime": "int",
    "specfile": "file", "file": "file", "versrel": "versrel",
    "bcnt": "bcnt", "release": "version", "config": "free",
    "debuginfo": "bool", "ccache": "bool",
    "constraintsmd5": "md5", "nodbgpkgs": "bool",
    "nosrcpkgs": "bool", "genmetaalgo": "token",
    "forcebinaryidmeta": "bool", "logidlelimit": "int",
    "logsizelimit": "int", "genbuildreqs": "bool",
    "nouseforbuild": "bool", "containerannotation": "free",
    "expanddebug": "free", "followupfile": "file",
    "followupsteps": "int", "masterdispatched": "bool",
    "nounchanged": "bool", "modularity_package": "package",
    "modularity_srcmd5": "md5", "modularity_macros": "free",
    "modularity_label": "token", "modularity_platform": "token",
    "modularity_meta": "free", "modularity_yaml": "free",
    "slsaprovenance": "token", "slsadownloadurl": "token",
    "slsabuilder": "token", "signflavor": "token",
    "reprorepoid": "token", "reprojobid": "token",
}
_BI_REPEATABLE = {
    "prjconfconstraint": "printable", "constraint": "printable",
    "subpack": "package", "imagetype": "token",
    "dep": "dep", "pdep": "dep", "module": "package",
}
_BI_ROOT_ATTRS = {
    "project": "project", "repository": "package",
    "package": "obs_package", "releasename": "token",
    "srcserver": "token", "reposerver": "token",
    "downloadurl": "token",
}
_BI_BDEP_ATTRS = {
    "name": "package", "preinstall": "bool", "vminstall": "bool",
    "cbpreinstall": "bool", "cbinstall": "bool",
    "runscripts": "bool", "notmeta": "bool", "noinstall": "bool",
    "installonly": "bool", "sysroot": "bool", "epoch": "epoch",
    "version": "bdep_version", "release": "bdep_version",
    "arch": "bdep_arch",
    "hdrmd5": "md5", "project": "project",
    "repository": "package", "repoarch": "arch",
    "binary": "file", "package": "obs_package",
    "srcmd5": "md5", "annotation": "printable",
}
_BI_PATH_ATTRS = {
    "project": "project", "repository": "package",
    "server": "token", "url": "token",
}
_BI_PREIMAGE_ATTRS = {
    "project": "project", "repository": "package",
    "repoarch": "arch", "package": "obs_package",
    "filename": "file", "hdrmd5": "md5", "url": "token",
}


def buildinfo_modelled(root, expect):
    """True when root is a modelled buildinfo document.

    The document must carry the expected identity exactly:
    project/repository/package root attributes and the arch
    element. A buildinfo for another project, repository,
    arch, or package -- or one naming none of them -- is
    not evidence for this package, however well modelled
    the rest of it is.
    """
    if not _expect_ok(
            expect, ("project", "repository", "arch", "package",
                     "backend")):
        return False
    if root.tag != "buildinfo":
        return False
    if not _attrs_modelled(root, _BI_ROOT_ATTRS, set()):
        return False
    if any(root.get(attr) != expect[attr]
           for attr in ("project", "repository", "package")):
        return False
    if (root.text or "").strip():
        return False
    seen_singleton = set()
    seen_repeatable = set()
    bdep_binaries = {}
    arch_value = None
    for child in root:
        if (child.tail or "").strip():
            return False
        tag = child.tag
        if tag in _BI_SINGLETON:
            if tag in seen_singleton or child.attrib or len(child):
                return False
            seen_singleton.add(tag)
            if tag == "arch":
                arch_value = (child.text or "").strip()
            kind = _BI_SINGLETON[tag]
            if not _domain(kind, child.text or "",
                           backend=expect["backend"]):
                # Token-like domains tolerate the pretty-print
                # whitespace around a value; free text is
                # judged as written.
                if kind == "free" or not _domain(
                        kind, (child.text or "").strip(),
                        backend=expect["backend"]):
                    return False
        elif tag in _BI_REPEATABLE:
            if child.attrib or len(child):
                return False
            value = (child.text or "").strip()
            if not _domain(_BI_REPEATABLE[tag], value):
                return False
            if (tag, value) in seen_repeatable:
                return False
            seen_repeatable.add((tag, value))
        elif tag == "bdep":
            if len(child) or (child.text or "").strip():
                return False
            if not _attrs_modelled(
                    child, _BI_BDEP_ATTRS, {"name"},
                    allow_hyphen=expect["backend"] in ("deb", "arch", "apk")):
                return False
            # The install class is part of the identity: a
            # kiwi buildinfo carries the same package once as
            # a noinstall image-pool entry and once as a
            # preinstall/notmeta build-root entry, and both
            # are scheduler evidence. An exact repeat (same
            # identity, same class) is still a duplicate.
            identity = (child.get("name"), child.get("arch"),
                        child.get("project"),
                        child.get("repository"))
            # A flag spelled 0 is the absent flag, not a
            # distinct install class.
            key = (tag,) + identity + (tuple(
                child.get(flag) if child.get(flag) == "1"
                else None for flag in (
                    "preinstall", "vminstall", "cbpreinstall",
                    "cbinstall", "runscripts", "notmeta",
                    "noinstall", "installonly", "sysroot")),)
            if key in seen_repeatable:
                return False
            seen_repeatable.add(key)
            # The same package in two install classes is
            # one resolved binary: a version, release, or
            # header digest disagreement between classes
            # is not scheduler evidence.
            binary = (child.get("epoch"), child.get("version"),
                      child.get("release"), child.get("hdrmd5"))
            if bdep_binaries.setdefault(identity, binary)                     != binary:
                return False
        elif tag in ("path", "syspath", "containerpath"):
            if len(child) or (child.text or "").strip():
                return False
            if not _attrs_modelled(
                    child, _BI_PATH_ATTRS,
                    {"project", "repository"}):
                return False
            key = (tag, child.get("project"),
                   child.get("repository"))
            if key in seen_repeatable:
                return False
            seen_repeatable.add(key)
        elif tag == "obsgendiff":
            if tag in seen_singleton or len(child) \
                    or (child.text or "").strip():
                return False
            seen_singleton.add(tag)
            if not _attrs_modelled(
                    child,
                    {"project": "project",
                     "repository": "package"},
                    {"project", "repository"}):
                return False
        elif tag == "preinstallimage":
            # An image with no binary in it is absence, not a
            # preinstall image: it proves no payload.
            if tag in seen_singleton or (child.text or "").strip() \
                    or not len(child):
                return False
            seen_singleton.add(tag)
            if not _attrs_modelled(child, _BI_PREIMAGE_ATTRS, set()):
                return False
            binaries = set()
            for binary in child:
                if binary.tag != "binary" or binary.attrib \
                        or len(binary) \
                        or (binary.tail or "").strip():
                    return False
                value = (binary.text or "").strip()
                if not _domain("file", value) \
                        or value in binaries:
                    return False
                binaries.add(value)
        else:
            return False
    return arch_value == expect["arch"]


def buildinfo_problem(root, expect):
    """Why buildinfo_modelled refuses, or None if modelled.

    Diagnostics only: the verdict stays buildinfo_modelled.
    The phrase names the first rejection a reader can act
    on -- identity, then a versrel outside its backend
    domain -- and falls back to the schema/domain refusal
    rather than guessing a field. Callers preserve it
    beside the HTTP status and body that carried it, so a
    later empty poll cannot overwrite the reason.
    """
    if root is None:
        return "buildinfo document is absent"
    if buildinfo_modelled(root, expect) is True:
        return None
    if not _expect_ok(
            expect, ("project", "repository", "arch", "package",
                     "backend")):
        return "buildinfo expectation is incomplete or unmodelled"
    if root.tag != "buildinfo":
        return f"buildinfo root is {root.tag!r}, not buildinfo"
    for attr in ("project", "repository", "package"):
        if root.get(attr) != expect[attr]:
            return (
                f"buildinfo {attr} is {root.get(attr)!r}, "
                f"not {expect[attr]!r}")
    for child in root:
        if child.tag == "arch" and \
                (child.text or "").strip() != expect["arch"]:
            return (
                f"buildinfo arch is "
                f"{(child.text or '').strip()!r}, "
                f"not {expect['arch']!r}")
        if child.tag == "versrel":
            value = (child.text or "").strip()
            if not versrel_ok(value, expect["backend"]):
                return (
                    f"buildinfo versrel {value!r} is outside "
                    f"the {expect['backend']} versrel domain")
    return "buildinfo is not modelled (schema or value domain)"


_RESULT_ATTRS = {
    "project": "project", "repository": "package",
    "arch": "arch",
}
# The result element also carries the repository state
# twice (code, and state as its old name), the state
# details when the scheduler recorded any, and a dirty flag
# that is only ever "true" when present.
_RESULT_ELEMENT_ATTRS = dict(
    _RESULT_ATTRS, code="token", state="token",
    details="printable", dirty="token")


def result_modelled(root, expect):
    """[(result attrs, {package: (code, [details])})] or None.

    A modelled resultlist: at least one result element,
    result elements only, each carrying the expected
    project/repository/arch identity exactly (absence
    defeats the expectation), status children only, each
    package named exactly once in the whole document with a
    modelled code, details elements only below a status. A
    status nested in an unmodelled element, a duplicate
    package, a garbage code, or a result for another
    project, repository, or arch is not evidence.
    """
    if not _expect_ok(expect, ("project", "repository", "arch")):
        return None
    if root.tag != "resultlist":
        return None
    # The root state is the md5 of the result contents.
    if not _attrs_modelled(root, {"state": "md5"}, set()):
        return None
    if (root.text or "").strip():
        return None
    results = []
    seen_packages = set()
    seen_results = set()
    for result in root:
        if result.tag != "result" or not _text_free(result):
            return None
        if not _attrs_modelled(result, _RESULT_ELEMENT_ATTRS, set()):
            return None
        if any(result.get(attr) != expect[attr]
               for attr in _RESULT_ATTRS):
            return None
        for attr in ("code", "state"):
            if result.get(attr) is not None \
                    and result.get(attr) not in REPO_CODES:
                return None
        if result.get("code") is not None \
                and result.get("state") is not None \
                and result.get("code") != result.get("state"):
            return None
        if result.get("dirty") is not None \
                and result.get("dirty") != "true":
            return None
        identity = tuple(result.get(attr) for attr in _RESULT_ATTRS)
        if identity in seen_results:
            return None
        seen_results.add(identity)
        statuses = {}
        for status in result:
            if status.tag != "status" or not _text_free(status):
                return None
            if not _attrs_modelled(
                    status,
                    {"package": "obs_package", "code": "token"},
                    {"package", "code"}):
                return None
            package = status.get("package")
            code = status.get("code")
            if code not in PACKAGE_CODES \
                    or package in seen_packages:
                return None
            seen_packages.add(package)
            if len(status) > 1:
                return None
            details = []
            for detail in status:
                if detail.tag != "details" or detail.attrib \
                        or len(detail) \
                        or (detail.tail or "").strip():
                    return None
                text = detail.text or ""
                if text.strip() and not _free_text(text):
                    return None
                details.append(text)
            statuses[package] = (code, details)
        results.append((dict(result.attrib), statuses))
    return results or None


def job_history_modelled(root, package, arch, backend):
    """[(endtime, code)] for package, or None if unmodelled.

    The backend is part of the expectation: a versrel is
    judged in its backend domain (versrel_ok), so an
    unmodelled backend fails closed instead of judging
    the history unscoped.

    The per-repository endpoint's document carries no
    project/repository identity (either attribute is
    unmodelled here); the identity it does carry is the
    package and the host arch, and every entry must name
    both exactly -- an entry for another package or arch,
    or one naming no host arch, is not this package's job
    history. The one host-arch exception is i586, which
    builds on an x86_64 host through the linux32 helper,
    so its entries name hostarch x86_64. An empty list is the one vacuous case: no job
    was ever dispatched. Every entry must parse: one that
    does not could be the newest job, so the snapshot is
    unusable. Endtimes are canonical epochs and codes are
    job codes; a duplicate entry, or two codes for one
    endtime, is ambiguous evidence and refuses.
    """
    if not package_name_ok(package) or arch not in ARCHES \
            or backend not in BACKENDS:
        return None
    if root.tag != "jobhistlist" or root.attrib \
            or (root.text or "").strip():
        return None
    # Exactly the job-history fields the per-repository
    # _jobhistory endpoint emits. The project-wide variant
    # adds repository/arch; this endpoint never does, so
    # either attribute is unmodelled here.
    modelled = {
        "package": "obs_package", "rev": "int", "srcmd5": "md5",
        "versrel": "versrel", "bcnt": "bcnt", "readytime": "int",
        "starttime": "int", "endtime": "int", "code": "token",
        "uri": "token", "workerid": "token",
        "hostarch": "arch", "reason": "printable",
        "verifymd5": "md5",
    }
    jobs = []
    seen_entries = set()
    code_by_endtime = {}
    for entry in root:
        if entry.tag != "jobhist" or len(entry) \
                or not _text_free(entry):
            return None
        if not _attrs_modelled(
                entry, modelled,
                {"package", "endtime", "code", "hostarch"},
                backend=backend):
            return None
        if entry.get("package") != package \
                or entry.get("hostarch") != (
                    "x86_64" if arch == "i586" else arch) \
                or entry.get("code") not in JOB_CODES:
            return None
        endtime = canonical_int(entry.get("endtime"), 0, 9999999999)
        starttime = entry.get("starttime")
        if starttime is not None and canonical_int(
                starttime, 0, 9999999999) > endtime:
            return None
        fingerprint = tuple(sorted(entry.attrib.items()))
        if fingerprint in seen_entries:
            return None
        seen_entries.add(fingerprint)
        if code_by_endtime.setdefault(endtime, entry.get("code")) \
                != entry.get("code"):
            return None
        jobs.append((endtime, entry.get("code")))
    return jobs


def binary_list_modelled(root):
    """[(filename, size, mtime)] or None if unmodelled.

    The binary list carries no project/repository/arch/
    package identity at all, and any attribute naming one
    is unmodelled below: there is no identity in the
    document to thread an expectation through, so the
    caller's package-scoped endpoint is the identity and
    the list is recorded verbatim for the comparator to
    judge. Filenames stay inside the snapshot and carry no tab or
    newline that would corrupt the tsv evidence; sizes and
    mtimes are canonical bounded integers; a filename listed
    twice is ambiguous evidence.
    """
    if root.tag != "binarylist" or root.attrib \
            or (root.text or "").strip():
        return None
    rows = []
    seen = set()
    for binary in root:
        if binary.tag != "binary" or len(binary) \
                or not _text_free(binary):
            return None
        if set(binary.attrib) != {"filename", "size", "mtime"}:
            return None
        filename = binary.get("filename")
        if not _file_ok(filename) or filename in seen:
            return None
        if canonical_int(binary.get("size"), 0, 10**15) is None:
            return None
        if canonical_int(binary.get("mtime"), 0, 9999999999) is None:
            return None
        seen.add(filename)
        rows.append((filename, binary.get("size"),
                     binary.get("mtime")))
    return rows


def dod_waiting(root, packages, expect, allowed=()):
    """Reasons the DOD payload is not proven ready, or None.

    None is an unmodelled document, including one whose
    result identity is absent or is not the expected
    project/repository/arch, and an incomplete expectation.
    An empty list is positive proof only: a complete result
    list naming every corpus package exactly once (and no
    other package beyond `allowed`), at least one package
    in a state that proves resolution happened, and no
    corpus package blocked on the download in any of its
    details, however cased. `allowed` names retained
    packages from another corpus tier on the same project:
    their statuses neither prove nor block this tier's
    payload, but an unknown package still does, and every
    corpus package must still be present exactly once.
    """
    results = result_modelled(root, expect)
    if results is None or not packages \
            or len(set(packages)) != len(packages) \
            or len(set(allowed)) != len(allowed) \
            or set(packages) & set(allowed) \
            or not all(package_name_ok(package)
                       for package in list(packages) + list(allowed)):
        return None
    waiting = []
    statuses = {}
    for _attrs, result_statuses in results:
        statuses.update(result_statuses)
    for package in packages:
        entry = statuses.get(package)
        if entry is None:
            waiting.append(f"{package}: no status in result list")
            continue
        code, details = entry
        if code == "blocked":
            text = " ".join(
                " ".join(detail.split()) for detail in details)
            if not text.strip():
                waiting.append(f"{package}: blocked without details")
            elif re.search(r"\b(?:dod|download\w*)\b",
                           text.lower()):
                waiting.append(f"{package}: {text}")
    for package in statuses:
        if package not in packages and package not in allowed:
            waiting.append(
                f"{package}: status for a non-corpus package")
    if statuses and all(
            statuses[package][0] in NON_PROVING_CODES
            for package in packages if package in statuses) \
            and all(package in statuses for package in packages):
        waiting.append(
            "every corpus package is disabled, excluded, or "
            "unknown: payload resolution is not proven")
    return waiting
