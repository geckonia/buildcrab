#!/usr/bin/env python3
"""Compare stock and buildcrab OBS harness snapshots for one package.

A snapshot directory (written by run-harness.sh) holds:

    result.json     package, result_code, job_code, exit_code
                    (exit_code is null only when no job dispatched),
                    binaries_list_ok, log_ok (evidence fetch proof),
                    requested_at, job_endtime (freshness window)
    binaries.txt    sorted OBS binary list, one filename per line
    binaries.tsv    filename, size, mtime per listed binary
    log.txt         build log (empty when the API has none)
    files/<name>    every downloaded binary, by listed filename
    <fmt>/<name>.meta     package metadata for the binary's
    <fmt>/<name>.payload  format (rpm/deb/arch/flatpak/apk, by
                        filename suffix; snapshot-extract.py
                        writes the non-rpm evidence; the rpm
                        query format carries BUILDHOST/
                        BUILDTIME). Deb/arch/apk meta is framed:
                        a header line carries the primary
                        metadata byte length, mode, uid/gid,
                        and digest, then the exact primary
                        bytes, then mode/uid/gid/digest
                        evidence lines with percent-encoded
                        member names, so
                        member evidence cannot collide with
                        or forge primary content. Payload
                        rows are paths, sizes, modes,
                        uid/gid, and per-file digests;
                        build-specific metadata lines (deb
                        Installed-Size, arch/apk
                        builddate/packager, apk datahash
                        and Generated-by comments) are
                        dropped here. Non-rpm payload rows are
                        `path type size mode uid gid digest [target]`
                        with percent-encoded path/target
                        (snapshot-extract.py). Only the
                        directories the binary list needs
                        exist; an empty format directory no
                        binary needs is unlisted evidence.

The comparison is exact after the normalizations the dual-run
contract allows: payload dump
mtimes and rpm BUILDHOST/BUILDTIME are dropped, `_statistics`
compares by key shape (values
are timings; the modelled element tree is the worker's
buildstatistics schema, in schema order, with the units the
worker writes; the download subtree is worker cache state
between the sequential arms, domain-checked per arm but not
shape-compared), `_buildenv` compares by presence in the binary
list (its content names the build host and time), the
sccache archive `_ccache.tar` compares by presence with its
tar shape and type marker domain-checked per arm (cache
entries are run state), and the log
compares by canonical stage markers rather than verbatim text
(the Wrote set is packaging order, not a stage sequence). The
scheduler release incarnation is scheduler state, not
engine output. Each arm provisions a fresh fixture project
(a retained project is deleted first), so the source
revision counter resets and both arms build the same
srcmd5 at the same counter; the build count can still
differ with settle dispatch. The counter, the srcmd5,
and the _buildenv bdep closure therefore compare exact
across arms -- a differing counter is a retained fixture
project, a differing srcmd5 or closure is fixture drift,
and only the bcnt drops. Binary names, log Wrote
markers, and the modelled
meta fields carrying the incarnation (rpm RELEASE,
SOURCERPM, and own-package dependency EVRs; arch pkgver;
deb Version) compare by normalized identity with the
incarnation dropped, and the SRPM spec payload row
carries the digest of the spec text with that stamp
normalized in its preamble Release token, read from
the source rpm itself.
Deb source bookkeeping (.dsc, plain/orig/debian tarballs,
.diff.gz, .buildinfo/.changes) is modelled stamped the
same way: only the verified stamp drops from its name,
Version, and checksum-row names, checksum digest/size
for regenerated artifacts zero, and a stamped changelog
fake entry (header stamp and trailer date) normalizes
in the .deb payload/md5sums, source tarball, .diff.gz,
and .changes Changes evidence. Everything else in that
evidence compares exact. The deb recipe identity is
exact too: the synthetic <package>_1.0.dsc, or the
pinned real-tier versioned .dsc name (netbase_6.5.dsc,
hostname_3.25.dsc) in the log stage/building markers
and the _statistics info file; any other versioned
.dsc name is another recipe and diffs per arm.
The incarnation itself is pinned per arm: every stamped
artifact in an arm shares one incarnation and it must
agree with the _buildenv release/bcnt/versrel the
scheduler assigned, and only that verified stamp drops
out of the comparison, so an engine rendering a stamp
of its own choosing still diffs. Meta and payload
evidence pairs across arms by normalized identity, so a
difference under a differing incarnation name cannot hide.
Everything else -- result, failure shape, binary list including
SRPM/debuginfo/_buildenv/_statistics/OTHER entries, rpm metadata,
payload paths/sizes/modes/digests, non-rpm artifact content, and
the marker sequence -- must match. A malformed snapshot is a
difference, never a pass: missing evidence cannot prove parity.
Every evidence kind has a declared valid shape, checked at
one boundary layer (EVIDENCE_VALIDATORS) before comparison,
and the shape is a value domain, not just structure: rpm
meta fields, dependency flags/versions, changelog entries,
and scriptlet blocks must carry plausible values consistent
with the rpm filename and the snapshot package (NAME,
VERSION, RELEASE, ARCH, and SOURCERPM are threaded from the
filename; a binary rpm's payload paths are absolute and a
source rpm's are relative source names), payload rows must
parse as exact --dump rows whose mode, digest, size, rdev,
owner, and symlink target agree with the file type, and a
listed binary must be non-empty and a modelled name for
its backend (an rpm subpackage name need not carry the
source prefix; its meta SOURCERPM naming the listed
source rpm is the anchor, and %doc/%license log sections
validate by packaging placement; _buildenv and
_statistics everywhere;
rpmlint.log, _ccache.tar, _generated_buildreqs, and
_modulemd.yaml for rpm only, the last two only for
their corpus packages; makepkg.conf for arch; deb
source/build
bookkeeping for deb; otherwise the backend's own format
artifact naming this package). A
multibuild flavor identity (package:flavor) names the
source package before the colon for spec, rpm, and
defining-evidence checks; the identity itself is exact
in result and _buildenv evidence. _statistics and
_buildenv values, the rpmlint log frame, and the
build-log marker sequence are likewise
domain-checked per arm. The XML evidence (_statistics,
_buildenv) is parsed through the one strict byte/construct
model in obs_model.py, shared with the shell parsers:
UTF-8 only (UTF-16/32 with or without a BOM, a declaration
naming another encoding, and non-UTF-8 bytes refuse), and
comments, processing instructions, CDATA, DOCTYPE, other
markup declarations, and namespace declarations or
prefixed names are unmodelled. On top of that the XML
evidence has one text/tail model: a container element
carries whitespace text only, every element tail is
whitespace only, and leaf text sits in its value domain.
The _buildenv identity is exact, not plausible: root package/project/repository
and the arch element (and every bdep's project/repository
provenance, on the build arch or noarch -- bar the one
named cross-arch kernel bdep of the factory-i586 leg,
whose ports/i586 closure also carries i686 bdep
spellings) must name the expected corpus identity
threaded into the comparison, and _statistics hostarch
must name the expected arch (x86_64 on the i586 leg,
which builds through the linux32 helper). A
baselibs-generated rpm is listed without a Wrote line,
mkbaselibs creating it after rpmbuild.
Presence is modelled, not just values: a succeeded arm
must list all required evidence -- for rpm its own binary
rpm (an SRPM, _buildenv, _statistics, or rpmlint.log alone
is not the package), its own source rpm, _buildenv,
_statistics, and the rpmlint.log the postchecks produce
-- and the genbuildreqs corpus package must list
_generated_buildreqs carrying exactly its additional
generated set (bash >= 1 and coreutils, without the
unqualified static bash) in each arm, and the modulemd
corpus package must list _modulemd.yaml carrying the
fixture module document with both built NEVRAs, so
identical omission or garbage diffs instead of
comparing clean -- and its log must carry the building marker, the
%prep/%build/%install sections, and Wrote lines for
exactly the listed rpms; for deb/arch/flatpak/apk its own
format artifact, _buildenv, and _statistics, with the
building marker and a wrote marker per listed artifact.
Deb/arch/flatpak/apk meta identity is total too: identity
values must be non-empty, unique, and match the
package/version/arch (flatpak ref/name) the binary
filename names, the deb/arch/apk framing header must slice
and digest-verify the primary metadata it frames, every
evidence line after it must be canonical (encoded member
name, mode, uid/gid, digest), and common payload rows must be
canonical (normalized absolute paths, entry type and
device numbers encoded, type-consistent size/digest/
target, non-empty for a succeeded corpus package). Free-text fields carry plausible
domains too: a summary is words, a description or
changelog body is text, a scriptlet body is script lines
under a modelled interpreter, and LICENSE/GROUP name a
known license expression and group taxonomy path.
Shaped garbage identical in both arms is a per-arm shape
error, never comparable-clean parity; unmodelled shapes
refuse instead of comparing.
Validation is total at load: every result.json field is
type- and range-checked and an invalid value is replaced before
comparison, binary names must be safe relative paths, downloaded
sizes must match the binary list, and unlisted, symlinked, or
non-regular files are differences -- so malformed evidence in
either arm, or both, reports as differences instead of crashing
or hanging the comparator or reading outside the snapshot.
Directory enumeration is owned (scandir, never rglob, which
suppresses permission errors): an unreadable directory or entry
is a difference, never silently skipped evidence. Numeric
evidence fields are ASCII digits only; unicode digits that
int() rejects diff instead of crashing.
Evidence-derived strings reach verdict lines only through repr,
so a crafted name cannot forge a verdict line. Only the corpus
shapes (succeeded, failed, unresolvable) are claimable results;
any other terminal result is a difference, never parity.

The backend is FIXTURE_BACKEND (rpm default; deb/arch/
flatpak/apk/kiwi/preinstallimage select the corpus
project and format evidence). FIXTURE_REPRO_EPOCH
declares a matched
reproducible profile for the rpm backend at that epoch:
the buildhost/buildtime and payload-mtime waivers shrink
away -- BUILDHOST must be `reproducible`, BUILDTIME the
epoch, binary payload mtimes no later than epoch+1, and
all three compare exact across arms. Without the
declaration the waivers stay and no reproducibility is
claimed; declaring it for a non-rpm backend refuses,
because no comparator waiver there is modelled to shrink
(deb payload mtimes are not comparator evidence; the
perturbed-rerun gate judges the artifact bytes).
FIXTURE_VARIANT (tumbleweed default) and FIXTURE_ARCH
select the fixture identity, validated against the
corpus.sh fixture-variant table mirror below: an unknown
variant, or an arch the variant does not allow, refuses
instead of comparing against the tumbleweed identity.

Usage: dualrun-compare.py <stock-snapshot> <engine-snapshot>
Exit 0 when clean, 1 with one `dualrun: <package>: ...` line per
difference otherwise.
"""

import base64
import bz2
import datetime
import errno
import io
import hashlib
import json
import lzma
import os
import re
import stat
import sys
import tarfile
import zlib
from pathlib import Path
from urllib.parse import urlparse

# The shared OBS evidence model lives beside this script
# (run-harness.sh invokes the comparator from the harness
# directory and copies the model modules with it);
# make the import work however it was loaded.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import fixture_model
import obs_model
import postcheck_model
import tar_model
from tar_model import pax_pending_size, pax_record_list

# Binaries whose content is compared by shape or presence only.
SHAPE_ONLY = {"_statistics", "_ccache.tar"}
PRESENCE_ONLY = {"_buildenv"}

# The corpus shapes the comparison claims to measure. Other
# OBS terminal results (broken, disabled, excluded) have no
# corpus package and no defined internal shape here, so they
# diff instead of comparing clean on inconsistent evidence.
CLAIMABLE_RESULTS = {"succeeded", "failed", "unresolvable"}
# Plausible epoch window for freshness evidence: 2020-01-01 to
# 2100-01-01 UTC. Non-positive or far-future epochs defeat the
# stale-evidence checks the fields exist for.
EPOCH_MIN = 1577836800
EPOCH_MAX = 4102444800
# An unchanged job (exit 2) retains the previous build's
# binaries and log: retained evidence is not this arm's
# output and diffs, never compares as success.
SUCCESS_JOBS = {"succeeded"}

# Binary format dispatch by filename suffix. Each format's
# evidence lives under a snapshot subdirectory of the same
# name; a binary whose suffix names no format compares by
# content digest, like any other artifact.
# One descriptor row per binary format: filename suffixes
# dispatching to it. Claiming a format adds its row here;
# the derived tables below are what the checks read. The
# metadata waiver is shape-scoped in _meta_drop_key, not
# a descriptor prefix table.
FORMAT_DESCRIPTORS = {
    "rpm": {"suffixes": (".rpm",)},
    "deb": {"suffixes": (".deb",)},
    "arch": {
        "suffixes": (".pkg.tar.zst", ".pkg.tar.xz", ".pkg.tar.gz"),
    },
    "flatpak": {"suffixes": (".flatpak",)},
    "apk": {"suffixes": (".apk",)},
}
FORMAT_SUFFIXES = tuple(
    (suffix, fmt)
    for fmt, descriptor in FORMAT_DESCRIPTORS.items()
    for suffix in descriptor["suffixes"]
)
FORMATS = tuple(FORMAT_DESCRIPTORS)
# The .PKGINFO comments makepkg writes, naming its own
# version: build-specific like builddate/packager. Any
# other #-line is package meta and compares (and must
# parse) as written, never drops with the generated-by.
ARCH_GENERATED_RE = re.compile(
    r"# (?:Generated by makepkg|using fakeroot version) "
    r"[A-Za-z0-9][A-Za-z0-9._+~-]*"
)
# The .PKGINFO comments abuild writes, naming its own and
# fakeroot's versions: build-specific like builddate. The
# "# automatically detected:" section comment is package
# meta and compares as written.
APK_GENERATED_RE = re.compile(
    r"# (?:Generated by abuild|using fakeroot version) "
    r"[A-Za-z0-9][A-Za-z0-9._+~-]*"
)
# A payload file past 2^63-1 bytes, or an evidence text
# past the cap, is malformed evidence a corpus package
# cannot carry: diff it instead of comparing or reading it
# whole into memory.
MAX_SIZE = tar_model.MAX_SIZE
MAX_EVIDENCE_BYTES = tar_model.MAX_EVIDENCE_BYTES
# A regenerated source tarball compares by payload; bound
# its compressed size, member count, and expanded bytes
# while streaming (hashing in chunks), so malformed
# evidence cannot retain the whole index or one expanded
# file in memory. Exceeding a bound is a difference.
MAX_SOURCE_TARBALL_BYTES = MAX_EVIDENCE_BYTES
MAX_SOURCE_TARBALL_MEMBERS = 100_000
MAX_SOURCE_TARBALL_EXPANDED_BYTES = 512 * 1024 * 1024
# The preinstallimage archive is a whole installed root,
# not a source tree: its compressed and expanded bounds
# are root-sized, while retained member names and pax
# metadata stay at the evidence cap so the row index
# cannot grow with the archive. Streaming hashing keeps
# one expanded file out of memory at any bound.
MAX_ROOT_ARCHIVE_BYTES = 1024 * 1024 * 1024
MAX_ROOT_ARCHIVE_MEMBERS = 500_000
MAX_ROOT_ARCHIVE_EXPANDED_BYTES = 4 * 1024 * 1024 * 1024
PREINSTALLIMAGE_ARCHIVES = (
    "preinstallimage.tar.zst",
    "preinstallimage.tar.gz",
)
PAYLOAD_TYPES = {"f", "d", "l", "h", "p", "c", "b", "s"}


def binary_format(name):
    for suffix, fmt in FORMAT_SUFFIXES:
        if name.endswith(suffix):
            return fmt
    return None


RESULT_FIELDS = {
    "package",
    "result_code",
    "job_code",
    "exit_code",
    "binaries_list_ok",
    "log_ok",
    "requested_at",
    "job_endtime",
}
PACKAGE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
# An OBS build identity: a source package, or one multibuild
# flavor of it (package:flavor).
IDENTITY_RE = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._+-]*(:[A-Za-z0-9][A-Za-z0-9._+-]*)?")


def source_package(package):
    """The source package of an OBS build identity."""
    return package.split(":", 1)[0] if isinstance(package, str) else package


def main_package_names(package):
    """Modelled main package names for a build identity.

    The source package name itself, and for a multibuild
    flavor identity also the flavor-suffixed name a spec
    `Name: <base>%{?flavor:-%{flavor}}` builds. The source
    spec file keeps the source package name either way.
    """
    base = source_package(package)
    names = {base}
    if isinstance(package, str) and ":" in package:
        names.add(f"{base}-{package.split(':', 1)[1]}")
    return names


def main_name_variants(package, binaries):
    """Modelled main Name variants the listed rpms carry.

    One arm builds one main Name: for a flavor identity the
    unsuffixed and the flavor-suffixed spellings are the two
    modelled variants, and an arm whose source rpm, main
    binary, or SOURCERPM references mix them is broken
    evidence, however identical the other arm is. Every
    check reads the variant selected here instead of
    choosing its own from main_package_names.
    """
    names = main_package_names(package)
    variants = set()
    source_names = set()
    binary_names = set()
    for name in binaries:
        parsed = parse_rpm_filename(name)
        if parsed is not None and parsed["name"] in names:
            variants.add(parsed["name"])
            if parsed["src"]:
                source_names.add(parsed["name"])
            else:
                binary_names.add(parsed["name"])
    # Source identity distinguishes a subpackage from a
    # second main variant: the flavor-suffixed binary
    # beside the unsuffixed main binary and unsuffixed
    # source rpm is that main's subpackage
    # (buildcrab-c:devel builds buildcrab-c plus
    # buildcrab-c-devel). Every other mixed pair --
    # suffixed binary with only an unsuffixed source,
    # unsuffixed binary under a suffixed source, both
    # binaries with no source identity -- stays mixed.
    base = source_package(package)
    if (len(names) == 2 and variants == names
            and source_names == {base} and base in binary_names):
        return {base}
    return variants


def selected_main_name(package, binaries):
    """The arm's one main Name variant, or None.

    None when no listed rpm carries a modelled main name,
    and when the listed rpms mix variants -- the caller
    reports the mix; no check may pick a side.
    """
    variants = main_name_variants(package, binaries)
    return variants.pop() if len(variants) == 1 else None


# The genbuildreqs corpus fixture's additional generated
# set: %generate_buildrequires adds a constraint on the
# static bash and coreutils, so a succeeded arm's
# _generated_buildreqs carries exactly these lines (the
# unqualified static bash is not additional).
GENBUILDREQS_PACKAGE = "buildcrab-genbuildreqs"
GENBUILDREQS_SET = {"bash >= 1", "coreutils"}
# The modulemd corpus fixture's defining evidence: the
# stamped module document OTHER/_modulemd.yaml, listed
# flat as _modulemd.yaml like _generated_buildreqs. A
# succeeded arm without it, or with a document that does
# not name the fixture module and both built NEVRAs, is
# absence however identical the other arm is.
MODULEMD_PACKAGE = "buildcrab-modulemd"
# The python corpus fixture's defining evidence: its
# %post/%preun install scriptlets, as rpm --scripts renders
# them in the binary rpm's meta. A succeeded arm whose own
# binary rpm lacks them is absence, however identical the
# other arm is.
PYTHON_PACKAGE = "buildcrab-python"
PYTHON_SCRIPTLET_LINES = (
    "postinstall scriptlet (using /bin/sh):",
    'echo "buildcrab-python installed" >/dev/null',
    "preuninstall scriptlet (using /bin/sh):",
    'echo "buildcrab-python removed" >/dev/null',
)
# The modelled arches are the shared fixture validator's
# exact domain, validated from the value obs_model
# actually holds: a string ARCHES would make membership
# a substring test and an extra src/banana entry would
# widen every filename and meta domain, so anything but
# exactly the modelled set refuses at load, never
# compares with a widened domain.
# The validator itself is probed both ways at load: a
# stub validated_arches returning a widened domain
# (modelled plus src/banana) would widen every domain
# below, so it refuses here instead of comparing.
for _bad_arches in ("x86_64",
                    set(fixture_model.MODELLED_ARCHES) | {"src"},
                    set(fixture_model.MODELLED_ARCHES)
                    | {"banana"},
                    set(fixture_model.MODELLED_ARCHES)
                    - {"noarch"}):
    if fixture_model.validated_arches(_bad_arches) is not None:
        raise SystemExit(
            "dualrun: fixture_model.validated_arches does "
            "not refuse an unmodelled arch domain")
ARCHES = fixture_model.validated_arches(obs_model.ARCHES)
if ARCHES is None:
    raise SystemExit(
        "dualrun: obs_model.ARCHES is not exactly the "
        "modelled arch domain")
# The corpus identity the harness provisions (run-harness.sh
# PROJECT/REPO/ARCH): _buildenv and _statistics evidence must
# name exactly this project/repository/arch, threaded through
# compare() so a differing or wrong identity diffs per arm
# instead of comparing clean by presence. The arch follows
# the driver's FIXTURE_ARCH in main(). One OBS project per
# backend (corpus.sh backend_project).
FLATPAK_APP_IDS = {
    "buildcrab-hello": "org.buildcrab.Hello",
    "buildcrab-extra": "org.buildcrab.Extra",
    "buildcrab-failing": "org.buildcrab.Failing",
    "buildcrab-unresolvable": "org.buildcrab.Unresolvable",
}
# Recipe file and _statistics buildtype per backend
# (corpus.sh backend_recipe; corpus/<backend>.conf Type).
# One descriptor row per backend: recipe file, _statistics
# buildtype, OBS project, and auxiliary path project (""
# where the closure is single-source). Single-sourced in
# corpus.sh (backend_recipe/backend_project/
# fixture_aux_project, which provision-fixture.sh reads);
# this copy is drift-checked against it in test-shims.sh.
# Claiming a backend adds its row here.
BACKEND_DESCRIPTORS = {
    "rpm": {
        "recipe": "{package}.spec",
        "buildtype": "spec",
        "project": "buildcrab:stage2",
        "aux_project": "",
    },
    "deb": {
        "recipe": "{package}_1.0.dsc",
        "buildtype": "dsc",
        "project": "buildcrab:stage2-deb",
        "aux_project": "",
    },
    "arch": {
        "recipe": "PKGBUILD",
        "buildtype": "arch",
        "project": "buildcrab:stage2-arch",
        "aux_project": "buildcrab:stage2-arch-extra",
    },
    "apk": {
        "recipe": "APKBUILD",
        "buildtype": "apk",
        "project": "buildcrab:stage2-apk",
        "aux_project": "",
    },
    "flatpak": {
        "recipe": "flatpak.yaml",
        "buildtype": "flatpak",
        "project": "buildcrab:stage2-flatpak",
        "aux_project": "buildcrab:stage2-flatpak-runtime",
    },
    # Unclaimed: kiwi image artifacts
    # carry the modelled stock suffix set
    # (parse_kiwi_artifact_name) and compare by content
    # digest; the -Build<release> stamp drops only when
    # it is the arm's verified _buildenv release.
    "kiwi": {
        "recipe": "{package}.kiwi",
        "buildtype": "kiwi",
        "project": "buildcrab:stage2-kiwi",
        "aux_project": "buildcrab:stage2-kiwi-tw",
    },
    # The archive/info names are the stock shape
    # (compressed tar beside the info file): stock
    # chooses zstd or gzip on the host, the engine in
    # the root closure, so either archive name is the
    # modelled shape on either arm. The archive
    # compares by root payload rows and the info file
    # by modelled line shape; a payload or shape
    # difference reports, never normalizes away.
    "preinstallimage": {
        "recipe": "_preinstallimage",
        "buildtype": "preinstallimage",
        "project": "buildcrab:stage2-preinstallimage",
        "aux_project": "",
    },
    # Unclaimed: the saved archive beside its
    # containerinfo/packages sidecars, stem carrying
    # the fixture arch and scheduler release.
    "docker": {
        "recipe": "Dockerfile",
        "buildtype": "docker",
        "project": "buildcrab:stage2-docker",
        "aux_project": "buildcrab:stage2-docker-tw",
    },
    # Unclaimed: composer output under OTHER; modelled
    # suffix/repodata shapes, cross-arm exact names.
    "productcompose": {
        "recipe": "{package}.productcompose",
        "buildtype": "productcompose",
        "project": "buildcrab:stage2-productcompose",
        "aux_project": "buildcrab:stage2-productcompose-tw",
    },
}
BACKEND_RECIPES = {
    backend: descriptor["recipe"]
    for backend, descriptor in BACKEND_DESCRIPTORS.items()
}
# The pinned real-tier deb recipes (corpus.sh
# backend_recipe): a real .dsc name carries the pinned
# upstream version, not the synthetic 1.0. The exact
# names are the modelled identity, drift-checked
# against corpus.sh in test-shims.sh; any other
# versioned .dsc name for these packages, or the
# synthetic spelling, is another recipe and diffs.
DEB_REAL_RECIPES = {
    "netbase": "netbase_6.5.dsc",
    "hostname": "hostname_3.25.dsc",
}


def recipe_name(backend, package):
    """The modelled recipe file name for a package."""
    base = source_package(package)
    if backend == "deb" and base in DEB_REAL_RECIPES:
        return DEB_REAL_RECIPES[base]
    return BACKEND_RECIPES[backend].format(package=base)


BACKEND_BUILDTYPES = {
    backend: descriptor["buildtype"]
    for backend, descriptor in BACKEND_DESCRIPTORS.items()
}
BACKEND_PROJECTS = {
    backend: descriptor["project"]
    for backend, descriptor in BACKEND_DESCRIPTORS.items()
}
BACKEND_AUX_PROJECTS = {
    backend: descriptor["aux_project"]
    for backend, descriptor in BACKEND_DESCRIPTORS.items()
}
# Variant projects (corpus.sh fixture_project): the
# backend/variant pair selects the corpus project
# identity, nothing else. Keyed by pair, not variant
# alone: factory-aarch64 is the rpm project for rpm
# and the kiwi project for kiwi and the preinstallimage
# project for preinstallimage. A pair absent here keeps
# the backend project.
FIXTURE_PROJECTS = {
    ("rpm", "leap"): "buildcrab:stage2-rpm-leap",
    ("rpm", "leap-aarch64"):
        "buildcrab:stage2-rpm-leap-aarch64",
    ("deb", "debian12"): "buildcrab:stage2-deb-debian12",
    ("deb", "debian-unstable"):
        "buildcrab:stage2-deb-debian-unstable",
    ("rpm", "factory-aarch64"): "buildcrab:stage2-rpm-aarch64",
    ("rpm", "factory-i586"): "buildcrab:stage2-rpm-i586",
    ("rpm", "factory-ppc64le"): "buildcrab:stage2-rpm-ppc64le",
    ("rpm", "factory-s390x"): "buildcrab:stage2-rpm-s390x",
    ("rpm", "factory-riscv64"): "buildcrab:stage2-rpm-riscv64",
    ("kiwi", "factory-aarch64"): "buildcrab:stage2-kiwi-aarch64",
    ("preinstallimage", "factory-aarch64"):
        "buildcrab:stage2-preinstallimage-aarch64",
    ("docker", "factory-aarch64"):
        "buildcrab:stage2-docker-aarch64",
    ("productcompose", "factory-aarch64"):
        "buildcrab:stage2-productcompose-aarch64",
}
# Variant auxiliary projects (corpus.sh
# fixture_aux_project): a pair absent here keeps the
# backend auxiliary project.
FIXTURE_AUX_PROJECTS = {
    ("kiwi", "factory-aarch64"):
        "buildcrab:stage2-kiwi-tw-aarch64",
    ("docker", "factory-aarch64"):
        "buildcrab:stage2-docker-tw-aarch64",
    ("productcompose", "factory-aarch64"):
        "buildcrab:stage2-productcompose-tw-aarch64",
    # The kernel auxiliary the i586 leg paths to for the
    # exported x86_64 kernel-obs-build vminstall.
    ("rpm", "factory-i586"):
        "buildcrab:stage2-rpm-i586-kernel",
}
EXPECTED_REPOSITORY = "standard"
EXPECTED_ARCH = "x86_64"
# The fixture-variant identity table, mirroring corpus.sh
# (fixture_variant_status/variant_arch/
# variant_arch_allowed; drift-checked in test-shims.sh):
# per variant, the backends it models, its default arch,
# and the arches it allows (None: every modelled binary
# arch, the arch-orthogonal tumbleweed shape). A variant
# claiming a fixed arch narrows "arches" here and in
# corpus.sh together.
FIXTURE_VARIANTS = {
    "tumbleweed": {
        "backends": frozenset(BACKEND_DESCRIPTORS),
        "default_arch": "x86_64",
        "arches": None,
    },
    # The rpm Leap 16.0 legs and the Factory aarch64
    # legs: each fixed to its arch. The deb
    # debian12/debian-unstable legs default to aarch64
    # and allow x86_64 beside it.
    "leap": {
        "backends": frozenset({"rpm"}),
        "default_arch": "x86_64",
        "arches": frozenset({"x86_64"}),
    },
    "leap-aarch64": {
        "backends": frozenset({"rpm"}),
        "default_arch": "aarch64",
        "arches": frozenset({"aarch64"}),
    },
    "debian12": {
        "backends": frozenset({"deb"}),
        "default_arch": "aarch64",
        "arches": frozenset({"aarch64", "x86_64"}),
    },
    "debian-unstable": {
        "backends": frozenset({"deb"}),
        "default_arch": "aarch64",
        "arches": frozenset({"aarch64", "x86_64"}),
    },
    "factory-aarch64": {
        "backends": frozenset({"rpm", "kiwi", "preinstallimage",
                              "docker", "productcompose"}),
        "default_arch": "aarch64",
        "arches": frozenset({"aarch64"}),
    },
    # The baselibs leg: rpm-only, fixed i586.
    "factory-i586": {
        "backends": frozenset({"rpm"}),
        "default_arch": "i586",
        "arches": frozenset({"i586"}),
    },
    # The qemu cross legs: rpm-only, fixed arch.
    "factory-ppc64le": {
        "backends": frozenset({"rpm"}),
        "default_arch": "ppc64le",
        "arches": frozenset({"ppc64le"}),
    },
    "factory-s390x": {
        "backends": frozenset({"rpm"}),
        "default_arch": "s390x",
        "arches": frozenset({"s390x"}),
    },
    "factory-riscv64": {
        "backends": frozenset({"rpm"}),
        "default_arch": "riscv64",
        "arches": frozenset({"riscv64"}),
    },
}


def resolve_fixture_arch(backend, variant, arch):
    """(resolved arch, None) or (None, refusal) for the
    backend/variant/arch triple, the corpus.sh
    validate_fixture_identity decision mirrored: unknown
    variant for the backend, unmodelled arch, and an arch
    the variant does not allow each refuse by name; an
    empty arch resolves to the variant default."""
    row = FIXTURE_VARIANTS.get(variant)
    if row is None or backend not in row["backends"]:
        return None, (
            f"FIXTURE_VARIANT {variant!r} is not a modelled "
            f"variant for backend {backend!r}; refusing")
    arch = arch or row["default_arch"]
    if arch not in ARCHES or arch in ("noarch", "src"):
        return None, f"FIXTURE_ARCH is not a modelled arch: {arch!r}"
    if row["arches"] is not None and arch not in row["arches"]:
        return None, (
            f"FIXTURE_ARCH {arch!r} is not an arch of "
            f"FIXTURE_VARIANT {variant!r}; refusing")
    return arch, None
# A dispatched job that ends more than a week after the arm
# asked for it, or binaries stamped after the job ended, are
# not this arm's evidence.
MAX_JOB_SPAN = 7 * 86400
CHANGELOG_MIN = 631152000  # 1990-01-01 UTC
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
# A version component never carries a hyphen: rpm forbids
# it, and evr_ok's one hyphen is the version/release
# separator. The exception is a deb/arch/apk bdep version or
# release in _buildenv, where the scheduler prints the
# Debian upstream spelling (login 4.16.0-2+really2.41.5)
# beside the separate release; that scope is named at
# the bdep check, nowhere else.
VERSION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~^]*[A-Za-z0-9]"
                        r"|[A-Za-z0-9]")
BDEP_VERSION_RE = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._+~^-]*[A-Za-z0-9]|[A-Za-z0-9]")


def canonical_int(text, low, high):
    """Canonical decimal int in range, or None.

    rpm and OBS print integers canonically: leading zeros,
    signs, and out-of-range magnitudes are shaped garbage,
    not values.
    """
    if not is_ascii_digits(text) or len(text) > 19:
        return None
    if len(text) > 1 and text.startswith("0"):
        return None
    value = int(text)
    return value if low <= value <= high else None


def version_ok(text, allow_hyphen=False):
    """A version or release: alnum-led, digit-bearing.

    allow_hyphen is the deb/arch/apk bdep scope only (see
    BDEP_VERSION_RE); every rpm-shaped caller stays strict.
    """
    pattern = BDEP_VERSION_RE if allow_hyphen else VERSION_RE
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


def printable_line(text):
    return all(ord(char) >= 0x20 and ord(char) != 0x7F for char in text)


def terminator_problem(text, label, allow_empty=False):
    """Problem phrase if text is not LF-terminated evidence.

    Every line-shaped evidence file the driver or extractor
    writes is LF-terminated lines (or, where allow_empty,
    an empty file). splitlines() silently strips a CR and
    a missing final newline alike, so without this check
    CRLF or truncated evidence judges as the LF whole and
    normalization erases the difference. One shared check
    at every evidence validator, so a sibling kind cannot
    reintroduce the gap.
    """
    if (not text and not allow_empty) or (
        text and (not text.endswith("\n") or "\r" in text)
    ):
        return f"{label} lacks a final newline or carries CR"
    return None


def parse_rpm_filename(name):
    """{name, version, release, arch, src} or None.

    The filename is the context every rpm evidence kind is
    checked against: NAME/VERSION/RELEASE/ARCH in meta and
    absolute-vs-relative payload paths derive from it.
    """
    if "/" in name or not name.endswith(".rpm"):
        return None
    stem, dot, arch = name[:-4].rpartition(".")
    if not dot or (arch != "src" and arch not in ARCHES):
        return None
    parts = stem.rsplit("-", 2)
    if len(parts) != 3:
        return None
    pkg_name, version, release = parts
    if not PACKAGE_RE.fullmatch(pkg_name):
        return None
    if not version_ok(version) or not version_ok(release):
        return None
    return {
        "name": pkg_name,
        "version": version,
        "release": release,
        "arch": arch,
        "src": arch == "src",
    }


# Per-format architecture domains for binary filenames:
# a deb filename carries a Debian architecture (amd64,
# all), an arch filename an Arch architecture (x86_64,
# any); the other format's spelling, or any other token,
# is unmodelled evidence, like an rpm arch outside ARCHES.
DEB_ARCHES = {
    "all", "amd64", "arm64", "armel", "armhf", "i386",
    "loong64", "mips64el", "ppc64el", "riscv64", "s390x",
    "alpha", "hppa", "ia64", "m68k", "powerpc", "ppc64",
    "sh4", "sparc64", "x32",
}
ARCH_LINUX_ARCHES = {
    "any", "x86_64", "aarch64", "armv6h", "armv7h",
    "i686", "pentium4", "riscv64", "loong64",
}
# OBS fixture arch to its Debian spelling for bdep
# closure identity: an aarch64 fixture closes over arm64
# (and all) bdeps, never amd64. A fixture arch with no
# Debian spelling here (s390) maps to no native arch, so
# every native bdep diffs fail-closed.
DEB_ARCH_BY_OBS = {
    "x86_64": "amd64",
    "aarch64": "arm64",
    "i386": "i386",
    "i486": "i386",
    "i586": "i386",
    "i686": "i386",
    "armv6l": "armel",
    "armv7l": "armhf",
    "ppc64": "ppc64",
    "ppc64le": "ppc64el",
    "s390x": "s390x",
    "riscv64": "riscv64",
    "loongarch64": "loong64",
}


def bdep_arches(backend, arch):
    """Bdep arch spellings the backend closure may carry."""
    if backend == "deb":
        native = DEB_ARCH_BY_OBS.get(arch)
        return (native, "all") if native else ("all",)
    if backend == "arch":
        return (arch, "any")
    if arch == "i586":
        # The ports/i586 closure carries i686 spellings
        # (glibc and friends) beside i586.
        return (arch, "i686", "noarch")
    return (arch, "noarch")
DEB_PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9+.-]*")
ARCH_PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9@._+-]*")


def deb_version_ok(text):
    """A Debian version as a filename carries it.

    The filename drops any epoch; what remains starts
    with a digit and carries alphanumerics and . + - ~
    only, with no empty hyphen component (the last
    hyphen separates the Debian revision).
    """
    return (
        isinstance(text, str)
        and len(text) <= 64
        and bool(re.fullmatch(
            r"[0-9][A-Za-z0-9.+~]*(?:-[A-Za-z0-9.+~]+)*", text))
        and text[-1:].isalnum()
        and text[-1:].isascii()
    )


def parse_deb_filename(name):
    """{name, version, arch} or None, like the rpm parser."""
    if "/" in name or not name.endswith(".deb"):
        return None
    parts = name[: -len(".deb")].rsplit("_", 2)
    if len(parts) != 3:
        return None
    pkg_name, version, arch = parts
    if not DEB_PACKAGE_RE.fullmatch(pkg_name):
        return None
    if not deb_version_ok(version) or arch not in DEB_ARCHES:
        return None
    return {"name": pkg_name, "version": version, "arch": arch}


def parse_arch_filename(name):
    """{name, version, release, arch} or None.

    pkgver carries no hyphen (the hyphen fields are
    pkgver/pkgrel/arch from the right), pkgrel is a
    positive integer or decimal subrelease, and the
    arch is an Arch architecture spelling.
    """
    if "/" in name:
        return None
    stem = None
    for suffix in (".pkg.tar.zst", ".pkg.tar.xz", ".pkg.tar.gz"):
        if name.endswith(suffix):
            stem = name[: -len(suffix)]
            break
    if stem is None:
        return None
    parts = stem.rsplit("-", 3)
    if len(parts) != 4:
        return None
    pkg_name, version, release, arch = parts
    if not ARCH_PACKAGE_RE.fullmatch(pkg_name):
        return None
    if not (
        len(version) <= 64
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+]*", version)
        and version[-1:].isalnum()
        and any("0" <= char <= "9" for char in version)
    ):
        return None
    if not (
        len(release) <= 16
        and re.fullmatch(r"[1-9][0-9]*(?:\.[0-9]+)?", release)
    ):
        return None
    if arch not in ARCH_LINUX_ARCHES:
        return None
    return {
        "name": pkg_name,
        "version": version,
        "release": release,
        "arch": arch,
    }


APK_PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9+._-]*")
APK_ARCHES = {"x86_64", "aarch64", "armhf", "armv7", "loongarch64",
              "ppc64le", "riscv64", "s390x", "x86", "noarch"}


def parse_apk_filename(name):
    """{name, version, release, arch} or None.

    <name>-<pkgver>-r<pkgrel>.apk; the filename carries
    no arch (the .PKGINFO arch field does), so arch is
    None here and identity reads it from meta.
    """
    if "/" in name or not name.endswith(".apk"):
        return None
    parts = name[: -len(".apk")].rsplit("-", 2)
    if len(parts) != 3:
        return None
    pkg_name, version, release = parts
    if not APK_PACKAGE_RE.fullmatch(pkg_name):
        return None
    if not (
        len(version) <= 64
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+~]*", version)
        and version[-1:].isalnum()
        and any("0" <= char <= "9" for char in version)
    ):
        return None
    if not re.fullmatch(r"r[0-9]+", release):
        return None
    return {
        "name": pkg_name,
        "version": version,
        "release": release[1:],
        "arch": None,
    }


def apk_waived_artifact(name):
    """Engine-only apk artifacts waived by name.

    Stock obs-build collects APKS/*.apk flat and discards
    the repository index and the ephemeral signing public
    key; the engine returns OTHER/**/*.apk plus
    APKINDEX.tar.gz and the public key. The index and key
    are named waived differences, never silently dropped:
    exactly one of each, engine arm only, verified
    against the engine packages in compare().
    """
    # Keygen names the ephemeral key "-<hex>.rsa.pub" when
    # no packager is configured, the stock shape.
    return name == "APKINDEX.tar.gz" or bool(
        re.fullmatch(
            r"(?:[A-Za-z0-9][A-Za-z0-9._@+-]*|-[0-9a-f]+)\.rsa\.pub",
            name,
        )
    )


def _apk_description_shape(content):
    """abuild's DESCRIPTION: a printable repository line.

    abuild defaults the index description to
    "$repo $(git describe)", so the member is one
    printable ASCII line of repository/version tokens
    (a trailing space where git describe is empty, one
    optional final newline), judged by that shape and
    never by exact text: the repository name and the
    describe stamp are build state, not engine output.
    """
    try:
        text = content.decode("ascii")
    except UnicodeDecodeError:
        return False
    if text.endswith("\n"):
        text = text[:-1]
    return bool(re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._+~:/@-]{0,127}"
        r"( [A-Za-z0-9][A-Za-z0-9._+~:/@-]{0,127}){0,3} ?",
        text,
    ))


def _gzip_members(content):
    """[(raw member, decompressed)] for exact gzip members.

    The apk signature covers a whole gzip segment as
    stored, so segment boundaries are evidence: every
    byte must belong to a member whose header, deflate
    stream, CRC, and size verify, with no trailing or
    truncated data. Total expansion is capped at the
    evidence cap. None is malformed evidence.
    """
    members = []
    offset = 0
    total = 0
    view = memoryview(content)
    while offset < len(content):
        start = offset
        if len(content) - offset < 18 \
                or content[offset:offset + 3] != b"\x1f\x8b\x08":
            return None
        flags = content[offset + 3]
        if flags & 0xE0:
            return None
        offset += 10
        if flags & 0x04:  # FEXTRA
            if offset + 2 > len(content):
                return None
            offset += 2 + int.from_bytes(
                content[offset:offset + 2], "little")
            if offset > len(content):
                return None
        for flag in (0x08, 0x10):  # FNAME, FCOMMENT
            if flags & flag:
                end = content.find(b"\0", offset)
                if end < 0:
                    return None
                offset = end + 1
        if flags & 0x02:  # FHCRC
            if offset + 2 > len(content) or int.from_bytes(
                    content[offset:offset + 2], "little") != \
                    zlib.crc32(content[start:offset]) & 0xFFFF:
                return None
            offset += 2
        decompressor = zlib.decompressobj(-15)
        # Feed bounded chunks from a tracked offset: many
        # small members must not each copy the remaining
        # bytes (or receive them back as unused_data),
        # which is quadratic in the member count. Only
        # unused_data's length in the final chunk matters;
        # the trailer is read from the original buffer at
        # the tracked offset, so a trailer split across
        # the chunk boundary still judges exactly.
        chunks = []
        member_total = 0
        while not decompressor.eof:
            if offset >= len(content):
                return None
            end = min(len(content), offset + 4096)
            try:
                chunk = decompressor.decompress(
                    view[offset:end],
                    MAX_EVIDENCE_BYTES + 1 - total
                    - member_total,
                )
            except zlib.error:
                return None
            chunks.append(chunk)
            member_total += len(chunk)
            if total + member_total > MAX_EVIDENCE_BYTES:
                return None
            if decompressor.eof:
                offset += (end - offset) \
                    - len(decompressor.unused_data)
            elif decompressor.unconsumed_tail:
                return None
            else:
                offset = end
        if offset + 8 > len(content):
            return None
        raw = b"".join(chunks)
        trailer = content[offset:offset + 8]
        if int.from_bytes(trailer[:4], "little") != \
                zlib.crc32(raw) & 0xFFFFFFFF \
                or int.from_bytes(trailer[4:], "little") != \
                len(raw) & 0xFFFFFFFF:
            return None
        offset += 8
        total += member_total
        members.append((content[start:offset], raw))
    return members or None


def _der_element(data, offset):
    """(tag, content, next offset) for one DER element.

    Definite lengths only, minimally encoded and
    bounded by the enclosing bytes: anything else is
    not the modelled public key.
    """
    if offset + 2 > len(data):
        return None
    tag = data[offset]
    first = data[offset + 1]
    offset += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or offset + count > len(data) \
                or data[offset] == 0:
            return None
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
        if length < 0x80:
            return None
    if offset + length > len(data):
        return None
    return tag, data[offset:offset + length], offset + length


def rsa_public_key(content):
    """(modulus, exponent) for a PEM RSA public key.

    The carried key is abuild-keygen's SubjectPublicKeyInfo
    PEM: exactly one block, canonical base64, the
    rsaEncryption algorithm, and an RSA modulus of
    modelled size. Anything else is unverifiable
    evidence, never a key to waive by shape.
    """
    try:
        text = content.decode("ascii")
    except UnicodeDecodeError:
        return None
    lines = text.strip().splitlines()
    if len(lines) < 3 \
            or lines[0] != "-----BEGIN PUBLIC KEY-----" \
            or lines[-1] != "-----END PUBLIC KEY-----" \
            or any(not line or len(line) > 64
                   for line in lines[1:-1]):
        return None
    try:
        der = base64.b64decode(
            "".join(lines[1:-1]), validate=True)
    except ValueError:
        return None
    if base64.b64encode(der).decode("ascii") != \
            "".join(lines[1:-1]):
        return None
    outer = _der_element(der, 0)
    if outer is None or outer[0] != 0x30 or outer[2] != len(der):
        return None
    algorithm = _der_element(outer[1], 0)
    if algorithm is None or algorithm[0] != 0x30:
        return None
    oid = _der_element(algorithm[1], 0)
    if oid is None or oid[0] != 0x06 \
            or oid[1] != bytes.fromhex("2a864886f70d010101"):
        return None
    rest = algorithm[1][oid[2]:]
    if rest not in (b"", b"\x05\x00"):
        return None
    bits = _der_element(outer[1], algorithm[2])
    if bits is None or bits[0] != 0x03 \
            or bits[2] != len(outer[1]) \
            or not bits[1] or bits[1][0] != 0:
        return None
    key = _der_element(bits[1], 1)
    if key is None or key[0] != 0x30 \
            or key[2] != len(bits[1]):
        return None
    modulus = _der_element(key[1], 0)
    if modulus is None or modulus[0] != 0x02:
        return None
    exponent = _der_element(key[1], modulus[2])
    if exponent is None or exponent[0] != 0x02 \
            or exponent[2] != len(key[1]):
        return None
    values = []
    for raw in (modulus[1], exponent[1]):
        if not raw or raw[0] & 0x80 \
                or (len(raw) > 1 and raw[0] == 0
                    and not raw[1] & 0x80):
            return None
        values.append(int.from_bytes(raw, "big"))
    modulus_value, exponent_value = values
    # The exponent bound keeps verification cost trivial:
    # abuild-keygen writes 65537, and a crafted key with
    # a modulus-sized exponent makes every pow() a
    # multi-second computation repeated per package.
    if not 2048 <= modulus_value.bit_length() <= 8192 \
            or modulus_value % 2 == 0 \
            or exponent_value < 3 or exponent_value % 2 == 0 \
            or exponent_value.bit_length() > 64 \
            or exponent_value >= modulus_value:
        return None
    return modulus_value, exponent_value


# DigestInfo prefix for a SHA-1 digest, as openssl dgst
# -sha1 -sign (abuild-sign's RSA type) encodes it: the
# trailing OCTET STRING header declares the 20-byte
# digest (0x14). One shared constant for every RSA/SHA-1
# verification; the test fixture carries its own literal
# and an OpenSSL-generated signature pins this one, so a
# wrong length here cannot be masked by the fixture.
_SHA1_DIGEST_INFO = bytes.fromhex(
    "3021300906052b0e03021a05000414")


def rsa_sha1_signature_ok(key, signature, data):
    """PKCS#1 v1.5 RSA/SHA-1 signature over `data`."""
    modulus, exponent = key
    size = (modulus.bit_length() + 7) // 8
    if len(signature) != size:
        return False
    value = int.from_bytes(signature, "big")
    if value >= modulus:
        return False
    encoded = pow(value, exponent, modulus).to_bytes(size, "big")
    digest_info = _SHA1_DIGEST_INFO + hashlib.sha1(data).digest()
    padding = size - len(digest_info) - 3
    if padding < 8:
        return False
    return encoded == b"\x00\x01" + b"\xff" * padding \
        + b"\x00" + digest_info


# Apk members carry apk-tools' per-file SHA1 as a pax
# keyword, modelled like the extractor models it: the
# keyword is accepted and verified against the member
# content, never dropped.
APK_PAX_MEMBER_KEYWORDS = tar_model.PAX_MEMBER_KEYWORDS | {
    "APK-TOOLS.checksum.SHA1",
}


def _apk_signature_member(segment):
    """(key name, signature, TarInfo) for a signature segment.

    The segment tar carries exactly the one
    `.SIGN.RSA.<key>.rsa.pub` regular file abuild-sign
    writes, without its end-of-archive blocks; padding
    those blocks back judges the member through
    tar_model like every other tar evidence. The TarInfo
    rides along so a package signature's mode and owner
    can be judged against the meta evidence line.
    """
    try:
        tar = tar_model.open_tar(
            "apk signature", segment + b"\0" * 1024,
            APK_PAX_MEMBER_KEYWORDS)
        members = tar_model.tar_members(tar, "apk signature")
    except tar_model.TarError:
        return None
    if len(members) != 1:
        return None
    name, info, content = members[0]
    match = re.fullmatch(
        r"\.SIGN\.RSA\.((?:[A-Za-z0-9][A-Za-z0-9._@+-]*"
        r"|-[0-9a-f]+)\.rsa\.pub)",
        name,
    )
    if match is None or not info.isfile() or not content:
        return None
    checksum = info.pax_headers.get("APK-TOOLS.checksum.SHA1")
    if checksum is not None and checksum != hashlib.sha1(
            content).hexdigest():
        return None
    return match.group(1), content, info


def apk_index_members(content):
    """(key name, signature, APKINDEX bytes, signed bytes).

    Exactly the signed modelled index: the signature
    gzip segment, then the unsigned index segment whose
    tar carries DESCRIPTION and APKINDEX in order, each
    a non-empty regular file. The signed bytes are the
    index segment as stored, which is what abuild-sign
    signs. None is not the waived engine index.
    """
    segments = _gzip_members(content)
    if segments is None or len(segments) != 2:
        return None
    signature = _apk_signature_member(segments[0][1])
    if signature is None:
        return None
    try:
        tar = tar_model.open_tar("APKINDEX.tar.gz", segments[1][1])
        members = tar_model.tar_members(tar, "APKINDEX.tar.gz")
    except tar_model.TarError:
        return None
    if [name for name, _info, _content in members] != \
            ["DESCRIPTION", "APKINDEX"] \
            or not all(info.isfile() and member_content
                       for _name, info, member_content in members) \
            or not _apk_description_shape(members[0][2]):
        return None
    return signature[0], signature[1], members[1][2], segments[1][0]


def apk_index_shape(content):
    """Exactly the signed modelled index members, in order."""
    return apk_index_members(content) is not None


# APKINDEX record fields abuild writes, single-letter
# keys in the index text. An unknown field is
# unmodelled index content, never a row to skip.
APK_INDEX_FIELDS = set("CPVASITULomtckDpir")


def _apk_index_entries(index_bytes):
    """(entries, problem) for the APKINDEX text.

    Records are blank-line-terminated field lines; a
    duplicated or unknown field, a value carrying
    surrounding space, or a record missing its identity
    fields is malformed index content.
    """
    try:
        text = index_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None, "APKINDEX is not UTF-8 text"
    if not text.endswith("\n\n") or "\r" in text or any(
            ord(char) < 0x20 and char != "\n"
            or ord(char) == 0x7F for char in text):
        return None, "APKINDEX is not blank-line-terminated LF text"
    entries = []
    for record in text[:-2].split("\n\n"):
        entry = {}
        for line in record.split("\n"):
            match = re.fullmatch(r"([A-Za-z]):(.+)", line)
            if match is None \
                    or match.group(1) not in APK_INDEX_FIELDS \
                    or match.group(1) in entry \
                    or match.group(2) != match.group(2).strip():
                return None, (
                    f"APKINDEX record line is not modelled: "
                    f"{line!r}")
            entry[match.group(1)] = match.group(2)
        if not {"C", "P", "V", "A", "S", "I"} <= set(entry):
            return None, (
                f"APKINDEX record lacks identity fields: "
                f"{sorted(entry)!r}")
        entries.append(entry)
    return entries, None


def _apk_pkginfo_fields(meta_text):
    """(single, multi, problem, segment, extra, header).

    The framed meta segment is the package's own
    metadata evidence; the index record must agree with
    it field for field, and the package control segment
    must agree with the segment, the evidence lines
    after it, and the framing header's mode and owner,
    so all of it is read here exactly as the identity
    check frames it. `header` is (mode, uid, gid) as
    the framing line spells them.
    """
    segment, extra, framing = framed_meta("apk", meta_text)
    if framing:
        return None, None, framing[0], None, None, None
    evidence = apk_evidence_problems(extra)
    if evidence:
        return None, None, evidence[0], None, None, None
    # framed_meta already judged this header line's
    # shape; read its mode and owner back out.
    header = re.fullmatch(
        r"pkginfo = [0-9]+ ([0-7]{4}) ([0-9]+) ([0-9]+) "
        r"[0-9a-f]{64}",
        meta_text.split("\n", 1)[0],
    ).groups()
    single = {}
    multi = {}
    for line in segment.splitlines():
        if not line.strip() or APK_GENERATED_RE.fullmatch(line) \
                or line == "# automatically detected:":
            continue
        match = re.fullmatch(r"([a-z][a-z0-9_]*) = (.*)", line)
        if match is None:
            return (None, None,
                    f"apk meta line malformed: {line!r}",
                    None, None, None)
        key, value = match.group(1), match.group(2).strip()
        if key in ("depend", "provides", "install_if", "replaces"):
            multi.setdefault(key, []).append(value)
        elif key in single:
            return (None, None,
                    f"apk meta duplicate field {key!r}",
                    None, None, None)
        else:
            single[key] = value
    # builddate/provider_priority/size are integers
    # abuild writes; a non-numeric value is malformed
    # meta, not a value the index record can agree with
    # (the builddate line drops from cross-arm meta and
    # the index I takes size verbatim, so identical
    # garbage would otherwise compare clean).
    if "builddate" in single and canonical_int(
            single["builddate"], 0, EPOCH_MAX) is None:
        return None, None, (
            f"apk meta builddate is not a canonical epoch: "
            f"{single['builddate']!r}"), None, None, None
    if "provider_priority" in single and canonical_int(
            single["provider_priority"], 0, 1000000) is None:
        return None, None, (
            f"apk meta provider_priority is not a canonical "
            f"integer: {single['provider_priority']!r}"), \
            None, None, None
    if "size" in single and canonical_int(
            single["size"], 0, MAX_SIZE) is None:
        return None, None, (
            f"apk meta size is not a canonical integer: "
            f"{single['size']!r}"), None, None, None
    return single, multi, None, segment, extra, header


def _apk_control_problems(filename, control, segment, extra,
                          header, signature_info):
    """Problems binding a package to its meta evidence.

    The signature covers the control segment and the
    index checksum names it, but neither compares its
    content with the framed meta evidence the index
    record is judged against: a .PKGINFO inside the
    package differing from the framed segment, a script
    the evidence does not carry (or carrying another
    digest, mode, or owner), an unmodelled control
    member, or a signature member whose mode or owner
    the evidence line does not name would otherwise
    waive clean behind a record agreeing with the meta.
    The control tar carries exactly .PKGINFO and the
    modelled install scripts, without its
    end-of-archive blocks like the signature segment.
    """
    problems = []
    try:
        tar = tar_model.open_tar(
            "apk control", control + b"\0" * 1024,
            APK_PAX_MEMBER_KEYWORDS)
        members = tar_model.tar_members(tar, "apk control")
    except tar_model.TarError:
        return [
            f"engine apk {filename!r} control segment is "
            "not a readable tar"
        ]
    pkginfo = None
    actual = []
    for name, info, content in members:
        checksum = info.pax_headers.get(
            "APK-TOOLS.checksum.SHA1")
        if checksum is not None and (
                not info.isfile()
                or checksum != hashlib.sha1(
                    content or b"").hexdigest()):
            problems.append(
                f"engine apk {filename!r} control member "
                f"{name!r} APK-TOOLS checksum does not "
                "match its content")
        if name == ".PKGINFO":
            pkginfo = (info, content)
            continue
        if name in (
                ".pre-install", ".post-install",
                ".pre-upgrade", ".post-upgrade",
                ".pre-deinstall", ".post-deinstall",
                ".trigger") and info.isfile():
            actual.append(
                f"script = {name} "
                f"{info.mode & 0o7777:04o} "
                f"{info.uid} {info.gid} "
                f"{hashlib.sha256(content or b'').hexdigest()}")
            continue
        problems.append(
            f"engine apk {filename!r} control segment "
            f"member {name!r} is not a modelled regular "
            "file")
    if pkginfo is None or not pkginfo[0].isfile() \
            or pkginfo[1] != segment.encode("utf-8") \
            or f"{pkginfo[0].mode & 0o7777:04o}" != header[0] \
            or str(pkginfo[0].uid) != header[1] \
            or str(pkginfo[0].gid) != header[2]:
        problems.append(
            f"engine apk {filename!r} control .PKGINFO "
            "does not match the framed meta evidence")
    expected = [
        line for line in extra
        if line.startswith("script = ")
    ]
    if signature_info is not None:
        actual.append(
            f"signature = "
            f"{signature_info.mode & 0o7777:04o} "
            f"{signature_info.uid} {signature_info.gid}")
        expected = list(extra)
    if sorted(actual) != sorted(expected):
        problems.append(
            f"engine apk {filename!r} control evidence "
            f"does not match the framed meta evidence: "
            f"{sorted(actual)!r} not {sorted(expected)!r}")
    return problems


def apk_index_problems(index_content, key_name, key_content,
                       packages):
    """Problems verifying the waived index and key.

    The index and key are engine-only differences, but
    their content is engine output: the signature must
    verify against the carried key over the index
    segment as stored, the signature must name that
    key, and the records must name exactly the engine
    arm's .apk set, each record agreeing with the
    package file (control-segment checksum, size, and
    its own signature under the same key), with the
    package's .PKGINFO evidence, and the control
    segment itself must carry that evidence: the
    .PKGINFO and scripts inside the package and the
    signature member's mode and owner are the framed
    meta, not merely a segment the signature and
    checksum agree on. A wrong package set,
    a stale record, or an unverifiable shape diffs
    instead of waiving clean. `packages` rows carry
    filename, size, content, and meta text per .apk.
    """
    problems = []
    key = rsa_public_key(key_content)
    if key is None:
        problems.append(
            f"engine apk public key {key_name!r} is not "
            "a complete PEM public key")
    members = apk_index_members(index_content)
    if members is None:
        problems.append(
            "engine apk APKINDEX.tar.gz is not the "
            "signed modelled index shape")
        return problems
    sig_key_name, signature, index_bytes, signed = members
    if sig_key_name != key_name:
        problems.append(
            f"engine apk APKINDEX.tar.gz signature names "
            f"{sig_key_name!r}, not the carried public key "
            f"{key_name!r}")
    elif key is not None and not rsa_sha1_signature_ok(
            key, signature, signed):
        problems.append(
            "engine apk APKINDEX.tar.gz signature does not "
            "verify against the carried public key")
    entries, problem = _apk_index_entries(index_bytes)
    if problem is not None:
        problems.append(f"engine apk {problem}")
        return problems
    by_identity = {}
    for entry in entries:
        identity = (entry["P"], entry["V"], entry["A"])
        if identity in by_identity:
            problems.append(
                f"engine apk APKINDEX repeats {identity!r}")
        by_identity[identity] = entry
    expected = {}
    for package in packages:
        parsed = parse_apk_filename(package["filename"])
        if parsed is None:
            problems.append(
                f"engine apk binary {package['filename']!r} "
                "does not name an apk identity")
            continue
        single, multi, problem, segment, extra, header = \
            _apk_pkginfo_fields(package["meta"] or "")
        if problem is not None:
            problems.append(
                f"engine apk {package['filename']!r} meta "
                f"cannot judge its index record: {problem}")
            continue
        # The identity arch is read from the meta: a
        # missing or unmodelled arch cannot judge the
        # record, and a None arch beside a duplicate
        # name/version must never reach the set sorts
        # below. The meta pkgname/pkgver must name the
        # filename identity the record is judged by.
        if single.get("arch") not in APK_ARCHES:
            problems.append(
                f"engine apk {package['filename']!r} meta "
                f"arch is not modelled: "
                f"{single.get('arch')!r}; cannot judge its "
                "index record")
            continue
        if single.get("pkgname") != parsed["name"] or \
                single.get("pkgver") != \
                f"{parsed['version']}-r{parsed['release']}":
            problems.append(
                f"engine apk {package['filename']!r} meta "
                "identity does not name the binary; cannot "
                "judge its index record")
            continue
        identity = (
            parsed["name"],
            f"{parsed['version']}-r{parsed['release']}",
            single["arch"],
        )
        if identity in expected:
            problems.append(
                f"engine apk binaries repeat {identity!r}")
        expected[identity] = (
            package, single, multi, segment, extra, header)
    if set(by_identity) != set(expected):
        problems.append(
            "engine apk APKINDEX package set differs from "
            f"the engine binaries: only index "
            f"{sorted(set(by_identity) - set(expected))!r} "
            f"only binaries "
            f"{sorted(set(expected) - set(by_identity))!r}")
    for identity in sorted(set(by_identity) & set(expected)):
        entry = by_identity[identity]
        package, single, multi, segment, extra, header = \
            expected[identity]
        filename = package["filename"]
        content = package["content"]
        segments = _gzip_members(content) \
            if content is not None else None
        if segments is None or len(segments) != 3:
            problems.append(
                f"engine apk {filename!r} is not the signed "
                "three-segment package shape")
            continue
        pkg_signature = _apk_signature_member(segments[0][1])
        if pkg_signature is None \
                or pkg_signature[0] != key_name:
            problems.append(
                f"engine apk {filename!r} signature does not "
                f"name the carried public key {key_name!r}")
        elif key is not None:
            # The package signature covers the control
            # segment; without a datahash it covers the
            # control and data segments together.
            signed_package = segments[1][0] \
                if "datahash" in single \
                else segments[1][0] + segments[2][0]
            if not rsa_sha1_signature_ok(
                    key, pkg_signature[1], signed_package):
                problems.append(
                    f"engine apk {filename!r} signature does "
                    "not verify against the carried public key")
        problems.extend(_apk_control_problems(
            filename, segments[1][1], segment, extra,
            header,
            pkg_signature[2] if pkg_signature else None))
        if "datahash" in single:
            # The datahash binds the data segment the
            # control-only signature does not cover: any
            # present value, malformed or empty included,
            # must be the segment hash as stored, or the
            # corrupt package waives clean behind the meta
            # waiver that drops the line.
            if single["datahash"] != hashlib.sha256(
                    segments[2][0]).hexdigest():
                problems.append(
                    f"engine apk {filename!r} datahash does "
                    "not match the data segment")
        checksum = "Q1" + base64.b64encode(
            hashlib.sha1(segments[1][0]).digest()).decode("ascii")
        # Record fields abuild derives from .PKGINFO: the
        # value, or absence where the package carries no
        # such field. T/U/L/o/m/t/c are the descriptive
        # fields, k the provider priority, and D/p/i/r
        # the joined dependency-style lists.
        wanted = {
            "C": checksum,
            "P": identity[0],
            "V": identity[1],
            "A": identity[2],
            "S": str(package["size"]),
            "I": single.get("size"),
            "T": single.get("pkgdesc") or None,
            "U": single.get("url") or None,
            "L": single.get("license") or None,
            "o": single.get("origin") or identity[0],
            "m": single.get("maintainer") or None,
            # Zero-valued builddate/provider_priority
            # omit t/k from the record, like an absent
            # descriptive field.
            "t": single.get("builddate")
            if single.get("builddate") not in (None, "0")
            else None,
            "c": single.get("commit") or None,
            "k": single.get("provider_priority")
            if single.get("provider_priority") not in (None, "0")
            else None,
            "D": " ".join(multi.get("depend", [])) or None,
            "p": " ".join(multi.get("provides", [])) or None,
            "i": " ".join(multi.get("install_if", [])) or None,
            "r": " ".join(multi.get("replaces", [])) or None,
        }
        for field in sorted(set(entry) | set(wanted)):
            if entry.get(field) != wanted.get(field):
                problems.append(
                    f"engine apk APKINDEX record for "
                    f"{filename!r} field {field} is "
                    f"{entry.get(field)!r}, not "
                    f"{wanted.get(field)!r}")
    return problems


def modulemd_problem(text, stamp=None):
    """Problem with a stamped _modulemd.yaml, or None.

    The fixture document domain, not a YAML evaluator:
    printable LF text naming the modulemd document, the
    fixture module and stream, the MIT license, and both
    built NEVRAs (binary and source) at the arm's
    verified stamp release, or the plain fixture release
    where no stamp is verified. Quoting style is the
    renderer's; the tokens are the evidence. Anything
    else is shaped garbage, never comparable-clean.
    """
    if terminator_problem(text, "_modulemd.yaml") is not None \
            or not all(
                printable_line(line)
                for line in text.split("\n")
            ):
        return "_modulemd.yaml is not printable LF text"
    unquoted = text.replace("'", "").replace('"', "")
    # The verified stamp is the arm's _buildenv release;
    # a canonical counter.bcnt is the only release the
    # NEVRAs may carry beside the plain fixture release.
    release = (
        stamp
        if stamp is not None
        and release_incarnation(stamp)[0] is not None
        else "1"
    )
    # Line-anchored tokens: a token hiding inside a
    # longer value (name: buildcrab-modulemd-evil, a
    # NEVRA with a trailing suffix) is not the fixture
    # document, however identical both arms are.
    tokens = (
        r"^document: modulemd$",
        r"^  name: buildcrab-modulemd$",
        r"^  stream: stable$",
        r"^\s*- MIT$",
        rf"^\s*- buildcrab-modulemd-0:1\.0-{re.escape(release)}\.noarch$",
        rf"^\s*- buildcrab-modulemd-0:1\.0-{re.escape(release)}\.src$",
    )
    missing = [
        token for token in tokens
        if re.search(token, unquoted, re.MULTILINE) is None
    ]
    if missing:
        return (
            "_modulemd.yaml does not carry the fixture "
            f"module document: missing {missing!r}"
        )
    return None


def normalized_modulemd(text, stamp=None):
    """_modulemd.yaml with the verified stamp normalized.

    Only the NEVRA release slot carrying the arm's
    verified stamp drops to incarnation; every other
    byte compares as written, so a rendering difference
    between stock and engine diffs instead of hiding.
    """
    if stamp is not None \
            and release_incarnation(stamp)[0] is not None:
        return text.replace(f"-{stamp}.", "-incarnation.")
    return text


# The modelled kiwi artifact shape, from stock
# build-recipe-kiwi: the image output name is
# <image>.<arch>-<version>[-Build<release>] and the
# collected artifacts are the primary image suffixes,
# the -vmx/-raw/-xen/-pxe/-<imgtype> tar bundles, the
# .sha256 sidecar beside a primary/bundle, and the
# bundle meta: modern kiwi-ng result bundle
# .channel/.packages/.verified/.milestone/.report, the
# container postprocess .pkgsummaries/.basepackages
# beside the .packages stem, or the legacy bundler
# -<imgtype> meta fallback. SBOM sidecars sit beside
# the bundle stem (container types beside the archive
# stem, .docker/.oci infix); the engine writes its
# sidecar under the bundle stem, a stated
# divergence that diffs by name, never normalizes.
# Anything else is unmodelled evidence and diffs by
# name, never digest parity. Stock writes no Wrote
# marker for kiwi, so none is modelled; the log
# judges by the started/building/finished markers.
KIWI_IMAGE_TYPES = ("oem", "iso", "kis", "pxe", "docker", "oci")
KIWI_PRIMARY_SUFFIXES = (
    ".install.iso", ".raw.install.raw.xz",
    ".raw.install.raw.bz2", ".raw.install.raw",
    # The kiwi-ng bundle container archive, compressed;
    # stock postprocess uncompresses it to .docker.tar /
    # .oci.tar, the engine collects it as built, so the
    # two names diff instead of normalizing.
    ".docker.tar.xz", ".oci.tar.xz",
    ".docker.tar", ".oci.tar", ".raw.xz", ".raw.bz2",
    ".qcow2.xz",
    # Stock vmx postprocess compresses vhd/vhdfixed
    # with xz or bzip2 and sidecars the compressed name.
    ".vhdfixed.xz", ".vhdfixed.bz2",
    ".vhd.xz", ".vhd.bz2",
    ".iso", ".qcow2", ".raw", ".ovf", ".ova", ".tar",
    ".vhdfixed", ".vhd", ".vmdk", ".tbz",
)
KIWI_BUNDLE_SUFFIXES = (
    "-vmx-box.tar.bz2", "-vmx.tar.bz2", "-vmx.raw.xz",
    "-vmx.raw.bz2", "-vmx.raw", "-raw.tar.bz2",
    "-xen.tar.bz2", "-pxe.tar.bz2",
) + tuple(f"-{imgtype}.tar.bz2" for imgtype in KIWI_IMAGE_TYPES)
# Modern kiwi-ng result bundle meta carries no imgtype:
# <image>.<arch>-<version>-Build<release>.packages and
# siblings. The legacy bundler fallback writes
# -<imgtype>.channel/.packages/.verified instead; both
# shapes are modelled, neither normalizes into the other.
KIWI_META_SUFFIXES = tuple(
    f"-{imgtype}.{kind}"
    for imgtype in KIWI_IMAGE_TYPES
    for kind in ("channel", "packages", "verified")
) + (
    ".docker.containerinfo", ".oci.containerinfo",
    ".channel", ".packages", ".verified", ".milestone",
    ".pkgsummaries", ".basepackages", ".report",
)
# SBOM sidecar tails: beside the bundle stem, or beside
# the container archive stem with its .docker/.oci
# infix (stock archive stem plus format suffix,
# cyclonedx substituted to cdx, spdx3 keeping its name).
KIWI_SBOM_SUFFIXES = tuple(
    f"{infix}.{kind}.json"
    for infix in (".docker", ".oci", "")
    for kind in ("spdx", "cdx", "spdx3")
)


def parse_kiwi_artifact_name(name, package=None):
    """(kind, base, arch, version, release, tail) or None.

    Kind is primary, bundle, sidecar (.sha256 beside a
    primary/bundle), meta (OTHER channel/packages/
    verified/pkgsummaries/basepackages), or sbom. The
    base is the recipe image name, the package name for
    the corpus; a foreign base, an unmodelled
    arch/version, a second -Build stamp, or an
    unmodelled tail does not parse. The engine SBOM
    sidecar under the bundle stem parses only
    beside its package, with arch/version/release None:
    it carries no stamp slot and never pairs with the
    stock bundle-stem name.
    """
    if not name or "/" in name:
        return None
    kind = None
    tail = None
    stem = name
    if name.endswith(".sha256"):
        stem = name[: -len(".sha256")]
        kind = "sidecar"
    for suffix in KIWI_META_SUFFIXES:
        if stem.endswith(suffix):
            if kind is not None:
                return None
            kind, tail = "meta", suffix
            break
    if tail is None:
        for suffix in KIWI_SBOM_SUFFIXES:
            if stem.endswith(suffix):
                if kind is not None:
                    return None
                kind, tail = "sbom", suffix
                break
    if tail is None:
        for suffix in KIWI_BUNDLE_SUFFIXES:
            if stem.endswith(suffix):
                tail = suffix
                kind = kind or "bundle"
                break
    if tail is None:
        for suffix in KIWI_PRIMARY_SUFFIXES:
            if stem.endswith(suffix):
                tail = suffix
                kind = kind or "primary"
                break
    if tail is None:
        return None
    head = stem[: -len(tail)]
    if kind == "sbom" and package is not None and tail in (
            ".spdx.json", ".cdx.json", ".spdx3.json") \
            and head == source_package(package):
        return kind, head, None, None, None, tail
    release = None
    if "-Build" in head:
        head, _sep, release = head.rpartition("-Build")
        if not version_ok(release) or "-Build" in head:
            return None
    base_arch, sep, version = head.rpartition("-")
    if not sep or not version_ok(version):
        return None
    base, dot, arch = base_arch.rpartition(".")
    if not dot or arch not in ARCHES or arch in ("src", "noarch"):
        return None
    if not PACKAGE_RE.fullmatch(base):
        return None
    if package is not None and base != source_package(package):
        return None
    return kind, base, arch, version, release, tail


def kiwi_container_type(tail):
    """The container type a kiwi tail names, or None.

    Only docker/oci tails carry the archive type in the
    name exactly: the .docker/.oci infix on the archive,
    containerinfo and SBOM tails, and the legacy
    -docker/-oci bundler meta and bundle tails. Other
    imgtype meta (-oem.packages beside a raw primary)
    maps to many primary formats and names no container
    type here.
    """
    for imgtype in ("docker", "oci"):
        if tail.startswith((f".{imgtype}.", f"-{imgtype}.")):
            return imgtype
    return None


def normalized_kiwi_name(name, stamp=None):
    """Kiwi artifact name with the verified stamp dropped.

    Only a -Build<release> equal to the arm's verified
    _buildenv release drops; an unverified or wrong
    stamp keeps the exact name and diffs.
    """
    parsed = parse_kiwi_artifact_name(name)
    if parsed is None or not verified_stamp(parsed[4], stamp):
        return name
    _kind, base, arch, version, _release, tail = parsed
    sidecar = ".sha256" if name.endswith(".sha256") else ""
    return f"{base}.{arch}-{version}-incarnation{tail}{sidecar}"


DOCKER_ARTIFACT_SUFFIXES = (
    ".tar", ".containerinfo", ".packages",
    ".basepackages", ".pkgsummaries", ".spdx.json",
    ".cdx.json", ".spdx3.json",
)
_DOCKER_ARTIFACT_RE = re.compile(
    r"^(?P<stem>.+)-(?P<version>[^-]+)\.(?P<arch>[A-Za-z0-9_]+)"
    r"-(?P<release>[^-]+)"
    r"(?P<suffix>\.tar|\.containerinfo|\.packages"
    r"|\.basepackages|\.pkgsummaries|\.spdx\.json"
    r"|\.cdx\.json|\.spdx3\.json)$")


def parse_docker_artifact_name(name, package=None):
    """(stem, version, arch, release, suffix) or None.

    The stock docker stem is name-version.arch-release
    beside one modelled suffix; the stem names the
    corpus package when a package is given.
    """
    if "/" in name:
        return None
    match = _DOCKER_ARTIFACT_RE.match(name)
    if match is None:
        return None
    if package is not None and match.group("stem") != \
            source_package(package):
        return None
    return (match.group("stem"), match.group("version"),
            match.group("arch"), match.group("release"),
            match.group("suffix"))


PRODUCTCOMPOSE_ARTIFACT_SUFFIXES = (
    ".report", ".iso", ".tar", ".tar.gz", ".tar.xz",
    ".tar.zst", ".milestone", ".sha256", ".sha512",
    ".rpm", ".xml", ".xml.gz", ".json",
)


def parse_productcompose_artifact_name(name, package=None):
    """The name when it is a modelled composer output.

    Composer output nests under OTHER: a safe relative
    path whose final component carries a modelled
    suffix, or a repodata member. Anything else is
    unmodelled, never digest parity.
    """
    if not safe_binary_name(name):
        return None
    base = name.rsplit("/", 1)[-1]
    if "/repodata/" in f"/{name}" or \
            base.endswith(PRODUCTCOMPOSE_ARTIFACT_SUFFIXES):
        return name
    return None


def binary_name_ok(name, package, backend="rpm", listed=None):
    """A modelled binary name for this snapshot package.

    Bookkeeping files are modelled only for their own
    backend (and, for _generated_buildreqs, only for the
    genbuildreqs corpus package); otherwise the backend's
    own format artifact naming this package (or its split
    subpackage). A format artifact of another backend, or
    another package, is unmodelled evidence. An rpm
    subpackage name need not carry the source prefix
    (%package -n libjq1): a binary rpm in the arm's own
    listed set is modelled here and anchored in compare()
    by its meta SOURCERPM naming the listed source rpm;
    the source rpm itself always carries a main name.
    """
    if name in ("_buildenv", "_statistics"):
        return True
    if name == "rpmlint.log":
        return backend == "rpm"
    if name == "rpmcrab.json":
        # The engine arm's machine lint artifact; a stock
        # arm listing it diffs on the binary list, where
        # the engine-only identity is modelled below.
        return backend == "rpm"
    if name == "_ccache.tar":
        return backend == "rpm"
    if name == "_generated_buildreqs":
        # Modelled only where the exact-set check judges its
        # content; listed by any other package or backend it
        # is unmodelled evidence, never digest parity.
        return backend == "rpm" and \
            source_package(package) == GENBUILDREQS_PACKAGE
    if name == "_modulemd.yaml":
        # Modelled only where the fixture-document check
        # judges its content; listed by any other package
        # or backend it is unmodelled evidence, never
        # digest parity.
        return backend == "rpm" and \
            source_package(package) == MODULEMD_PACKAGE
    if name == "makepkg.conf":
        return backend == "arch"
    if apk_waived_artifact(name):
        return backend == "apk"
    if backend == "deb" and package and "/" not in name:
        # Debian source/build bookkeeping beside the .deb,
        # stamped or not: .dsc, plain/orig/debian source
        # tarballs, .diff.gz, and .buildinfo/.changes.
        # The name parse is exact (one modelled suffix,
        # one stamp at the version end, orig unstamped),
        # so a foreign or stamp-hiding name falls through
        # to unmodelled below.
        if parse_deb_bookkeeping_name(name, package) is not None:
            return True
    if backend == "productcompose":
        return parse_productcompose_artifact_name(
            name, package) is not None
    if not package or "/" in name:
        return False
    if backend == "docker":
        return parse_docker_artifact_name(
            name, package) is not None
    if backend == "kiwi":
        # Only the modelled stock artifact shape for
        # this package's own image; a foreign or
        # unmodelled name diffs, never digest parity.
        return parse_kiwi_artifact_name(name, package) is not None
    if backend == "preinstallimage":
        # The exact stock artifact names only: the info
        # file and the host-compressed tar. Any other
        # name is unmodelled, never digest parity.
        return name in (
            ("preinstallimage.info",)
            + PREINSTALLIMAGE_ARCHIVES
        )
    fmt = binary_format(name)
    if fmt is None or fmt != backend:
        return False
    if fmt == "rpm":
        parsed = parse_rpm_filename(name)
        if parsed is None:
            return False
        base = source_package(package)
        if parsed["src"]:
            return parsed["name"] in main_package_names(package)
        return (
            parsed["name"] == base
            or parsed["name"].startswith(f"{base}-")
            or (listed is not None and name in listed)
        )
    if fmt == "deb":
        parsed = parse_deb_filename(name)
        if parsed is None:
            return False
        return parsed["name"] == package or parsed["name"].startswith(
            f"{package}-"
        )
    if fmt == "arch":
        parsed = parse_arch_filename(name)
        if parsed is None:
            return False
        return parsed["name"] == package or parsed["name"].startswith(
            f"{package}-"
        )
    if fmt == "apk":
        parsed = parse_apk_filename(name)
        if parsed is None:
            return False
        return parsed["name"] == package or parsed["name"].startswith(
            f"{package}-"
        )
    # flatpak: <app-id>-<build-version>[-<release>].flatpak
    # (obs-build call-flatpak-builder and buildcrab
    # bundle_file_name agree); the corpus app id maps from
    # the package name (corpus/flatpak/*/flatpak.yaml).
    parts = flatpak_bundle_parts(name)
    return parts is not None and parts[0] == FLATPAK_APP_IDS.get(package)


def flatpak_bundle_parts(name):
    """(app_id, version, release|None) for a bundle name.

    The release is the scheduler incarnation suffix both
    engines append when RELEASE is set; it is not part of
    the app identity. Anything else is unmodelled.
    """
    if not name.endswith(".flatpak") or "/" in name:
        return None
    fields = name[: -len(".flatpak")].split("-")
    if len(fields) not in (2, 3):
        return None
    app_id, version = fields[0], fields[1]
    release = fields[2] if len(fields) == 3 else None
    # App-id and release domains are ASCII: str.isalnum /
    # isdigit admit unicode letters and digits (a
    # superscript release) that no flatpak ref carries.
    components = app_id.split(".")
    if len(components) < 3 or not all(
        re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", component)
        for component in components
    ):
        return None
    if not version_ok(version):
        return None
    if release is not None and not version_ok(release):
        return None
    return app_id, version, release


def normalized_flatpak_name(name, stamp=None):
    """Bundle name with the verified stamp dropped.

    Only the arm's own scheduler stamp (the _buildenv
    release, validated by buildenv_problems) drops: an
    unverified or wrong suffix keeps the exact name and
    diffs, never normalizes away.
    """
    parts = flatpak_bundle_parts(name)
    if parts is None or not verified_stamp(parts[2], stamp):
        return name
    return f"{parts[0]}-{parts[1]}-incarnation.flatpak"


def release_incarnation(release):
    """(counter, bcnt) for an OBS release.

    The scheduler stamps release as <counter>.<bcnt>: the
    counter increments on source upload (versrel carries
    it), bcnt is the build count at that counter. Both are
    scheduler state, not engine output: each arm's fresh
    fixture project resets the counter for the same spec,
    while bcnt depends on which uploads dispatched a
    settle build. A release whose counter or bcnt is not
    a canonical int in range is unmodelled scheduler
    shape with counter None and compares exact.
    """
    # Leap stamps a distro prefix before the counters
    # (`lp160.<counter>.<bcnt>` from the spec: Release
    # qualifier); the prefix is distro identity, the
    # counters remain scheduler state.
    parts = release.split(".")
    if len(parts) == 3 and re.fullmatch(r"[a-z]+[0-9]+", parts[0]):
        # The prefix is distro identity: only the Leap
        # 16.0 stamp the corpus claims is modelled; any
        # other prefix compares exact.
        if parts[0] != "lp160":
            return None, release
        parts = parts[1:]
    if len(parts) == 2 \
            and canonical_int(parts[0], 1, 10**6) is not None \
            and canonical_int(parts[1], 1, 10**6) is not None:
        return int(parts[0]), parts[1]
    return None, release


def verified_stamp(release, stamp):
    """True when release is the arm's verified stamp.

    The stamp is the _buildenv release of the same arm,
    returned by the buildenv check only when that
    evidence is problem-free; equality with a canonical
    counter.bcnt is what licenses dropping it from a
    name or meta line. Anything else compares exact.
    """
    return (
        stamp is not None
        and release == stamp
        and release_incarnation(release)[0] is not None
    )


def normalized_rpm_name(name, stamp=None,
                        wrote_marker=False):
    """Rpm filename with the verified stamp dropped.

    A failed arm carries no _buildenv stamp to verify
    against; a distro-prefixed scheduler incarnation
    (lp160.counter.bcnt) is still scheduler state in a
    Wrote marker, so it drops the same way -- but only
    there: the caller names that surface explicitly
    (wrote_marker, with no verified stamp), because a binary list must keep
    requiring the verified stamp or two distinct
    unstamped binaries collapse to one identity. A plain
    counter.bcnt release without a stamp compares exact:
    it is indistinguishable from a spec release.
    """
    parsed = parse_rpm_filename(name)
    if parsed is None or not (
            verified_stamp(parsed["release"], stamp)
            or (wrote_marker and stamp is None
                and parsed["release"].startswith("lp160.")
                and release_incarnation(parsed["release"])[0]
                is not None)):
        return name
    return (
        f"{parsed['name']}-{parsed['version']}-incarnation"
        f".{parsed['arch']}.rpm"
    )


def normalized_arch_name(name, stamp=None):
    """Arch filename with the pkgrel slot dropped.

    The engine stamps pkgrel with the scheduler incarnation
    (parity-compat: stock obs-build leaves the recipe pkgrel,
    openSUSE/obs-build#984), so the slot carries either the
    verified stamp or the plain recipe pkgrel and drops
    either way; compare() pins the engine arm to the stamp,
    so an unstamped engine still diffs. An incarnation-shaped
    pkgrel that is not the arm's stamp compares exact. The
    compression suffix stays in the identity: arms producing
    .pkg.tar.zst and .pkg.tar.xz differ.
    """
    parsed = parse_arch_filename(name)
    if parsed is None or not (
        verified_stamp(parsed["release"], stamp)
        or release_incarnation(parsed["release"])[0] is None
    ):
        return name
    suffix = name[name.rfind(".pkg.tar."):] if ".pkg.tar." in name else ""
    return (
        f"{parsed['name']}-{parsed['version']}-incarnation"
        f"-{parsed['arch']}{suffix}"
    )


def deb_stamp_suffix(version):
    """The +counter.bcnt stamp a deb version carries, or None.

    A tagged .dsc stamps the changelog version as
    <version>+<counter>.<bcnt>; an untagged deb version
    carries no stamp and compares exact.
    """
    _base, plus, suffix = version.rpartition("+")
    if plus and release_incarnation(suffix)[0] is not None:
        return suffix
    return None


DEB_TARBALL_EXTS = ("gz", "xz", "bz2")


def _deb_version_parts(version):
    """(base, stamp|None) for a modelled deb version.

    One stamp at the version end only: a second stamp in
    the base, or an orig/debian/diff token inside the
    version where a stamp could hide before a suffix,
    is unmodelled and returns None.
    """
    if not deb_version_ok(version):
        return None
    if re.search(r"(?:^|\.)(?:orig|debian|diff)(?:[-.+~]|$)",
                 version):
        return None
    stamp = deb_stamp_suffix(version)
    if stamp is None:
        return version, None
    base = version[: -len(stamp) - 1]
    if not deb_version_ok(base) \
            or deb_stamp_suffix(base) is not None:
        return None
    return base, stamp


def parse_deb_bookkeeping_name(name, package=None):
    """(kind, package, version, arch, suffix) or None.

    Kind is dsc, buildinfo, changes, tarball (native),
    orig, component, debian, or diff; suffix is the exact
    modelled suffix (.debian.tar.xz, .diff.gz, ...). The
    orig and component tarballs carry the upstream
    version and never a stamp; every other kind may carry
    the one stamp _deb_version_parts admits. A component
    tarball (.orig-<component>.tar.*) names its component
    as dpkg-source recognises it: lowercase/digit/hyphen,
    neither starting nor ending with a hyphen. Unmodelled
    compressions (.tar.zst, .diff.xz) do not parse.
    """
    if not name or "/" in name:
        return None
    arch = None
    kind = None
    suffix = None
    for candidate in (".buildinfo", ".changes"):
        if name.endswith(candidate):
            parts = name[: -len(candidate)].rsplit("_", 2)
            if len(parts) != 3:
                return None
            pkg, version, arch = parts
            if arch not in DEB_ARCHES | {"source"}:
                return None
            kind = candidate[1:]
            suffix = candidate
            break
    if kind is None:
        for infix, infix_kind in ((".debian", "debian"),
                                  (".orig", "orig")):
            for ext in DEB_TARBALL_EXTS:
                candidate = f"{infix}.tar.{ext}"
                if name.endswith(candidate):
                    kind, suffix = infix_kind, candidate
                    break
            if kind is not None:
                break
        if kind is None:
            # Component orig tarball:
            # <package>_<upstream>.orig-<component>.tar.*
            # The component is one modelled token; a
            # malformed component (empty, hyphen-led or
            # -trailed, uppercase, underscore) is
            # unmodelled evidence, never a component.
            match = re.search(
                r"\.orig-([a-z0-9](?:[a-z0-9-]*[a-z0-9])?)"
                r"\.tar\.(" + "|".join(DEB_TARBALL_EXTS) + r")$",
                name,
            )
            if match is not None:
                kind = "component"
                suffix = (
                    f".orig-{match.group(1)}"
                    f".tar.{match.group(2)}"
                )
        if kind is None and name.endswith(".diff.gz"):
            kind, suffix = "diff", ".diff.gz"
        if kind is None and name.endswith(".dsc"):
            kind, suffix = "dsc", ".dsc"
        if kind is None:
            for ext in DEB_TARBALL_EXTS:
                candidate = f".tar.{ext}"
                if name.endswith(candidate):
                    kind, suffix = "tarball", candidate
                    break
        if kind is None:
            return None
        pkg, sep, version = name[: -len(suffix)].rpartition("_")
        if not sep:
            return None
    if not DEB_PACKAGE_RE.fullmatch(pkg):
        return None
    if package is not None and pkg != package:
        return None
    parts = _deb_version_parts(version)
    if parts is None:
        return None
    if kind in ("orig", "component") and parts[1] is not None:
        return None
    return kind, pkg, version, arch, suffix


def normalized_deb_name(name, stamp=None, package=None):
    """Deb or bookkeeping name with the verified stamp
    replaced by +incarnation, so arms at differing
    stamps pair. Only the exact verified stamp at the
    version end of a modelled name drops; a wrong,
    second, or hidden stamp compares exact.
    """
    if stamp is None or "/" in name \
            or release_incarnation(stamp)[0] is None:
        return name
    parsed = parse_deb_filename(name)
    if parsed is not None:
        pkg, version = parsed["name"], parsed["version"]
        if package is not None and pkg != package \
                and not pkg.startswith(f"{package}-"):
            return name
        tail = f"_{parsed['arch']}.deb"
    else:
        bookkeeping = parse_deb_bookkeeping_name(name, package)
        if bookkeeping is None:
            return name
        _kind, pkg, version, arch, suffix = bookkeeping
        tail = (f"_{arch}" if arch else "") + suffix
    parts = _deb_version_parts(version)
    if parts is None or parts[1] != stamp:
        return name
    return f"{pkg}_{parts[0]}+incarnation{tail}"


def normalized_binary_name(name, stamp=None, package=None):
    """Binary identity: verified stamp dropped, else exact."""
    fmt = binary_format(name)
    if fmt == "flatpak":
        return normalized_flatpak_name(name, stamp)
    if fmt == "arch":
        return normalized_arch_name(name, stamp)
    if fmt == "rpm":
        return normalized_rpm_name(name, stamp)
    if fmt == "apk":
        return name
    if parse_kiwi_artifact_name(name, package) is not None:
        return normalized_kiwi_name(name, stamp)
    docker = parse_docker_artifact_name(name, package)
    if docker is not None:
        stem, version, arch, _release, suffix = docker
        return f"{stem}-{version}.{arch}-incarnation{suffix}"
    return normalized_deb_name(name, stamp, package)


def stamped_artifacts(binaries):
    """(name, version, release|None, stamp_required) rows.

    One row per listed artifact whose filename carries a
    scheduler release slot: rpm/arch always, flatpak
    when RELEASE appended the suffix, deb only when a
    tagged .dsc stamped the version. stamp_required
    marks the formats whose modelled name always
    carries the stamp, so a missing stamp beside an
    incarnation _buildenv release is a mismatch, not
    an unstamped build.
    """
    rows = []
    for name in binaries:
        fmt = binary_format(name)
        if fmt == "rpm":
            parsed = parse_rpm_filename(name)
            if parsed is not None:
                rows.append((name, parsed["version"],
                             parsed["release"], True))
        elif fmt == "arch":
            parsed = parse_arch_filename(name)
            if parsed is not None:
                rows.append((name, parsed["version"],
                             parsed["release"], True))
        elif fmt == "flatpak":
            parts = flatpak_bundle_parts(name)
            if parts is not None:
                rows.append((name, parts[1], parts[2], True))
        elif fmt == "apk":
            parsed = parse_apk_filename(name)
            if parsed is not None:
                rows.append((name, parsed["version"], None, False))
        elif fmt == "deb":
            parsed = parse_deb_filename(name)
            if parsed is not None:
                parts = _deb_version_parts(parsed["version"])
                if parts is not None:
                    rows.append((name, parts[0], parts[1], False))
        elif parse_kiwi_artifact_name(name) is not None:
            parsed = parse_kiwi_artifact_name(name)
            rows.append((name, parsed[3], parsed[4], False))
        elif parse_docker_artifact_name(name) is not None:
            parsed = parse_docker_artifact_name(name)
            rows.append((name, parsed[1], parsed[3], False))
        else:
            # Deb bookkeeping carries the same stamp slot
            # (orig excepted: upstream version, no stamp),
            # so a bookkeeping stamp the _buildenv does
            # not assign is the same mismatch as a .deb
            # stamp it does not assign.
            bookkeeping = parse_deb_bookkeeping_name(name)
            if bookkeeping is not None \
                    and bookkeeping[0] not in ("orig", "component"):
                parts = _deb_version_parts(bookkeeping[2])
                rows.append((name, parts[0], parts[1], False))
    return rows


def safe_binary_name(name):
    """A listed binary is a relative path inside the snapshot.

    Absolute names, empty or dot components, and control
    characters (tab/newline would also corrupt the tsv and
    verdict lines) escape or forge evidence and are rejected;
    the caller records them as a difference and never opens
    the path.
    """
    if not name or name.startswith("/"):
        return False
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in name):
        return False
    return all(part not in ("", ".", "..") for part in name.split("/"))


def is_ascii_digits(text):
    """ASCII digits only.

    str.isdigit admits unicode digits (superscript two) that
    int() then rejects, so isdigit alone is not validation for
    numeric evidence: the crash would escape to the
    unattributed backstop in main().
    """
    return bool(text) and all("0" <= char <= "9" for char in text)


def safe_lstat(path):
    """(lstat result, None) or (None, OSError); never raises.

    Path.is_symlink/is_file/exists suppress only some errnos
    and raise on others (permission), crashing comparison to
    the unattributed backstop. Every stat site goes through
    here and records the error as a difference instead.
    """
    try:
        return os.lstat(path), None
    except OSError as error:
        return None, error


def walk_snapshot(base, prefix, problems, allowed_dirs=()):
    """Relative paths of every non-directory entry under base.

    Own iterative scandir walk: Path.rglob suppresses
    permission errors, so unlisted evidence hidden in an
    unreadable subdirectory would compare clean. Here an
    unreadable directory or entry is recorded as a problem (a
    difference) and the walk continues with the rest of the
    snapshot. Symlinked directories are entries, never
    descended, so the walk cannot leave the snapshot.
    """
    found = []
    unreadable = []
    stack = [(base, prefix)]
    while stack:
        dir_path, dir_relative = stack.pop()
        try:
            with os.scandir(dir_path) as scan:
                entries = sorted(scan, key=lambda entry: entry.name)
        except OSError as error:
            unreadable.append((dir_relative, error))
            continue
        for entry in entries:
            relative = f"{dir_relative}/{entry.name}"
            info, error = safe_lstat(entry.path)
            if error is not None:
                unreadable.append((relative, error))
            elif stat.S_ISDIR(info.st_mode):
                if relative not in allowed_dirs:
                    problems.append(
                        f"unlisted snapshot directory {relative!r}"
                    )
                stack.append((Path(entry.path), relative))
            else:
                found.append(relative)
    for relative, error in sorted(unreadable, key=lambda item: item[0]):
        problems.append(f"unreadable snapshot entry {relative!r}: {error!r}")
    return sorted(found)


def _open_regular(path):
    """Open a regular non-symlink file, or raise.

    The one open every snapshot read goes through: O_NOFOLLOW
    refuses symlinks and O_NONBLOCK plus the fstat check refuse
    FIFOs, devices, and sockets without blocking on them, so
    malformed evidence diffs instead of hanging the comparator
    (and the report loop behind it) forever.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ValueError("is a symlink") from error
        raise
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("is not a regular file")
    except BaseException:
        os.close(fd)
        raise
    return fd


def is_readable_regular(path):
    """Openable regular non-symlink file; content not read.

    A listed binary whose content compares by metadata or
    presence (rpm, _buildenv) is still downloaded evidence:
    an unreadable file is malformed, never clean parity.
    """
    try:
        fd = _open_regular(path)
    except (OSError, ValueError):
        return False
    os.close(fd)
    return True


def read_regular_bytes(path):
    fd = _open_regular(path)
    try:
        if os.fstat(fd).st_size > MAX_EVIDENCE_BYTES:
            raise ValueError(
                f"evidence file exceeds {MAX_EVIDENCE_BYTES} bytes"
            )
        with os.fdopen(fd, "rb") as handle:
            fd = None
            data = handle.read(MAX_EVIDENCE_BYTES + 1)
        if len(data) > MAX_EVIDENCE_BYTES:
            raise ValueError(
                f"evidence file exceeds {MAX_EVIDENCE_BYTES} bytes"
            )
        return data
    finally:
        if fd is not None:
            os.close(fd)


def read_regular_text(path):
    return read_regular_bytes(path).decode("utf-8")


def read_regular_text_bounded(path, limit):
    """Regular-file text of at most limit bytes, else ValueError."""
    with os.fdopen(_open_regular(path), "rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError("file exceeds the modelled size bound")
    return data.decode("utf-8")


def load_snapshot(path):
    """Return (snapshot dict, [problems]); never raises on bad input.

    Every field is type-validated here and an invalid value is
    replaced with a neutral one, so downstream comparison only
    ever sees the declared types: a malformed field is a
    recorded difference, never a crash hiding the corpus.
    """
    problems = []
    snap = {"dir": Path(path)}
    result_path = snap["dir"] / "result.json"
    try:
        result = json.loads(read_regular_text(result_path))
        if not isinstance(result, dict):
            raise ValueError("result.json is not an object")
    except (OSError, ValueError, RecursionError) as error:
        problems.append(f"unreadable result.json: {error!r}")
        result = {}
    for field in sorted(RESULT_FIELDS - set(result)):
        problems.append(f"result.json lacks {field!r}")
    for field in sorted(set(result) - RESULT_FIELDS):
        problems.append(f"result.json carries unknown field {field!r}")
    package = result.get("package")
    if not isinstance(package, str) or not IDENTITY_RE.fullmatch(package):
        problems.append(f"result.json package is not a package name: {package!r}")
        result["package"] = None
    result_code = result.get("result_code")
    if not isinstance(result_code, str):
        problems.append(
            f"result.json result_code is not a string: {result_code!r}"
        )
        result["result_code"] = None
    job_code = result.get("job_code")
    if job_code is not None and not (
        isinstance(job_code, str) and job_code in obs_model.JOB_CODES
    ):
        # Raw codes validate before any normalization: the
        # normalized class "success" is not itself a job
        # code, and accepting it would let a malformed
        # success record compare as parity in one or both
        # arms.
        problems.append(
            f"result.json job_code is not a job code or null: {job_code!r}"
        )
        result["job_code"] = None
    exit_code = result.get("exit_code")
    if exit_code is not None and (
        isinstance(exit_code, bool)
        or not isinstance(exit_code, int)
        or not 0 <= exit_code <= 255
    ):
        problems.append(
            f"result.json exit_code is not an exit code or null: {exit_code!r}"
        )
        result["exit_code"] = None
    for field in ("binaries_list_ok", "log_ok"):
        if not isinstance(result.get(field), bool):
            problems.append(
                f"result.json {field} is not a boolean: {result.get(field)!r}"
            )
            result[field] = False
    for field in ("requested_at", "job_endtime"):
        value = result.get(field)
        if value is not None and (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not EPOCH_MIN <= value <= EPOCH_MAX
        ):
            problems.append(
                f"result.json {field} is not an epoch or null: {value!r}"
            )
            result[field] = None
    snap["result"] = result
    for name in ("binaries.txt", "log.txt"):
        try:
            snap[name] = read_regular_text(snap["dir"] / name)
        except (OSError, ValueError) as error:
            problems.append(f"unreadable {name}: {error!r}")
            snap[name] = ""
    # The driver writes exactly one name per line, newline
    # terminated, or an empty file: blank lines, CR, and a
    # missing final newline are malformed evidence, not
    # formatting.
    problem = terminator_problem(
        snap["binaries.txt"], "binaries.txt", allow_empty=True)
    if problem:
        problems.append(problem)
    if any(not line for line in snap["binaries.txt"].splitlines()):
        problems.append("binaries.txt carries a blank line")
    snap["binaries"] = [line for line in snap["binaries.txt"].splitlines() if line]
    for name in snap["binaries"]:
        if not safe_binary_name(name):
            problems.append(f"binary name is not a safe relative path: {name!r}")
    snap["binary_mtimes"] = {}
    snap["binary_sizes"] = {}
    try:
        tsv = read_regular_text(snap["dir"] / "binaries.tsv")
    except (OSError, ValueError) as error:
        problems.append(f"unreadable binaries.tsv: {error!r}")
        tsv = ""
    problem = terminator_problem(
        tsv, "binaries.tsv", allow_empty=True)
    if problem:
        problems.append(problem)
    for line in tsv.splitlines():
        if not line:
            problems.append("binaries.tsv carries a blank line")
            continue
        fields = line.split("\t")
        if (
            len(fields) != 3
            or canonical_int(fields[1], 0, 2**63 - 1) is None
            or canonical_int(fields[2], 0, 2**63 - 1) is None
        ):
            problems.append(f"binaries.tsv row is not name/size/mtime: {line!r}")
            continue
        if fields[0] in snap["binary_mtimes"]:
            problems.append(f"binaries.tsv duplicate row for {fields[0]!r}")
            continue
        snap["binary_sizes"][fields[0]] = int(fields[1])
        snap["binary_mtimes"][fields[0]] = int(fields[2])
        if not EPOCH_MIN <= snap["binary_mtimes"][fields[0]] <= EPOCH_MAX:
            problems.append(
                f"binaries.tsv mtime is not an epoch for "
                f"{fields[0]!r}: {snap['binary_mtimes'][fields[0]]!r}"
            )
    if sorted(snap["binary_mtimes"]) != snap["binaries"]:
        problems.append("binaries.tsv does not match binaries.txt")
    if snap["binaries"] != sorted(set(snap["binaries"])):
        problems.append("binaries.txt is not a sorted duplicate-free list")
    # Evidence the binary list does not name is not parity
    # evidence: an unlisted file in either snapshot diffs, so
    # a snapshot cannot carry extra output past the comparison.
    expected_files = {f"files/{name}" for name in snap["binaries"]}
    expected_files |= {
        f"{binary_format(name)}/{name}.{kind}"
        for name in snap["binaries"]
        if binary_format(name) is not None
        for kind in ("meta", "payload")
    }
    info, error = safe_lstat(snap["dir"])
    if error is not None:
        problems.append(f"snapshot directory is unreadable: {error!r}")
    elif stat.S_ISLNK(info.st_mode):
        problems.append("snapshot directory is a symlink")
    elif not stat.S_ISDIR(info.st_mode):
        problems.append("snapshot directory is not a directory")
    else:
        try:
            with os.scandir(snap["dir"]) as scan:
                entries = sorted(scan, key=lambda entry: entry.name)
        except OSError as error:
            problems.append(f"snapshot directory is unreadable: {error!r}")
        else:
            for entry in entries:
                if entry.name not in (
                    "result.json",
                    "binaries.txt",
                    "binaries.tsv",
                    "log.txt",
                    "files",
                ) + FORMATS:
                    problems.append(f"unlisted snapshot entry {entry.name!r}")
    for sub in ("files",) + FORMATS:
        base = snap["dir"] / sub
        info, error = safe_lstat(base)
        if error is not None:
            if error.errno in (errno.ENOENT, errno.ENOTDIR):
                # Only evidence the binary list names is required:
                # files/ for any binary, a format directory only
                # when a binary of that format is listed.
                needed = bool(snap["binaries"]) if sub == "files" else any(
                    binary_format(name) == sub for name in snap["binaries"]
                )
                if needed:
                    problems.append(f"{sub}/ is missing")
            else:
                problems.append(f"{sub}/ is unreadable: {error!r}")
            continue
        if stat.S_ISLNK(info.st_mode):
            problems.append(f"{sub}/ is a symlink")
            continue
        if not stat.S_ISDIR(info.st_mode):
            problems.append(f"{sub}/ is not a directory")
            continue
        needed = bool(snap["binaries"]) if sub == "files" else any(
            binary_format(name) == sub for name in snap["binaries"]
        )
        if not needed:
            # An empty format directory no listed binary
            # needs is unlisted evidence: the driver creates
            # only the directories the binary list names, so
            # a stray arch/ beside a deb snapshot diffs in
            # either arm, or both.
            problems.append(f"unneeded snapshot directory {sub + '/'!r}")
            continue
        allowed_dirs = {
            "/".join(expected.split("/")[:depth])
            for expected in expected_files
            if expected.startswith(f"{sub}/")
            for depth in range(2, len(expected.split("/")))
        }
        for relative in walk_snapshot(base, sub, problems, allowed_dirs):
            if relative not in expected_files:
                problems.append(f"unlisted snapshot file {relative!r}")
    return snap, problems


def exit_class(code):
    """0 success, other integers verbatim, null stays null."""
    if code is None:
        return None
    if isinstance(code, bool) or not isinstance(code, int):
        return f"invalid:{code!r}"
    if code == 0:
        return "success"
    return code


def job_class(code):
    if code is None:
        return None
    if isinstance(code, str) and code in SUCCESS_JOBS:
        return "success"
    if isinstance(code, str) and code in obs_model.JOB_CODES:
        return code
    return f"invalid:{code!r}"


def parse_xml_evidence(data, label):
    """(root, problem) for one XML evidence document.

    Bytes and constructs are judged by the shared strict
    model in obs_model.parse_xml_document, the same one
    the shell parsers judge the result, job-history,
    binary-list, DOD and buildinfo documents through. The
    comparator adds its one text/tail model on top: a
    container element carries whitespace text only, every
    element tail is whitespace only, and leaf text is left
    to the caller's value domains.
    """
    root, problem = obs_model.parse_xml_document(data)
    if problem:
        return None, f"{label} {problem}"
    stack = [(root, root.tag)]
    while stack:
        element, path_name = stack.pop()
        if (element.tail or "").strip():
            return None, f"{label} {path_name!r} carries tail text"
        if len(element) and (element.text or "").strip():
            return None, f"{label} {path_name!r} carries text"
        stack.extend(
            (child, f"{path_name}/{child.tag}")
            for child in element
        )
    return root, None


def statistics_shape(snap, package, arch=EXPECTED_ARCH, backend="rpm"):
    """(shape, problem) for files/_statistics; absent is (None, None).

    OBS serves _statistics as buildstatistics XML written by the
    worker around the engine run. The shape is the element-path
    and attribute-key set; values (times, sizes, ids, host) are
    run-specific and ignored for comparison, but every value
    must sit in its domain and every element must be modelled:
    shaped garbage identical in both arms is broken evidence,
    not parity. The total time element must be present and the
    info file must name this package's recipe.
    """
    path = snap["dir"] / "files" / "_statistics"
    if "_statistics" not in snap["binaries"]:
        info, error = safe_lstat(path)
        if info is not None:
            return None, "_statistics downloaded but not in binary list"
        if error.errno not in (errno.ENOENT, errno.ENOTDIR):
            return None, f"_statistics presence is unreadable: {error!r}"
        return None, None
    try:
        data = read_regular_bytes(path)
    except ValueError as error:
        return None, f"_statistics {error}"
    except OSError as error:
        return None, f"_statistics listed but unreadable: {error!r}"
    root, problem = parse_xml_evidence(data, "_statistics")
    if problem:
        return None, problem
    if root.tag != "buildstatistics":
        return None, f"_statistics root is {root.tag!r}, not buildstatistics"

    # The worker's buildstatistics schema (BSXML
    # $buildstatistics as bs_worker writes it): disk and
    # memory usage from the VM stats file, the fixed times
    # keys, the download size in k with its binary and
    # cache-hit counts and preinstall image name, and the
    # build result info. Children appear in schema order;
    # an element outside the tree, or out of order, is
    # unmodelled evidence, not a shape to compare.
    children = {
        "buildstatistics": (
            "disk", "memory", "times", "download", "info",
        ),
        "buildstatistics/disk": ("usage",),
        "buildstatistics/disk/usage": (
            "size", "io_requests", "io_sectors",
        ),
        "buildstatistics/memory": ("usage",),
        "buildstatistics/memory/usage": ("size",),
        "buildstatistics/times": (
            "total", "preinstall", "install", "main",
            "postchecks", "rpmlint", "buildcmp", "deltarpms",
            "download", "cpusteal",
        ),
        "buildstatistics/download": (
            "size", "binaries", "cachehits", "preinstallimage",
        ),
        "buildstatistics/info": (
            "workerid", "hostarch", "srcmd5", "verifymd5",
            "rev", "vcs", "file", "buildtype", "readytime",
            "starttime", "endtime", "jobid",
        ),
    }
    for key in (
        "total", "preinstall", "install", "main", "postchecks",
        "rpmlint", "buildcmp", "deltarpms", "download",
        "cpusteal",
    ):
        children[f"buildstatistics/times/{key}"] = ("time",)

    def leaf_ok(path_name, element):
        """Value domain for one modelled leaf element."""
        text = (element.text or "").strip()
        if element.tag == "time":
            return (
                element.attrib == {"unit": "s"}
                and canonical_int(text, 0, MAX_JOB_SPAN) is not None
            )
        if element.tag == "size":
            # The download size is in k, disk and memory
            # usage in M; any other unit is not a size the
            # worker wrote.
            unit, high = (
                ("k", 2**40)
                if path_name == "buildstatistics/download/size"
                else ("M", 2**30)
            )
            return (
                element.attrib == {"unit": unit}
                and canonical_int(text, 0, high) is not None
            )
        if element.attrib:
            return False
        if element.tag in ("binaries", "cachehits"):
            return canonical_int(text, 0, 10**7) is not None
        if element.tag in ("io_requests", "io_sectors"):
            return canonical_int(text, 0, 10**12) is not None
        if element.tag == "preinstallimage":
            return bool(re.fullmatch(
                r"preinstallimage\._?[A-Za-z0-9][A-Za-z0-9._+-]*",
                text,
            ))
        if element.tag == "workerid":
            return bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9:._-]*", text))
        if element.tag == "hostarch":
            # The expected build arch, exact: a plausible
            # other arch is another cell's evidence. The
            # one exception is i586, which builds on an
            # x86_64 host through the linux32 helper.
            return text == ("x86_64" if arch == "i586" else arch)
        if element.tag in ("srcmd5", "verifymd5", "jobid"):
            return bool(re.fullmatch(r"[0-9a-f]{32}", text))
        if element.tag == "rev":
            return canonical_int(text, 0, 10**9) is not None
        if element.tag == "vcs":
            return bool(re.fullmatch(
                r"[A-Za-z0-9][A-Za-z0-9:._/@+-]*", text
            ))
        if element.tag == "file":
            return text == recipe_name(backend, package)
        if element.tag == "buildtype":
            return text == BACKEND_BUILDTYPES[backend]
        if element.tag in ("readytime", "starttime", "endtime"):
            return canonical_int(text, EPOCH_MIN, EPOCH_MAX) is not None
        return False

    shape = set()
    seen_paths = set()
    info_times = {}
    stack = [(root, "")]
    while stack:
        element, prefix = stack.pop()
        path_name = f"{prefix}/{element.tag}" if prefix else element.tag
        shape.add(path_name)
        for key in element.attrib:
            shape.add(f"{path_name}@{key}")
        if path_name in seen_paths:
            return None, f"_statistics element is duplicated: {path_name!r}"
        seen_paths.add(path_name)
        if path_name not in children:
            # A leaf: modelled only as a child of its schema
            # parent, which the parent's child-order check
            # below enforces; here the value domain decides.
            if len(element):
                return None, (
                    f"_statistics {path_name!r} carries child elements"
                )
            if not leaf_ok(path_name, element):
                return None, (
                    f"_statistics {path_name!r} value is not numeric "
                    f"or plausible: {(element.text or '').strip()!r}"
                )
            parts = path_name.split("/")
            if parts[1] == "info" and parts[2].endswith("time"):
                info_times[parts[2]] = int(element.text.strip())
            continue
        if element.attrib:
            return None, f"_statistics {path_name!r} carries attributes"
        # Container text and every tail are the shared XML
        # text/tail model in parse_xml_evidence.
        tags = [child.tag for child in element]
        allowed = children[path_name]
        if any(tag not in allowed for tag in tags):
            bad = next(tag for tag in tags if tag not in allowed)
            return None, (
                f"_statistics element is unmodelled: "
                f"{path_name + '/' + bad!r}"
            )
        if tags != sorted(tags, key=allowed.index):
            return None, (
                f"_statistics {path_name!r} elements are out of order"
            )
        stack.extend((child, path_name) for child in element)
    if "buildstatistics/times/total/time" not in shape:
        return None, "_statistics lacks times/total/time"
    if "buildstatistics/info/file" not in shape:
        return None, "_statistics lacks info/file"
    ordered = [
        info_times[name]
        for name in ("readytime", "starttime", "endtime")
        if name in info_times
    ]
    if ordered != sorted(ordered):
        return None, "_statistics info times are out of order"
    # The download subtree (size, binaries, cachehits,
    # preinstallimage) records worker cache state, which
    # differs between the sequential arms by construction:
    # the second arm inherits the first arm's cache. Its
    # values are domain-checked above per arm; its shape is
    # not engine behaviour and does not compare.
    return {
        path for path in shape
        if not path.startswith("buildstatistics/download")
    }, None


def project_path_ok(text):
    """An OBS project path: colon-separated name segments."""
    return bool(text) and all(
        PACKAGE_RE.fullmatch(segment) for segment in text.split(":")
    )


def buildenv_problems(snap, expected):
    """Shape errors in files/_buildenv; absent is no problem."""
    return buildenv_problems_and_stamp(snap, expected)[0]


def buildenv_problems_and_stamp(snap, expected):
    """(problems, verified stamp|None, identity|None).

    _buildenv compares by presence in the binary list (its
    content names the build host and time), but the content
    must still be the buildinfo document OBS serves for the
    expected identity (package/project/repository/arch,
    threaded from compare): garbage identical in both arms,
    or a plausible identity for another cell, is broken
    evidence, not presence. The stamp is the scheduler
    release incarnation, returned only when the whole
    document is problem-free: it is the licence to drop
    that exact stamp from binary names and meta lines, and
    nothing else drops. The identity -- counter (with its
    distro prefix), srcmd5, and the full bdep closure --
    is likewise returned only problem-free, for compare()
    to assert exact across arms: each arm provisions a
    fresh fixture project, so the counter resets to the
    same value for the same source, and only the bcnt may
    differ with settle dispatch.
    """
    if "_buildenv" not in snap["binaries"]:
        return [], None, None
    path = snap["dir"] / "files" / "_buildenv"
    try:
        data = read_regular_bytes(path)
    except (OSError, ValueError) as error:
        return [f"_buildenv listed but unreadable: {error!r}"], None, None
    root, problem = parse_xml_evidence(data, "_buildenv")
    if problem:
        return [problem], None, None
    problems = []
    if root.tag != "buildinfo":
        return [f"_buildenv root is {root.tag!r}, not buildinfo"], None, None
    if set(root.attrib) != {"project", "repository", "package"}:
        problems.append(f"_buildenv attributes are unmodelled: {root.attrib!r}")
    else:
        for field in ("package", "project", "repository"):
            if root.attrib[field] != expected[field]:
                problems.append(
                    f"_buildenv {field} is {root.attrib[field]!r}, "
                    f"not {expected[field]!r}"
                )
    # Modelled children in OBS order; bdep entries close the
    # document, direct deps first.
    order = ["arch", "srcmd5", "verifymd5", "versrel", "bcnt",
             "release", "config"]
    values = {}
    seen = []
    bdep_names = []
    bdep_closure = []
    for child in root:
        if child.tag == "bdep":
            # The same name may close from two path
            # projects (arch core and extra both carry
            # cpio); identity is name+project+arch.
            bdep_names.append((
                child.attrib.get("name", ""),
                child.attrib.get("project", ""),
                child.attrib.get("arch", ""),
            ))
            bdep_closure.append(tuple(sorted(child.attrib.items())))
            # Epoch is optional in the scheduler
            # spelling. Release is optional only for a
            # deb/arch/apk bdep, whose native version may
            # carry no separate revision; an rpm or
            # flatpak closure is an rpm EVR and always
            # carries its release, so a bdep without one
            # is broken evidence, not a native spelling.
            # An unmodelled backend fails closed the
            # same way.
            required_bdep = {
                "name", "version", "arch", "hdrmd5",
                "project", "repository",
            }
            if expected.get("backend") not in ("deb", "arch", "apk"):
                required_bdep.add("release")
            if not required_bdep <= set(child.attrib) <= {
                "name", "epoch", "version", "release", "arch",
                "hdrmd5", "project", "repository",
            }:
                problems.append(
                    f"_buildenv bdep attributes are unmodelled: "
                    f"{child.attrib!r}"
                )
                continue
            # Hyphenated version/release components are the
            # deb/arch/apk bdep spelling only; an rpm/flatpak
            # closure carrying one is shaped garbage.
            bdep_hyphen = expected.get("backend") in ("deb", "arch", "apk")
            if (
                not PACKAGE_RE.fullmatch(child.attrib["name"])
                or not version_ok(
                    child.attrib["version"], allow_hyphen=bdep_hyphen
                )
                or (
                    "release" in child.attrib
                    and not version_ok(
                        child.attrib["release"],
                        allow_hyphen=bdep_hyphen,
                    )
                )
                or (
                    "epoch" in child.attrib
                    and canonical_int(
                        child.attrib["epoch"], 0, 2**31 - 1
                    ) is None
                )
                # Provenance is the expected identity too: a
                # dep from another project/repository, or on
                # an arch that is neither the build arch nor
                # noarch, is another cell's closure. The one
                # exception is the named cross-arch bdep
                # compare() threads in for the exact
                # factory-i586 identity (kernel-obs-build
                # x86_64 from the kernel auxiliary): name,
                # arch, and project must all match it, so
                # no other x86_64 dep crosses with it.
                or (
                    child.attrib["arch"] not in expected.get(
                        "bdep_arches",
                        (expected["arch"], "noarch"),
                    )
                    and (
                        child.attrib["name"],
                        child.attrib["arch"],
                        child.attrib["project"],
                    ) not in expected.get(
                        "cross_arch_bdeps", ())
                )
                or not re.fullmatch(r"[0-9a-f]{32}", child.attrib["hdrmd5"])
                or child.attrib["project"] not in expected.get(
                    "bdep_projects", (expected["project"],)
                )
                or child.attrib["repository"] != expected["repository"]
                or len(child)
                or (child.text or "").strip()
            ):
                problems.append(
                    f"_buildenv bdep is implausible: {child.attrib!r}"
                )
            continue
        if bdep_names or child.tag not in order:
            problems.append(f"_buildenv element is unmodelled: {child.tag!r}")
            continue
        seen.append(child.tag)
        text = (child.text or "").strip()
        values[child.tag] = text
        if child.tag == "arch" and (
            child.attrib or len(child) or text != expected["arch"]
        ):
            problems.append(
                f"_buildenv arch is {text!r}, not {expected['arch']!r}"
            )
            continue
        ok = (
            not child.attrib
            and not len(child)
            and (
                child.tag == "arch"
                or (
                    child.tag in ("srcmd5", "verifymd5")
                    and bool(re.fullmatch(r"[0-9a-f]{32}", text))
                )
                or (
                    child.tag == "versrel"
                    and obs_model.versrel_ok(
                        text, expected.get("backend"))
                )
                or (
                    child.tag == "bcnt"
                    and canonical_int(text, 1, 10**6) is not None
                )
                or (child.tag == "release" and version_ok(text))
                or (
                    child.tag == "config"
                    and bool(text)
                    and all(
                        printable_line(line)
                        for line in (child.text or "").splitlines()
                    )
                )
            )
        )
        if not ok:
            problems.append(f"_buildenv {child.tag} value is implausible")
    if seen != sorted(seen, key=order.index) or len(seen) != len(set(seen)):
        problems.append("_buildenv elements are duplicated or out of order")
    for required in ("arch", "srcmd5", "release", "config"):
        if required not in seen:
            problems.append(f"_buildenv lacks {required} element")
    if not bdep_names:
        problems.append("_buildenv lacks bdep elements")
    # Direct dependencies precede the sorted closure, so
    # order is the scheduler's; uniqueness is on the
    # name+project+arch tuple (the same name may close
    # from two path projects).
    if len(bdep_names) != len(set(bdep_names)):
        problems.append("_buildenv bdep identities are duplicated")
    # The scheduler-assigned release pins the arm: every
    # stamped artifact the arm produced carries exactly
    # the _buildenv release (rpm/arch release, flatpak
    # suffix, deb +stamp), its incarnation is
    # counter.bcnt, and versrel is the recipe
    # version-counter (unknown-<counter> for a
    # versionless preinstallimage recipe). An engine
    # rendering a stamp of its own choosing diffs here
    # even though a verified
    # stamp drops out of the cross-arm comparison. A
    # format whose name always carries the stamp but
    # lists none beside an incarnation release is the
    # same mismatch; an unstamped deb (untagged .dsc)
    # beside one is ordinary.
    stamp = None
    if "release" in values:
        counter, bcnt = release_incarnation(values["release"])
        if counter is not None and "bcnt" in values \
                and values["bcnt"] != bcnt:
            problems.append(
                f"_buildenv bcnt {values['bcnt']!r} does not "
                f"match release bcnt {bcnt!r}"
            )
        rows = stamped_artifacts(snap["binaries"])
        releases = {
            release for _name, _version, release, _required
            in rows if release is not None
        }
        missing = counter is not None and any(
            release is None and required
            for _name, _version, release, required in rows
        )
        # Rpm names carry the release slot even when it is
        # the plain recipe release, so their set must equal
        # the _buildenv release outright. Arch pkgrel is the
        # parity-compat divergence: the engine stamps the
        # incarnation, stock leaves the plain recipe pkgrel
        # (openSUSE/obs-build#984), so one plain pkgrel or
        # the stamp is modelled and anything else -- mixed
        # pkgrels, an incarnation that is not the arm's --
        # is the mismatch. Flatpak/deb stamps only have to
        # agree when present (plus the missing-stamp rule
        # above).
        slotted = {
            release
            for name, _version, release, _required in rows
            if binary_format(name) == "rpm"
        }
        arch_pkgrels = {
            release
            for name, _version, release, _required in rows
            if binary_format(name) == "arch"
        }
        arch_ok = len(arch_pkgrels) <= 1 and all(
            pkgrel == values["release"]
            or release_incarnation(pkgrel)[0] is None
            for pkgrel in arch_pkgrels
        )
        excess = releases - {values["release"]}
        if (slotted and slotted != {values["release"]}) or (
            excess and not excess <= arch_pkgrels
        ) or not arch_ok or missing:
            problems.append(
                f"_buildenv release {values['release']!r} does "
                f"not match binary releases {sorted(releases)!r}"
            )
        versrel_rows = [
            row for row in rows
            if binary_format(row[0]) != "deb"
            and parse_deb_bookkeeping_name(row[0]) is None
            and parse_kiwi_artifact_name(row[0]) is None
        ]
        if counter is not None and "versrel" in values \
                and versrel_rows:
            versrels = {
                f"{version}-{counter}"
                for _name, version, _release, _required
                in versrel_rows
            }
            if versrels != {values["versrel"]}:
                problems.append(
                    f"_buildenv versrel {values['versrel']!r} "
                    f"does not match version-counter "
                    f"{sorted(versrels)!r}"
                )
        # A versionless preinstallimage versrel carries
        # the source counter itself, so the release
        # incarnation counter must be that counter:
        # unknown-2 beside release 1.1 is two counters
        # for one build, not a modelled shape, even when
        # both arms agree on the mismatch. A release with
        # no incarnation counter cannot satisfy it either.
        versrel = values.get("versrel", "")
        if expected.get("backend") == "preinstallimage" \
                and versrel.startswith("unknown-"):
            unknown_counter = canonical_int(
                versrel[len("unknown-"):], 1, 10**6)
            if unknown_counter is not None \
                    and counter != unknown_counter:
                problems.append(
                    f"_buildenv versrel {versrel!r} does not "
                    f"match release {values['release']!r} "
                    f"incarnation counter"
                )
        if counter is not None and not problems:
            stamp = values["release"]
    identity = None
    if not problems:
        counter = None
        if stamp is not None:
            parts = stamp.split(".")
            prefix = parts[0] if len(parts) == 3 else ""
            counter = (prefix, release_incarnation(stamp)[0])
        identity = {
            "counter": counter,
            "srcmd5": values.get("srcmd5"),
            "bdeps": tuple(sorted(bdep_closure)),
        }
    return problems, stamp, identity


# The rpmlint check-time report shape: the exact header and
# column line, zero or more per-check rows, one TOTAL row,
# a blank line, then the summary. Only lines in this shape
# are run timing; anything else inside the block is a
# finding or garbage and must diff, never drop.
RPMLINT_TIME_HEADER = "Check time report (>1% & >0.1s):"
RPMLINT_TIME_COLUMNS = (
    "    Check                            Duration (in s)"
    "   Fraction (in %)  Checked files"
)
RPMLINT_TIME_ROW_RE = re.compile(
    r"    ([A-Za-z][A-Za-z0-9]*|TOTAL) +"
    r"(-?[0-9]+\.[0-9]) +([0-9]+\.[0-9])(?: +([0-9]+))? *"
)


def rpmlint_time_report_problems(lines):
    """Shape errors in the check-time report block, if any."""
    headers = [
        index for index, line in enumerate(lines)
        if line.startswith("Check time report")
    ]
    if not headers:
        return []
    problem = ["rpmlint.log time report is not modelled"]
    if len(headers) != 1:
        return problem
    start = headers[0]
    # The block ends the log: TOTAL, blank, summary last.
    if (
        lines[start] != RPMLINT_TIME_HEADER
        or len(lines) - start < 5
        or lines[start + 1] != RPMLINT_TIME_COLUMNS
        or lines[-2] != ""
    ):
        return problem
    rows = lines[start + 2:-2]
    matches = [RPMLINT_TIME_ROW_RE.fullmatch(row) for row in rows]
    if not rows or not all(matches):
        return problem
    *check_rows, total_row = matches
    if total_row.group(1) != "TOTAL" \
            or float(total_row.group(2)) < 0 \
            or float(total_row.group(3)) != 100.0:
        return problem
    for match in check_rows:
        if match.group(1) == "TOTAL" \
                or float(match.group(2)) < 0.1 \
                or not 1.0 <= float(match.group(3)) <= 100.0:
            return problem
    return []


def rpmlint_text_problems(text):
    """Common rpmlint.log text shape: LF-terminated,
    printable lines. Applies to the full session log
    and the status-note log alike."""
    problems = []
    problem = terminator_problem(text, "rpmlint.log")
    if problem:
        problems.append(problem)
    if not all(printable_line(line) for line in text.splitlines()):
        problems.append("rpmlint.log carries control characters")
    return problems


def rpmlint_header_end(lines):
    """Index of the header checks line: banner, version,
    an optional configuration block of any length, then
    the checks line. The one parsed header position the
    validator and the normalizer share, so a long
    configuration block never pushes the header past a
    fixed index limit."""
    header_end = 2
    if header_end < len(lines) and lines[header_end] == "configuration:":
        header_end += 1
        while header_end < len(lines) and \
                lines[header_end].startswith((" ", "\t")):
            header_end += 1
    return header_end


def rpmlint_problems(text, label="stock", tool=None):
    """Shape errors in one rpmlint.log evidence text.

    The frame must be the linter that actually ran:
    rpmlint in the stock arm (summary badness present),
    rpmcrab in the engine arm by default, which keeps
    the stock log name and renders no badness. On an
    old distro without rpmcrab the engine arm's
    fallback runs rpmlint itself, and the machine
    record's validator names it, so the caller passes
    that tool and the rpmlint frame is the engine
    arm's own. A frame borrowed from the other
    validator is cross-accepted evidence, not parity.
    The checks line sits in the header, before the
    findings, exactly once.
    """
    if tool is None:
        tool = "rpmcrab" if label == "engine" else "rpmlint"
    lines = text.splitlines()
    problems = rpmlint_text_problems(text)
    if not lines or not re.fullmatch(
        rf"={{10,}} {tool} session starts ={{10,}}", lines[0]
    ):
        problems.append(
            f"rpmlint.log lacks the {tool} session banner")
    if len(lines) < 2 or not re.fullmatch(
        rf"{tool}: [0-9][A-Za-z0-9._+~^]*", lines[1]
    ):
        problems.append(f"rpmlint.log lacks the {tool} version line")
    checks = [
        index for index, line in enumerate(lines)
        if re.fullmatch(r"checks: [0-9]+, packages: [0-9]+", line)
    ]
    # The header is banner, version, an optional
    # configuration block, then the checks line; a
    # checks-shaped finding later is a finding, and a
    # second header checks line is garbage.
    header_end = rpmlint_header_end(lines)
    if checks != [header_end]:
        problems.append("rpmlint.log lacks the header checks line")
    summary = next((line for line in reversed(lines) if line.strip()), "")
    badness = "" if tool == "rpmcrab" else r", [0-9]+ badness"
    if not re.fullmatch(
        r" ?[0-9]+ packages and [0-9]+ specfiles checked; "
        r"[0-9]+ errors, [0-9]+ warnings, [0-9]+ filtered"
        + badness
        + r"; has taken [0-9]+\.[0-9] s ?",
        summary,
    ):
        problems.append("rpmlint.log lacks the summary line")
    problems.extend(rpmlint_time_report_problems(lines))
    return problems


def lint_record_validator(document):
    """The validator a lint machine record names, or None.

    One identity judgement for every consumer of the
    record in OTHER/rpmcrab.json: the primary rpmcrab
    document (program rpmcrab, validator absent — the
    tool's own output — or rpmcrab beside it), and the
    old-distro fallback record and both status
    documents, which carry program and validator
    naming the same tool (rpmcrab, or rpmlint where
    the fallback ran). A mismatched or unmodelled pair
    is off-schema, never a record to collect or judge
    a log frame by.
    """
    if not isinstance(document, dict):
        return None
    program = document.get("program")
    validator = document.get("validator")
    if program == "rpmcrab" and validator in (None, "rpmcrab"):
        return "rpmcrab"
    if program == "rpmlint" and validator == "rpmlint":
        return "rpmlint"
    return None


def lint_record_validator_from_text(text):
    """lint_record_validator for a record's raw text."""
    import json as _json

    try:
        document = _json.loads(text)
    except (ValueError, RecursionError):
        return None
    return lint_record_validator(document)


def rpmcrab_status_document(text):
    """The parsed absent/broken status document, or None.

    A status document is the machine record publish_note
    writes when the validator is absent or broken —
    rpmcrab, or rpmlint on the fallback step where both
    tools are absent: program and validator naming the
    tool, an absent/broken status, a note, and an exit
    code. The rpmlint shape carries the log pointer and
    no findings or summary keys at all — its report is
    never parsed; the rpmcrab shape keeps its null
    summary and empty findings. Anything else (a
    summary document, a malformed shape) is not one,
    so the full-session log validator and the log
    content comparison keep applying beside it.
    """
    import json as _json

    try:
        document = _json.loads(text)
    except (ValueError, RecursionError):
        return None
    validator = lint_record_validator(document)
    if validator is None:
        return None
    if document.get("status") not in ("absent", "broken"):
        return None
    note = document.get("note")
    if not isinstance(note, str) or not note.strip():
        return None
    if type(document.get("exit_code")) is not int:
        return None
    if validator == "rpmlint":
        if document.get("log") != "rpmlint.log":
            return None
        if "findings" in document or "summary" in document:
            return None
    else:
        if document.get("summary") is not None:
            return None
        if document.get("findings") not in (None, []):
            return None
    return document


def rpmcrab_json_problems(text, log_text):
    """Shape errors in the engine arm's rpmcrab.json.

    The machine document beside rpmlint.log, by
    validator. rpmcrab: the records and typed verdict
    summary, findings whose error/warning counts agree
    with the summary — an I finding is informational
    and counts as neither — and summary counts that
    agree with the log summary line. rpmlint (old
    distro fallback): no parsed findings or summary at
    all — the verdict is rpmlint's documented exit
    code (0 pass, 64/66 findings, 1 or any other
    nonzero error, 2 interrupted, a signal beside a
    null exit) and the log pointer naming the raw
    report, which is judged as rpmlint's own frame,
    never reinterpreted here. An absent/broken status
    document agrees with a note log instead. The
    document is judged on its own shape first;
    agreement with the log is checked only when a
    readable log is available (`log_text` is None
    when rpmlint.log is unlisted or unreadable, which
    diffs on its own), so listing the machine file
    alone never bypasses its checks.
    """
    import json as _json

    try:
        document = _json.loads(text)
    except (ValueError, RecursionError):
        return ["rpmcrab.json is not a JSON document"]
    if not isinstance(document, dict):
        return ["rpmcrab.json is not a JSON object"]
    problems = []
    validator = lint_record_validator(document)
    if validator is None:
        problems.append(
            "rpmcrab.json program/validator is not a "
            "modelled lint record")
    if validator == "rpmlint":
        # The fallback record is exit verdict + log
        # pointer only. Parsed findings or a summary
        # beside it mean something reinterpreted
        # rpmlint's report: off-schema.
        if "findings" in document or "summary" in document:
            problems.append(
                "rpmcrab.json rpmlint record carries "
                "findings/summary")
        if document.get("log") != "rpmlint.log":
            problems.append(
                "rpmcrab.json rpmlint record log is not "
                "rpmlint.log")
        status = document.get("status")
        exit_code = document.get("exit_code")
        if status in ("absent", "broken"):
            note = document.get("note")
            if not isinstance(note, str) or not note.strip():
                problems.append("rpmcrab.json status carries no note")
            elif log_text is not None and \
                    log_text.strip() != note.strip():
                problems.append(
                    "rpmcrab.json status beside a log that "
                    "is not its note")
            if type(exit_code) is not int or exit_code < 0:
                problems.append(
                    "rpmcrab.json status carries no exit_code")
            return problems
        expected = {
            0: "pass", 64: "findings", 66: "findings",
            2: "interrupted",
        }.get(exit_code, "error") \
            if type(exit_code) is int else None
        if status == "signal":
            if exit_code is not None or \
                    type(document.get("signal")) is not int or \
                    document.get("signal", 0) < 1:
                problems.append(
                    "rpmcrab.json rpmlint signal record shape")
        elif status == "error" and "exit_code" in document \
                and exit_code is None and "signal" not in document:
            # No exit and no signal: error, null exit_code.
            pass
        elif expected is None or status != expected:
            problems.append(
                "rpmcrab.json rpmlint status disagrees "
                "with exit_code")
        return problems
    summary = document.get("summary")
    if summary is None:
        if document.get("status") not in ("absent", "broken"):
            problems.append(
                "rpmcrab.json carries neither summary nor status")
        # A status document agrees with its note log:
        # the log is the note itself, never a full
        # successful lint summary beside an absent or
        # broken document.
        note = document.get("note")
        if not isinstance(note, str) or not note.strip():
            problems.append("rpmcrab.json status carries no note")
        elif log_text is not None and log_text.strip() != note.strip():
            problems.append(
                "rpmcrab.json status beside a log that is "
                "not its note")
        if type(document.get("exit_code")) is not int:
            problems.append(
                "rpmcrab.json status carries no exit_code")
        if document.get("findings") not in (None, []):
            problems.append(
                "rpmcrab.json status carries findings")
        return problems
    findings = document.get("findings")
    if not isinstance(findings, list) or not isinstance(summary, dict):
        return problems + ["rpmcrab.json findings/summary shape"]
    counts = {"E": 0, "W": 0}
    for finding in findings:
        if not isinstance(finding, dict) or \
                finding.get("level") not in ("E", "W", "I") or \
                not isinstance(finding.get("check"), str) or \
                not isinstance(finding.get("package"), str):
            problems.append("rpmcrab.json finding record shape")
            break
        if finding["level"] in counts:
            counts[finding["level"]] += 1
    # Exact integer types: a JSON boolean is an int
    # subclass in Python, so false would pass as zero
    # errors and true as one warning without this.
    for key in ("packages", "specfiles", "errors",
                "warnings", "filtered", "exit_code"):
        if type(summary.get(key)) is not int:
            problems.append(
                f"rpmcrab.json summary {key} is not an integer")
    for key, level in (("errors", "E"), ("warnings", "W")):
        if summary.get(key) != counts[level]:
            problems.append(
                f"rpmcrab.json summary {key} disagrees with records")
    match = None
    if log_text is not None:
        match = re.search(
            r" ([0-9]+) packages and ([0-9]+) specfiles checked; "
            r"([0-9]+) errors, ([0-9]+) warnings, ([0-9]+) filtered"
            r"(?:, [0-9]+ badness)?;",
            log_text,
        )
    if log_text is not None and match is None:
        problems.append("rpmcrab.json beside a log with no summary")
    elif match is not None:
        logged = [int(value) for value in match.groups()]
        recorded = [
            summary.get(key)
            for key in ("packages", "specfiles", "errors",
                        "warnings", "filtered")
        ]
        if logged != recorded:
            problems.append(
                "rpmcrab.json summary disagrees with rpmlint.log")
    # rpmcrab's verdict exits are 0 and 64; the
    # record's top-level exit_code, when present, is
    # the same exit the summary carries.
    if validator == "rpmcrab" and \
            summary.get("exit_code") not in (0, 64):
        problems.append("rpmcrab.json summary exit_code is not a "
                        "lint verdict")
    if "exit_code" in document and \
            document.get("exit_code") != summary.get("exit_code"):
        problems.append(
            "rpmcrab.json exit_code disagrees with summary")
    return problems


# The declared rpm meta shape: the driver's RPM_QUERYFORMAT
# head fields in order, dependency lines in query-format kind
# order, changelog entries newest first, then the scriptlet
# sections the driver appends. DESCRIPTION, changelog text,
# and scriptlet bodies are free text within their blocks;
# every other line must match its field's value domain, and
# the identity fields must agree with the rpm filename and
# the snapshot package they are evidence for.
META_HEAD_FIELDS = (
    "NAME",
    "VERSION",
    "RELEASE",
    "EPOCH",
    "ARCH",
    "SOURCERPM",
    "SUMMARY",
)
META_TAIL_FIELDS = (
    "LICENSE",
    "GROUP",
    "URL",
    "VENDOR",
    "DISTRIBUTION",
    "PACKAGER",
    "PAYLOADFORMAT",
    "PAYLOADCOMPRESSOR",
    "PAYLOADFLAGS",
)
META_DEP_FIELDS = (
    "REQUIRES",
    "PROVIDES",
    "CONFLICTS",
    "OBSOLETES",
    "RECOMMENDS",
    "SUGGESTS",
    "SUPPLEMENTS",
    "ENHANCES",
    "ORDER",
    "FILETRIGGER",
    "TRANSFILETRIGGER",
)
META_SECTIONS = ("SCRIPTS", "TRIGGERS", "FILETRIGGERS")
# A line shaped like meta structure inside a free-text block
# (description, changelog text, scriptlet body) is structure
# leaking into text: the block boundary is unmodelled there,
# so it refuses rather than absorbing trailing garbage.
META_SHAPED_RE = re.compile(
    r"(?:"
    + "|".join(
        META_HEAD_FIELDS
        + ("DESCRIPTION",)
        + META_TAIL_FIELDS
        + META_DEP_FIELDS
        + ("FILELANG", "CHANGELOG")
        + META_SECTIONS
    )
    + r")(?:[ \t]|$)"
)
OWNER_RE = re.compile(r"[a-z_][a-z0-9_-]*")
DIGEST_RE = re.compile(r"[0-9a-f]{64}")
# rpm dependency flag bits (rpmsenseFlags): LESS/GREATER/
# EQUAL senses, then the qualifier bits rpm assigns per
# dependency kind. A bit outside the known mask, or a known
# bit on a kind it does not belong to (CONFIG on a REQUIRES,
# FIND_PROVIDES on a REQUIRES, script/trigger bits on a
# PROVIDES), is shaped garbage, not a dependency.
DEP_SENSE_MASK = 0xE
DEP_SENSES = {0, 2, 4, 8, 10, 12}
DEP_POSTTRANS_BIT = 1 << 5
DEP_PREREQ_BIT = 1 << 6
DEP_PRETRANS_BIT = 1 << 7
DEP_INTERP_BIT = 1 << 8
DEP_SCRIPT_BITS = (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13)
DEP_FIND_REQUIRES_BIT = 1 << 14
DEP_FIND_PROVIDES_BIT = 1 << 15
DEP_TRIGGER_BITS = (1 << 16) | (1 << 17) | (1 << 18) | (1 << 25)
DEP_MISSINGOK_BIT = 1 << 19
DEP_UNTRANS_BITS = (1 << 20) | (1 << 21)
DEP_RPMLIB_BIT = 1 << 24
DEP_KEYRING_BIT = 1 << 26
DEP_CONFIG_BIT = 1 << 28
DEP_META_BIT = 1 << 29
DEP_TRANS_BITS = (
    DEP_POSTTRANS_BIT | DEP_PRETRANS_BIT | DEP_UNTRANS_BITS
)
DEP_KNOWN_BITS = (
    DEP_SENSE_MASK | DEP_TRANS_BITS | DEP_PREREQ_BIT
    | DEP_INTERP_BIT | DEP_SCRIPT_BITS | DEP_FIND_REQUIRES_BIT
    | DEP_FIND_PROVIDES_BIT | DEP_TRIGGER_BITS
    | DEP_MISSINGOK_BIT | DEP_RPMLIB_BIT | DEP_KEYRING_BIT
    | DEP_CONFIG_BIT | DEP_META_BIT
)
# Qualifier bits each dependency kind may carry beside the
# sense. CONFIG belongs to the config(name) PROVIDES rpm
# generates, RPMLIB to rpmlib(...) REQUIRES, FIND_* to the
# side find-requires/find-provides generated, and the
# script/trigger/interp/transaction bits to REQUIRES (and
# ORDER, which orders the same requirements); weak kinds
# carry only the missingok/meta hints.
DEP_KIND_BITS = {
    "REQUIRES": (
        DEP_TRANS_BITS | DEP_PREREQ_BIT | DEP_INTERP_BIT
        | DEP_SCRIPT_BITS | DEP_FIND_REQUIRES_BIT
        | DEP_TRIGGER_BITS | DEP_MISSINGOK_BIT
        | DEP_RPMLIB_BIT | DEP_KEYRING_BIT | DEP_META_BIT
    ),
    "PROVIDES": (
        DEP_FIND_PROVIDES_BIT | DEP_CONFIG_BIT
        | DEP_KEYRING_BIT | DEP_META_BIT
    ),
    "CONFLICTS": 0,
    "OBSOLETES": 0,
    "RECOMMENDS": DEP_MISSINGOK_BIT | DEP_META_BIT,
    "SUGGESTS": DEP_MISSINGOK_BIT | DEP_META_BIT,
    "SUPPLEMENTS": DEP_MISSINGOK_BIT | DEP_META_BIT,
    "ENHANCES": DEP_MISSINGOK_BIT | DEP_META_BIT,
    "ORDER": (
        DEP_TRANS_BITS | DEP_PREREQ_BIT | DEP_INTERP_BIT
        | DEP_SCRIPT_BITS | DEP_TRIGGER_BITS
        | DEP_MISSINGOK_BIT | DEP_META_BIT
    ),
    "FILETRIGGER": DEP_TRIGGER_BITS,
    "TRANSFILETRIGGER": DEP_TRIGGER_BITS,
}
SCRIPT_KINDS = (
    "preinstall", "postinstall", "preuninstall", "postuninstall",
    "pretrans", "posttrans", "verify",
)
TRIGGER_KINDS = (
    "triggerprein", "triggerin", "triggerun", "triggerpostun",
)
FILETRIGGER_KINDS = (
    "filetriggerin", "filetriggerun", "filetriggerpostun",
    "transfiletriggerin", "transfiletriggerun",
    "transfiletriggerpostun",
)


def author_ok(text):
    """`Name <mail@host>` with an optional ` - EVR` suffix."""
    match = re.fullmatch(
        r"([A-Za-z][A-Za-z .'-]*) <([^<>\s]+@[^<>\s]+)>"
        r"(?: - (.+))?",
        text,
    )
    if not match:
        return False
    host = match.group(2).rpartition("@")[2]
    if "." not in host or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9]", host
    ):
        return False
    return match.group(3) is None or evr_ok(match.group(3))


# The modelled license identifiers: the SPDX ids and SUSE
# legacy spellings a corpus or small Factory package carries.
# An unmodelled identifier refuses rather than comparing as
# a plausible license; widening the set is a modelling
# change, not a comparison outcome.
LICENSE_IDS = {
    "0BSD", "AGPL-3.0-only", "AGPL-3.0-or-later", "Apache-2.0",
    "Artistic-2.0", "BSD-1-Clause", "BSD-2-Clause",
    "BSD-3-Clause", "BSD-3-Clause-Clear", "BSL-1.0",
    "CC-BY-1.0", "CC-BY-2.0", "CC-BY-2.5", "CC-BY-3.0",
    "CC-BY-4.0", "CC-BY-NC-1.0", "CC-BY-NC-ND-1.0",
    "CC-BY-NC-SA-1.0", "CC-BY-ND-1.0", "CC-BY-SA-1.0",
    "CC-BY-NC-2.0", "CC-BY-NC-2.5", "CC-BY-NC-3.0",
    "CC-BY-NC-4.0", "CC-BY-NC-ND-2.0", "CC-BY-NC-ND-2.5",
    "CC-BY-NC-ND-3.0", "CC-BY-NC-ND-4.0",
    "CC-BY-NC-SA-2.0", "CC-BY-NC-SA-2.5",
    "CC-BY-NC-SA-3.0", "CC-BY-NC-SA-4.0",
    "CC-BY-ND-2.0", "CC-BY-ND-2.5", "CC-BY-ND-3.0",
    "CC-BY-ND-4.0", "CC-BY-SA-2.0", "CC-BY-SA-2.5",
    "CC-BY-SA-3.0", "CC-BY-SA-4.0", "CC0-1.0", "CDDL-1.0",
    "CDDL-1.1", "CPL-1.0", "ECL-2.0", "EPL-1.0", "EPL-2.0",
    "EUPL-1.1", "EUPL-1.2", "GFDL-1.2-only",
    "GFDL-1.2-or-later", "GFDL-1.3-only", "GFDL-1.3-or-later",
    "GPL-1.0-only", "GPL-1.0-or-later", "GPL-2.0-only",
    "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later",
    "ISC", "LGPL-2.0-only", "LGPL-2.0-or-later",
    "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only",
    "LGPL-3.0-or-later", "LicenseRef-Public-Domain",
    "MIT", "MIT-0", "MPL-1.1", "MPL-2.0", "MS-PL", "NCSA",
    "OFL-1.1", "OpenSSL", "PHP-3.0", "PHP-3.01",
    "PostgreSQL", "Python-2.0", "Ruby", "SUSE-Freeware",
    "SUSE-GPL-2.0-with-openssl-exception",
    "SUSE-GPL-3.0-with-openssl-exception",
    "SUSE-MIT-Modern-Variant", "SUSE-NonFree",
    "SUSE-Permissive", "SUSE-Public-Domain", "SUSE-X11",
    "Unicode-DFS-2016", "Unlicense", "UPL-1.0", "Vim",
    "W3C", "X11", "Zlib",
}
LICENSE_EXCEPTIONS = {
    "389-exception", "Asterisk-exception",
    "Autoconf-exception-2.0", "Autoconf-exception-3.0",
    "Bison-exception-2.2", "Classpath-exception-2.0",
    "CLISP-exception-2.0", "cryptsetup-OpenSSL-exception",
    "DigiRule-FOSS-exception", "eCos-exception-2.0",
    "Fawkes-Runtime-exception", "FLTK-exception",
    "Font-exception-2.0", "freertos-exception-2.0",
    "GCC-exception-2.0", "GCC-exception-2.0-note",
    "GCC-exception-3.1", "gnu-javamail-exception",
    "GPL-3.0-389-ds-base-exception",
    "GPL-CC-1.0", "GStreamer-exception-2005",
    "GStreamer-exception-2008", "i2p-gpl-java-exception",
    "KiCad-libraries-exception",
    "LGPL-3.0-linking-exception",
    "Libtool-exception", "Linux-syscall-note",
    "LLVM-exception", "LZMA-exception",
    "mif-exception", "Nokia-Qt-exception-1.1",
    "OCaml-LGPL-linking-exception",
    "OCCT-exception-1.0", "OpenJDK-assembly-exception-1.0",
    "openvpn-openssl-exception", "PS-or-PDF-font-exception-20170817",
    "Qt-GPL-exception-1.0", "Qt-LGPL-exception-1.1",
    "Qwt-exception-1.0", "SHL-2.0", "SHL-2.1",
    "stunnel-exception", "SWI-exception",
    "Swift-exception", "u-boot-exception-2.0",
    "Universal-FOSS-exception-1.0", "vsftpd-openssl-exception",
    "WxWindows-exception-3.1", "x11vnc-openssl-exception",
}


def license_ok(text):
    """A known-identifier SPDX-style license expression."""
    tokens = re.findall(r"\(|\)|[^\s()]+", text)
    if not tokens or " ".join(tokens).replace("( ", "(").replace(
        " )", ")"
    ) != text.replace("( ", "(").replace(" )", ")"):
        return False
    expect_operand = True
    after_with = False
    depth = 0
    for token in tokens:
        if token == "(":
            if not expect_operand:
                return False
            depth += 1
        elif token == ")":
            if expect_operand or depth == 0:
                return False
            depth -= 1
            expect_operand = False
        elif token in ("AND", "OR", "WITH"):
            if expect_operand:
                return False
            expect_operand = True
            after_with = token == "WITH"
        else:
            # The operand after WITH is an exception id; every
            # other operand is a license id. Either way the
            # identifier must be modelled: a shaped word is
            # not a license.
            known = (
                LICENSE_EXCEPTIONS if after_with else LICENSE_IDS
            )
            if not expect_operand or token not in known:
                return False
            expect_operand = False
            after_with = False
    return depth == 0 and not expect_operand


# The modelled group taxonomy: the classic SUSE group tree
# leaves. A group is Unspecified, a leaf, or an interior
# node of the tree (a less-specific category on the path
# to a leaf); a shaped path below a known top that is no
# node of the tree is not a group. Widening the tree is a
# modelling change, not a comparison outcome.
GROUP_LEAVES = {
    "Amusements/Games/3D/Other", "Amusements/Games/3D/Race",
    "Amusements/Games/3D/Shoot", "Amusements/Games/3D/Simulation",
    "Amusements/Games/Action/Arcade", "Amusements/Games/Action/Breakout",
    "Amusements/Games/Action/Other", "Amusements/Games/Action/Race",
    "Amusements/Games/Action/Shoot", "Amusements/Games/Board/Card",
    "Amusements/Games/Board/Chess", "Amusements/Games/Board/Other",
    "Amusements/Games/Board/Pool", "Amusements/Games/Board/Puzzle",
    "Amusements/Games/Logic", "Amusements/Games/Other",
    "Amusements/Games/RPG", "Amusements/Games/Strategy/Other",
    "Amusements/Games/Strategy/Real Time",
    "Amusements/Games/Strategy/Turn Based", "Amusements/Teaching/Language",
    "Amusements/Teaching/Mathematics", "Amusements/Teaching/Other",
    "Amusements/Toys/Background", "Amusements/Toys/Clocks",
    "Amusements/Toys/Graphics", "Amusements/Toys/Other",
    "Amusements/Toys/Screensavers", "Development/Debug", "Development/Languages/C and C++",
    "Development/Languages/Fortran", "Development/Languages/Go",
    "Development/Languages/Haskell", "Development/Languages/Java",
    "Development/Languages/Lua", "Development/Languages/NodeJS",
    "Development/Languages/OCaml", "Development/Languages/Other",
    "Development/Languages/Perl", "Development/Languages/PHP",
    "Development/Languages/Python", "Development/Languages/Ruby",
    "Development/Languages/Rust", "Development/Languages/Scheme",
    "Development/Languages/Tcl", "Development/Libraries/C and C++",
    "Development/Libraries/Cross", "Development/Libraries/GNOME",
    "Development/Libraries/Haskell", "Development/Libraries/Java",
    "Development/Libraries/KDE", "Development/Libraries/Other",
    "Development/Libraries/Parallel", "Development/Libraries/Perl",
    "Development/Libraries/PHP", "Development/Libraries/Python",
    "Development/Libraries/Rust", "Development/Libraries/Tcl",
    "Development/Libraries/X11", "Development/Libraries/YaST",
    "Development/Sources", "Development/Tools/Building",
    "Development/Tools/Debuggers", "Development/Tools/Doc Generators",
    "Development/Tools/GUI Builders", "Development/Tools/IDE",
    "Development/Tools/Navigators", "Development/Tools/Other",
    "Development/Tools/Version Control", "Documentation/Howto",
    "Documentation/HTML", "Documentation/Man", "Documentation/Other",
    "Documentation/SUSE", "Hardware/Camera", "Hardware/Fax", "Hardware/ISDN",
    "Hardware/Joystick", "Hardware/Mobile", "Hardware/Modem",
    "Hardware/Other", "Hardware/Palm", "Hardware/Printing", "Hardware/Psion",
    "Hardware/Radio", "Hardware/Scanner", "Hardware/TV", "Hardware/UPS",
    "Hardware/Wifi", "Metapackages", "Productivity/Archiving/Backup",
    "Productivity/Archiving/Compression", "Productivity/Clustering/Computing",
    "Productivity/Clustering/HA", "Productivity/Databases/Clients",
    "Productivity/Databases/Servers", "Productivity/Databases/Tools",
    "Productivity/File utilities", "Productivity/Graphics/3D Editors",
    "Productivity/Graphics/Bitmap Editors", "Productivity/Graphics/CAD",
    "Productivity/Graphics/Convertors", "Productivity/Graphics/Other",
    "Productivity/Graphics/Vector Editors", "Productivity/Graphics/Viewers",
    "Productivity/Graphics/Visualization/Graph",
    "Productivity/Graphics/Visualization/Other",
    "Productivity/Graphics/Visualization/Raytracers",
    "Productivity/Hamradio/Fax", "Productivity/Hamradio/Logging",
    "Productivity/Hamradio/Morse", "Productivity/Hamradio/Other",
    "Productivity/Hamradio/Packet", "Productivity/Hamradio/Psk31",
    "Productivity/Hamradio/Satellite", "Productivity/Multimedia/CD/Grabbers",
    "Productivity/Multimedia/CD/Players", "Productivity/Multimedia/CD/Record",
    "Productivity/Multimedia/Other",
    "Productivity/Multimedia/Sound/Editors and Convertors",
    "Productivity/Multimedia/Sound/Midi",
    "Productivity/Multimedia/Sound/Mixers",
    "Productivity/Multimedia/Sound/Players",
    "Productivity/Multimedia/Sound/Utilities",
    "Productivity/Multimedia/Sound/Visualization",
    "Productivity/Multimedia/Video/Editors and Convertors",
    "Productivity/Multimedia/Video/Players",
    "Productivity/Networking/AOLInstantMessenger",
    "Productivity/Networking/Archie", "Productivity/Networking/Boot/Clients",
    "Productivity/Networking/Boot/Servers",
    "Productivity/Networking/Boot/Utilities",
    "Productivity/Networking/Diagnostic",
    "Productivity/Networking/DNS/Servers",
    "Productivity/Networking/DNS/Utilities",
    "Productivity/Networking/Email/Clients",
    "Productivity/Networking/Email/Mailinglists",
    "Productivity/Networking/Email/Servers",
    "Productivity/Networking/Email/Utilities",
    "Productivity/Networking/File-Sharing",
    "Productivity/Networking/Ftp/Clients",
    "Productivity/Networking/Ftp/Servers", "Productivity/Networking/ICQ",
    "Productivity/Networking/Instant Messenger",
    "Productivity/Networking/IRC", "Productivity/Networking/LDAP/Clients",
    "Productivity/Networking/LDAP/Servers",
    "Productivity/Networking/LDAP/Utilities",
    "Productivity/Networking/Napster", "Productivity/Networking/News/Clients",
    "Productivity/Networking/News/Servers",
    "Productivity/Networking/News/Utilities", "Productivity/Networking/NFS",
    "Productivity/Networking/NIS", "Productivity/Networking/Novell",
    "Productivity/Networking/Other", "Productivity/Networking/PPP",
    "Productivity/Networking/Radius/Clients",
    "Productivity/Networking/Radius/Servers",
    "Productivity/Networking/Routing", "Productivity/Networking/Samba",
    "Productivity/Networking/Security", "Productivity/Networking/SSH",
    "Productivity/Networking/System", "Productivity/Networking/Talk/Clients",
    "Productivity/Networking/Talk/Servers",
    "Productivity/Networking/Web/Browsers",
    "Productivity/Networking/Web/Frontends",
    "Productivity/Networking/Web/Proxy",
    "Productivity/Networking/Web/Servers",
    "Productivity/Networking/Web/Utilities", "Productivity/Office/Dictionary",
    "Productivity/Office/Finance", "Productivity/Office/Management",
    "Productivity/Office/Organizers", "Productivity/Office/Other",
    "Productivity/Office/Spreadsheets", "Productivity/Office/Suite",
    "Productivity/Office/Word Processor", "Productivity/Other",
    "Productivity/Publishing/DocBook", "Productivity/Publishing/HTML/Editors",
    "Productivity/Publishing/HTML/Tools", "Productivity/Publishing/Other",
    "Productivity/Publishing/PDF", "Productivity/Publishing/Presentation",
    "Productivity/Publishing/PS", "Productivity/Publishing/SGML",
    "Productivity/Publishing/TeX/Base", "Productivity/Publishing/TeX/Fonts",
    "Productivity/Publishing/TeX/Frontends",
    "Productivity/Publishing/TeX/Utilities",
    "Productivity/Publishing/Texinfo", "Productivity/Publishing/Troff",
    "Productivity/Publishing/Word", "Productivity/Publishing/XML",
    "Productivity/Scientific/Astronomy", "Productivity/Scientific/Chemistry",
    "Productivity/Scientific/Electronics", "Productivity/Scientific/Math",
    "Productivity/Scientific/Other", "Productivity/Scientific/Physics",
    "Productivity/Security", "Productivity/Telephony/Clients",
    "Productivity/Telephony/H323/Clients",
    "Productivity/Telephony/H323/Servers",
    "Productivity/Telephony/H323/Utilities", "Productivity/Telephony/Servers",
    "Productivity/Telephony/SIP/Clients",
    "Productivity/Telephony/SIP/Servers",
    "Productivity/Telephony/SIP/Utilities",
    "Productivity/Telephony/Utilities", "Productivity/Text/Convertors",
    "Productivity/Text/Editors", "Productivity/Text/Spell",
    "Productivity/Text/Utilities", "System/Base", "System/Benchmark",
    "System/Boot", "System/Console", "System/Daemons", "System/Fhs",
    "System/Filesystems", "System/Kernel", "System/Libraries",
    "System/Localization", "System/Management", "System/Monitoring",
    "System/Packages", "System/Shells", "System/Sound Daemons",
    "System/Emulators/Other", "System/Emulators/PC", "System/GUI/GNOME",
    "System/GUI/KDE", "System/GUI/LXDE", "System/GUI/Other",
    "System/GUI/XFCE", "System/I18n/Chinese", "System/I18n/Japanese",
    "System/I18n/Korean", "System/X11/Displaymanagers", "System/X11/Fonts",
    "System/X11/Icons", "System/X11/Servers/XF86_3",
    "System/X11/Servers/XF86_4", "System/X11/Terminals",
    "System/X11/Utilities", "System/YaST",
}
GROUP_NODES = {
    "/".join(leaf.split("/")[:depth])
    for leaf in GROUP_LEAVES
    for depth in range(1, len(leaf.split("/")) + 1)
}


def group_ok(text):
    """Unspecified, or a node of the modelled group tree."""
    return text == "Unspecified" or text in GROUP_NODES


def summary_ok(text):
    """A summary is words: at least two word tokens, and no
    punctuation-only token riding along."""
    words = re.findall(r"[A-Za-z][A-Za-z'-]*", text)
    return (
        len(words) >= 2
        and sum(len(word) >= 2 for word in words) >= 2
        and all(
            punctuation_token_ok(token)
            for token in text.split(" ")
        )
    )


# Punctuation-only tokens that occur in prose (bullets,
# dashes, comparison and arrow operators, separators) and,
# for script lines, shell operators. Any other token with
# no alphanumeric content -- a ?? or !! cluster riding with
# real words -- is shaped punctuation, not text or script.
PROSE_PUNCT_TOKENS = {
    "-", "--", "&", "+", "=", "<", ">", "<=", ">=", "==",
    "!=", "..", "...", "*", "**", "|", "->", "=>", "::",
    "/", "//", "/*", "*/", "#", ":", ";", "(", ")", "[",
    "]", "{", "}", ",", ".", "'", '"', "`", "~", "^", "%",
    "$", "@", "_", "\\",
    # Unicode prose punctuation a real description carries
    # as its own token (an em dash between clauses, curly
    # quotes, a bullet): punctuation, not shaped garbage.
    "\u2014", "\u2013", "\u2026", "\u2022", "\u00b7",
    "\u2192", "\u00a7", "\u00d7", "\u00b1", "\u2264",
    "\u2265", "\u2260", "\u2248", "\u2190", "\u2194",
    "\u201c", "\u201d", "\u2018", "\u2019",
    "\u00ab", "\u00bb",
}
SCRIPT_PUNCT_TOKENS = PROSE_PUNCT_TOKENS | {
    "&&", "||", ">>", "<<", ";;", ";;&", ";&", "[[", "]]",
    "];", "};", ");", "]];", "done;", "fi;", "esac;",
    "((", "))", "$@", "$*", "$?", "$#", "$!", "$-", "$$",
    "$_", "!", "&>", ">&", "<&", "*)", "+=", "-=", "*=",
    "/=", "%=", ":=", "===", "!==", "##", "%%", "#!",
}


def punctuation_token_ok(token, script=False):
    """One free-text token: alnum-bearing, or a modelled
    punctuation token for its block kind."""
    if not token or any(char.isalnum() for char in token):
        return True
    if re.fullmatch(r"([-_=*~.])\1{2,}", token):
        return True
    allowed = SCRIPT_PUNCT_TOKENS if script else PROSE_PUNCT_TOKENS
    return token in allowed


def free_text_line_ok(line):
    """A free-text line: printable, with tab as the one
    whitespace control a description, changelog, or
    scriptlet body legitimately carries (indentation and
    aligned columns). Every other control refuses, as in
    printable_line; structured fields stay tab-free.
    """
    return all(
        char == "\t" or (ord(char) >= 0x20 and ord(char) != 0x7F)
        for char in line
    )


def text_block_ok(body, min_words):
    """A free-text block (description, changelog text) is
    text: every non-blank line carries alphanumeric content
    (a separator rule aside), no line is meta-shaped, no
    token is shaped punctuation, and the block carries at
    least min_words real words. Punctuation alone, or one
    shouted word, is not a description or a changelog."""
    words = 0
    for line in body:
        if not free_text_line_ok(line) or META_SHAPED_RE.match(
            line.lstrip()
        ):
            return False
        stripped = line.strip()
        if not stripped:
            continue
        if re.fullmatch(r"[-_=*~]{3,}", stripped):
            continue
        if not any(char.isalnum() for char in stripped):
            return False
        for token in stripped.split():
            if not punctuation_token_ok(token):
                return False
        words += len(re.findall(r"[A-Za-z]{2,}", stripped))
    return words >= min_words


def parsed_url(text):
    """urlparse that never raises: a malformed bracketed host
    (``http://[``) is a ValueError from urlparse/hostname, and
    in a field validator that is simply an invalid value --
    a per-arm metadata problem, never an exception aborting
    the comparison and losing the remaining differences."""
    try:
        parsed = urlparse(text)
        # hostname access itself raises on a malformed
        # bracketed host; force it inside the guard.
        _ = parsed.hostname
    except ValueError:
        return None
    return parsed


def url_ok(text):
    if text == "(none)":
        return True
    if not printable_line(text) or " " in text:
        return False
    parsed = parsed_url(text)
    return (
        parsed is not None
        and parsed.scheme in ("http", "https")
        and bool(parsed.hostname)
        and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", parsed.hostname))
        and "." in parsed.hostname
    )


def vendor_ok(text):
    if text == "(none)":
        return True
    # Leap stamps the plain vendor name; Factory stamps
    # the obs:// project URL below.
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9 .'-]*", text):
        return True
    parsed = parsed_url(text)
    return (
        parsed is not None
        and parsed.scheme == "obs"
        and bool(parsed.hostname)
        and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", parsed.hostname))
        and parsed.path.startswith("/")
        and project_path_ok(parsed.path[1:])
        and not parsed.query
        and not parsed.fragment
    )


def dep_name_ok(name):
    """A dependency capability name in its plausible domain."""
    if name.startswith("/"):
        return path_components_ok(name[1:].split("/"))
    if name.startswith("rpmlib("):
        return bool(re.fullmatch(r"rpmlib\([A-Za-z][A-Za-z0-9]*\)", name))
    if not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._+~^_-]*"
        # A parenthesized capability carries its own
        # namespace punctuation: perl(:MODULE_COMPAT_5.38.2),
        # perl(File::Spec), mimehandler(application/pdf),
        # golang(github.com/foo/bar), font(:lang=en),
        # python3dist(foo[bar]), libfoo.so.1()(64bit).
        r"(?:\([A-Za-z0-9._+~^:_/=@,[\]-]*\))?"
        r"(?:\([A-Za-z0-9]+\))?",
        name,
    ):
        return False
    # A non-empty parenthesized namespace names something:
    # perl(:), perl(_), and perl(...) are shaped garbage.
    return all(
        not inner or any(char.isalnum() for char in inner)
        for inner in re.findall(r"\(([^()]*)\)", name)
    )


def path_components_ok(components):
    """Payload path components: name characters, alnum-bearing."""
    return bool(components) and all(
        component not in ("", ".", "..")
        and re.fullmatch(r"[A-Za-z0-9._+~^@%-]+", component)
        and any(char.isalnum() for char in component)
        for component in components
    )


def meta_problems(text, filename, package, main_name=None,
                  repro_epoch=None):
    """Shape errors in one rpm meta evidence text.

    The head fields must appear exactly once, in query-format
    order, with values in domain and agreeing with the rpm
    filename and snapshot package; dependency lines must
    parse in kind order without duplicates; changelog
    entries must carry a plausible time and author, newest
    first; scriptlet sections must parse as scriptlet blocks.
    Garbage identical in both arms is broken evidence in its
    arm, however identical the other arm is.
    """
    parsed_file = parse_rpm_filename(filename)
    if parsed_file is None:
        return [f"rpm filename does not parse: {filename!r}"]
    problems = []
    problem = terminator_problem(text, "meta")
    if problem:
        problems.append(problem)
    lines = text.splitlines()
    pos = 0
    values = {}

    class ShapeAbort(Exception):
        """First structural failure ends meta validation: the
        remaining lines are unmodelled, and reporting every
        subsequent field as missing only buries the cause."""

    def field(name, value_ok):
        nonlocal pos
        if pos >= len(lines) or not lines[pos].startswith(f"{name} "):
            problems.append(f"meta lacks {name} field in order")
            raise ShapeAbort
        value = lines[pos][len(name) + 1:]
        values[name] = value
        if (
            value != value.strip()
            or not printable_line(value)
            or not value_ok(value)
        ):
            problems.append(f"meta {name} value is implausible: {value!r}")
        pos += 1

    def sourcerpm_ok(value):
        if parsed_file["src"]:
            return value == "(none)"
        source = parse_rpm_filename(value)
        return (
            source is not None
            and source["src"]
            and source["version"] == parsed_file["version"]
            and source["release"] == parsed_file["release"]
            and (
                source["name"] == main_name
                if main_name is not None
                else source["name"] in main_package_names(package)
            )
        )

    try:
        field(
            "NAME",
            # A binary rpm's name is its filename's; whether
            # it belongs to this build is the SOURCERPM
            # anchor below, not a source-name prefix
            # (%package -n libjq1 carries none). The source
            # rpm itself carries a main name.
            lambda v: v == parsed_file["name"]
            and (
                not parsed_file["src"]
                or v in main_package_names(package)
            ),
        )
        field("VERSION", lambda v: v == parsed_file["version"])
        field("RELEASE", lambda v: v == parsed_file["release"])
        field(
            "EPOCH",
            lambda v: v == "(none)"
            or canonical_int(v, 0, 2**31 - 1) is not None,
        )
        field(
            "ARCH",
            lambda v: v in ARCHES
            and (parsed_file["src"] or v == parsed_file["arch"]),
        )
        field("SOURCERPM", sourcerpm_ok)
        field("SUMMARY", summary_ok)
        if pos < len(lines) and lines[pos] == "DESCRIPTION":
            pos += 1
            body = []
            # Free-text body until the LICENSE field; a body
            # line shaped like meta structure ends the modelled
            # description and refuses.
            while pos < len(lines) and not lines[pos].startswith("LICENSE "):
                body.append(lines[pos])
                pos += 1
            if not text_block_ok(body, 3):
                problems.append("meta DESCRIPTION body is implausible")
        else:
            problems.append("meta lacks DESCRIPTION field in order")
            return problems
        field("LICENSE", license_ok)
        field("GROUP", group_ok)
        field("URL", url_ok)
        field("VENDOR", vendor_ok)
        field(
            "DISTRIBUTION",
            # Factory stamps the project path; Leap stamps
            # the distro name with its release.
            lambda v: v == "(none)"
            or project_path_ok(v)
            or bool(re.fullmatch(
                r"[A-Za-z][A-Za-z0-9 .'-]* [0-9]+(\.[0-9]+)*", v
            )),
        )
        field(
            "PACKAGER",
            # Leap stamps the bug-tracker URL.
            lambda v: v == "(none)"
            or author_ok(v)
            or bool(re.fullmatch(r"[A-Za-z][A-Za-z .'-]*", v))
            or url_ok(v),
        )
        field("PAYLOADFORMAT", lambda v: v == "cpio")
        field(
            "PAYLOADCOMPRESSOR",
            lambda v: v in ("gzip", "zstd"),
        )

        def payloadflags_ok(value):
            # The flag domain follows the compressor: a gzip
            # level, or a zstd level with thread count.
            if values.get("PAYLOADCOMPRESSOR") == "gzip":
                return bool(re.fullmatch(r"[1-9]", value))
            if values.get("PAYLOADCOMPRESSOR") == "zstd":
                match = re.fullmatch(r"(2[0-2]|1[0-9]|[1-9])T([0-9]+)", value)
                return bool(match) and canonical_int(
                    match.group(2), 0, 1024
                ) is not None
            return False

        field("PAYLOADFLAGS", payloadflags_ok)

        # BUILDHOST/BUILDTIME ride the query format so the
        # matched-profile comparison can judge them exact;
        # unmatched, they are domain-checked here and dropped
        # in normalized_meta (the waiver). The pair is
        # optional only unmatched (snapshots taken before it
        # was captured); half a pair is unmodelled, and under
        # a declared matched profile both must carry the
        # profile values, not merely agree across arms.
        if pos < len(lines) and lines[pos].startswith("BUILDHOST "):
            field(
                "BUILDHOST",
                lambda v: len(v) <= 253
                and bool(re.fullmatch(
                    r"[A-Za-z0-9][A-Za-z0-9._-]*", v)),
            )
            field(
                "BUILDTIME",
                lambda v: canonical_int(v, 1, EPOCH_MAX) is not None,
            )
            if repro_epoch is not None:
                if values.get("BUILDHOST") != "reproducible":
                    problems.append(
                        "meta BUILDHOST is not the matched profile "
                        f"value 'reproducible': "
                        f"{values.get('BUILDHOST')!r}"
                    )
                if values.get("BUILDTIME") != str(repro_epoch):
                    problems.append(
                        "meta BUILDTIME is not the declared repro "
                        f"epoch {repro_epoch}: "
                        f"{values.get('BUILDTIME')!r}"
                    )
        elif pos < len(lines) and lines[pos].startswith("BUILDTIME "):
            problems.append("meta BUILDTIME without BUILDHOST in order")
            raise ShapeAbort
        elif repro_epoch is not None:
            problems.append(
                "meta lacks BUILDHOST/BUILDTIME under the declared "
                "matched repro profile"
            )

        deps = []
        seen_deps = set()
        kind_index = -1
        while pos < len(lines):
            line = lines[pos]
            dep = next(
                (name for name in META_DEP_FIELDS if line.startswith(f"{name} ")),
                None,
            )
            if dep is None:
                break
            if META_DEP_FIELDS.index(dep) < kind_index:
                problems.append(f"meta {dep} line is out of kind order")
            kind_index = max(kind_index, META_DEP_FIELDS.index(dep))
            if line in seen_deps:
                problems.append(f"meta {dep} line is duplicated: {line!r}")
            seen_deps.add(line)
            parts = line[len(dep) + 1:].split(" ")
            flags = (
                canonical_int(parts[1], 0, 2**30 - 1)
                if len(parts) in (2, 3)
                else None
            )
            version = parts[2] if len(parts) == 3 else ""
            sense = flags & DEP_SENSE_MASK if flags is not None else None
            if (
                len(parts) not in (2, 3)
                or not dep_name_ok(parts[0])
                or (
                    dep in ("FILETRIGGER", "TRANSFILETRIGGER")
                    and not parts[0].startswith("/")
                )
                or flags is None
                or flags & ~DEP_KNOWN_BITS
                or flags & ~(
                    DEP_SENSE_MASK | DEP_KIND_BITS[dep]
                )
                or sense not in DEP_SENSES
                or (sense == 0 and version)
                or (sense != 0 and not evr_ok(version))
                or (
                    parts[0].startswith("rpmlib(")
                    and not (flags & DEP_RPMLIB_BIT and sense == 10)
                )
                or (
                    not parts[0].startswith("rpmlib(")
                    and flags is not None
                    and flags & DEP_RPMLIB_BIT
                )
                or (
                    # rpm generates config(name) only as this
                    # rpm's own PROVIDES at sense = with the
                    # CONFIG bit; a config() name in any other
                    # shape (another sense, kind, or package,
                    # or without the bit), and the bit on any
                    # other name, is shaped garbage.
                    flags is not None
                    and (
                        parts[0].startswith("config(")
                        or flags & DEP_CONFIG_BIT
                    )
                    and not (
                        dep == "PROVIDES"
                        and parts[0] == f"config({values.get('NAME')})"
                        and sense == 8
                        and flags & DEP_CONFIG_BIT
                    )
                )
                or (
                    flags is not None
                    and flags & DEP_INTERP_BIT
                    and not parts[0].startswith("/")
                )
            ):
                problems.append(f"meta {dep} line does not parse: {line!r}")
            else:
                deps.append((dep, parts[0], flags, version))
            pos += 1

        # Cross-field domains: the rpm provides itself at its
        # own EVR, and the rpmlib capabilities agree with the
        # payload compressor and the binary/source shape.
        epoch = values.get("EPOCH", "(none)")
        own_evr = (
            f"{values.get('VERSION')}-{values.get('RELEASE')}"
            if epoch == "(none)"
            else f"{epoch}:{values.get('VERSION')}-{values.get('RELEASE')}"
        )
        if not any(
            dep == "PROVIDES"
            and name == values.get("NAME")
            and flags & DEP_SENSE_MASK == 8
            and version == own_evr
            for dep, name, flags, version in deps
        ):
            problems.append("meta lacks the self PROVIDES at its own EVR")
        rpmlib_names = {
            name for dep, name, _flags, _version in deps
            if dep == "REQUIRES" and name.startswith("rpmlib(")
        }
        for required in (
            "rpmlib(CompressedFileNames)",
            "rpmlib(FileDigests)",
        ):
            if required not in rpmlib_names:
                problems.append(f"meta lacks REQUIRES {required}")
        if (values.get("PAYLOADCOMPRESSOR") == "zstd") != (
            "rpmlib(PayloadIsZstd)" in rpmlib_names
        ):
            problems.append(
                "meta PAYLOADCOMPRESSOR disagrees with rpmlib requires"
            )
        if any(
            name.startswith("rpmlib(PayloadIs")
            and name != "rpmlib(PayloadIsZstd)"
            for name in rpmlib_names
        ):
            problems.append("meta rpmlib payload compressor is unmodelled")
        if parsed_file["src"] == (
            "rpmlib(PayloadFilesHavePrefix)" in rpmlib_names
        ):
            problems.append(
                "meta rpmlib(PayloadFilesHavePrefix) disagrees "
                "with the rpm shape"
            )

        seen_filelangs = set()
        while pos < len(lines) and lines[pos].startswith("FILELANG\t"):
            parts = lines[pos].split("\t")
            # The query emits FILELANG for source RPMs too,
            # whose FILENAMES are relative source names;
            # judge the same source/binary path distinction
            # as the payload rows.
            if len(parts) == 3 and parsed_file["src"]:
                path_ok = (
                    "/" not in parts[1]
                    and path_components_ok([parts[1]])
                )
            elif len(parts) == 3:
                path_ok = parts[1].startswith("/") and \
                    path_components_ok(parts[1][1:].split("/"))
            else:
                path_ok = False
            if (
                len(parts) != 3
                or not path_ok
                or any(ord(c) < 32 for c in parts[1])
                or not re.fullmatch(r"[A-Za-z0-9_.@:-]*", parts[2])
                or parts[1] in seen_filelangs
            ):
                problems.append(
                    f"meta FILELANG line does not parse: {lines[pos]!r}"
                )
            seen_filelangs.add(parts[1] if len(parts) > 1 else "")
            pos += 1

        changelog_times = []
        seen_entries = set()
        while pos < len(lines) and lines[pos].startswith("CHANGELOG "):
            rest = lines[pos][len("CHANGELOG "):]
            stamp, space, author = rest.partition(" ")
            when = canonical_int(stamp, CHANGELOG_MIN, EPOCH_MAX)
            if not space or when is None or not author_ok(author):
                problems.append(
                    f"meta CHANGELOG line does not parse: {lines[pos]!r}"
                )
            else:
                if changelog_times and when > changelog_times[-1]:
                    problems.append("meta CHANGELOG entries are out of order")
                changelog_times.append(when)
            pos += 1
            body = []
            while pos < len(lines) and not lines[pos].startswith(
                "CHANGELOG "
            ) and lines[pos] != "SCRIPTS":
                body.append(lines[pos])
                pos += 1
            if not text_block_ok(body, 2):
                problems.append("meta CHANGELOG text is implausible")
            entry = (rest, "\n".join(body))
            if entry in seen_entries:
                problems.append("meta CHANGELOG entry is duplicated")
            seen_entries.add(entry)

        for section in META_SECTIONS:
            if pos >= len(lines) or lines[pos] != section:
                problems.append(f"meta lacks {section} section in order")
                return problems
            pos += 1
            following = META_SECTIONS[META_SECTIONS.index(section) + 1:]
            body = []
            while pos < len(lines) and lines[pos] not in following:
                body.append(lines[pos])
                pos += 1
            problems.extend(scriptlet_problems(section, body))
        if pos != len(lines):
            problems.append(f"meta has trailing unmodelled lines: {lines[pos]!r}")
        return problems
    except ShapeAbort:
        return problems


# The modelled scriptlet interpreters: a shell or language
# interpreter in a system bin directory. A path elsewhere,
# or an unmodelled basename, is not an interpreter rpm
# generated the scriptlet for.
INTERPRETER_NAMES = {
    "sh", "bash", "dash", "zsh", "ksh", "python", "python3",
    "perl", "ruby", "lua", "node", "php",
}


def interpreter_ok(path):
    directory, _slash, name = path.rpartition("/")
    return directory in ("/bin", "/usr/bin") and (
        name in INTERPRETER_NAMES
        or bool(re.fullmatch(r"(python3|perl|ruby|lua|php)[0-9.]*", name))
    )


# The modelled scriptlet programs, by directory: the
# helper a %post -p program form names. An unmodelled
# basename in a system directory is no more a program rpm
# generated than an unmodelled interpreter; widening the
# set is a modelling change, not a comparison outcome.
PROGRAM_NAMES = {
    "/sbin": {"ldconfig"},
    "/usr/sbin": {"ldconfig"},
}


def program_ok(path):
    """A scriptlet program: a modelled helper in its
    system directory, not an arbitrary path."""
    directory, _slash, name = path.rpartition("/")
    return name in PROGRAM_NAMES.get(directory, set())


def script_line_ok(line):
    """One scriptlet body line is a script line: blank and
    shell-structure lines aside, it carries alphanumeric
    content and no shaped-punctuation token."""
    if not free_text_line_ok(line) or META_SHAPED_RE.match(
        line.lstrip()
    ):
        return False
    stripped = line.strip()
    if not stripped or stripped in ("}", ")", ";;", "EOF", ":"):
        return True
    if not any(char.isalnum() for char in stripped):
        return False
    return all(
        punctuation_token_ok(token, script=True)
        for token in stripped.split()
    )


def scriptlet_problems(section, body):
    """Shape errors in one scriptlet section body.

    The body is scriptlet blocks: a modelled header line
    (kind, interpreter, trigger condition) and free-text
    script lines. Garbage before the first header, an
    unmodelled kind, a duplicate kind, or a meta-shaped
    script line refuses; trailing garbage after the last
    section is a body without a header, not a script.
    """
    if section == "SCRIPTS":
        kinds = SCRIPT_KINDS
        header_re = re.compile(
            r"(" + "|".join(kinds) + r") (scriptlet \(using "
            r"(/[A-Za-z0-9._/-]+)\):|program: (/[A-Za-z0-9._/-]+))"
        )
    elif section == "TRIGGERS":
        kinds = TRIGGER_KINDS
        header_re = re.compile(
            r"(" + "|".join(kinds) + r") scriptlet \(using "
            r"(/[A-Za-z0-9._/-]+)\) -- (.+):"
        )
    else:
        kinds = FILETRIGGER_KINDS
        header_re = re.compile(
            r"(" + "|".join(kinds) + r") scriptlet \(using "
            r"(/[A-Za-z0-9._/-]+)\) -- (/[^\s:]+):"
        )
    problems = []
    seen_kinds = set()
    current = None
    current_lines = []

    def close_block():
        if current is not None and not current.endswith(" program"):
            if not any(line.strip() for line in current_lines):
                problems.append(
                    f"meta {section} scriptlet {current!r} has no body"
                )

    for line in body:
        match = header_re.fullmatch(line)
        if match:
            close_block()
            kind = match.group(1)
            if section == "SCRIPTS" and match.group(4):
                kind = f"{kind} program"
            if kind in seen_kinds:
                problems.append(
                    f"meta {section} scriptlet kind is duplicated: {kind!r}"
                )
            seen_kinds.add(kind)
            if section == "SCRIPTS":
                path_ok = (
                    program_ok(match.group(4))
                    if match.group(4)
                    else interpreter_ok(match.group(3))
                )
            else:
                path_ok = interpreter_ok(match.group(2))
            if not path_ok:
                problems.append(
                    f"meta {section} scriptlet interpreter is "
                    f"unmodelled: {line!r}"
                )
            if section == "TRIGGERS":
                condition = match.group(3).split(" ")
                if not (
                    len(condition) == 1 and dep_name_ok(condition[0])
                    or len(condition) == 3
                    and dep_name_ok(condition[0])
                    and condition[1] in ("<", "<=", "=", ">=", ">")
                    and evr_ok(condition[2])
                ):
                    problems.append(
                        f"meta {section} trigger condition does not "
                        f"parse: {line!r}"
                    )
            if section == "FILETRIGGERS" and not path_components_ok(
                match.group(3)[1:].split("/")
            ):
                problems.append(
                    f"meta {section} trigger path does not parse: {line!r}"
                )
            current = kind
            current_lines = []
            continue
        if current is None:
            problems.append(
                f"meta {section} body is not a scriptlet block: {line!r}"
            )
            continue
        if not script_line_ok(line):
            problems.append(
                f"meta {section} scriptlet line is implausible: {line!r}"
            )
        current_lines.append(line)
    close_block()
    return problems


def payload_problems_and_rows(text, filename, package,
                              repro_epoch=None):
    """(shape errors, normalized rows) for one --dump evidence.

    A row is the eleven --dump fields plus the hardlink
    field the verifier appends (`-`, or
    `h<link-count>:<canonical-path>`), each in its
    value domain and consistent with the others: a binary
    rpm's paths are absolute, a source rpm's are relative
    source names including the package spec as a regular
    file, and mode/digest/size/rdev/symlink-target agree
    with the file type, and rows are path-sorted without
    duplicates. Anything else
    is a shape error for its arm, never retained verbatim:
    identical broken dumps in both arms are broken evidence,
    not parity. An empty payload is broken evidence too:
    every corpus rpm ships files.
    """
    parsed_file = parse_rpm_filename(filename)
    if parsed_file is None:
        return [f"rpm filename does not parse: {filename!r}"], []
    problems = []
    rows = []
    problem = terminator_problem(text, "payload", allow_empty=True)
    if problem:
        problems.append(problem)
    seen = set()
    previous_path = None
    regular_rows = 0
    parsed_rows = {}
    for line in text.splitlines():
        if not line.strip():
            problems.append("payload carries a blank line")
            continue
        fields = line.split()
        # path size mtime digest mode owner group isconfig isdoc
        # rdev symlink-target hardlink; paths carry no spaces
        # in this corpus, so a thirteenth field is unmodelled
        # evidence, and the eleven-field raw dump is evidence
        # the verifier never judged.
        if len(fields) != 12:
            problems.append(f"payload row is not 12 fields: {line!r}")
            continue
        (path, size, mtime, digest, mode, owner, group,
         isconfig, isdoc, rdev, symlink, hardlink) = fields
        hardlink_match = re.fullmatch(
            r"h([0-9]+):(.+)", hardlink)
        hardlink_count = (
            canonical_int(hardlink_match.group(1), 2, 2**32 - 1)
            if hardlink_match else None)
        hardlink_ok = hardlink == "-" or (
            hardlink_match is not None
            and hardlink_count is not None)
        size_value = canonical_int(size, 0, 2**34)
        mtime_value = canonical_int(mtime, EPOCH_MIN, EPOCH_MAX)
        mode_value = None
        if len(mode) <= 7 and re.fullmatch(r"0[0-7]+", mode):
            candidate = int(mode, 8)
            # --dump prints the mode as 0 followed by its octal
            # form; any other spelling is shaped garbage.
            if mode == "0" + format(candidate, "o"):
                mode_value = candidate
        file_type = mode_value & 0o170000 if mode_value is not None else None
        perms = mode_value & 0o7777 if mode_value is not None else None
        if parsed_file["src"]:
            path_ok = (
                "/" not in path and path_components_ok([path])
            )
        else:
            path_ok = path.startswith("/") and path_components_ok(
                path[1:].split("/")
            )
        target_ok = True
        if file_type == 0o120000:
            target_components = symlink.lstrip("/").split("/")
            target_ok = (
                symlink != "X"
                and all(
                    component == ".."
                    or component == "."
                    or (
                        re.fullmatch(
                            r"[A-Za-z0-9._+~^@%-]+", component
                        )
                        and any(char.isalnum() for char in component)
                    )
                    for component in target_components
                )
                and size_value == len(symlink)
            )
        bad = (
            not path_ok
            or size_value is None
            or mtime_value is None
            or not DIGEST_RE.fullmatch(digest)
            or file_type
            not in (0o100000, 0o040000, 0o120000, 0o010000,
                    0o020000, 0o060000)
            or not OWNER_RE.fullmatch(owner)
            or not OWNER_RE.fullmatch(group)
            or isconfig not in ("0", "1")
            or isdoc not in ("0", "1")
            or (isconfig == "1" and isdoc == "1")
            # A %config or %doc/%license symlink row carries
            # the flag on the symlink type itself.
            or (isconfig == "1"
                and file_type not in (0o100000, 0o040000, 0o120000))
            or (isdoc == "1"
                and file_type not in (0o100000, 0o040000, 0o120000))
            or not target_ok
            or not hardlink_ok
            # Only a shipped regular file hardlinks: a
            # non-regular row, or the zero-digest ghost
            # shape, carrying a group is shaped garbage.
            or (hardlink != "-"
                and (file_type != 0o100000
                     or digest == "0" * 64))
            or (
                file_type == 0o100000
                and (
                    symlink != "X"
                    or rdev != "0"
                    # A %ghost regular row carries the zero
                    # digest at any size (buildroot size in
                    # the dump, no payload content; an
                    # %attr-only ghost is size 0, mode
                    # 0100000). The driver's header-FILEFLAGS
                    # verifier anchors the ghost marking;
                    # here the zero-digest regular shape is
                    # modelled evidence, compared as written.
                    # A %attr(000) regular file (mode 0100000,
                    # real or empty digest) is likewise a
                    # real row; size/digest shape bounds it.
                    # Neither shape rides an SRPM: source rows
                    # are never %ghost/%attr rows.
                    or (
                        parsed_file["src"]
                        and (digest == "0" * 64 or perms == 0)
                    )
                    or (
                        size_value == 0
                        and digest not in (EMPTY_SHA256, "0" * 64)
                    )
                    or (
                        size_value not in (None, 0)
                        and digest == EMPTY_SHA256
                    )
                )
            )
            or (
                file_type in (0o040000, 0o010000, 0o020000, 0o060000)
                and (
                    symlink != "X"
                    or size_value != 0
                    or digest != "0" * 64
                    # Perms 0 is a real binary shape for
                    # every type here: absent %ghost dir,
                    # bare %dev, %attr(000) fifo/device.
                    # Source rows are regular files only
                    # (below), so perms 0 there is garbage.
                    or (perms == 0 and parsed_file["src"])
                )
            )
            or (file_type == 0o040000 and perms != 0
                and not perms & 0o111)
            or (
                file_type in (0o040000, 0o010000)
                and rdev != "0"
            )
            or (
                file_type in (0o020000, 0o060000)
                and canonical_int(rdev, 1, 2**32 - 1) is None
            )
            or (file_type == 0o120000 and (perms != 0o777 or rdev != "0"
                                           or digest != "0" * 64))
            # A real SRPM dump carries only regular
            # spec/source rows (a symlinked Source0
            # dereferences) with isconfig/isdoc 0 and
            # owner/group root/root (modes preserved,
            # ownership forced), and a non-empty spec;
            # anything else is broken source evidence,
            # never parity.
            or (parsed_file["src"]
                and (file_type != 0o100000
                     or isconfig == "1" or isdoc == "1"
                     or owner != "root" or group != "root"
                     or (path == f"{source_package(package)}.spec"
                         and size_value == 0)))
        )
        if bad:
            problems.append(f"payload row does not parse: {line!r}")
            continue
        if path in seen:
            problems.append(f"payload path is duplicated: {path!r}")
            continue
        if previous_path is not None and path < previous_path:
            problems.append(f"payload rows are out of order at {path!r}")
        seen.add(path)
        previous_path = path
        if file_type == 0o100000:
            regular_rows += 1
        parsed_rows[path] = (
            size, digest, mode, owner, group, hardlink)
        row = [path, size, digest, mode, owner, group,
               isconfig, isdoc, rdev, symlink, hardlink]
        if repro_epoch is None:
            # Drop the mtime column: build-time file mtimes
            # are not parity evidence unmatched. The
            # hardlink grouping compares exact either way:
            # copies where stock hardlinks diff.
            pass
        else:
            # Matched profile: the mtime compares exact
            # (appended, so the modelled row fields keep
            # their positions), and a binary payload mtime
            # past epoch+1 is unclamped build time, a shape
            # error in its arm however the other arm stamps.
            # Source rows carry source-file mtimes, exact
            # across arms but not epoch-clamped.
            if not parsed_file["src"] \
                    and mtime_value > repro_epoch + 1:
                problems.append(
                    f"payload mtime {mtime_value} for {path!r} is "
                    f"past the declared repro epoch+1 "
                    f"{repro_epoch + 1} (unclamped)"
                )
            row.append(mtime)
        rows.append(" ".join(row))
    if not rows and not problems:
        problems.append("payload is empty")
    if rows and not regular_rows:
        problems.append("payload carries no regular file")
    if parsed_file["src"] and rows and f"{source_package(package)}.spec" not in seen:
        problems.append(
            f"payload lacks the source spec {source_package(package) + '.spec'!r}"
        )
    # Hardlink grouping is judged whole: the canonical
    # path is a row of the same payload naming itself,
    # every member carries the same count, the count
    # covers the members present (links outside the
    # package only raise it), and members are one inode,
    # so size/digest/mode/owner/group agree.
    groups = {}
    for path, (_size, _digest, _mode, _owner, _group,
               hardlink) in parsed_rows.items():
        if hardlink != "-":
            groups.setdefault(hardlink, []).append(path)
    for hardlink, members in groups.items():
        count_text, canonical = hardlink[1:].split(":", 1)
        count = int(count_text)
        canonical_row = parsed_rows.get(canonical)
        if canonical_row is None \
                or canonical not in members \
                or canonical != min(members) \
                or count < len(members) \
                or len({parsed_rows[member][:5]
                        for member in members}) != 1:
            problems.append(
                f"payload hardlink group does not parse: "
                f"{hardlink!r}")
    return problems, rows


def _normalized_baselibs_meta(text, parsed):
    """Canonicalize the judged baselibs divergence shapes.

    A carried file language canonicalizes to the empty
    language stock's silent FILELANGS drop produces, and
    a postuninstall scriptlet canonicalizes onto the
    preuninstall list stock's postun misplacement
    produces (merged after any preuninstall body, same
    interpreter only); both are intentional divergences
    recorded here, and any other language or scriptlet
    shape compares verbatim.

    The SCRIPTS section canonicalizes only when it consists
    solely of one judged ldconfig form (stock's shell
    postinstall running /sbin/ldconfig, or the program
    postinstall+postuninstall pair) and each exact
    interpreter require that form generates occurs
    exactly once; a missing or duplicated interpreter
    require compares verbatim. A generated -devel
    package's base requires canonicalizes
    only at sense = with the stock version-only value or
    the exact-EVR value bound to this package's own EPOCH
    head field (epoch:version-release, or version-release
    when EPOCH is (none)); any other epoch is wrong
    metadata and compares verbatim.
    """
    lines = text.splitlines()
    # Carried file languages: stock drops FILELANGS.
    lines = [
        f"FILELANG\t{line.split(chr(9))[1]}\t"
        if line.startswith("FILELANG\t")
        and len(line.split("\t")) == 3
        and line.split("\t")[2]
        else line
        for line in lines
    ]
    # Postun placement: stock pushes a postun directive
    # onto the preun list.
    if "SCRIPTS" in lines:
        start = lines.index("SCRIPTS") + 1
        end = start
        while end < len(lines) and lines[end] not in (
                "TRIGGERS", "FILETRIGGERS"):
            end += 1
        section = lines[start:end]
        headers = (
            "preinstall scriptlet (using ",
            "postinstall scriptlet (using ",
            "preuninstall scriptlet (using ",
            "postuninstall scriptlet (using ",
            "preinstall program: ",
            "postinstall program: ",
            "preuninstall program: ",
            "postuninstall program: ",
        )
        blocks = []
        for line in section:
            if line.startswith(headers) or not blocks:
                blocks.append([line])
            else:
                blocks[-1].append(line)
        postun = [
            block for block in blocks
            if block[0].startswith("postuninstall scriptlet (using ")
        ]
        preun = [
            block for block in blocks
            if block[0].startswith("preuninstall scriptlet (using ")
        ]
        if len(postun) == 1 and len(preun) <= 1 and (
            not preun
            or preun[0][0].split(" (using ", 1)[1]
            == postun[0][0].split(" (using ", 1)[1]
        ):
            merged = []
            for block in blocks:
                if block is postun[0]:
                    if not preun:
                        merged.append(
                            ["preuninstall scriptlet (using "
                             + block[0].split(" (using ", 1)[1]]
                            + block[1:])
                    continue
                if preun and block is preun[0]:
                    merged.append(block + postun[0][1:])
                    continue
                merged.append(block)
            lines = (
                lines[:start]
                + [line for block in merged for line in block]
                + lines[end:]
            )
    # Devel base requires.
    name = parsed["name"]
    base = name.rsplit("-", 1)[0]
    if base.endswith("-devel"):
        version = parsed["version"]
        release = parsed["release"]
        epoch = next(
            (line[len("EPOCH "):] for line in lines
             if line.startswith("EPOCH ")),
            None,
        )
        judged = {version}
        if epoch == "(none)":
            judged.add(f"{version}-{release}")
        elif epoch is not None and canonical_int(
                epoch, 0, 2**31 - 1) is not None:
            judged.add(f"{epoch}:{version}-{release}")
        out = []
        for line in lines:
            parts = line.split(" ")
            if (
                len(parts) == 4
                and parts[0] == "REQUIRES"
                and parts[1] == base
                and parts[2] == "8"
                and parts[3] in judged
            ):
                line = f"REQUIRES {base} 8 {version}"
            out.append(line)
        lines = out
    # Ldconfig scriptlets: locate the SCRIPTS section.
    if "SCRIPTS" in lines:
        start = lines.index("SCRIPTS") + 1
        end = start
        while end < len(lines) and lines[end] not in (
                "TRIGGERS", "FILETRIGGERS"):
            end += 1
        section = lines[start:end]
        stock = [
            "postinstall scriptlet (using /bin/sh):",
            "/sbin/ldconfig",
        ]
        pair = [
            "postinstall program: /sbin/ldconfig",
            "postuninstall program: /sbin/ldconfig",
        ]
        # Interpreter requires the judged forms generate,
        # at the raw REQUIREFLAGS rpm emits (interp bit
        # plus script bit): /bin/sh 1280 for stock's shell
        # postinstall, /sbin/ldconfig 1280 + 4352 for the
        # program pair. The section canonicalizes only
        # when each exact interpreter line the matched
        # form generates occurs exactly once: a missing
        # interpreter require (an AutoReq-suppression
        # regression) or a duplicate is wrong metadata
        # and compares verbatim, as do a versioned
        # interpreter require and the other form's line.
        # Trailing space from an empty REQUIREVERSION is
        # not part of the line.
        interpreters = (
            ["REQUIRES /bin/sh 1280"] if section == stock
            else ["REQUIRES /sbin/ldconfig 1280",
                  "REQUIRES /sbin/ldconfig 4352"]
        )
        if section in (stock, pair) and all(
            sum(1 for line in lines
                if line.rstrip() == interpreter) == 1
            for interpreter in interpreters
        ):
            lines = (
                lines[:start]
                + ["postinstall+postuninstall ldconfig "
                   "(intentional divergence)"]
                + lines[end:]
            )
            for interpreter in interpreters:
                for index, line in enumerate(lines):
                    if line.rstrip() == interpreter:
                        del lines[index]
                        break
    return "\n".join(lines) + ("\n" if text.endswith("\n") else "")


def normalized_meta(text, filename, package, stamp=None,
                    own_names=None, repro_epoch=None):
    """Meta text with the scheduler incarnation dropped.

    Only the modelled fields that carry the arm release
    normalize: RELEASE, SOURCERPM, own-package dependency
    EVRs at the arm EVR, and a changelog author EVR suffix
    at the arm EVR. Every other line compares verbatim, so
    an external dependency at a coincidental EVR, or any
    other meta difference, still diffs.
    """
    if repro_epoch is None:
        # The unmatched waiver: the modelled head pair
        # drops, in position after PAYLOADFLAGS exactly as
        # meta_problems parses it. A BUILDHOST/BUILDTIME
        # line anywhere else (description, changelog,
        # scriptlet) is evidence and compares verbatim.
        # Under a declared matched profile the pair stays
        # and compares exact (meta_problems already pinned
        # it to the profile values).
        lines = text.splitlines()
        for index in range(len(lines) - 4):
            if (
                lines[index].startswith("PAYLOADFORMAT ")
                and lines[index + 1].startswith(
                    "PAYLOADCOMPRESSOR ")
                and lines[index + 2].startswith("PAYLOADFLAGS ")
                and lines[index + 3].startswith("BUILDHOST ")
                and lines[index + 4].startswith("BUILDTIME ")
            ):
                del lines[index + 3:index + 5]
                break
        text = "\n".join(lines) + (
            "\n" if text.endswith("\n") else "")
    parsed = parse_rpm_filename(filename)
    if parsed is None:
        return text
    # Intentional baselibs divergences (buildcrab#209),
    # recorded here so the dual-run compares them as judged
    # shapes, never as parity failures -- and only for a
    # generated baselibs package, only in the exact judged
    # forms: the ldconfig %post/%postun program pair where
    # stock emits a shell %post only (removal would leave a
    # stale linker cache), and a generated -devel package
    # requiring its base at the exact EVR where stock
    # requires the version only (epoch/release dropped, so
    # a mismatched release satisfies it). Any other
    # scriptlet or dependency shape compares verbatim.
    # Generated-package detection is the -32bit/-64bit name
    # suffix: the comparator carries no generated-package
    # registry, so a real package so named canonicalizes
    # too -- bounded to the exact judged shapes above.
    baselibs_generated = parsed["name"].endswith(
        ("-32bit", "-64bit"))
    if baselibs_generated:
        text = _normalized_baselibs_meta(text, parsed)
    if not verified_stamp(parsed["release"], stamp):
        return text
    own_evr = f"{parsed['version']}-{parsed['release']}"
    norm_evr = f"{parsed['version']}-incarnation"
    out = []
    for line in text.splitlines():
        if line == f"RELEASE {parsed['release']}":
            line = "RELEASE incarnation"
        elif line.startswith("SOURCERPM "):
            line = "SOURCERPM " + normalized_rpm_name(
                line[len("SOURCERPM "):], stamp
            )
        elif line.startswith("CHANGELOG ") \
                and line.endswith(f" - {own_evr}"):
            line = line[: -len(own_evr)] + norm_evr
        else:
            parts = line.split(" ")
            if len(parts) == 4 and parts[0] in META_DEP_FIELDS:
                dep_name = parts[1]
                base = dep_name.split("(", 1)[0]
                # A capability wrapping an own name --
                # config(name), python3dist(name) -- carries
                # the arm EVR the same way the bare name does.
                inner = (
                    dep_name.split("(", 1)[1].split(")", 1)[0]
                    if "(" in dep_name else ""
                )
                # Own-package dependency: a listed binary
                # name of this arm (a non-prefixed subpackage
                # included) or a source-prefixed subpackage
                # name absent from the listed set (arch-
                # excluded or deleted sibling); an external
                # name at a coincidental EVR still diffs.
                own = any(
                    (own_names is not None and candidate in own_names)
                    or candidate == source_package(package)
                    or candidate.startswith(
                        f"{source_package(package)}-")
                    for candidate in (base, inner) if candidate
                )
                epoch, colon, evr = parts[3].rpartition(":")
                if own and (parts[3] == own_evr or evr == own_evr):
                    version = (
                        f"{epoch}:{norm_evr}" if colon else norm_evr
                    )
                    line = " ".join([parts[0], parts[1], parts[2], version])
        out.append(line)
    return "\n".join(out) + ("\n" if text.endswith("\n") else "")


def _rpm_header(data, offset):
    """(tags, store, end offset) for one rpm header.

    Tags map tag number to (type, store offset, count).
    Index and store extents are bounded by the file:
    a header claiming past it is malformed evidence.
    """
    if offset + 16 > len(data) \
            or data[offset:offset + 4] != b"\x8e\xad\xe8\x01" \
            or data[offset + 4:offset + 8] != b"\0" * 4:
        return None
    count = int.from_bytes(data[offset + 8:offset + 12], "big")
    store_size = int.from_bytes(
        data[offset + 12:offset + 16], "big")
    index_start = offset + 16
    store_start = index_start + count * 16
    end = store_start + store_size
    if count > 100000 or end > len(data):
        return None
    tags = {}
    for index in range(count):
        entry = data[index_start + index * 16:
                     index_start + (index + 1) * 16]
        tag, kind, at, number = (
            int.from_bytes(entry[at:at + 4], "big")
            for at in (0, 4, 8, 12)
        )
        if tag in tags or at > store_size:
            return None
        tags[tag] = (kind, at, number)
    return tags, data[store_start:end], end


def _rpm_tag_string(tags, store, tag):
    """One string tag value, or None when absent/malformed."""
    entry = tags.get(tag)
    if entry is None:
        return None
    kind, at, count = entry
    if kind != 6 or count != 1:
        return None
    end = store.find(b"\0", at)
    if end < 0:
        return None
    try:
        return store[at:end].decode("utf-8")
    except UnicodeDecodeError:
        return None


def _decompress_bounded(compressor, data):
    """Payload bytes under the evidence cap, or None.

    The compressor is the header's named one, never
    sniffed; trailing garbage, a truncated stream, an
    expansion past the cap, or a zstd payload with no
    decoder available is malformed evidence, never a
    digest fallback.
    """
    if compressor is None:
        return data if len(data) <= MAX_EVIDENCE_BYTES else None
    factories = {
        "gzip": (lambda: zlib.decompressobj(31), False),
        "xz": (lambda: lzma.LZMADecompressor(
            format=lzma.FORMAT_XZ,
            memlimit=tar_model.MAX_LZMA_DECODER_BYTES), True),
        "bzip2": (bz2.BZ2Decompressor, False),
        "lzma": (lambda: lzma.LZMADecompressor(
            format=lzma.FORMAT_ALONE,
            memlimit=tar_model.MAX_LZMA_DECODER_BYTES), False),
    }
    if compressor == "zstd":
        factory = _zstd_decompressor_factory()
        if factory is None:
            return None
        make, xz_padding = factory, False
    elif compressor in factories:
        make, xz_padding = factories[compressor]
    else:
        return None
    stream = _DecompressorStream(
        io.BytesIO(data), make, xz_padding)
    chunks = []
    total = 0
    try:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_EVIDENCE_BYTES:
                return None
            chunks.append(chunk)
    except (OSError, EOFError, ValueError, OverflowError,
            lzma.LZMAError, zlib.error):
        return None
    return b"".join(chunks)


def _srpm_spec_content(path, spec_name):
    """(spec bytes, problem) from a source rpm file.

    The payload cpio is walked whole under the evidence
    cap -- entry extents, the trailer, and zero padding
    after it -- so the spec bytes judged are the bytes
    the package carries, not a header claim. A spec
    riding a hardlink group, a repeated spec, or any
    unmodelled payload shape is a problem, never a
    waived digest.
    """
    try:
        data = read_regular_bytes(path)
    except (OSError, ValueError) as error:
        return None, f"source rpm is not readable evidence: {error!r}"
    if len(data) < 96 or data[:4] != b"\xed\xab\xee\xdb":
        return None, "source rpm is not an rpm package"
    signature = _rpm_header(data, 96)
    if signature is None:
        return None, "source rpm signature header is malformed"
    # The signature header pads with zeros to an 8-byte
    # boundary; nonzero padding is malformed container
    # evidence, not bytes to skip.
    main_start = 96 + -(-(signature[2] - 96) // 8) * 8
    if any(data[signature[2]:main_start]):
        return None, (
            "source rpm signature header padding is nonzero")
    main = _rpm_header(data, main_start)
    if main is None:
        return None, "source rpm header is malformed"
    tags, store, payload_start = main
    payload_format = _rpm_tag_string(tags, store, 1124)
    if 1124 in tags and payload_format is None:
        return None, "source rpm payload format is malformed"
    if payload_format not in (None, "cpio"):
        return None, "source rpm payload format is not cpio"
    compressor = _rpm_tag_string(tags, store, 1125)
    if 1125 in tags and compressor is None:
        return None, "source rpm payload compressor is malformed"
    payload = _decompress_bounded(
        compressor, data[payload_start:])
    if payload is None:
        return None, (
            "source rpm payload is not readable evidence "
            f"under the {MAX_EVIDENCE_BYTES}-byte cap")
    spec = None
    offset = 0
    entries = 0
    while True:
        if offset + 110 > len(payload) \
                or payload[offset:offset + 6] not in (
                    b"070701", b"070702"):
            return None, "source rpm payload is not newc cpio"
        # Header fields are eight hex digits each: int()
        # spellings with underscores, signs, or spaces
        # are malformed container evidence, not numbers.
        raw_fields = [
            payload[offset + 6 + index * 8:
                    offset + 14 + index * 8]
            for index in range(13)
        ]
        if any(re.fullmatch(rb"[0-9a-fA-F]{8}", field) is None
               for field in raw_fields):
            return None, "source rpm payload cpio header is malformed"
        fields = [int(field, 16) for field in raw_fields]
        (_ino, mode, _uid, _gid, nlink, _mtime, size,
         _devmajor, _devminor, _rdevmajor, _rdevminor,
         namesize, check) = fields
        if namesize < 1 or namesize > 4096 \
                or size > MAX_EVIDENCE_BYTES:
            return None, "source rpm payload cpio entry is over bounds"
        name_start = offset + 110
        data_start = name_start + -(-(110 + namesize) // 4) * 4 - 110
        data_end = data_start + size
        if data_end > len(payload):
            return None, "source rpm payload cpio is truncated"
        raw_name = payload[name_start:name_start + namesize]
        if not raw_name.endswith(b"\0") \
                or b"\0" in raw_name[:-1]:
            return None, "source rpm payload cpio name is malformed"
        try:
            name = raw_name[:-1].decode("utf-8")
        except UnicodeDecodeError:
            return None, "source rpm payload cpio name is not UTF-8"
        # The check field carries the entry data sum only
        # in 070702; newc defines it as zero in 070701.
        if payload[offset:offset + 6] == b"070702" and check != \
                sum(payload[data_start:data_end]) & 0xFFFFFFFF:
            return None, (
                "source rpm payload cpio check does not "
                "match its entry data")
        if payload[offset:offset + 6] == b"070701" and check:
            return None, (
                "source rpm payload cpio check is nonzero "
                "for 070701")
        offset = data_start + -(-size // 4) * 4
        if offset > len(payload):
            return None, "source rpm payload cpio is truncated"
        # Name and data pad with zeros to the 4-byte
        # boundary, the trailer's name included.
        if any(payload[name_start + namesize:data_start]) \
                or any(payload[data_end:offset]):
            return None, (
                "source rpm payload cpio padding is nonzero")
        if name == "TRAILER!!!":
            if size or any(payload[offset:]):
                return None, (
                    "source rpm payload cpio carries bytes "
                    "after its trailer")
            break
        entries += 1
        if entries > 100000:
            return None, "source rpm payload carries too many entries"
        while name.startswith("./"):
            name = name[2:]
        if name == spec_name:
            if spec is not None:
                return None, (
                    f"source rpm payload repeats {spec_name!r}")
            if mode & 0o170000 != 0o100000 or nlink != 1:
                return None, (
                    f"source rpm spec {spec_name!r} is not a "
                    "single regular file")
            spec = payload[data_start:data_end]
    if spec is None:
        return None, f"source rpm payload lacks {spec_name!r}"
    return spec, None


# Preamble directives that do not end the spec preamble:
# the Release stamp judgement scans until the first
# section directive, like the stamping it mirrors.
_SPEC_PREAMBLE_DIRECTIVES = {
    "define", "global", "undefine", "bcond", "bcond_with",
    "bcond_without", "debug_package", "if", "ifarch",
    "ifnarch", "ifos", "ifnos", "elif", "elifarch",
    "elifnarch", "elifos", "elifnos", "else", "endif",
}


def _normalized_spec_bytes(content, stamp):
    """Spec bytes with the incarnation stamp normalized.

    Stamping replaces the one preamble Release value
    token with the scheduler stamp and leaves every
    other byte as written, so normalization replaces
    exactly that token -- only where it carries the
    verified stamp -- and the rest of the spec compares
    byte for byte through its digest. A spec with no
    such Release line, several, or one naming another
    release is not the stamped spec and returns None.
    """
    out = []
    found = 0
    in_preamble = True
    for line in content.splitlines(keepends=True):
        body = line.rstrip(b"\r\n")
        ending = line[len(body):]
        if in_preamble:
            directive = re.match(
                rb"[ \t]*%([A-Za-z_][A-Za-z0-9_]*)", body)
            if directive is not None and directive.group(
                    1).decode("ascii").lower() not in \
                    _SPEC_PREAMBLE_DIRECTIVES:
                in_preamble = False
        if in_preamble:
            match = re.fullmatch(
                rb"([ \t]*[Rr][Ee][Ll][Ee][Aa][Ss][Ee]"
                rb"[ \t]*:[ \t]*)(\S+)([ \t]*)",
                body,
            )
            if match is not None:
                found += 1
                if match.group(2) != stamp.encode("ascii"):
                    return None
                body = match.group(1) + b"incarnation" \
                    + match.group(3)
                line = body + ending
        out.append(line)
    if found != 1:
        return None
    return b"".join(out)


def normalized_payload_rows(rows, filename, package, stamp=None,
                            path=None):
    """(rows, problems) with the SRPM spec stamp dropped.

    The stamped spec in the source rpm carries the arm
    release in its preamble Release token, so its raw
    digest and size differ by incarnation alone. The
    spec content is read from the source rpm itself,
    proved against the payload row's size and digest,
    and the row then carries the size and digest of
    the stamp-normalized spec text: a same-size spec
    with different content diffs, and a spec that does
    not carry the verified stamp is a problem, never a
    waived digest. Path, mode, and ownership still
    compare, and every other payload digest compares
    exact.
    """
    parsed = parse_rpm_filename(filename)
    if parsed is None:
        return rows, []
    if parsed["name"].endswith(("-32bit", "-64bit")):
        # Intentional baselibs divergence: a %ghost
        # update-alternatives symlink stays a ghost
        # symlink with its recorded target in the engine
        # package, where stock mkbaselibs creates a
        # 0-byte regular file. Only those two exact
        # zero-digest shapes at a path canonicalize;
        # every other row compares verbatim.
        canonical = []
        for row in rows:
            fields = row.split(" ")
            # Normalized rows drop mtime: path size digest
            # mode owner group isconfig isdoc rdev symlink
            # hardlink (mtime appended under a matched
            # repro profile).
            if len(fields) in (11, 12) \
                    and fields[2] == "0" * 64 and (
                (fields[3] == "0100644" and fields[1] == "0"
                 and fields[9] == "X")
                or (fields[3] == "0120777"
                    and fields[9] == "/etc/alternatives/"
                    + fields[0].rsplit("/", 1)[-1]
                    and fields[1] == str(len(fields[9])))
            ):
                fields[1] = "ghost-alternatives"
                fields[3] = "ghost-alternatives"
                fields[9] = "ghost-alternatives"
                row = " ".join(fields)
            canonical.append(row)
        rows = canonical
    if not parsed["src"] or not verified_stamp(
            parsed["release"], stamp):
        return rows, []
    spec_name = f"{source_package(package)}.spec"
    indexes = [
        index for index, row in enumerate(rows)
        if row.split()[:1] == [spec_name]
    ]
    if not indexes:
        # The payload validator already names the
        # missing spec; there is no row to normalize.
        return rows, []
    if len(indexes) != 1:
        return rows, [
            f"payload repeats the source spec {spec_name!r}"]
    if path is None:
        return rows, [
            "source rpm spec content is not available "
            "to compare"]
    content, problem = _srpm_spec_content(path, spec_name)
    if problem is not None:
        return rows, [problem]
    fields = rows[indexes[0]].split(" ")
    if fields[1] != str(len(content)) or fields[2] != \
            hashlib.sha256(content).hexdigest():
        return rows, [
            f"payload spec row for {spec_name!r} does not "
            "match the source rpm content"]
    normalized = _normalized_spec_bytes(content, stamp)
    if normalized is None:
        return rows, [
            f"source spec {spec_name!r} does not carry the "
            f"verified stamp {stamp!r} as its preamble "
            "Release"]
    fields[1] = str(len(normalized))
    fields[2] = hashlib.sha256(normalized).hexdigest()
    out = list(rows)
    out[indexes[0]] = " ".join(fields)
    return out, []


_UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_ISO_TIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?$")


def normalized_sbom(text):
    """SBOM JSON with build-time identity normalized.

    The composer/docker/kiwi SBOM generators stamp the
    generation timestamp and a fresh serial/element UUID
    per run; those are build-time fields, like rpm
    buildtime. Everything else -- components, hashes,
    relationships -- compares exact. Malformed JSON
    returns the text itself, so it diffs unless identical.
    """
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        return text

    def normalize(value, key=None):
        if isinstance(value, dict):
            return {name: normalize(item, name)
                    for name, item in value.items()}
        if isinstance(value, list):
            return [normalize(item) for item in value]
        if isinstance(value, str):
            if key in ("timestamp", "created") \
                    and _ISO_TIME_RE.match(value):
                return "<time>"
            return _UUID_RE.sub("<uuid>", value)
        return value

    return json.dumps(normalize(document), sort_keys=True)


def normalized_report(text):
    """Composer .report XML with build-time stamps dropped.

    bs_worker annotates the report root with the buildinfo
    version/release/buildtime/disturl and each binary with
    its origin; buildtime/buildhost are build-time fields.
    The binary set and every other attribute compare
    exact. Malformed XML returns the text itself.
    """
    root_element, problem = obs_model.parse_xml_document(
        text.encode())
    if problem is not None or root_element is None \
            or root_element.tag != "report":
        return text
    rows = []
    for binary in root_element:
        if binary.tag != "binary":
            return text
        rows.append((
            tuple(sorted(binary.attrib.items())),
            (binary.text or "").strip(),
        ))
    root_attrs = tuple(sorted(
        (name, value) for name, value in root_element.attrib.items()
        if name not in ("buildtime", "buildhost")))
    return (root_attrs, tuple(sorted(rows)))


def normalized_rpmlint(text, label="stock"):
    """rpmlint.log with run timing and tool frame dropped.

    Canonicalization is positional, never textual: the
    banner and version lines, the configuration block
    directly under the version, the header checks
    line's count, the modelled check-time report, and
    the summary line's duration and stock badness. A
    frame-shaped finding later in the log compares
    verbatim, so findings cannot hide inside the frame
    the other arm spells differently. Every finding
    and the package/error/warning/filtered counts
    compare verbatim, including anything unmodelled
    inside the report block.
    """
    lines = text.splitlines()
    # The parsed header position once: recomputing it
    # per report line walks the configuration block
    # every time and scales quadratically.
    header_end = rpmlint_header_end(lines)
    summary_at = max(
        (index for index, line in enumerate(lines) if line.strip()),
        default=-1,
    )
    out = []
    in_time_report = False
    after_total = False
    index = 0
    while index < len(lines):
        line = lines[index]
        if index == 0 and re.fullmatch(
            r"={10,} (?:rpmlint|rpmcrab) session starts ={10,}", line
        ):
            out.append("lint session starts")
            index += 1
            continue
        if index == 1 and re.fullmatch(
            r"(?:rpmlint|rpmcrab): [0-9][A-Za-z0-9._+~^]*", line
        ):
            out.append("lint version")
            index += 1
            continue
        if index == 2 and line == "configuration:":
            # Skip to the one parsed header boundary:
            # the checks-line comparison below judges
            # the same index this skip lands on.
            index = header_end
            continue
        if index == header_end and re.fullmatch(
            r"checks: [0-9]+, packages: [0-9]+", line
        ):
            # The header checks line: only the check
            # count is the tool's own; packages compare.
            out.append(re.sub(
                r"^checks: [0-9]+, packages: ([0-9]+)$",
                r"checks: <count>, packages: \1",
                line,
            ))
            index += 1
            # The blank separator under the header is
            # frame, not a finding.
            if index < len(lines) and not lines[index].strip():
                index += 1
            continue
        if line == RPMLINT_TIME_HEADER:
            in_time_report = True
            after_total = False
            index += 1
            continue
        row = RPMLINT_TIME_ROW_RE.fullmatch(line)
        if in_time_report and (line == RPMLINT_TIME_COLUMNS or row):
            after_total = bool(row) and row.group(1) == "TOTAL"
            index += 1
            continue
        if in_time_report and after_total and not line.strip():
            in_time_report = False
            after_total = False
            index += 1
            continue
        after_total = False
        if index == summary_at:
            line = re.sub(r", [0-9]+ badness(?=; has taken)", "", line)
            line = re.sub(
                r"; has taken [0-9]+\.[0-9] s ?$",
                "; has taken <time> s",
                line,
            )
        out.append(line)
        index += 1
    return "\n".join(out) + ("\n" if text.endswith("\n") else "")


# The stock dynamic-buildrequires stage repeats this
# section prefix before the full build repeats it (Leap
# rpm logs both passes). Validation (rpm_log_markers,
# as LOG_SECTIONS indices) and normalization
# (canonical_markers, as marker strings) both derive
# from this one ordered tuple, so they cannot disagree
# about which repeated prefix is waived.
STOCK_TWO_PASS_SECTIONS = (
    "%mkbuilddir",
    "%prep",
    "%generate_buildrequires",
)


def canonical_markers(markers, stamp=None, arm="engine",
                      backend="rpm"):
    """Log markers for cross-arm comparison.

    Wrote names normalize by incarnation and the Wrote set
    sorts: rpmbuild packaging order is not a stage
    sequence. Every other marker keeps its exact order,
    bar the two modelled stock shapes below.
    """
    # Stock build-recipe-preinstallimage prints no
    # "----- building" line: its log markers are started
    # then the terminal marker, where the engine header
    # prints building second like every other backend.
    # Supply the implied marker for the stock
    # preinstallimage arm only, so the sequence compares
    # stage for stage; an engine log without building, or
    # a stock log of any other backend without it, still
    # diffs. The raw markers stay as logged: the per-arm
    # succeeded shape exempts the stock arm by name.
    if backend == "preinstallimage" and arm == "stock" \
            and markers[:1] == ["started"] \
            and "building" not in markers:
        markers = ["started", "building", *markers[1:]]
    wrote = sorted(
        "wrote " + normalized_rpm_name(
            name.split(" ", 1)[1], stamp,
            wrote_marker=True)
        for name in markers if name.startswith("wrote ")
    )
    # Collapse the stock two-stage dynamic-buildrequires
    # prefix (see log_markers) so the stage sequence
    # compares against the engine's single pass.
    gen_prefix = [
        f"section {name}" for name in STOCK_TWO_PASS_SECTIONS
    ]
    sections = [name for name in markers
                if name.startswith("section ")]
    if arm == "stock" and sections[:2 * len(gen_prefix)] \
            == gen_prefix * 2:
        seen = 0
        kept = []
        for name in markers:
            if name in gen_prefix and seen < len(gen_prefix):
                seen += 1
                continue
            kept.append(name)
        markers = kept
    out = []
    inserted = False
    for name in markers:
        if name.startswith("wrote "):
            if not inserted:
                out.extend(wrote)
                inserted = True
            continue
        out.append(name)
    return out


def decode_field(field):
    """Decoded percent-encoded row field, or None if not canonical.

    The extractor encodes every byte outside printable ASCII
    (plus `%` itself) as %XX of the UTF-8 form; anything else
    -- a raw space cannot appear, a lowercase or unnecessary
    escape, invalid UTF-8, a control character -- is not the
    canonical encoding and the row is malformed.
    """
    raw = bytearray()
    index = 0
    while index < len(field):
        char = field[index]
        if char == "%":
            escape = field[index + 1:index + 3]
            if len(escape) != 2 or any(
                digit not in "0123456789ABCDEF" for digit in escape
            ):
                return None
            raw.append(int(escape, 16))
            index += 3
        elif 0x21 <= ord(char) <= 0x7E:
            raw.append(ord(char))
            index += 1
        else:
            return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in text):
        return None
    # Canonical: re-encoding the decoded form is the field.
    encoded = "".join(
        chr(byte) if 0x21 <= byte <= 0x7E and chr(byte) != "%"
        else f"%{byte:02X}"
        for byte in text.encode("utf-8")
    )
    return text if encoded == field else None


def canonical_encoded_token(field):
    """Decoded bytes of a canonical percent-encoded token, or None.

    Member names in meta evidence lines are opaque bytes:
    spaces, newlines, and non-UTF-8 bytes percent-encode
    (the extractor's encode_field), so a crafted name
    cannot forge another evidence line. Canonical means
    every escape is uppercase and necessary -- re-encoding
    the decoded bytes is the field.
    """
    raw = bytearray()
    index = 0
    while index < len(field):
        char = field[index]
        if char == "%":
            escape = field[index + 1:index + 3]
            if len(escape) != 2 or any(
                digit not in "0123456789ABCDEF" for digit in escape
            ):
                return None
            raw.append(int(escape, 16))
            index += 3
        elif 0x21 <= ord(char) <= 0x7E:
            raw.append(ord(char))
            index += 1
        else:
            return None
    encoded = "".join(
        chr(byte) if 0x21 <= byte <= 0x7E and chr(byte) != "%"
        else f"%{byte:02X}"
        for byte in raw
    )
    return bytes(raw) if encoded == field and raw else None


def canonical_payload_path(path):
    """Normalized absolute path: no empty, `.`, or `..` part."""
    if path == "/":
        return True
    if not path.startswith("/") or path.endswith("/"):
        return False
    return all(part not in ("", ".", "..") for part in path[1:].split("/"))


def canonical_size(text):
    # Bound the digit count before int(): a multi-thousand
    # digit size is a malformed row, not a ValueError.
    return (
        is_ascii_digits(text)
        and len(text) <= 19
        and (text == "0" or not text.startswith("0"))
        and int(text) <= MAX_SIZE
    )


def common_payload_rows(text):
    """(rows, problems) for the deb/arch/flatpak/apk row shape.

    Rows are `path type size mode uid gid digest [target]`
    as snapshot-extract.py writes them: path/target
    percent-encoded, type one of f/d/l/h/p/c/b/s, mode four
    octal digits, uid/gid canonical decimal, digest sha256
    hex for files and `-` otherwise, target the link target
    or device `major,minor`. Validation is total --
    normalized absolute path, canonical encoding, size, and
    ownership, and type-consistent size/digest/target -- so
    identical malformed rows in both arms diff instead of
    passing, and a type, device, or ownership difference
    has a field to diff on.
    Duplicate paths, unsorted rows, and an empty payload
    are malformed too.
    """
    rows = []
    problems = []
    seen = set()
    # The extractor writes LF-terminated rows only; the
    # shared terminator check refuses CR or a missing
    # final newline splitlines() would silently drop.
    problem = terminator_problem(text, "payload", allow_empty=True)
    if problem:
        problems.append(problem)
    lines = text.splitlines()
    for line in lines:
        fields = line.split()
        malformed = (
            len(fields) not in (7, 8)
            or fields[1] not in PAYLOAD_TYPES
            or not canonical_size(fields[2])
            or len(fields[3]) != 4
            or any(char not in "01234567" for char in fields[3])
            or canonical_int(fields[4], 0, 2**32 - 1) is None
            or canonical_int(fields[5], 0, 2**32 - 1) is None
            or not (
                fields[6] == "-"
                or (
                    len(fields[6]) == 64
                    and all(
                        char in "0123456789abcdef" for char in fields[6]
                    )
                )
            )
        )
        path = decode_field(fields[0]) if fields else None
        if path is None or not canonical_payload_path(path):
            malformed = True
        if not malformed and path == "/" and fields[1] != "d":
            # Both extractors require the payload root to
            # be a directory; identical malformed root rows
            # in both arms are not parity.
            malformed = True
        if not malformed:
            entry_type, size, digest = fields[1], int(fields[2]), fields[6]
            target = (
                decode_field(fields[7]) if len(fields) == 8 else None
            )
            if entry_type == "f":
                malformed = digest == "-" or len(fields) != 7
            elif entry_type in ("d", "p", "s"):
                malformed = (
                    size != 0 or digest != "-" or len(fields) != 7
                )
            elif entry_type in ("l", "h"):
                malformed = (
                    size != 0
                    or digest != "-"
                    or len(fields) != 8
                    or not target
                )
            else:  # c, b: target is major,minor
                parts = target.split(",") if target else []
                malformed = (
                    size != 0
                    or digest != "-"
                    or len(fields) != 8
                    or len(parts) != 2
                    or not all(canonical_size(part) for part in parts)
                    or any(int(part) > 2**32 - 1 for part in parts)
                )
        if malformed:
            problems.append(f"payload row malformed: {line!r}")
            continue
        if path in seen:
            problems.append(f"payload duplicate path: {path!r}")
            continue
        seen.add(path)
        rows.append(" ".join(fields))
    if lines != sorted(lines):
        problems.append("payload rows are not sorted")
    if not rows and not problems:
        problems.append("payload is empty")
    return rows, problems


def framed_meta(fmt, text):
    """(primary segment, evidence lines, problems) for deb/arch/apk.

    The extractor frames the primary metadata file (deb
    control, arch .PKGINFO) behind a header line carrying
    its byte length, mode, uid/gid, and sha256. The segment is
    sliced out by length and digest-verified, so primary
    content cannot forge, swallow, or collide with the
    evidence lines after it, and an unframed or misframed
    meta -- the old shape included -- is malformed in
    either arm, or both.
    """
    header_re = {
        "deb": r"Control-Meta: ([0-9]+) ([0-7]{4}) "
               r"([0-9]+) ([0-9]+) ([0-9a-f]{64})",
        "arch": r"pkginfo = ([0-9]+) ([0-7]{4}) "
                r"([0-9]+) ([0-9]+) ([0-9a-f]{64})",
        "apk": r"pkginfo = ([0-9]+) ([0-7]{4}) "
               r"([0-9]+) ([0-9]+) ([0-9a-f]{64})",
    }[fmt]
    first, separator, rest = text.partition("\n")
    match = re.fullmatch(header_re, first)
    if match is None or not separator:
        return "", [], [
            f"{fmt} meta identity framing header malformed: {first!r}"
        ]
    length_text, _mode, uid, gid, digest = match.groups()
    if canonical_int(uid, 0, 2**32 - 1) is None \
            or canonical_int(gid, 0, 2**32 - 1) is None:
        return "", [], [
            f"{fmt} meta identity framing owner malformed: {first!r}"
        ]
    if canonical_int(length_text, 1, MAX_SIZE) is None:
        return "", [], [
            f"{fmt} meta identity framing length malformed: {first!r}"
        ]
    length = int(length_text)
    rest_bytes = rest.encode("utf-8")
    if length > len(rest_bytes):
        return "", [], [
            f"{fmt} meta identity framing length exceeds meta: "
            f"{first!r}"
        ]
    segment_bytes = rest_bytes[:length]
    if hashlib.sha256(segment_bytes).hexdigest() != digest:
        return "", [], [
            f"{fmt} meta identity framing digest mismatch: {first!r}"
        ]
    remainder = rest_bytes[length:]
    if not segment_bytes.endswith(b"\n"):
        if not remainder.startswith(b"\n"):
            return "", [], [
                f"{fmt} meta identity framing boundary malformed"
            ]
        remainder = remainder[1:]
    try:
        segment = segment_bytes.decode("utf-8")
        extra = remainder.decode("utf-8")
    except UnicodeDecodeError:
        return "", [], [
            f"{fmt} meta identity framing is not UTF-8 text"
        ]
    problem = terminator_problem(
        extra, f"{fmt} meta identity framing evidence",
        allow_empty=True)
    if problem:
        return "", [], [problem]
    return segment, extra.splitlines(), []


def deb_evidence_problems(extra):
    """Evidence-line problems for the deb extra block.

    Ar-Member lines (one per ar member, mode evidence)
    precede Control-File lines (one per control member
    but the framed control file itself, percent-encoded
    name, mode, uid/gid, digest; `-` only for the root
    directory).
    Each group is sorted by encoded name as the extractor
    emits it; anything else is malformed evidence.
    """
    problems = []
    ar_members = []
    control_files = []
    seen_control_file = False
    for line in extra:
        match = re.fullmatch(
            r"Ar-Member: (\S+) ([0-7]{4})", line
        )
        if match is not None:
            if seen_control_file:
                problems.append(
                    f"deb meta Ar-Member line after Control-File: "
                    f"{line!r}"
                )
            ar_members.append(match.group(1))
            continue
        match = re.fullmatch(
            r"Control-File: (\S+) ([0-7]{4}) ([0-9]+) "
            r"([0-9]+) ([0-9a-f]{64}|-)",
            line,
        )
        if match is None:
            problems.append(f"deb meta evidence line malformed: {line!r}")
            continue
        seen_control_file = True
        name_token, _mode, uid, gid, digest = match.groups()
        if canonical_int(uid, 0, 2**32 - 1) is None \
                or canonical_int(gid, 0, 2**32 - 1) is None:
            problems.append(
                f"deb meta Control-File owner malformed: {line!r}"
            )
        decoded = canonical_encoded_token(name_token)
        if decoded is None or decoded == b"control":
            problems.append(
                f"deb meta Control-File name malformed: {line!r}"
            )
        if (digest == "-") != (name_token == "."):
            problems.append(
                f"deb meta Control-File digest malformed: {line!r}"
            )
        control_files.append(name_token)
    kinds = []
    for token in ar_members:
        if token == "debian-binary":
            kinds.append("debian-binary")
        elif re.fullmatch(
            r"control\.tar(\.(gz|xz|bz2|zst))?", token
        ):
            kinds.append("control")
        elif re.fullmatch(r"data\.tar(\.(gz|xz|bz2|zst))?", token):
            kinds.append("data")
        else:
            kinds.append("?")
    if sorted(kinds) != ["control", "data", "debian-binary"]:
        problems.append(
            f"deb meta Ar-Member lines are not exactly "
            f"debian-binary/control.tar.*/data.tar.*: {ar_members!r}"
        )
    if ar_members != sorted(ar_members):
        problems.append("deb meta Ar-Member lines are not sorted")
    if len(set(control_files)) != len(control_files):
        problems.append("deb meta duplicate Control-File member")
    if control_files != sorted(control_files):
        problems.append("deb meta Control-File lines are not sorted")
    return problems


def arch_evidence_problems(extra):
    """Evidence-line problems for the arch extra block.

    At most one install-script line (mode, uid/gid, and
    digest) and exactly one mtree and one buildinfo line
    (mode, uid/gid, and normalized-content digest; both
    members are required makepkg output), sorted as the
    extractor emits them.
    """
    problems = []
    install_scripts = 0
    metadata = []
    for line in extra:
        match = re.fullmatch(
            r"install-script = [0-7]{4} ([0-9]+) ([0-9]+) "
            r"[0-9a-f]{64}", line
        )
        if match is not None:
            install_scripts += 1
            if canonical_int(match.group(1), 0, 2**32 - 1) is None \
                    or canonical_int(
                        match.group(2), 0, 2**32 - 1) is None:
                problems.append(
                    f"arch meta install-script owner malformed: "
                    f"{line!r}")
            continue
        match = re.fullmatch(
            r"(mtree|buildinfo) = [0-7]{4} ([0-9]+) ([0-9]+) "
            r"[0-9a-f]{64}", line
        )
        if match is not None:
            metadata.append(match.group(1))
            if canonical_int(match.group(2), 0, 2**32 - 1) is None \
                    or canonical_int(
                        match.group(3), 0, 2**32 - 1) is None:
                problems.append(
                    f"arch meta {match.group(1)} owner malformed: "
                    f"{line!r}")
            continue
        problems.append(f"arch meta evidence line malformed: {line!r}")
    if install_scripts > 1:
        problems.append("arch meta duplicate install-script")
    if sorted(metadata) != ["buildinfo", "mtree"]:
        problems.append(
            "arch meta mtree/buildinfo lines are not exactly "
            f"one each: {metadata!r}")
    if extra != sorted(extra):
        problems.append("arch meta evidence lines are not sorted")
    return problems


def apk_evidence_problems(extra):
    """Evidence-line problems for the apk extra block.

    Exactly one signature line (mode and uid/gid only; the
    ephemeral key name and signature content are waived by
    name) and one script line per install script (encoded
    name, mode, uid/gid, digest), sorted as the extractor
    emits them.
    """
    problems = []
    signatures = 0
    scripts = []
    for line in extra:
        match = re.fullmatch(
            r"signature = [0-7]{4} ([0-9]+) ([0-9]+)", line)
        if match is not None:
            signatures += 1
            if canonical_int(match.group(1), 0, 2**32 - 1) is None \
                    or canonical_int(
                        match.group(2), 0, 2**32 - 1) is None:
                problems.append(
                    f"apk meta signature owner malformed: {line!r}")
            continue
        match = re.fullmatch(
            r"script = (\S+) [0-7]{4} ([0-9]+) ([0-9]+) "
            r"[0-9a-f]{64}", line
        )
        if match is not None:
            if canonical_int(match.group(2), 0, 2**32 - 1) is None \
                    or canonical_int(
                        match.group(3), 0, 2**32 - 1) is None:
                problems.append(
                    f"apk meta script owner malformed: {line!r}")
            decoded = canonical_encoded_token(match.group(1))
            if decoded not in (
                b".pre-install",
                b".post-install",
                b".pre-upgrade",
                b".post-upgrade",
                b".pre-deinstall",
                b".post-deinstall",
                b".trigger",
            ):
                problems.append(
                    f"apk meta script name malformed: {line!r}"
                )
            scripts.append(match.group(1))
            continue
        problems.append(f"apk meta evidence line malformed: {line!r}")
    if signatures != 1:
        problems.append(
            f"apk meta signature lines: {signatures}, expected one"
        )
    if len(set(scripts)) != len(scripts):
        problems.append("apk meta duplicate script member")
    if extra != sorted(extra):
        problems.append("apk meta evidence lines are not sorted")
    return problems


def canonical_deb_field(key):
    """Canonical spelling of a Debian control field name."""
    return "-".join(
        part[:1].upper() + part[1:].lower()
        for part in key.split("-")
    )


def meta_identity_problems(fmt, name, text):
    """Identity problems for one binary's meta evidence.

    Identity values must be present exactly once, non-empty,
    and match the package/version/arch the binary filename
    names: identical empty, duplicated, or other-package
    meta in both arms is malformed evidence, never parity.
    Deb/arch identity is read from the framed primary
    segment only, and the evidence lines after it are
    validated totally, so a crafted member name or primary
    line cannot masquerade as member evidence.
    """
    problems = []
    lines = text.splitlines()
    if fmt == "rpm":
        # Rpm meta identity is meta_problems' domain (the
        # EVIDENCE_VALIDATORS boundary); this function is
        # the deb/arch/flatpak/apk identity check only.
        return [f"rpm meta identity is not checked here: {name!r}"]
    # The extractor terminates every meta file with a
    # newline and writes LF only (the framed primary
    # segment itself may lack the final newline; its
    # length and digest carry that), so an unterminated
    # or CR-carrying meta is truncated or re-terminated
    # evidence, not the same meta without formatting.
    problem = terminator_problem(
        text, f"{fmt} meta", allow_empty=True)
    if problem:
        problems.append(problem)
    if fmt in ("deb", "arch", "apk"):
        segment, extra, framing = framed_meta(fmt, text)
        if framing:
            return problems + framing
        problems += (
            deb_evidence_problems(extra)
            if fmt == "deb"
            else arch_evidence_problems(extra)
            if fmt == "arch"
            else apk_evidence_problems(extra)
        )
        lines = segment.splitlines()
    if fmt == "deb":
        parsed = parse_deb_filename(name)
        if parsed is None:
            return problems + [
                f"binary filename does not name a deb identity: {name!r}"
            ]
        package = parsed["name"]
        version = parsed["version"]
        arch = parsed["arch"]
        fields = {}
        for line in lines:
            match = re.fullmatch(r"([A-Za-z][A-Za-z0-9-]*): ?(.*)", line)
            if match is None:
                if line[:1] in (" ", "\t"):
                    continue  # folded description continuation
                problems.append(f"deb meta line malformed: {line!r}")
                continue
            key, value = match.groups()
            # Field names are case-insensitive: a lowercase
            # duplicate or reserved spelling is the same
            # field, never a second one beside it.
            key = canonical_deb_field(key)
            if key in ("Control-Meta", "Control-File", "Ar-Member"):
                # Reserved evidence lines inside the primary
                # segment are a forgery shape, not fields.
                problems.append(
                    f"deb meta reserved field {key!r} in control file"
                )
                continue
            if key in fields:
                problems.append(f"deb meta duplicate field {key!r}")
                continue
            fields[key] = value.strip()
        # The filename version drops any epoch the control
        # Version carries.
        control_version = re.sub(r"^[0-9]+:", "", fields.get("Version", ""))
        for key, value in (
            ("Package", package),
            ("Version", version),
            ("Architecture", arch),
        ):
            actual = control_version if key == "Version" else fields.get(key)
            if actual != value:
                problems.append(
                    f"deb meta identity {key} is not {value!r}: "
                    f"{fields.get(key)!r}"
                )
        return problems
    if fmt == "arch":
        parsed = parse_arch_filename(name)
        if parsed is None:
            return problems + [
                f"binary filename does not name an arch identity: {name!r}"
            ]
        package = parsed["name"]
        version = parsed["version"]
        release = parsed["release"]
        arch = parsed["arch"]
        fields = {}
        for line in lines:
            if not line.strip() or ARCH_GENERATED_RE.fullmatch(line):
                # makepkg writes a "# Generated by makepkg
                # <version>" comment (and may leave blank
                # lines); the framed bytes stay digest-
                # verified, only field parsing skips them.
                # Any other #-line is malformed meta below.
                continue
            if line.startswith(
                ("pkginfo =", "install-script =", "mtree =",
                 "buildinfo =")
            ):
                problems.append(
                    f"arch meta reserved line in .PKGINFO: {line!r}"
                )
                continue
            match = re.fullmatch(r"([a-z][a-z0-9]*) = (.*)", line)
            if match is None:
                problems.append(f"arch meta line malformed: {line!r}")
                continue
            key, value = match.groups()
            value = value.strip()
            if key in ("pkgname", "pkgver", "arch"):
                if key in fields:
                    problems.append(f"arch meta duplicate field {key!r}")
                    continue
                fields[key] = value
        for key, value in (
            ("pkgname", package),
            ("pkgver", f"{version}-{release}"),
            ("arch", arch),
        ):
            if fields.get(key) != value:
                problems.append(
                    f"arch meta identity {key} is not {value!r}: "
                    f"{fields.get(key)!r}"
                )
        return problems
    if fmt == "apk":
        parsed = parse_apk_filename(name)
        if parsed is None:
            return problems + [
                f"binary filename does not name an apk identity: {name!r}"
            ]
        fields = {}
        for line in lines:
            if not line.strip() or APK_GENERATED_RE.fullmatch(line):
                continue
            if line == "# automatically detected:":
                continue
            if line.startswith(
                ("pkginfo =", "signature =", "script =")
            ):
                problems.append(
                    f"apk meta reserved line in .PKGINFO: {line!r}"
                )
                continue
            match = re.fullmatch(r"([a-z][a-z0-9_]*) = (.*)", line)
            if match is None:
                problems.append(f"apk meta line malformed: {line!r}")
                continue
            key, value = match.groups()
            if key in ("pkgname", "pkgver", "arch"):
                if key in fields:
                    problems.append(f"apk meta duplicate field {key!r}")
                    continue
                fields[key] = value.strip()
        for key, value in (
            ("pkgname", parsed["name"]),
            ("pkgver", f"{parsed['version']}-r{parsed['release']}"),
        ):
            if fields.get(key) != value:
                problems.append(
                    f"apk meta identity {key} is not {value!r}: "
                    f"{fields.get(key)!r}"
                )
        if fields.get("arch") not in APK_ARCHES:
            problems.append(
                f"apk meta identity arch is not modelled: "
                f"{fields.get('arch')!r}"
            )
        return problems
    # flatpak: filename is
    # <app-id>-<build-version>[-<release>].flatpak; meta
    # leads with the imported ref and carries the app
    # metadata name. The ref is the first line exactly: a
    # ref line inside the metadata is a second ref, never
    # the identity.
    bundle = flatpak_bundle_parts(name)
    if bundle is None:
        return problems + [
            f"binary filename does not name a flatpak identity: {name!r}"
        ]
    app_id = bundle[0]
    refs = [line[4:] for line in lines if line.startswith("ref=")]
    names = [line[5:] for line in lines if line.startswith("name=")]
    if len(refs) != 1 or not lines or not lines[0].startswith("ref="):
        problems.append(f"flatpak meta ref lines: {refs!r}")
    else:
        parts = refs[0].split("/")
        if (
            len(parts) != 4
            or parts[0] not in ("app", "runtime")
            or parts[1] != app_id
            or not parts[2]
            or not parts[3]
            or any(
                char.isspace()
                or ord(char) < 0x20
                or ord(char) == 0x7F
                for char in refs[0]
            )
        ):
            problems.append(
                f"flatpak meta ref does not name {app_id!r}: {refs[0]!r}"
            )
    if names != [app_id]:
        problems.append(
            f"flatpak meta identity name is not {app_id!r}: {names!r}"
        )
    return problems



def _meta_drop_key(fmt, line):
    """Waiver key for a correctly shaped build-specific line.

    The meta-drop waiver is scoped to the modelled shape,
    like the deb checksum-row waiver: a builddate that is
    not a number, an empty packager, a datahash that is
    not a sha256, or an Installed-Size that is not a size
    is evidence and compares as written, never drops by
    prefix alone. None when the line is not waived.
    """
    if fmt == "deb":
        match = re.fullmatch(
            r"([A-Za-z][A-Za-z0-9-]*): ?([0-9]{1,19})", line)
        if match is not None and canonical_deb_field(
                match.group(1)) == "Installed-Size":
            return "installed-size"
        return None
    if fmt in ("arch", "apk"):
        match = re.fullmatch(
            r"(builddate|packager|datahash) = (.+)", line)
        if match is None:
            return None
        key, value = match.groups()
        if key == "datahash" and fmt != "apk":
            return None
        if key == "builddate" and not re.fullmatch(
                r"[0-9]{1,19}", value):
            return None
        if key == "datahash" and not re.fullmatch(
                r"[0-9a-f]{64}", value):
            return None
        if key == "packager" and (
                len(value) > 128
                or value != value.strip()
                or any(ord(char) < 0x20 or ord(char) == 0x7F
                       for char in value)):
            return None
        return key
    return None


def normalized_format_meta(fmt, text, stamp=None, own_names=None):
    """Meta text minus build-specific lines and stamp.

    The deb/arch/apk framing header reduces to its mode and
    uid/gid: its length and digest cover the primary
    segment including the build-specific lines dropped
    here (deb
    Installed-Size, arch/apk builddate/packager, apk
    datahash/Generated-by), so keeping
    them would diff exactly what the drop allows. The
    segment itself and the evidence lines compare as
    written; a malformed header compares verbatim and
    diffs through the identity problems. The verified
    scheduler stamp drops from the modelled identity
    lines only (arch pkgver and dependency EVRs pinned
    at the package version, deb Version and own-name (= version)
    dependencies); an unverified stamp compares exact
    and diffs rather than hiding.
    """
    if fmt in ("deb", "arch", "apk"):
        first, separator, rest = text.partition("\n")
        header_re = {
            "deb": (r"Control-Meta: [0-9]+ ([0-7]{4} [0-9]+ [0-9]+) "
                    r"[0-9a-f]{64}",
                    "Control-Meta: {}"),
            "arch": (r"pkginfo = [0-9]+ ([0-7]{4} [0-9]+ [0-9]+) "
                     r"[0-9a-f]{64}",
                     "pkginfo = {}"),
            "apk": (r"pkginfo = [0-9]+ ([0-7]{4} [0-9]+ [0-9]+) "
                    r"[0-9a-f]{64}",
                    "pkginfo = {}"),
        }[fmt]
        match = re.fullmatch(header_re[0], first)
        if match is not None and separator:
            text = header_re[1].format(match.group(1)) + "\n" + rest
    # Only the first correctly shaped line per waived key
    # drops: a duplicate is unmodelled evidence and
    # compares as written.
    dropped = set()
    lines = []
    for line in text.splitlines():
        key = _meta_drop_key(fmt, line)
        if key is not None and key not in dropped:
            dropped.add(key)
            continue
        if (fmt == "arch" and ARCH_GENERATED_RE.fullmatch(line)) \
                or (fmt == "apk"
                    and APK_GENERATED_RE.fullmatch(line)):
            # makepkg/abuild emit at most one of each
            # generated-by line; a duplicate compares as
            # written.
            generated = " ".join(line.split()[:3])
            if ("generated", generated) not in dropped:
                dropped.add(("generated", generated))
                continue
        if fmt in ("arch", "apk") and not line.strip():
            continue
        lines.append(line)
    if stamp is None or release_incarnation(stamp)[0] is None:
        return "\n".join(lines)
    if fmt == "arch":
        pkgname = next(
            (line[len("pkgname = "):] for line in lines
             if line.startswith("pkgname = ")),
            None,
        )
        pkgver = next(
            (line[len("pkgver = "):] for line in lines
             if line.startswith("pkgver = ")),
            None,
        )
        if pkgver is None or "-" not in pkgver:
            return "\n".join(lines)
        version, _dash, pkgrel = pkgver.rpartition("-")
        # The pkgrel slot drops when it is the verified
        # stamp or the plain recipe pkgrel stock leaves
        # (parity-compat divergence, obs-build#984); the
        # meta validator already pinned pkgver to the
        # filename, and compare() pins the engine to the
        # stamp. An incarnation-shaped stranger compares
        # exact.
        if pkgrel != stamp and \
                release_incarnation(pkgrel)[0] is not None:
            return "\n".join(lines)
        out = []
        for line in lines:
            if line == f"pkgver = {pkgver}":
                line = f"pkgver = {version}-incarnation"
            elif (
                match := re.fullmatch(
                    r"(depend|optdepend|provides|conflict|replaces)"
                    r" = ([^=<> ]+)(>=|<=|>|<|=)"
                    + re.escape(version)
                    + r"-(\d+(?:\.\d+)?)(: .*)?",
                    line,
                )
            ) is not None and match.group(4) == pkgrel and (
                match.group(2) == pkgname
                or match.group(2) in (own_names or ())
            ):
                # Pins at the package version carry the
                # pkgrel slot (own-name, split sibling, or
                # an external pin coinciding with it); a
                # plain or verified-stamp slot drops with
                # pkgver's, on either arm, so identical
                # external pins stay identical.
                line = (
                    line[: match.start(4)]
                    + "incarnation"
                    + (match.group(5) or "")
                )
            out.append(line)
        return "\n".join(out)
    if fmt == "deb":
        fields = {}
        for line in lines:
            match = re.fullmatch(
                r"([A-Za-z][A-Za-z0-9-]*): ?(.*)", line)
            if match is not None:
                fields.setdefault(
                    canonical_deb_field(match.group(1)),
                    match.group(2).strip(),
                )
        version = fields.get("Version", "")
        package = fields.get("Package")
        if not version.endswith(f"+{stamp}"):
            return "\n".join(lines)
        base = version[: -len(stamp) - 1]
        spellings = {version, re.sub(r"^[0-9]+:", "", version)}
        out = []
        for line in lines:
            match = re.fullmatch(
                r"([A-Za-z][A-Za-z0-9-]*): ?(.*)", line)
            key = (
                canonical_deb_field(match.group(1))
                if match is not None else None
            )
            if key == "Version" and match.group(2).strip() == version:
                line = f"{match.group(1)}: {base}+incarnation"
            elif package and key in (
                "Depends", "Pre-Depends", "Recommends",
                "Suggests", "Enhances", "Conflicts",
                "Breaks", "Replaces", "Provides",
            ):
                for spelling in spellings:
                    # Token boundary before the package name:
                    # a lib<package> sibling at the stamped
                    # version is not the own-name dependency.
                    replacement = (
                        f"{package} (= "
                        f"{spelling[: -len(stamp) - 1]}"
                        f"+incarnation)"
                    )
                    line = re.sub(
                        r"(?<![A-Za-z0-9+.-])"
                        + re.escape(f"{package} (= {spelling})"),
                        lambda _match: replacement,
                        line,
                    )
            out.append(line)
        return "\n".join(out)
    return "\n".join(lines)


# The one evidence-shape boundary: every rpm evidence kind is
# validated through here before comparison, with the rpm
# filename, snapshot package, and the arm's selected main
# Name variant as context, so a new kind cannot compare
# verbatim without a declared shape.
EVIDENCE_VALIDATORS = {
    "meta": lambda text, filename, package, main_name=None,
    repro_epoch=None: (
        meta_problems(text, filename, package, main_name,
                      repro_epoch),
        text,
    ),
    # Payload shape does not read the selected main
    # variant; adapt the shared callback signature here.
    "payload": lambda text, filename, package, main_name=None,
    repro_epoch=None: (
        payload_problems_and_rows(text, filename, package,
                                  repro_epoch)
    ),
}


# Build-log stage sections in execution order. An Executing
# line naming anything else is unmodelled log evidence.
LOG_SECTIONS = {
    "%mkbuilddir": 0,
    "%prep": 1,
    "%generate_buildrequires": 2,
    "%build": 3,
    "%install": 4,
    "%check": 5,
    "%clean": 6,
    "rmbuild": 7,
}
# %doc/%license run per subpackage during packaging, after
# %install and interleaved with the Wrote lines: they repeat
# (one per subpackage carrying docs) and carry no single
# stage order, so they validate by placement -- after
# %install, before %clean/rmbuild -- not by LOG_SECTIONS
# order or uniqueness.
PACKAGING_SECTIONS = {"%doc", "%license"}


def rpm_log_markers(text, package, arm="engine", listed=None):
    """(canonical stage markers, shape problems) for one log.

    Markers compare across arms; the sequence itself must
    also be a plausible build: one started first, sections
    in execution order, Wrote lines naming this package's
    rpms, and exactly one terminal marker last. A marker
    line without the obs-build elapsed prefix, or naming
    another package's spec, is shaped garbage, not a stage.
    """
    spec = f"{source_package(package)}.spec"
    markers = []
    problems = []
    current_section = None
    buildreqs_intermediates = 0
    for raw in text.splitlines():
        prefix = re.match(r"^\[\s*[0-9]+s\]\s?", raw)
        line = raw[prefix.end():] if prefix else raw

        def marker(name):
            if not prefix:
                problems.append(
                    f"log marker lacks the elapsed prefix: {raw!r}"
                )
            markers.append(name)

        # An init refusal logs the generic recipe name before
        # the spec is resolved; both spellings are the marker.
        # Any other spec named in a stage line is not this
        # package's build.
        stage = re.search(
            r'(started|finished|failed) "build ([^"]+)"', line
        )
        building = re.search(r"----- building (\S+)", line)
        if stage:
            if stage.group(2) in (spec, "recipe"):
                marker(stage.group(1))
            else:
                problems.append(
                    f"log stage names another spec: {raw!r}"
                )
        elif building:
            if building.group(1) in (spec, "recipe"):
                marker("building")
            else:
                problems.append(
                    f"log building line names another spec: {raw!r}"
                )
        else:
            section = re.search(r"Executing\((%?[A-Za-z0-9_]+)\):", line)
            wrote = re.search(r"^Wrote:\s+(\S+)$", line.strip())
            if section:
                if section.group(1) in LOG_SECTIONS or \
                        section.group(1) in PACKAGING_SECTIONS:
                    current_section = section.group(1)
                    marker(f"section {section.group(1)}")
                else:
                    problems.append(
                        f"log section is unmodelled: {raw!r}"
                    )
            elif wrote:
                basename = Path(wrote.group(1)).name
                if basename.endswith(".buildreqs.nosrc.rpm") and \
                        binary_name_ok(
                            basename.replace(
                                ".buildreqs.nosrc.rpm", ".src.rpm"
                            ),
                            package,
                        ):
                    # The stock dynamic-buildrequires stage
                    # writes this intermediate, then removes
                    # it; it is not a produced binary. Waive
                    # it only there: stock arm, elapsed
                    # prefix present, inside
                    # %generate_buildrequires, exactly once.
                    # Any other occurrence stays log
                    # evidence, never silently discarded.
                    buildreqs_intermediates += 1
                    if arm != "stock" or not prefix or \
                            current_section != \
                            "%generate_buildrequires" or \
                            buildreqs_intermediates != 1:
                        problems.append(
                            "log Wrote buildreqs intermediate "
                            "outside the stock "
                            "%generate_buildrequires stage: "
                            f"{raw!r}"
                        )
                elif binary_name_ok(
                    basename, package, listed=listed
                ) and basename.endswith(".rpm"):
                    marker(f"wrote {basename}")
                else:
                    problems.append(
                        f"log Wrote line names another rpm: {raw!r}"
                    )
            elif "RPM build errors:" in line:
                marker("rpm-build-errors")
    if markers:
        terminals = [
            name for name in markers if name in ("finished", "failed")
        ]
        if markers[0] != "started" or markers.count("started") != 1:
            problems.append("log markers do not start with one started")
        if len(terminals) != 1 or markers[-1] not in (
            "finished",
            "failed",
        ):
            problems.append("log markers lack one terminal marker last")
        if markers.count("building") > 1:
            problems.append("log markers duplicate building")
        if "building" in markers and markers.index("building") != 1:
            problems.append("log building marker is out of place")
        section_order = [
            LOG_SECTIONS[name.split(" ", 1)[1]]
            for name in markers
            if name.startswith("section ")
            and name.split(" ", 1)[1] in LOG_SECTIONS
        ]
        packaging_at = [
            index for index, name in enumerate(markers)
            if name.startswith("section ")
            and name.split(" ", 1)[1] in PACKAGING_SECTIONS
        ]
        for index in packaging_at:
            before = [
                name for name in markers[:index]
                if name.startswith("section ")
            ]
            if "section %install" not in before or any(
                name in ("section %clean", "section rmbuild")
                for name in before
            ) or (
                # Packaging follows %check where the build
                # runs one; a packaging section before it is
                # not this build's stage sequence.
                "section %check" in markers
                and "section %check" not in before
            ):
                problems.append(
                    "log packaging section is out of place: "
                    f"{markers[index]!r}"
                )
        wrote_at = [
            index for index, name in enumerate(markers)
            if name.startswith("wrote ")
        ]
        if wrote_at and any(
            index > max(wrote_at) for index in packaging_at
        ):
            # Packaging runs before the subpackage it
            # documents is written; after the last Wrote
            # line there is no subpackage left to package.
            problems.append(
                "log packaging section follows the last Wrote line"
            )
        if listed is not None:
            # One %doc and one %license per subpackage at
            # most: repeats past the listed binary count are
            # shaped log evidence.
            binaries = sum(
                1 for name in listed
                if (parse_rpm_filename(name) or {}).get("src")
                is False
            )
            for section in PACKAGING_SECTIONS:
                if markers.count(f"section {section}") > binaries:
                    problems.append(
                        f"log {section} sections exceed the "
                        "listed binary rpms"
                    )
        # That one repeated stock two-pass prefix is the
        # modelled two-stage shape; anything else
        # duplicated or out of order refuses.
        gen_prefix = [
            LOG_SECTIONS[name]
            for name in STOCK_TWO_PASS_SECTIONS
        ]
        collapsed = section_order
        if arm == "stock" and \
                section_order[:2 * len(gen_prefix)] \
                == gen_prefix * 2:
            collapsed = section_order[len(gen_prefix):]
        if collapsed != sorted(set(collapsed)):
            problems.append("log section markers are duplicated or "
                            "out of order")
        wrote = [name for name in markers if name.startswith("wrote ")]
        if len(wrote) != len(set(wrote)):
            problems.append("log Wrote markers are duplicated")
        # Wrote lines are the packaging step: after %install,
        # and no build section follows them except the
        # obs-build rmbuild cleanup. A Wrote before the build
        # or a section after packaging is not this build.
        if wrote:
            first_wrote = min(
                markers.index(name) for name in wrote
            )
            if "section %install" in markers and markers.index(
                "section %install"
            ) > first_wrote:
                problems.append("log Wrote markers precede %install")
            if any(
                name.startswith("section ")
                and name != "section rmbuild"
                and name.split(" ", 1)[1] not in PACKAGING_SECTIONS
                for name in markers[first_wrote:]
            ):
                problems.append("log section markers follow Wrote")
        if markers.count("rpm-build-errors") > 1 or (
            "rpm-build-errors" in markers
            and terminals != ["failed"]
        ):
            problems.append("log rpm-build-errors marker is out of place")
    return markers, problems


def format_log_markers(text, package, backend):
    """(markers, problems) for a non-rpm backend log.

    Same sequence discipline as the rpm markers: one
    started first, building second, wrote markers naming
    this package's modelled artifacts, one terminal last,
    and every marker line carrying the obs-build elapsed
    prefix. The raw sequence keeps a missing building
    marker missing (the stock preinstallimage shape);
    whether that is absence is judged per arm in
    compare(), and the cross-arm supply is
    canonical_markers'. Artifact markers cover each
    format's own completion line (dpkg-deb building
    package, makepkg Finished making, abuild Create,
    flatpak Exporting; kiwi and preinstallimage write
    none); a completion line naming another package is
    shaped garbage, not a stage.
    """
    recipe = recipe_name(backend, package)
    markers = []
    problems = []
    for raw in text.splitlines():
        prefix = re.match(r"^\[\s*[0-9]+s\]\s?", raw)
        line = raw[prefix.end():] if prefix else raw

        def marker(name):
            if not prefix:
                problems.append(
                    f"log marker lacks the elapsed prefix: {raw!r}"
                )
            markers.append(name)

        # An init refusal logs the generic recipe name before
        # the recipe is resolved: the engine's init-failure
        # path is backend-agnostic, so non-rpm logs carry
        # the same generic spelling rpm logs. Both
        # spellings are the marker; any other recipe named in
        # a stage line is not this package's build.
        stage = re.search(
            r'(started|finished|failed) "build ([^"]+)"', line
        )
        building = re.search(r"----- building (\S+)", line)
        if stage:
            if stage.group(2) in (recipe, "recipe"):
                marker(stage.group(1))
            else:
                problems.append(
                    f"log stage names another recipe: {raw!r}"
                )
            continue
        if building:
            if building.group(1) in (recipe, "recipe"):
                marker("building")
            else:
                problems.append(
                    f"log building line names another recipe: {raw!r}"
                )
            continue
        section = re.search(r"Executing\((%?[A-Za-z0-9_]+)\):", line)
        deb = re.search(r"dpkg-deb: building package '([^']+)'", line)
        arch = re.search(r"Finished making:\s+(\S+)(?:\s|$)", line)
        flatpak = re.search(r"^Exporting\s+(\S+)", line.strip())
        apk = re.search(
            r"Create\s+(\S+\.apk)(?:\s|$)", line.strip())
        if section:
            if section.group(1) in LOG_SECTIONS:
                marker(f"section {section.group(1)}")
            else:
                problems.append(
                    f"log section is unmodelled: {raw!r}"
                )
        elif deb and backend == "deb":
            # dpkg-deb names the binary package, not the
            # .deb filename; the wrote marker carries the
            # package so presence can pair it with the
            # listed artifact's package part.
            if deb.group(1) == package or deb.group(1).startswith(
                f"{package}-"
            ):
                marker(f"wrote {deb.group(1)}")
            else:
                problems.append(
                    f"log dpkg-deb line names another package: {raw!r}"
                )
        elif arch and backend == "arch":
            if arch.group(1) == package or arch.group(1).startswith(
                f"{package}-"
            ):
                marker(f"wrote {arch.group(1)}")
            else:
                problems.append(
                    f"log makepkg line names another package: {raw!r}"
                )
        elif apk and backend == "apk":
            parsed = parse_apk_filename(apk.group(1))
            if parsed is not None and (
                parsed["name"] == package
                or parsed["name"].startswith(f"{package}-")
            ):
                marker(f"wrote {parsed['name']}")
            else:
                problems.append(
                    f"log abuild line names another package: {raw!r}"
                )
        elif flatpak and backend == "flatpak":
            if flatpak.group(1) == FLATPAK_APP_IDS.get(package):
                marker(f"wrote {flatpak.group(1)}")
            else:
                problems.append(
                    f"log Exporting line names another app: {raw!r}"
                )
    if markers:
        terminals = [
            name for name in markers if name in ("finished", "failed")
        ]
        if markers[0] != "started" or markers.count("started") != 1:
            problems.append("log markers do not start with one started")
        if len(terminals) != 1 or markers[-1] not in (
            "finished",
            "failed",
        ):
            problems.append("log markers lack one terminal marker last")
        if markers.count("building") > 1:
            problems.append("log markers duplicate building")
        if "building" in markers and markers.index("building") != 1:
            problems.append("log building marker is out of place")
        wrote = [name for name in markers if name.startswith("wrote ")]
        if len(wrote) != len(set(wrote)):
            problems.append("log wrote markers are duplicated")
    return markers, problems


def log_markers(text, package, backend="rpm", arm="engine",
                listed=None):
    if backend == "rpm":
        return rpm_log_markers(text, package, arm, listed)
    return format_log_markers(text, package, backend)


def file_digest(path):
    """Hex digest, or None when the file cannot be read."""
    digest = hashlib.sha256()
    try:
        with os.fdopen(_open_regular(path), "rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
    except (OSError, ValueError):
        return None
    return digest.hexdigest()


def _looks_like_tar_block(block):
    """A first tar block: zero block or valid header checksum."""
    if len(block) < 512:
        return False
    if not any(block[:512]):
        return True
    # tarfile's own number-field parser: recognition
    # must match tarfile acceptance exactly (base-256
    # signs, whitespace set, empty as zero) or a crafted
    # header is invisible here and parsed there.
    try:
        stored = tarfile.nti(block[148:156])
    except Exception:
        return False
    unsigned = sum(block[:148]) + 8 * 0x20 + sum(block[156:512])
    signed = sum(
        byte if byte < 128 else byte - 256
        for byte in block[:148] + block[156:512]) + 8 * 0x20
    return stored in (unsigned, signed)


def _sparse_record_name(records):
    """GNU.sparse.name value when sparse records present."""
    if not records or not any(
            keyword.startswith(b"GNU.sparse.")
            for keyword, _ in records):
        return None
    names = [value for keyword, value in records
             if keyword == b"GNU.sparse.name"]
    return names[-1].decode("utf-8", "surrogateescape") \
        if names else ""

class _CcacheMetadataTooLarge(Exception):
    """Extended-header metadata passed its bound."""


class _CcacheSparseHeader(Exception):
    """A sparse-encoded entry, refused at its header."""

    def __init__(self, name):
        super().__init__(name)
        self.name = name


class _CcacheTarReader:
    """Seekable reader capping extended-header metadata.

    tarfile materializes a whole PAX/GNU longname/
    longlink payload (and sparse maps/extensions)
    before yielding the member it describes, so
    counting pax_headers after the fact refuses only
    after the allocation (and longname/longlink never
    appear there). This reader inspects each 512-byte
    header block tarfile reads and refuses before the
    payload is read: a sparse entry at its header, an
    extended header over the per-header cap (record/
    field-count parse structures amplify payload
    bytes, so the cumulative bound alone does not
    bound one header's parse), or cumulative
    extended-header sizes over the bound. A PAX
    payload carrying GNU.sparse records is refused as
    it is read, before tarfile parses a sparse map
    from the member data area (shape-counting data
    blocks cannot tell map blocks from headers).
    """

    # One extended header legitimately carries a name
    # (<=1024), linkpath, and scalar fields; 1MiB is
    # orders past that and bounds record-count parse
    # amplification to a small transient.
    MAX_HEADER_BYTES = tar_model.MAX_TAR_HEADER_BYTES

    def __init__(self, archive_file, limit):
        self._file = archive_file
        self._limit = limit
        self._metadata = 0
        self._payload_remaining = 0
        self._payload = bytearray()
        self.last_header = b""

    def read(self, size=-1):
        offset = self._file.tell()
        data = self._file.read(size)
        if size == 512 and offset % 512 == 0:
            # Short and empty reads included: a partial
            # garbage block or a missing terminator is
            # judged against the zero-block end below.
            self.last_header = data
        if self._payload_remaining:
            chunk = data[:self._payload_remaining]
            self._payload_remaining -= len(chunk)
            self._payload += chunk
            if not self._payload_remaining:
                name = _sparse_record_name(
                    tar_model.pax_record_list(bytes(self._payload)))
                self._payload = bytearray()
                if name is not None:
                    raise _CcacheSparseHeader(name)
            return data
        if size == 512 and offset % 512 == 0 \
                and _looks_like_tar_block(data) \
                and data[156:157] == b"S":
            raise _CcacheSparseHeader(
                data[:100].split(b"\x00")[0].decode(
                    "utf-8", "surrogateescape"))
        if size == 512 and offset % 512 == 0 \
                and _looks_like_tar_block(data) \
                and data[156:157] in b"xgLKX":
            try:
                header_size = tarfile.nti(data[124:136])
            except Exception:
                header_size = 0
            if header_size < 0 \
                    or header_size > self.MAX_HEADER_BYTES:
                raise _CcacheMetadataTooLarge
            self._metadata += header_size
            if self._metadata > self._limit:
                raise _CcacheMetadataTooLarge
            if data[156:157] in b"xgX":
                self._payload_remaining = \
                    -(-header_size // 512) * 512
                self._payload = bytearray()
        return data

    def seek(self, offset, whence=0):
        self._payload_remaining = 0
        self._payload = bytearray()
        return self._file.seek(offset, whence)

    def tell(self):
        return self._file.tell()

    def readable(self):
        return True

    def seekable(self):
        return True


def ccache_archive_problems(snap):
    """Shape errors in files/_ccache.tar; absent is no problem.

    The archive is cache run state, compared by presence in
    the binary list; per arm it must still be the archive
    stock and the engine write, to the same shape the engine
    validator applies at init: a bounded plain tar of plain
    relative entries, no duplicates, no sparse encoding, no
    reserved sentinel/names scratch, an exact sccache type
    marker, and at least one regular-file cache entry beside
    the marker. Garbage identical in both arms is broken
    evidence, not parity.
    """
    if "_ccache.tar" not in snap["binaries"]:
        return []
    path = snap["dir"] / "files" / "_ccache.tar"
    # Bounds match the engine archive validator: file size
    # checked before parsing, entries counted while streaming
    # (never loaded whole), so a real large cache archive is
    # neither false-failed nor a memory hazard.
    max_archive_bytes = 8 * 1024 * 1024 * 1024
    max_entry_bytes = 1536 * 1024 * 1024
    max_entries = 2_000_016
    reserved = (".buildcrab-valid", ".buildcrab-valid.names")
    try:
        # The one regular-file open every snapshot read goes
        # through: a FIFO or symlink at files/_ccache.tar is
        # malformed evidence, never a blocked read or a
        # followed link. Size is judged on that descriptor
        # and the same open file feeds the tar reader.
        with os.fdopen(_open_regular(path), "rb") as archive_file:
            if os.fstat(archive_file.fileno()).st_size \
                    > max_archive_bytes:
                return ["_ccache.tar is over the cache archive size bound"]
            # name -> is_dir, or None for an implied
            # ancestor directory (engine validator shape).
            seen = {}
            marker = None
            cache_entries = 0
            count = 0
            total_size = 0
            metadata = 0
            ccache_reader = _CcacheTarReader(
                archive_file, MAX_EVIDENCE_BYTES)
            with tarfile.open(
                    fileobj=ccache_reader,
                    mode="r:") as archive:
                for member in archive:
                    count += 1
                    if count > max_entries:
                        return ["_ccache.tar carries too many entries"]
                    # Extended-header metadata applied per
                    # member is bounded cumulatively in
                    # encoded bytes (a global header counts
                    # once on disk but applies to every
                    # member); the reader cap bounds the
                    # on-disk payload before materialization.
                    # Per-entry overhead is charged too:
                    # retained dict entries cost an order
                    # more than their counted bytes.
                    metadata += sum(
                        512
                        + len(key.encode(
                            "utf-8", "surrogatepass"))
                        + len(value.encode(
                            "utf-8", "surrogatepass"))
                        for key, value
                        in member.pax_headers.items())
                    if metadata > MAX_EVIDENCE_BYTES:
                        return [
                            "_ccache.tar metadata is over the "
                            "evidence byte bound"]
                    # Plain/sparse/mode shape first, before
                    # the root-entry skip: a symlink named
                    # ./ is not the stock root directory.
                    if member.type == tarfile.GNUTYPE_SPARSE or any(
                            key.startswith("GNU.sparse")
                            for key in member.pax_headers):
                        return [f"_ccache.tar entry is sparse-encoded: {member.name!r}"]
                    if member.type not in (
                            tarfile.REGTYPE, tarfile.AREGTYPE,
                            tarfile.DIRTYPE):
                        return [f"_ccache.tar entry is not plain: {member.name!r}"]
                    if not member.name:
                        return ["_ccache.tar entry has an empty name"]
                    mode = member.mode
                    usable = (mode & 0o700 == 0o700 if member.isdir()
                              else mode & 0o400 == 0o400)
                    if not usable or mode & 0o7000:
                        return [
                            f"_ccache.tar entry mode is not usable "
                            f"cache content: {member.name!r} {mode:o}"]
                    total_size += member.size
                    if total_size > max_entry_bytes:
                        return [
                            "_ccache.tar entries total over the "
                            "cache entry byte bound"]
                    name = member.name
                    while name.startswith("./"):
                        name = name[2:]
                    if name in ("", "."):
                        if member.isfile():
                            return [
                                f"_ccache.tar entry is a file naming "
                                f"a directory: {member.name!r}"]
                        continue
                    if member.isfile() and name.endswith("/"):
                        return [
                            f"_ccache.tar entry is a file naming "
                            f"a directory: {member.name!r}"]
                    name = name.rstrip("/")
                    parts = name.split("/")
                    if name.startswith("/") or any(
                            part in ("", ".", "..") for part in parts):
                        return [f"_ccache.tar entry escapes the cache: {name!r}"]
                    if any(len(part.encode()) > 255 for part in parts):
                        return [
                            f"_ccache.tar entry component is over "
                            f"255 bytes: {name!r}"]
                    if len(name.encode()) > 1024:
                        return [
                            f"_ccache.tar entry name is over "
                            f"1024 bytes: {name!r}"]
                    # Order-symmetric conflicts, as the
                    # engine validator: a repeated name, or
                    # an entry under an earlier file,
                    # refuses; an explicit directory after
                    # its contents is ordinary tar shape.
                    if name in seen and not (
                            seen[name] is None and member.isdir()):
                        return [f"_ccache.tar entry repeats a name: {name!r}"]
                    for depth in range(1, len(parts)):
                        ancestor = "/".join(parts[:depth])
                        if seen.get(ancestor) is False:
                            return [
                                f"_ccache.tar entry sits under "
                                f"file entry {ancestor!r}: {name!r}"]
                        seen.setdefault(ancestor, None)
                    seen[name] = member.isdir()
                    if any(name == scratch or name.startswith(scratch + "/")
                           for scratch in reserved):
                        return [
                            f"_ccache.tar entry uses a reserved name: {name!r}"]
                    if name == ".build.ccache.type":
                        if member.isfile():
                            handle = archive.extractfile(member)
                            # Bounded read; exactness is judged on the
                            # whole marker, padding included.
                            marker = handle.read(9) if handle else None
                    elif name.startswith(".build.ccache.type/"):
                        return [
                            f"_ccache.tar entry sits under the type marker: "
                            f"{name!r}"]
                    elif member.isfile():
                        cache_entries += 1
                # tarfile stops at a non-zero header block
                # with a bad checksum as if it were the end
                # of archive; that terminator hides whatever
                # follows and is unreadable evidence, not a
                # clean end.
                if ccache_reader.last_header != b"\x00" * 512:
                    return ["_ccache.tar ends at an invalid "
                            "header block"]
                # tarfile stops at the first end-of-archive
                # block; the second full zero block must
                # follow before optional record padding, as
                # on the source-tarball path: truncation
                # between the blocks, or inside the second,
                # is not a complete archive. The tail is
                # judged through the reader tarfile read
                # through, never the raw file position.
                second = b""
                while len(second) < 512:
                    chunk = ccache_reader.read(512 - len(second))
                    if not chunk:
                        break
                    second += chunk
                if second != b"\x00" * 512:
                    return ["_ccache.tar ends before the second "
                            "end-of-archive block"]
                # What follows the end blocks is record
                # padding only: non-zero tail bytes are
                # garbage or a concatenated second archive,
                # broken evidence like the source path.
                while True:
                    tail = ccache_reader.read(65536)
                    if not tail:
                        break
                    if tail.strip(b"\x00"):
                        return ["_ccache.tar carries trailing "
                                "garbage after the archive"]
    except _CcacheSparseHeader as error:
        return [f"_ccache.tar entry is sparse-encoded: "
                f"{error.name!r}"]
    except _CcacheMetadataTooLarge:
        return ["_ccache.tar metadata is over the "
                "evidence byte bound"]
    except (OSError, ValueError, EOFError, OverflowError,
            RecursionError, tarfile.TarError) as error:
        return [f"_ccache.tar is not a readable tar: {error!r}"]
    problems = []
    if marker not in (b"sccache", b"sccache\n"):
        problems.append("_ccache.tar lacks the sccache type marker")
    if not cache_entries:
        problems.append("_ccache.tar carries no cache entries")
    return problems


def normalized_makepkg_conf(text):
    """makepkg.conf with the worker host dropped.

    Stock renders PACKAGER from the worker hostname, which
    differs between the sequential arms when the worker
    container is recreated; the modelled shape is exact
    otherwise. A malformed file compares verbatim and
    diffs.
    """
    lines = text.splitlines()
    if len(lines) != 4 or not text.endswith("\n"):
        return text
    match = re.fullmatch(
        r'PACKAGER="([^"<>\s]+) <abuild@\1>"', lines[3])
    if match is None:
        return text
    lines[3] = 'PACKAGER="host <abuild@host>"'
    return "\n".join(lines) + "\n"


_RFC2822_MONTHS = {
    name: index + 1
    for index, name in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
         "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"))
}


def _rfc2822_date_ok(text):
    """A real RFC 2822 date, weekday consistent."""
    match = re.fullmatch(
        r"(Mon|Tue|Wed|Thu|Fri|Sat|Sun), ([0-9]{2}) "
        r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) "
        r"([0-9]{4}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) "
        r"([+-])([0-9]{2})([0-9]{2})",
        text,
    )
    if match is None:
        return False
    weekday, day, month, year, hour, minute, second = \
        match.groups()[:7]
    offset_hour, offset_minute = match.groups()[8:]
    if int(hour) > 23 or int(minute) > 59 \
            or int(second) > 60 \
            or int(offset_hour) > 23 or int(offset_minute) > 59:
        return False
    try:
        date = datetime.date(
            int(year), _RFC2822_MONTHS[month], int(day))
    except ValueError:
        return False
    return date.strftime("%a") == weekday


def _changelog_rest_ok(rest):
    """Distribution/urgency tail of a changelog header."""
    return rest == "" or re.fullmatch(
        r" [A-Za-z0-9][A-Za-z0-9.+-]*"
        r"(?:; urgency=(?:low|medium|high|emergency|critical))?",
        rest,
    ) is not None


def _fake_entry_header(line, prefix, package, base, stamp):
    """Normalized debtransform fake-entry header or None."""
    head = f"{prefix}{package} ({base}+{stamp})"
    if not line.startswith(head):
        return None
    rest = line[len(head):]
    if not _changelog_rest_ok(rest):
        return None
    return f"{prefix}{package} ({base}+incarnation){rest}"


def _fake_entry_trailer(line, prefix):
    """Normalized debtransform fake-entry trailer or None.

    The trailer is the exact debtransform identity with
    an RFC 2822 date; only the date normalizes.
    """
    head = f"{prefix}-- debtransform <build@opensuse.org>  "
    if not line.startswith(head):
        return None
    if not _rfc2822_date_ok(line[len(head):]):
        return None
    return head + "<normalized>"


def _changelog_entry_header_ok(line, prefix, package):
    """An unstamped changelog entry header for package."""
    match = re.fullmatch(
        re.escape(prefix + package) + r" \(([^)]+)\)(.*)", line)
    if match is None:
        return False
    parts = _deb_version_parts(match.group(1))
    return parts is not None and parts[1] is None \
        and _changelog_rest_ok(match.group(2))


def normalized_changelog_bytes(data, package, base, stamp):
    """Changelog bytes with the fake entry normalized.

    The modelled shape is the exact debtransform fake
    entry at the top (stamped header, bullet, dated
    trailer) over an unstamped entry for the package;
    only the header stamp and trailer date change.
    Anything else returns None and compares exact.
    """
    if not data.endswith(b"\n"):
        return None
    chunks = data.split(b"\n")
    if len(chunks) < 8:
        return None
    try:
        lines = [chunk.decode("ascii") for chunk in chunks[:7]]
    except UnicodeDecodeError:
        return None
    header = _fake_entry_header(lines[0], "", package, base, stamp)
    trailer = _fake_entry_trailer(lines[4], " ")
    if header is None or trailer is None:
        return None
    if lines[1] != "" \
            or lines[2] != "  * version number update by debtransform" \
            or lines[3] != "" or lines[5] != "":
        return None
    if not _changelog_entry_header_ok(lines[6], "", package):
        return None
    normalized = [
        header.encode("ascii"), b"", chunks[2], b"",
        trailer.encode("ascii"), b"",
    ]
    return b"\n".join(normalized + chunks[6:])


def _gzip_decompress_bounded(data, limit):
    """One gzip member decompressed, bounded, or ValueError.

    Trailing garbage and concatenated members refuse:
    the modelled gzip evidence is a single member.
    """
    decompressor = zlib.decompressobj(31)
    try:
        out = decompressor.decompress(data, limit + 1)
    except zlib.error as error:
        raise ValueError(f"gzip content is unreadable: {error!r}") \
            from error
    if len(out) > limit:
        raise ValueError(f"gzip content expands over {limit} bytes")
    if not decompressor.eof:
        raise ValueError("gzip content is truncated")
    if decompressor.unused_data or decompressor.unconsumed_tail:
        raise ValueError(
            "gzip content carries trailing or concatenated data")
    return out


# Deb822 checksum fields and their digest hex lengths:
# Files carries md5 rows, Checksums-* its named digest.
CHECKSUM_FIELD_HEX = {
    "Files": 32,
    "Checksums-Md5": 32,
    "Checksums-Sha1": 40,
    "Checksums-Sha224": 56,
    "Checksums-Sha256": 64,
    "Checksums-Sha384": 96,
    "Checksums-Sha512": 128,
}
# A source tarball name ends in a real compression suffix;
# a .tar. lookalike is ordinary evidence.
SOURCE_TARBALL_RE = re.compile(r"\.tar\.(gz|xz|bz2|zst|lzma)$")


def _deb_bookkeeping_identity(name, package, stamp=None):
    """(kind, version, arch, version_stamp) or None.

    The containing file scopes the waiver below: only a
    modelled .dsc, .buildinfo, or .changes name of this
    package carries an identity, and a stamped one only
    under its verified stamp; anything else waives
    nothing.
    """
    bookkeeping = parse_deb_bookkeeping_name(name, package)
    if bookkeeping is None \
            or bookkeeping[0] not in ("dsc", "buildinfo", "changes"):
        return None
    kind, _pkg, version, arch, _suffix = bookkeeping
    version_stamp = _deb_version_parts(version)[1]
    if version_stamp is not None and stamp != version_stamp:
        return None
    return kind, version, arch, version_stamp


# Source-artifact kinds one containing file may list
# together: native plain tarball alone, quilt orig plus
# debian, diff-form orig plus diff.
_SOURCE_KIND_CONFLICTS = {
    "tarball": {"orig", "debian", "diff"},
    "orig": {"tarball"},
    "debian": {"tarball", "diff"},
    "diff": {"tarball", "debian"},
}


def _checksum_row_waived(field, line, package, identity):
    """(name, normalized_name, slot, source_kind) or None.

    Files rows are digest, size, section, priority, name
    in a .changes and digest, size, name in a .dsc;
    Checksums-* rows are digest, size, name, and a
    .buildinfo carries no Files field. The named
    artifact is scoped to the containing file: a .dsc
    waives its source artifacts (plain, orig at the
    upstream version, debian, diff), a .buildinfo its
    .dsc and .deb rows, a .changes those plus its
    .buildinfo and .deb rows -- each at the containing
    file's version, and its arch where the name carries
    one (a .deb row may be arch-all or a split
    subpackage). Those bytes regenerate per arm;
    anything else -- another version or arch, a
    malformed row, folded text -- is evidence and
    compares as written. The slot names the one
    artifact of its kind the file may list (debian
    tarballs one per compression: the debtransform
    .gz and the dpkg-source .xz both surface).
    """
    kind, version, arch, version_stamp = identity
    parts = line.split()
    if field == "Files":
        if kind == "changes" and len(parts) == 5:
            digest, size, section, priority, name = parts
            if section != "-" and not re.fullmatch(
                    r"[a-z0-9][a-z0-9+._/-]*", section):
                return None
            if priority not in ("required", "important",
                                "standard", "optional",
                                "extra", "-"):
                return None
        elif kind == "dsc" and len(parts) == 3:
            digest, size, name = parts
        else:
            return None
    else:
        if len(parts) != 3:
            return None
        digest, size, name = parts
    if len(digest) != CHECKSUM_FIELD_HEX[field] or any(
            char not in "0123456789abcdefABCDEF" for char in digest):
        return None
    if not size.isascii() or not size.isdigit():
        return None
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9+._~-]*", name):
        return None
    base = _deb_version_parts(version)[0]
    upstream = base.rpartition("-")[0] or base
    candidates = {}
    if kind in ("dsc", "changes"):
        for ext in DEB_TARBALL_EXTS:
            candidates[f"{package}_{version}.tar.{ext}"] = \
                (("tarball",), "tarball")
            candidates[f"{package}_{upstream}.orig.tar.{ext}"] = \
                (("orig",), "orig")
            candidates[f"{package}_{version}.debian.tar.{ext}"] = \
                (("debian", ext), "debian")
        candidates[f"{package}_{version}.diff.gz"] = \
            (("diff",), "diff")
    if kind in ("changes", "buildinfo"):
        candidates[f"{package}_{version}.dsc"] = (("dsc",), None)
    if kind == "changes":
        candidates[f"{package}_{version}_{arch}.buildinfo"] = \
            (("buildinfo",), None)
    slot = None
    source_kind = None
    if name in candidates:
        slot, source_kind = candidates[name]
    elif kind in ("changes", "buildinfo"):
        parsed = parse_deb_filename(name)
        if parsed is not None \
                and (parsed["name"] == package
                     or parsed["name"].startswith(
                         f"{package}-")) \
                and parsed["version"] == version \
                and parsed["arch"] in (arch, "all"):
            slot = ("deb", parsed["name"], parsed["arch"])
    if slot is None:
        return None
    normalized_name = (
        normalized_deb_name(name, version_stamp)
        if version_stamp is not None else name
    )
    return name, normalized_name, slot, source_kind


def _normalized_checksum_row(line, name, normalized_name):
    """A waived checksum row with digest and size zeroed.

    The artifact name normalizes by the verified stamp
    and any section/priority columns stay as written,
    separators included: only the regenerated values
    and the stamp token normalize, so a changed
    reference or a missing row still differs. A row
    whose fields are not separated by spaces/tabs is
    not the dpkg shape and does not normalize.
    """
    match = re.match(
        r"([ \t]+)([0-9A-Fa-f]+)([ \t]+)[0-9]+(?=[ \t])",
        line)
    if match is None:
        return None
    rest = line[match.end():]
    if not rest.endswith(name) or len(rest) <= len(name) \
            or rest[-len(name) - 1] not in " \t":
        return None
    rest = rest[: -len(name)] + normalized_name
    return (match.group(1) + "0" * len(match.group(2))
            + match.group(3) + "0" + rest)


def normalized_deb_bookkeeping(text, package=None, containing=None,
                               stamp=None):
    """Debian bookkeeping text with per-arm values normalized.

    Build-Date and the Environment SOURCE_DATE_EPOCH are
    wall-clock run state in a .buildinfo, and the
    canonical locale/timezone Environment lines are
    the engine reproducible profile, recorded only
    where the distro dpkg lists them;
    in a stamped .changes the Date and the debtransform
    fake entry in Changes carry the transform time, and
    the Version field carries the stamp. Checksum rows
    naming a regenerated artifact of the containing
    file (see _checksum_row_waived) carry it
    transitively. Only the regenerated values normalize
    (the dates, the stamp token, a row's digest and
    size): each line itself, its artifact identity, and
    any section/priority columns stay, so a missing
    line or a changed reference compares different.
    The waiver is scoped to the containing file's kind,
    version, arch, and verified stamp, to correctly
    shaped rows in the deb822 checksum fields of the
    first paragraph only, one row per field and
    artifact, one name per artifact slot, and one
    source form: folded text outside the modelled
    fake entry, any other field, a later paragraph, or
    a duplicate row compares exact, however it ends.
    A containing name with no modelled identity (a
    stamped name without its verified stamp included)
    waives nothing. Lines split only on the deb822 LF
    delimiter and retained lines keep their original
    terminators (CRLF included); a bare CR or a Unicode
    line separator is content, and a missing final
    newline stays missing. Everything else exact.
    """
    identity = _deb_bookkeeping_identity(containing, package, stamp)
    if identity is None:
        return text
    kind, version, _arch, version_stamp = identity
    base = _deb_version_parts(version)[0]
    lines = []
    field = None
    paragraph = 0
    build_date_normalized = False
    sde_normalized = False
    locale_normalized = set()
    version_normalized = False
    date_normalized = False
    changes_normalized = False
    waived_rows = set()
    slot_names = {}
    source_kinds = set()
    chunks = text.split("\n")

    def chunk_line(index):
        raw = chunks[index]
        terminator = "\n" if index < len(chunks) - 1 else ""
        # A CR before the LF is the CRLF terminator, not
        # content; a trailing CR with no LF is content.
        cr = "\r" if terminator and raw.endswith("\r") else ""
        line = raw[:len(raw) - len(cr)] if cr else raw
        return raw, terminator, cr, line

    index = 0
    while index < len(chunks):
        raw, terminator, cr, line = chunk_line(index)
        if line == "":
            paragraph += 1
            field = None
            lines.append(raw + terminator)
            index += 1
            continue
        if line[:1] in (" ", "\t"):
            if kind == "buildinfo" and paragraph == 0 \
                    and field == "Environment" \
                    and not sde_normalized \
                    and re.fullmatch(
                        r' SOURCE_DATE_EPOCH="[0-9]+"', line):
                # The epoch OBS stamps per arm is run
                # state like Build-Date; a malformed or
                # duplicate line compares as written.
                sde_normalized = True
                lines.append(
                    ' SOURCE_DATE_EPOCH="<normalized>"'
                    + cr + terminator)
                index += 1
                continue
            if kind == "buildinfo" and paragraph == 0 \
                    and field == "Environment" \
                    and line in (' LANG="C.UTF-8"',
                                 ' LC_ALL="C.UTF-8"',
                                 ' TZ="UTC"') \
                    and line not in locale_normalized:
                # The canonical locale/timezone is
                # profile state, not distro evidence: a
                # dpkg that lists it in Environment and
                # one that does not describe the same
                # build. Any other value, or a duplicate
                # line, compares as written.
                locale_normalized.add(line)
                index += 1
                continue
            if paragraph == 0 and field in CHECKSUM_FIELD_HEX:
                waived = _checksum_row_waived(
                    field, line, package, identity)
                if waived is not None:
                    name, normalized_name, slot, source_kind = waived
                    conflict = source_kind is not None and bool(
                        source_kinds
                        & _SOURCE_KIND_CONFLICTS[source_kind])
                    normalized = _normalized_checksum_row(
                        line, name, normalized_name)
                    if normalized is not None and not conflict \
                            and (field, normalized_name) \
                            not in waived_rows \
                            and slot_names.get(
                                slot, normalized_name) \
                            == normalized_name:
                        waived_rows.add((field, normalized_name))
                        slot_names[slot] = normalized_name
                        if source_kind is not None:
                            source_kinds.add(source_kind)
                        lines.append(normalized + cr + terminator)
                        index += 1
                        continue
            elif paragraph == 0 and field == "Changes" \
                    and kind == "changes" \
                    and version_stamp is not None \
                    and not changes_normalized \
                    and index + 6 < len(chunks):
                # The folded fake entry: header, blank,
                # bullet, blank, trailer, blank, then the
                # unstamped entry it was stamped over.
                sequence = [
                    chunk_line(index + offset)[3]
                    for offset in range(7)
                ]
                header = _fake_entry_header(
                    sequence[0], " ", package, base, version_stamp)
                trailer = _fake_entry_trailer(sequence[4], "  ")
                if header is not None and trailer is not None \
                        and sequence[1] == " ." \
                        and sequence[2] == \
                        "   * version number update by debtransform" \
                        and sequence[3] == " ." \
                        and sequence[5] == " ." \
                        and _changelog_entry_header_ok(
                            sequence[6], " ", package):
                    for offset in range(6):
                        raw_o, terminator_o, cr_o, _line_o = \
                            chunk_line(index + offset)
                        if offset == 0:
                            lines.append(header + cr_o + terminator_o)
                        elif offset == 4:
                            lines.append(trailer + cr_o + terminator_o)
                        else:
                            lines.append(raw_o + terminator_o)
                    changes_normalized = True
                    index += 6
                    continue
        elif line.startswith("Build-Date:"):
            field = "Build-Date"
            # Only the first correctly shaped (RFC 2822)
            # Build-Date in a .buildinfo normalizes;
            # malformed, duplicate, or other-file lines
            # compare as written.
            if kind == "buildinfo" and paragraph == 0 \
                    and not build_date_normalized \
                    and re.fullmatch(
                    r"Build-Date: (Mon|Tue|Wed|Thu|Fri|Sat|Sun), "
                    r"[0-9]{2} (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|"
                    r"Sep|Oct|Nov|Dec) [0-9]{4} "
                    r"[0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4}",
                    line):
                build_date_normalized = True
                lines.append(
                    "Build-Date: <normalized>" + cr + terminator)
                index += 1
                continue
        elif line.startswith("Version:") and paragraph == 0 \
                and version_stamp is not None \
                and not version_normalized:
            field = "Version"
            match = re.fullmatch(
                r"Version: ((?:[0-9]+:)?)" + re.escape(version), line)
            if match is not None and (
                    not match.group(1)
                    or canonical_int(
                        match.group(1)[:-1], 0, 2**31 - 1)
                    is not None):
                version_normalized = True
                lines.append(
                    f"Version: {match.group(1)}{base}+incarnation"
                    + cr + terminator)
                index += 1
                continue
        elif line.startswith("Date:") and paragraph == 0 \
                and kind == "changes" \
                and version_stamp is not None \
                and not date_normalized:
            field = "Date"
            if line.startswith("Date: ") \
                    and _rfc2822_date_ok(line[len("Date: "):]):
                date_normalized = True
                lines.append("Date: <normalized>" + cr + terminator)
                index += 1
                continue
        elif ":" in line:
            field = line.split(":", 1)[0]
        else:
            # A blank paragraph break or a malformed line
            # ends the field: a checksum-shaped continuation
            # after either is not a checksum row.
            field = None
        lines.append(raw + terminator)
        index += 1
    return "".join(lines)


def _deb_ar_members(path):
    """(ar member name -> bytes, problem) for a .deb.

    The modelled member set is exactly debian-binary
    (2.0), one control tar, and one data tar, as the
    snapshot extractor judges it; anything else is not
    changelog evidence this comparator reads.
    """
    try:
        data = read_regular_bytes(path)
    except (OSError, ValueError) as error:
        return None, f"deb is not readable evidence: {error!r}"
    if not data.startswith(b"!<arch>\n"):
        return None, "deb is not an ar archive"
    members = {}
    order = []
    offset = 8
    while offset < len(data):
        if offset + 60 > len(data):
            return None, "deb ar archive has trailing garbage"
        header = data[offset:offset + 60]
        if header[58:60] != b"`\n":
            return None, "deb ar member header malformed"
        try:
            name = header[0:16].decode("ascii").strip().rstrip("/")
            mode_field = header[40:48].decode("ascii").strip()
            size_text = header[48:58].decode("ascii").strip()
        except UnicodeDecodeError:
            return None, "deb ar member header is not ASCII"
        if not size_text or any(
                char not in "0123456789" for char in size_text):
            return None, "deb ar member size malformed"
        if not mode_field or any(
                char not in "01234567" for char in mode_field):
            return None, f"deb ar member {name!r} mode malformed"
        size = int(size_text)
        if offset + 60 + size > len(data):
            return None, f"deb ar member {name!r} truncated"
        if name in members:
            return None, f"deb duplicate ar member: {name!r}"
        members[name] = data[offset + 60:offset + 60 + size]
        order.append(name)
        if size % 2:
            if offset + 60 + size >= len(data) \
                    or data[offset + 60 + size] != 0x0A:
                return None, \
                    f"deb ar member {name!r} pad byte malformed"
        offset += 60 + size + (size % 2)
    control_names = [n for n in order if n.startswith("control.tar")]
    data_names = [n for n in order if n.startswith("data.tar")]
    if len(order) != 3 or order[0] != "debian-binary" \
            or len(control_names) != 1 or len(data_names) != 1:
        return None, (
            "deb ar members are not exactly "
            f"debian-binary/control.tar.*/data.tar.*: {order!r}")
    if members["debian-binary"] != b"2.0\n":
        return None, "deb debian-binary is not 2.0"
    for member_name in (control_names[0], data_names[0]):
        if not member_name.endswith(
                (".tar", ".tar.gz", ".tar.xz", ".tar.bz2",
                 ".tar.zst")):
            return None, \
                f"deb unsupported tar compression in {member_name!r}"
    return members, None


def _tar_wanted_members(tar_bytes, wanted):
    """(wanted path -> bytes, problem) from a tar blob.

    Every member is walked under the source-tarball
    count/expanded bounds; a wanted member must be one
    regular file within the evidence bound. A tar the
    stdlib cannot decompress (zstd) is a problem, never
    a silent skip.
    """
    found = {}
    count = 0
    metadata = 0
    # The expanded bound wraps the whole decompressed
    # stream, extended/pax/longname headers included,
    # exactly as source_tarball_rows bounds it: counting
    # regular-file sizes alone leaves header expansion
    # uncounted.
    bounded = _BoundedDecompressedReader(
        _decompressed_source_stream(io.BytesIO(tar_bytes)),
        MAX_SOURCE_TARBALL_EXPANDED_BYTES,
    )
    try:
        with tarfile.open(fileobj=bounded,
                          mode="r|") as archive:
            for member in archive:
                count += 1
                if count > MAX_SOURCE_TARBALL_MEMBERS:
                    return None, "deb tar carries too many members"
                # Applied extended-header metadata is
                # retained per member by tarfile, as in
                # source_tarball_rows.
                metadata += sum(
                    512
                    + len(key.encode("utf-8", "surrogatepass"))
                    + len(value.encode(
                        "utf-8", "surrogatepass"))
                    for key, value
                    in member.pax_headers.items())
                if metadata > MAX_EVIDENCE_BYTES:
                    return None, \
                        "deb tar metadata is over the bound"
                name = member.name
                while name.startswith("./"):
                    name = name[2:]
                name = name.rstrip("/")
                if name not in wanted:
                    continue
                if name in found:
                    return None, f"deb tar duplicate member {name!r}"
                if not member.isfile():
                    return None, \
                        f"deb tar member {name!r} is not a regular file"
                if member.size > MAX_EVIDENCE_BYTES:
                    return None, \
                        f"deb tar member {name!r} is over the bound"
                handle = archive.extractfile(member)
                if handle is None:
                    return None, f"deb tar member {name!r} unreadable"
                content = handle.read(MAX_EVIDENCE_BYTES + 1)
                if len(content) != member.size:
                    return None, f"deb tar member {name!r} truncated"
                found[name] = content
            if bounded.last_block != b"\x00" * 512:
                raise ValueError(
                    "archive ends at an invalid header block")
            bounded.drain()
    except _SourceTarballExpandedTooLarge:
        return None, "deb tar expands over the bound"
    except (OSError, ValueError, EOFError, OverflowError,
            RecursionError, tarfile.TarError, lzma.LZMAError,
            zlib.error) as error:
        return None, f"deb tar is not readable evidence: {error!r}"
    return found, None


def _deb_changelog_info(path, raw_name, stamp, package=None):
    """(info|None, problem|None) for a stamped .deb.

    Info carries each modelled changelog.gz member with
    its normalized decompressed bytes and the md5sums
    member with its changelog line rehashed over the
    normalized bytes. No verified stamp is (None, None):
    the evidence compares exact. A stamped .deb whose
    changelog evidence does not carry the modelled
    fake entry is a problem, never a silent exact pass.
    """
    parsed = parse_deb_filename(raw_name)
    if parsed is None:
        return None, f"deb filename is not modelled: {raw_name!r}"
    parts = _deb_version_parts(parsed["version"])
    if parts is None or stamp is None or parts[1] != stamp:
        return None, None
    members, problem = _deb_ar_members(path)
    if problem is not None:
        return None, problem
    data_name = next(
        name for name in members if name.startswith("data.tar"))
    control_name = next(
        name for name in members if name.startswith("control.tar"))
    changelog_paths = {
        f"usr/share/doc/{parsed['name']}/changelog.gz",
        f"usr/share/doc/{parsed['name']}/changelog.Debian.gz",
    }
    data_members, problem = _tar_wanted_members(
        members[data_name], changelog_paths)
    if problem is not None:
        return None, problem
    control_members, problem = _tar_wanted_members(
        members[control_name], {"md5sums"})
    if problem is not None:
        return None, problem
    changelogs = {}
    for relative, raw_gz in sorted(data_members.items()):
        try:
            decompressed = _gzip_decompress_bounded(
                raw_gz, MAX_EVIDENCE_BYTES)
        except ValueError as error:
            return None, (
                f"deb changelog {relative!r} is not modelled "
                f"gzip evidence: {error}")
        normalized = normalized_changelog_bytes(
            decompressed, package or parsed["name"],
            parts[0], stamp)
        if normalized is None:
            return None, (
                f"deb changelog {relative!r} carries no "
                "modelled stamped fake entry")
        changelogs[relative] = (raw_gz, normalized)
    md5sums = control_members.get("md5sums")
    md5sums_normalized = None
    if md5sums is not None and changelogs:
        if not md5sums.endswith(b"\n"):
            return None, "deb md5sums lacks a final newline"
        out = []
        seen = set()
        for line in md5sums.split(b"\n")[:-1]:
            replaced = False
            for relative, (raw_gz, normalized) in changelogs.items():
                suffix = b"  " + relative.encode("ascii")
                if line.endswith(suffix) \
                        and len(line) == 32 + len(suffix):
                    if line[:32] != hashlib.md5(
                            raw_gz).hexdigest().encode("ascii"):
                        return None, (
                            "deb md5sums changelog line does "
                            "not match the changelog content")
                    out.append(
                        hashlib.md5(normalized)
                        .hexdigest().encode("ascii") + suffix)
                    seen.add(relative)
                    replaced = True
                    break
            if not replaced:
                out.append(line)
        if seen != set(changelogs):
            return None, "deb md5sums does not list the changelog"
        md5sums_normalized = b"\n".join(out) + b"\n"
    return {
        "changelogs": changelogs,
        "md5sums": md5sums,
        "md5sums_normalized": md5sums_normalized,
    }, None


def normalized_deb_payload_rows(rows, path, raw_name, stamp,
                                package=None):
    """(rows, problems) with the changelog row normalized.

    Only a stamped .deb under its verified stamp, and
    only the modelled changelog.gz payload row: its
    size/digest become the normalized decompressed
    changelog's, after proving the row named the .deb
    content it claims. Every other row is exact.
    """
    parsed = parse_deb_filename(raw_name)
    if parsed is None:
        return rows, []
    parts = _deb_version_parts(parsed["version"])
    if parts is None or stamp is None or parts[1] != stamp:
        return rows, []
    changelog_paths = {
        f"/usr/share/doc/{parsed['name']}/changelog.gz",
        f"/usr/share/doc/{parsed['name']}/changelog.Debian.gz",
    }
    indexes = [
        index for index, row in enumerate(rows)
        if row.split()[:1] and row.split()[0] in changelog_paths
    ]
    if not indexes:
        return rows, []
    info, problem = _deb_changelog_info(
        path, raw_name, stamp, package)
    if problem is not None:
        return rows, [problem]
    out = list(rows)
    problems = []
    for index in indexes:
        fields = rows[index].split()
        relative = fields[0][1:]
        entry = info["changelogs"].get(relative)
        if len(fields) != 7 or fields[1] != "f" or entry is None:
            problems.append(
                f"deb payload changelog {fields[0]!r} is not "
                "the deb data tar changelog")
            continue
        raw_gz, normalized = entry
        if fields[2] != str(len(raw_gz)) or fields[6] != \
                hashlib.sha256(raw_gz).hexdigest():
            problems.append(
                f"deb payload changelog {fields[0]!r} does "
                "not match the deb content")
            continue
        fields[2] = str(len(normalized))
        fields[6] = hashlib.sha256(normalized).hexdigest()
        out[index] = " ".join(fields)
    return out, problems


def normalized_deb_meta_changelog(text, path, raw_name, stamp,
                                  package=None):
    """(meta text, problems) with md5sums normalized.

    The Control-File md5sums digest covers the
    changelog.gz hash transitively; under the verified
    stamp it becomes the digest of the md5sums with
    that line rehashed over the normalized changelog,
    after proving the meta digest named the .deb
    content it claims.
    """
    parsed = parse_deb_filename(raw_name)
    if parsed is None:
        return text, []
    parts = _deb_version_parts(parsed["version"])
    if parts is None or stamp is None or parts[1] != stamp:
        return text, []
    matches = [
        match for match in (
            re.fullmatch(
                r"Control-File: md5sums "
                r"([0-7]{4} [0-9]+ [0-9]+) ([0-9a-f]{64})",
                line)
            for line in text.split("\n"))
        if match is not None
    ]
    if not matches:
        return text, []
    if len(matches) > 1:
        return text, ["deb meta duplicate Control-File md5sums"]
    info, problem = _deb_changelog_info(
        path, raw_name, stamp, package)
    if problem is not None:
        return text, [problem]
    if info["md5sums"] is None:
        return text, [
            "deb meta lists md5sums but the deb control "
            "tar carries none"]
    if hashlib.sha256(info["md5sums"]).hexdigest() \
            != matches[0].group(2):
        return text, [
            "deb meta md5sums digest does not match the "
            "deb content"]
    if info["md5sums_normalized"] is None:
        return text, []
    digest = hashlib.sha256(
        info["md5sums_normalized"]).hexdigest()
    lines = []
    for line in text.split("\n"):
        match = re.fullmatch(
            r"Control-File: md5sums "
            r"([0-7]{4} [0-9]+ [0-9]+) ([0-9a-f]{64})",
            line)
        if match is not None:
            line = f"Control-File: md5sums {match.group(1)} {digest}"
        lines.append(line)
    return "\n".join(lines), []


def _diff_timestamp_ok(text):
    """A regenerated diff header timestamp shape."""
    if _rfc2822_date_ok(text):
        return True
    match = re.fullmatch(
        r"([0-9]{4})-([0-9]{2})-([0-9]{2}) "
        r"([0-9]{2}):([0-9]{2}):([0-9]{2})"
        r"(?:\.[0-9]+)?(?: [+-][0-9]{4})?",
        text,
    )
    if match is not None:
        year, month, day, hour, minute, second = (
            int(value) for value in match.groups())
        try:
            datetime.date(year, month, day)
        except ValueError:
            return False
        return hour <= 23 and minute <= 59 and second <= 60
    match = re.fullmatch(
        r"(Mon|Tue|Wed|Thu|Fri|Sat|Sun) "
        r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) "
        r"([ 0-9][0-9]) ([0-9]{2}):([0-9]{2}):([0-9]{2}) "
        r"([0-9]{4})",
        text,
    )
    if match is None:
        return False
    weekday, month, day, hour, minute, second, year = \
        match.groups()
    try:
        date = datetime.date(
            int(year), _RFC2822_MONTHS[month], int(day))
    except ValueError:
        return False
    return date.strftime("%a") == weekday \
        and int(hour) <= 23 and int(minute) <= 59 \
        and int(second) <= 60


def normalized_diff_gz(path, name=None, stamp=None):
    """(normalized diff text, problem) for a .diff.gz.

    The decompressed content must be modelled unified
    diff: optional diff line, ---/+++ headers, hunks
    whose body counts match their headers. Regenerated
    header timestamps normalize, and under the verified
    stamp the debtransform fake entry in the
    debian/changelog diff normalizes stamp and date.
    Junk, truncated hunks, and trailing gzip data are
    a named problem, never a digest pass.
    """
    bookkeeping = parse_deb_bookkeeping_name(name)
    if bookkeeping is None or bookkeeping[0] != "diff":
        return None, f"diff.gz name is not modelled evidence: {name!r}"
    _kind, package, version, _arch, _suffix = bookkeeping
    base, version_stamp = _deb_version_parts(version)
    try:
        content = _gzip_decompress_bounded(
            read_regular_bytes(path), MAX_EVIDENCE_BYTES)
    except (OSError, ValueError) as error:
        return None, f"diff.gz is not readable gzip evidence: {error}"
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return None, "diff.gz content is not UTF-8 text"
    if not text:
        # An archive already carrying the final debian/
        # tree generates an empty diff: modelled as the
        # empty diff, identical on both arms.
        return "", None
    if not text.endswith("\n") \
            or "\x00" in text or "\r" in text:
        return None, "diff.gz content is not modelled unified diff"

    def fail(message):
        return None, \
            f"diff.gz is not modelled unified diff evidence: {message}"

    lines = text.split("\n")[:-1]
    out = []
    index = 0
    files = 0
    changelog_ranges = []
    while index < len(lines):
        file_start = len(out)
        diff_paths = None
        if lines[index].startswith("diff "):
            match = re.fullmatch(
                r"diff -[A-Za-z]+ (\S+) (\S+)", lines[index])
            if match is None:
                return fail("diff line shape")
            diff_paths = match.groups()
            out.append(lines[index])
            index += 1
            if index >= len(lines):
                return fail("diff line without file headers")
        headers = []
        for marker in ("--- ", "+++ "):
            if index >= len(lines) \
                    or not lines[index].startswith(marker):
                return fail("missing file header")
            match = re.fullmatch(
                r"(\S+)(?:\t(.+)|  +(.+))?", lines[index][4:])
            if match is None:
                return fail("file header shape")
            header_path = match.group(1)
            timestamp = match.group(2) or match.group(3)
            if header_path != "/dev/null" and (
                    header_path.startswith("/")
                    or any(part in ("", ".", "..")
                           for part in header_path.split("/"))):
                return fail("file header path")
            if timestamp is not None:
                if not _diff_timestamp_ok(timestamp):
                    return fail("header timestamp shape")
                separator = "\t" if match.group(2) else "  "
                out.append(
                    f"{marker}{header_path}{separator}<normalized>")
            else:
                out.append(lines[index])
            headers.append(header_path)
            index += 1
        if diff_paths is not None \
                and diff_paths != tuple(headers):
            return fail("diff line paths do not match headers")
        hunks = 0
        while index < len(lines) and lines[index].startswith("@@ "):
            hunks += 1
            match = re.fullmatch(
                r"@@ -([0-9]+)(?:,([0-9]+))? "
                r"\+([0-9]+)(?:,([0-9]+))? @@( .*)?",
                lines[index],
            )
            if match is None:
                return fail("hunk header shape")
            old_start, old_count, new_start, new_count = (
                match.group(1), match.group(2) or "1",
                match.group(3), match.group(4) or "1",
            )
            for token in (old_start, old_count,
                          new_start, new_count):
                if str(int(token)) != token:
                    return fail("hunk header counts")
            if (int(old_count) and not int(old_start)) \
                    or (int(new_count) and not int(new_start)):
                return fail("hunk header starts")
            out.append(lines[index])
            index += 1
            old_left = int(old_count)
            new_left = int(new_count)
            body = 0
            while old_left or new_left:
                if index >= len(lines):
                    return fail("truncated hunk body")
                line = lines[index]
                if line.startswith("\\"):
                    if line != "\\ No newline at end of file" \
                            or not body:
                        return fail("hunk body marker")
                    out.append(line)
                    index += 1
                    continue
                if line == "" or line[0] == " ":
                    old_left -= 1
                    new_left -= 1
                elif line[0] == "-":
                    old_left -= 1
                elif line[0] == "+":
                    new_left -= 1
                else:
                    return fail("hunk body line")
                if old_left < 0 or new_left < 0:
                    return fail("hunk body counts")
                out.append(line)
                index += 1
                body += 1
            if index < len(lines) \
                    and lines[index].startswith("\\"):
                if lines[index] != "\\ No newline at end of file" \
                        or not body:
                    return fail("hunk body marker")
                out.append(lines[index])
                index += 1
        if not hunks:
            return fail("file diff carries no hunks")
        files += 1
        if headers[1] == "debian/changelog" \
                or headers[1].endswith("/debian/changelog"):
            changelog_ranges.append((file_start, len(out)))
    if not files:
        return fail("no file diffs")
    if version_stamp is not None and stamp == version_stamp:
        # One fake entry, in the changelog diff only.
        for start, end in changelog_ranges:
            done = False
            for offset in range(start, end - 6):
                sequence = out[offset:offset + 7]
                header = _fake_entry_header(
                    sequence[0], "+", package, base, version_stamp)
                trailer = _fake_entry_trailer(sequence[4], "+ ")
                if header is not None and trailer is not None \
                        and sequence[1] == "+" \
                        and sequence[2] == \
                        "+  * version number update by debtransform" \
                        and sequence[3] == "+" \
                        and sequence[5] == "+" \
                        and _changelog_entry_header_ok(
                            sequence[6], "+", package):
                    out[offset] = header
                    out[offset + 4] = trailer
                    done = True
                    break
            if done:
                break
    return "\n".join(out) + "\n", None


class _SourceTarballExpandedTooLarge(Exception):
    """The decompressed source-tarball stream passed its bound."""


class _BoundedDecompressedReader:
    """Counting reader over a decompressed tar stream.

    tarfile parses extended (PAX/GNU longname) headers
    before yielding a member, so counting member names
    and sizes after the fact misses metadata expansion.
    Counting every byte the decompressor hands tarfile
    bounds headers, metadata, padding, and payload alike,
    and capping each read at the remaining bound plus one
    keeps a single decompression step from materializing
    more than the bound. Exceeding it raises
    _SourceTarballExpandedTooLarge instead of returning
    the over-bound bytes.
    """

    # One extended header legitimately carries a name
    # (<=1024), linkpath, and scalar fields; 1MiB is
    # orders past that and bounds record-count parse
    # amplification to a small transient, as in the
    # ccache reader.
    MAX_HEADER_BYTES = 1024 * 1024

    def __init__(self, stream, limit, label="source tarball"):
        self._stream = stream
        self._limit = limit
        self._label = label
        self._total = 0
        self.last_block = b""
        # Next true header offset, walked by declared
        # sizes so member payload blocks are never
        # mistaken for headers; extended-header payload
        # still in flight, accumulated for the sparse
        # record refusal below.
        self._next_header = 0
        self._payload_remaining = 0
        self._payload = bytearray()
        self._payload_typeflag = b""
        # PAX size record pending for the next member:
        # tarfile recalculates the next-header offset
        # from it (outermost extended header wins), so
        # the walk must too or it desyncs past a sparse
        # member. A global size record refuses
        # (pax_pending_size).
        self._pending_size = None
        self._prev_extended = False

    def read(self, size=-1):
        if size is None or size < 0:
            size = 65536
        if size == 0:
            return b""
        remaining = self._limit - self._total
        # Reads cap at one tar block so every header
        # block crosses this reader whole at a block
        # boundary, where an extended header over the
        # per-header cap refuses before tarfile reads
        # (and parse-amplifies) its payload.
        offset = self._total
        data = self._stream.read(min(size, remaining + 1, 512))
        self._total += len(data)
        if offset % 512 == 0 and size >= 512:
            # Short and empty reads included: a partial
            # garbage block or a missing terminator is
            # judged against the zero-block end below.
            self.last_block = data
        if self._total > self._limit:
            raise _SourceTarballExpandedTooLarge
        if self._payload_remaining:
            chunk = data[:self._payload_remaining]
            self._payload_remaining -= len(chunk)
            self._payload += chunk
            if not self._payload_remaining:
                # GNU sparse records refuse as the
                # extended header payload completes,
                # before tarfile parses the sparse map
                # in the member data area: that map
                # builds integer/tuple lists no retained
                # or metadata count bounds, as in the
                # ccache reader.
                records = pax_record_list(bytes(self._payload))
                name = _sparse_record_name(records)
                if name is not None:
                    raise ValueError(
                        f"{self._label} entry is "
                        f"sparse-encoded: {name!r}")
                try:
                    pending = pax_pending_size(
                        records,
                        self._payload_typeflag == b"g")
                except ValueError as error:
                    raise ValueError(
                        f"{self._label} {error}") from error
                if self._payload_typeflag in b"xX" \
                        and self._pending_size is None:
                    self._pending_size = pending
                self._payload = bytearray()
            return data
        if len(data) == 512 and offset == self._next_header \
                and _looks_like_tar_block(data):
            if not any(data):
                self._next_header = offset + 512
                self._pending_size = None
                self._prev_extended = False
                return data
            try:
                header_size = tarfile.nti(data[124:136])
            except Exception:
                header_size = -1
            if header_size < 0:
                # tarfile refuses the malformed size;
                # the next block is judged on its own.
                self._next_header = offset + 512
                self._pending_size = None
                self._prev_extended = False
                return data
            typeflag = data[156:157]
            if typeflag == b"S":
                name = data[:100].split(b"\x00")[0].decode(
                    "utf-8", "surrogateescape")
                raise ValueError(
                    f"{self._label} entry is "
                    f"sparse-encoded: {name!r}")
            if typeflag in b"xgLKX":
                if typeflag in b"xLKX" \
                        and self._pending_size is not None:
                    # Chained extended/longname header
                    # under a pending pax size: tarfile
                    # recalculates from the inner header
                    # offset, landing inside the declared
                    # member data. Refuse fail-closed
                    # rather than mirror that landing.
                    raise ValueError(
                        f"{self._label} chained extended "
                        "header under a pax size")
                # Extended/longname headers carry their
                # payload whatever the pending size; the
                # pending size survives to the member.
                self._prev_extended = True
                self._next_header = offset + 512 \
                    + -(-header_size // 512) * 512
                if header_size > self.MAX_HEADER_BYTES:
                    raise ValueError(
                        "extended header over "
                        f"{self.MAX_HEADER_BYTES} bytes")
                if typeflag in b"xgX":
                    self._payload_remaining = \
                        -(-header_size // 512) * 512
                    self._payload = bytearray()
                    self._payload_typeflag = typeflag
            elif typeflag in b"123456" or (
                    typeflag == b"\x00"
                    and not self._prev_extended
                    and data[:100].split(b"\x00")[0]
                    .endswith(b"/")):
                # Supported non-regular types carry no
                # data blocks in tarfile's offset logic,
                # whatever their size field or a pending
                # pax size says: the next header follows
                # this block. A top-level AREGTYPE name
                # ending in / is transformed to a
                # directory the same way; after an
                # extended header tarfile does not
                # transform it.
                self._next_header = offset + 512
                self._pending_size = None
                self._prev_extended = False
            else:
                # Regular, contiguous, and unknown types
                # skip their data blocks, sized by the
                # pending pax size when one is in force.
                effective = self._pending_size \
                    if self._pending_size is not None \
                    else header_size
                self._next_header = offset + 512 \
                    + -(-effective // 512) * 512
                self._pending_size = None
                self._prev_extended = False
        return data

    def readable(self):
        return True

    def seekable(self):
        return False

    def drain(self):
        """Count and judge the rest of the stream.

        tarfile stops at the first end-of-archive
        block; the bound and the decoder verdict
        (truncation, CRC) cover the whole decompressed
        stream. The second full zero block must follow
        before any optional record padding: a stream
        truncated between the two blocks (or inside the
        second) is not a complete archive. What follows
        the end blocks is record padding only: any
        non-zero byte is trailing garbage or a
        concatenated second archive, unreadable
        evidence like a compressed tail no stream
        claims.
        """
        second = b""
        while len(second) < 512:
            chunk = self.read(512 - len(second))
            if not chunk:
                break
            second += chunk
        if second != b"\x00" * 512:
            raise ValueError(
                "archive ends before the second "
                "end-of-archive block")
        while True:
            data = self.read(65536)
            if not data:
                return
            if data.strip(b"\x00"):
                raise ValueError(
                    "trailing garbage after tar archive")


class _DecompressorStream:
    """Incremental decompression with whole-stream verdicts.

    Concatenated streams are read whole (a fresh
    decompressor per stream); xz stream padding (a
    multiple of four zero bytes between or after streams)
    is format padding, and any other trailing bytes no
    stream claims, or a stream ending before its
    end-of-stream marker, raise instead of silently
    dropping what follows. Output is produced only as
    read() asks for it (max_length), so the bounded
    reader above it caps expansion before tarfile sees
    a byte. Same verdicts as snapshot-extract's
    decompress_capped, streaming instead of whole.
    """

    def __init__(self, archive_file, make_decompressor,
                 xz_padding=False):
        self._file = archive_file
        self._make = make_decompressor
        self._xz_padding = xz_padding
        self._decompressor = None
        self._pending = b""
        self._buffer = bytearray()
        self._input_eof = False
        self._finished = False
        self._padding = None
        self._more_output = False

    def read(self, size=-1):
        if size is None or size < 0:
            size = 65536
        while len(self._buffer) < size and not self._finished:
            self._fill(size - len(self._buffer))
        data = bytes(self._buffer[:size])
        del self._buffer[:size]
        return data

    def _next_input(self):
        if self._pending:
            data, self._pending = self._pending, b""
            return data
        if self._input_eof:
            return b""
        # Bounded input chunks, as in _gzip_members and
        # snapshot-extract: a stream ending early in a
        # chunk hands the rest back as unused_data, so
        # many small concatenated streams must not each
        # copy a large unconsumed tail.
        data = self._file.read(4096)
        if not data:
            self._input_eof = True
        return data

    def _fill(self, want):
        if self._padding is not None:
            self._consume_padding()
            return
        if self._decompressor is None:
            data = self._next_input()
            if not data:
                self._finished = True
                return
            self._pending = data
            self._decompressor = self._make()
            return
        if self._more_output:
            # bz2/lzma decompressors hold unconsumed input
            # internally (needs_input False) instead of
            # zlib's unconsumed_tail; empty input drains
            # the next output chunk.
            data = b""
        else:
            data = self._next_input()
            if not data:
                raise EOFError(
                    "compressed stream ended before its "
                    "end-of-stream marker")
        chunk = self._decompressor.decompress(data, want)
        self._buffer += chunk
        if self._decompressor.eof:
            self._pending = self._decompressor.unused_data
            self._decompressor = None
            self._more_output = False
            if self._xz_padding:
                self._padding = 0
        elif hasattr(self._decompressor, "unconsumed_tail"):
            self._pending = self._decompressor.unconsumed_tail
            # The zstd adapter carries both interfaces:
            # unconsumed input hands back, and buffered
            # output still drains on empty input before
            # that pending input feeds. zlib has no
            # needs_input and always wants the next input.
            self._more_output = not getattr(
                self._decompressor, "needs_input", True)
        else:
            self._pending = b""
            self._more_output = \
                not self._decompressor.needs_input

    def _consume_padding(self):
        data = self._next_input()
        if not data:
            if self._padding % 4:
                raise ValueError(
                    "xz stream padding is not a multiple "
                    "of four bytes")
            self._padding = None
            self._finished = True
            return
        stripped = data.lstrip(b"\x00")
        self._padding += len(data) - len(stripped)
        if stripped:
            if self._padding % 4:
                raise ValueError(
                    "trailing garbage after xz stream")
            self._padding = None
            self._pending = stripped


def _decompressed_source_stream(archive_file):
    """Decompressed stream for a source tarball.

    Format is chosen by which decoder yields a tar
    first block, the same set tarfile r:* opened
    (gzip, bzip2, xz, lzma-alone, plain tar): magic
    alone would force a plain tar whose first entry
    starts BZh into the bzip2 decoder and miss
    lzma-alone, which has no magic. Anything else
    (zstd) yields no tar block under any decoder and
    falls through as plain, which tarfile refuses as
    unreadable evidence. Decompression is
    ours so the expanded bound wraps the stream
    tarfile parses instead of the members it yields.
    """
    # A raw first block that is itself a tar block is
    # plain tar: a decoder yielding a zero block from
    # plain bytes (lzma-alone on a leading @LongLink
    # header) must not steal the selection.
    archive_file.seek(0)
    if _looks_like_tar_block(archive_file.read(512)):
        archive_file.seek(0)
        return archive_file
    # The expanded bound caps output, not decoder
    # working memory: an LZMA stream can declare a
    # dictionary far past the harness budget and the
    # decoder allocates it on the first probe bytes.
    # Cap both LZMA constructors at the evidence bound
    # (dpkg xz writes an 8MiB dictionary), so an
    # oversized dictionary is unreadable evidence, not
    # a runner OOM.
    candidates = (
        (lambda: zlib.decompressobj(31), False),
        (bz2.BZ2Decompressor, False),
        (lambda: lzma.LZMADecompressor(
            format=lzma.FORMAT_XZ,
            memlimit=tar_model.MAX_LZMA_DECODER_BYTES), True),
        (lambda: lzma.LZMADecompressor(
            format=lzma.FORMAT_ALONE,
            memlimit=tar_model.MAX_LZMA_DECODER_BYTES), False),
    )
    for make_decompressor, xz_padding in candidates:
        archive_file.seek(0)
        stream = _DecompressorStream(
            archive_file, make_decompressor, xz_padding)
        try:
            block = stream.read(512)
        except (OSError, EOFError, ValueError, OverflowError,
                lzma.LZMAError, zlib.error):
            continue
        if _looks_like_tar_block(block):
            archive_file.seek(0)
            return _DecompressorStream(
                archive_file, make_decompressor, xz_padding)
    archive_file.seek(0)
    return archive_file

class _ZstdDecompressorAdapter:
    """A zstd decompressor in _DecompressorStream's shape.

    Neither compression.zstd (3.14+) nor the zstandard
    module bounds one decompress call's output the way
    zlib/lzma do, so input feeds in 512-byte slices: a
    slice of RLE blocks expands to at most about 21MiB
    transient, and output past max_length stays buffered
    for the next call instead of materializing whole.
    Frame end, unused tail, and truncation verdicts are
    _DecompressorStream's, exactly as for gzip.
    """

    def __init__(self, make_obj):
        self._obj = make_obj()
        self._buffer = b""
        self._frame_eof = False
        self.unused_data = b""
        self.unconsumed_tail = b""
        self.needs_input = True

    @property
    def eof(self):
        # The frame ending is only the stream ending once
        # buffered output has drained: signalling earlier
        # would let the caller discard the buffer.
        return self._frame_eof and not self._buffer

    def decompress(self, data, max_length):
        pending = data
        while len(self._buffer) < max_length and pending \
                and not self._frame_eof:
            chunk, pending = pending[:512], pending[512:]
            try:
                out = self._obj.decompress(chunk)
            except Exception as error:
                raise ValueError(
                    "zstd stream is not readable evidence: "
                    f"{error!r}") from error
            self._buffer += out
            if self._obj.eof:
                self._frame_eof = True
                self.unused_data = \
                    self._obj.unused_data + pending
                pending = b""
        result = self._buffer[:max_length]
        self._buffer = self._buffer[max_length:]
        if data:
            # An empty-input drain call must preserve the
            # tail captured from the previous call: the
            # caller overwrites its pending input with
            # unconsumed_tail after every call, so clearing
            # it here would drop input never fed.
            self.unconsumed_tail = pending
        self.needs_input = not self._buffer
        return result


def _zstd_decompressor_factory():
    """Adapter factory, or None with no zstd decoder.

    Stdlib compression.zstd first, then the zstandard
    module the harness host carries. No decoder is a
    named problem at the call site, never a digest
    fallback that could compare clean unjudged.
    """
    try:
        from compression import zstd
    except ImportError:
        try:
            import zstandard
        except ImportError:
            return None
        return lambda: _ZstdDecompressorAdapter(
            lambda: zstandard.ZstdDecompressor()
            .decompressobj())
    return lambda: _ZstdDecompressorAdapter(
        zstd.ZstdDecompressor)


def _root_archive_stream(archive_file, name):
    """(decompressed stream, problem) for a root archive.

    The compression is pinned by the modelled name:
    stock compresses on the host with zstd when present,
    else gzip, and the modelled core makes the same
    choice in the root closure. A plain tar or the
    other compression under either name is malformed
    evidence, not a shape to sniff past.
    """
    if name is not None and name.endswith(".tar.gz"):
        return _DecompressorStream(
            archive_file,
            lambda: zlib.decompressobj(31)), None
    if name is not None and name.endswith(".tar.zst"):
        factory = _zstd_decompressor_factory()
        if factory is None:
            return None, (
                "preinstallimage archive is zstd-compressed "
                "but no zstd decoder is available "
                "(compression.zstd or zstandard), so its "
                "payload is unjudged")
        return _DecompressorStream(
            archive_file, factory), None
    return None, (
        f"preinstallimage archive name {name!r} is not a "
        "modelled compression shape")


def _root_xattrs(member):
    """(xattr rows, problem) from a root member's pax.

    bsdtar --format pax writes each xattr twice, as
    SCHILY.xattr.<name> raw and LIBARCHIVE.xattr.<name>
    base64 with the '=' padding stripped, so a value
    whose length is not a multiple of three arrives
    unpadded; GNU tar --xattrs writes the SCHILY form.
    Padded base64 judges the same; malformed refuses.
    Both encodings must agree where both appear, and the
    row carries (name, length, digest) so a capability
    or label difference reports without retaining the
    value. Any other pax keyword refuses in the caller.
    """
    values = {}
    for keyword, value in member.pax_headers.items():
        for prefix, encoded in (
                ("SCHILY.xattr.", False),
                ("LIBARCHIVE.xattr.", True)):
            if not keyword.startswith(prefix):
                continue
            xname = keyword[len(prefix):]
            if not xname or any(
                    ord(char) < 0x20 or ord(char) == 0x7F
                    or 0xD800 <= ord(char) <= 0xDFFF
                    for char in xname):
                return None, (
                    "preinstallimage archive member "
                    f"{member.name!r} carries a malformed "
                    f"xattr name {xname!r}")
            if encoded:
                core = value.rstrip("=")
                padding = len(value) - len(core)
                try:
                    if padding > 2 or len(core) % 4 == 1 \
                            or (padding and (
                                len(value) % 4
                                or padding
                                != -len(core) % 4)):
                        raise ValueError(
                            "malformed base64 padding")
                    raw = base64.b64decode(
                        core + "=" * (-len(core) % 4),
                        validate=True)
                except ValueError:
                    return None, (
                        "preinstallimage archive member "
                        f"{member.name!r} xattr {xname!r} "
                        "is not valid base64")
            else:
                raw = value.encode(
                    "utf-8", "surrogateescape")
            if xname in values and values[xname] != raw:
                return None, (
                    "preinstallimage archive member "
                    f"{member.name!r} xattr {xname!r} "
                    "encodings disagree")
            values[xname] = raw
    return tuple(
        (xname, len(raw), hashlib.sha256(raw).hexdigest())
        for xname, raw in sorted(values.items())), None


_PREINSTALL_INFO_STOCK_RE = re.compile(
    r"([0-9a-f]{32})  ([A-Za-z0-9][A-Za-z0-9._+~^-]*)")
_PREINSTALL_INFO_MODELLED_RE = re.compile(
    r"([A-Za-z0-9][A-Za-z0-9._+-]*) "
    r"([A-Za-z0-9][A-Za-z0-9._+~^:-]*) ([A-Za-z0-9_]+)")


def preinstallimage_info_rows(path):
    """(info rows, problem) for preinstallimage.info.

    Two modelled line shapes, never mixed in one file:
    stock `<hdrmd5>  <package>` (two spaces, filename
    order) and the modelled core's `<name> <EVR> <arch>`
    from the root rpmdb (sorted). Rows carry the shape
    tag, so the stock/modelled difference still reports
    per package instead of normalizing away, while a
    malformed line identical in both arms is a named
    problem, never digest parity. Line order does not
    compare; a repeated package refuses.
    """
    try:
        data = read_regular_bytes(path)
    except (OSError, ValueError) as error:
        return None, (
            "preinstallimage.info is not readable "
            f"evidence: {error!r}")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        return None, (
            "preinstallimage.info is not UTF-8 evidence: "
            f"{error!r}")
    if not text or not text.endswith("\n"):
        return None, (
            "preinstallimage.info carries no complete "
            "info lines")
    rows = []
    shape = None
    seen = set()
    for line in text[:-1].split("\n"):
        stock = _PREINSTALL_INFO_STOCK_RE.fullmatch(line)
        modelled = _PREINSTALL_INFO_MODELLED_RE.fullmatch(
            line)
        if stock is not None:
            row = ("hdrmd5", stock.group(2), stock.group(1))
        elif modelled is not None:
            row = ("nevra", modelled.group(1),
                   modelled.group(2), modelled.group(3))
        else:
            return None, (
                "preinstallimage.info line is neither "
                "stock <hdrmd5>  <package> nor modelled "
                f"<name> <EVR> <arch>: {line!r}")
        if shape is None:
            shape = row[0]
        elif row[0] != shape:
            return None, (
                "preinstallimage.info mixes stock and "
                "modelled info line shapes")
        if row[1] in seen:
            return None, (
                "preinstallimage.info repeats package "
                f"{row[1]!r}")
        seen.add(row[1])
        rows.append(row)
    return sorted(rows), None


# Stock root-prep framing inside the preinstallimage
# archive: entries init_buildsystem and the worker
# create around the installed closure (host name,
# guessed distro, rpm macros, empty fstab, device
# nodes, the empty rpm topdir tree), which downstream
# preinstall consumption recreates on unpack, and
# generated databases whose bytes carry install
# history. Only the exact modelled shapes normalize;
# anything else at those paths compares as payload.
# Ambient-content prep files (worker host name,
# guessed distro) drop as regular files; the rest
# drop only at their exact stock content digest.
_PREINSTALL_PREP_FILES = frozenset({
    ".guessed_dist",
    "etc/HOSTNAME",
})
_PREINSTALL_PREP_FILE_DIGESTS = {
    ".rpmmacros":
        "518b3932651193e8fd142cf2360b9f912b315086a82cb083cb81f97877d181fa",
    "root/.rpmmacros":
        "518b3932651193e8fd142cf2360b9f912b315086a82cb083cb81f97877d181fa",
    "etc/fstab":
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
}
# Prep directories at their exact stock mode, root-owned.
_PREINSTALL_PREP_DIRS = {
    "build-preinstall": 0o755,
    "dev/pts": 0o755,
    "dev/shm": 0o1777,
    "usr/src": 0o755,
    "var/adm/update-messages": 0o700,
    "var/lib/rpm": 0o755,
}
_PREINSTALL_TOPDIR_DIRS = frozenset({
    "usr/src/packages/BUILD",
    "usr/src/packages/BUILDROOT",
    "usr/src/packages/RPMS",
    "usr/src/packages/SOURCES",
    "usr/src/packages/SPECS",
    "usr/src/packages/SRPMS",
})
# (type, devmajor, devminor) per stock device node;
# mode and ownership still compare.
_PREINSTALL_PREP_DEVICES = {
    "dev/fuse": (b"3", 10, 229),
    "dev/loop-control": (b"3", 10, 237),
    "dev/loop0": (b"4", 7, 0),
}
# Generated databases: presence, kind, mode, and
# ownership compare; size and digest are install
# history, not payload.
_PREINSTALL_GENERATED = frozenset({
    "usr/lib/sysimage/rpm/Index.db",
    "usr/lib/sysimage/rpm/Packages.db",
    "var/cache/ldconfig/aux-cache",
})


def _preinstallimage_root_rows(rows):
    """Root archive rows with prep framing normalized.

    Hardlink groups canonicalize to their first name
    in byte order (which member carries the payload is
    tar member order, not payload), the stock prep
    entries above drop in their exact shapes, and
    generated databases keep shape without bytes.
    """
    by_name = {row[0]: row for row in rows}
    # Hardlink groups keyed by the regular-file root each
    # member resolves to: a chain through other hardlinks
    # (c -> b -> a) is the same group as direct links to
    # the root, exactly as source_tarball_rows judges it.
    targets = {row[0]: row[6] for row in rows
               if row[1] == "hardlink"}
    roots = {}
    for name in targets:
        chain = []
        seen = set()
        current = name
        while current in targets and current not in roots \
                and current not in seen:
            chain.append(current)
            seen.add(current)
            current = targets[current]
        root = roots.get(current, current)
        for node in chain:
            roots[node] = root
    groups = {}
    for name, root in roots.items():
        groups.setdefault(root, []).append(name)
    canonical = {}
    for root, members in groups.items():
        names = sorted([root, *members])
        for member in names:
            canonical[member] = names[0]
    normalized = []
    for row in rows:
        name, kind = row[0], row[1]
        if name in _PREINSTALL_PREP_FILES and kind == "file":
            continue
        if _PREINSTALL_PREP_FILE_DIGESTS.get(name) is not None \
                and kind == "file" \
                and row[7] == _PREINSTALL_PREP_FILE_DIGESTS[name]:
            continue
        if _PREINSTALL_PREP_DIRS.get(name) is not None \
                and kind == "dir" \
                and row[2] == _PREINSTALL_PREP_DIRS[name] \
                and row[3] == 0 and row[4] == 0:
            continue
        if name.startswith("var/adm/update-messages/") \
                and "/" not in name.removeprefix(
                    "var/adm/update-messages/") \
                and kind == "file":
            continue
        if kind == "dir" and row[2] == 0o755 \
                and row[3] == 0 and row[4] == 0 and (
                    name in _PREINSTALL_TOPDIR_DIRS or (
                        name.startswith(
                            "usr/src/packages/RPMS/")
                        and "/" not in name.removeprefix(
                            "usr/src/packages/RPMS/"))):
            # The empty rpm topdir tree; a file there
            # still compares as payload below.
            continue
        device = _PREINSTALL_PREP_DEVICES.get(name)
        if device is not None and kind == "other" \
                and row[6:] == device \
                and row[2] == 0o666 \
                and row[3] == 65534 and row[4] == 65534:
            continue
        if name == "dev/ptmx" and kind == "symlink" \
                and row[5] == "pts/ptmx" \
                and row[2] == 0 and row[3] == 0:
            continue
        if name == "dev/fd" and kind == "symlink" \
                and row[5] in ("/proc/self/fd",
                               "../proc/self/fd"):
            row = (*row[:5], "/proc/self/fd")
        if name in _PREINSTALL_GENERATED and kind == "file":
            row = (*row[:6], "generated")
        if name in canonical:
            representative = canonical[name]
            payload = by_name[roots.get(name, name)]
            if name == representative:
                row = (name, "file", row[2], row[3], row[4],
                       row[5], payload[6], payload[7])
            else:
                row = (name, "hardlink", row[2], row[3],
                       row[4], row[5], representative)
        normalized.append(row)
    return sorted(normalized)


def preinstallimage_archive_rows(path, name=None):
    """(payload rows, problem) for the root archive.

    Stock tars the root top-level entries (bsdtar
    --format pax --chroot, else tar) and compresses on
    the host; the modelled core makes the same
    compression choice in the root closure. Rows
    normalize only framing: one leading `./` and the
    `.` root entry drop, member order sorts,
    mtime/atime/ctime and uname/gname do not compare
    (install clock and name resolution, not payload),
    hardlink groups canonicalize, and the exact stock
    root-prep shapes and generated databases above
    normalize. Path, kind, mode, uid, gid, xattrs,
    size, file digest, and link/device targets
    otherwise compare; a symlink's mode is tool
    framing and drops. Anything outside the modelled
    shapes refuses by name.
    """
    rows, problem = source_tarball_rows(path, name, root=True)
    if problem is not None:
        return rows, problem
    return _preinstallimage_root_rows(rows), None



def source_tarball_rows(path, name=None, stamp=None, root=False):
    """(payload rows, problem) for a regenerated tarball.

    Rows are (path below the top directory, kind, ...)
    with file digests hashed in chunks; entry prefix,
    modes, and mtimes do not compare. The one multi-top
    shape is a modelled .debian.tar.* (name proves it):
    the debian/ tree plus root regular files, rows at
    their full paths. Under the verified stamp the
    debian/changelog row of a debian/plain tarball
    digests the fake-entry-normalized bytes. Compressed
    size,
    member count, and expanded bytes are bounded while
    streaming -- the expanded bound counts the whole
    decompressed stream, extended headers included, not
    just member names and payload; a bound exceeded, a
    truncated stream, or a
    decoder error is unreadable evidence with the problem
    named, never an abort and never retained whole.

    root=True is the preinstallimage archive instead:
    multi-top root paths at their full names, root-sized
    bounds, compression pinned by the modelled name,
    and rows carrying mode, uid, gid, and xattrs (see
    preinstallimage_archive_rows). The streaming,
    conflict, and hardlink judgement is shared.
    """
    what = "preinstallimage archive" if root \
        else "source tarball"
    max_bytes = MAX_ROOT_ARCHIVE_BYTES if root \
        else MAX_SOURCE_TARBALL_BYTES
    max_members = MAX_ROOT_ARCHIVE_MEMBERS if root \
        else MAX_SOURCE_TARBALL_MEMBERS
    max_expanded = MAX_ROOT_ARCHIVE_EXPANDED_BYTES if root \
        else MAX_SOURCE_TARBALL_EXPANDED_BYTES
    retained_limit = MAX_EVIDENCE_BYTES if root \
        else MAX_SOURCE_TARBALL_EXPANDED_BYTES
    try:
        with os.fdopen(_open_regular(path), "rb") as archive_file:
            if os.fstat(archive_file.fileno()).st_size \
                    > max_bytes:
                return None, (
                    f"{what} exceeds "
                    f"{max_bytes} compressed bytes"
                )
            rows = []
            top = None
            bookkeeping = None if root else \
                parse_deb_bookkeeping_name(name)
            debian_mode = bookkeeping is not None \
                and bookkeeping[0] == "debian"
            # Stock appends to the generated gzip debian
            # tarball only; a rebuilt .debian.tar.xz/.bz2
            # carrying duplicate changelog/format entries
            # is malformed evidence, never last-wins.
            appended_waiver = debian_mode \
                and bookkeeping[4] == ".debian.tar.gz"
            changelog_stamp = None
            changelog_package = None
            changelog_base = None
            if bookkeeping is not None \
                    and bookkeeping[0] in ("debian", "tarball"):
                parts = _deb_version_parts(bookkeeping[2])
                if stamp is not None and parts[1] == stamp:
                    changelog_stamp = stamp
                    changelog_package = bookkeeping[1]
                    changelog_base = parts[0]
            # Normalized path -> is-directory, plus every
            # ancestor prefix of a seen path: a duplicate
            # or kind-conflicting path, and a non-directory
            # member with payload below it, are extraction-
            # conflicting evidence, never clean rows.
            member_paths = {}
            member_ancestors = set()
            # Cumulative ancestor-prefix bytes charged
            # before the prefix strings build: one deep
            # path's prefixes grow quadratically in its
            # depth, which the per-name retained charge
            # does not bound.
            ancestor_bytes = 0
            # Hardlink targets resolve only at the end of
            # the stream: a forward reference or a chain
            # through other hardlinks to a regular-file
            # member is clean, while a target that is a
            # directory (explicit or implied), another
            # kind, itself or cyclic, or missing is
            # extraction-conflicting evidence. Symlink
            # targets are not resolved: the row carries
            # them verbatim and extraction creates them
            # as written, dangling, absolute, traversal,
            # or directory-pointing included.
            regular_paths = set()
            appended_seen = set()
            hardlink_rows = []
            # Deferred to the end of the stream: bound
            # and readability problems name themselves
            # first, as they did before path conflicts
            # were judged.
            conflict_problem = None
            payload_rows = 0
            count = 0
            # Cumulative declared file payload, bounded
            # apart from the stream: a sparse member's
            # payload expands past its encoded stream
            # bytes, so the stream bound alone would not
            # bound hashing it.
            payload = 0
            # Cumulative retained member names/linknames,
            # bounded apart from the stream: a PAX global
            # path/linkpath is counted once in the stream
            # but tarfile applies it to every member and
            # the rows retain a copy per member.
            retained = 0
            metadata = 0
            if root:
                stream, problem = _root_archive_stream(
                    archive_file, name)
                if problem is not None:
                    return None, problem
            else:
                stream = _decompressed_source_stream(
                    archive_file)
            bounded = _BoundedDecompressedReader(
                stream, max_expanded, what)
            try:
                with tarfile.open(fileobj=bounded,
                                  mode="r|") as archive:
                    for member in archive:
                        count += 1
                        if count > max_members:
                            return None, (
                                f"{what} carries over "
                                f"{max_members} "
                                "members"
                            )
                        retained += len(member.name.encode(
                            "utf-8", "surrogatepass")) + len(
                            member.linkname.encode(
                                "utf-8", "surrogatepass"))
                        # Applied extended-header metadata is
                        # retained per member too: a global
                        # header counts once in the stream
                        # but tarfile copies it into every
                        # member it retains, so it bounds
                        # cumulatively at the evidence bound,
                        # as in the ccache reader.
                        metadata += sum(
                            512
                            + len(key.encode(
                                "utf-8", "surrogatepass"))
                            + len(value.encode(
                                "utf-8", "surrogatepass"))
                            for key, value
                            in member.pax_headers.items())
                        if metadata > MAX_EVIDENCE_BYTES:
                            return None, (
                                f"{what} metadata is over "
                                "the evidence byte bound")
                        if retained > retained_limit:
                            return None, (
                                f"{what} expands over "
                                f"{retained_limit} retained "
                                "name bytes"
                            )
                        # The waived prefix is one shared
                        # plain relative top directory:
                        # flat, absolute, traversal, empty
                        # or foreign-top members are broken
                        # evidence, never a clean compare
                        # against the single-top shape.
                        parts = member.name.rstrip("/").split("/")
                        if root:
                            # Stock names top-level entries
                            # (etc/...); the modelled core
                            # tars `-C / .` (./etc/... plus
                            # the `.` root entry, which has
                            # no stock counterpart and drops
                            # when it is a directory). One
                            # leading ./ is framing; absolute,
                            # traversal, or empty components
                            # refuse.
                            if member.name in (".", "./"):
                                if "" in member_paths:
                                    return None, (
                                        f"{what} repeats the "
                                        "root directory entry")
                                if not member.isdir():
                                    return None, (
                                        f"{what} member "
                                        f"{member.name!r} is "
                                        "not the root directory")
                                name = ""
                                row_parts = []
                                parts = []
                            else:
                                stripped = member.name[2:] \
                                    if member.name.startswith(
                                        "./") \
                                    else member.name
                                parts = stripped.rstrip(
                                    "/").split("/")
                                if member.name.startswith(
                                        "/") or any(
                                        part in ("", ".", "..")
                                        for part in parts):
                                    return None, (
                                        f"{what} member "
                                        f"{member.name!r} is "
                                        "not a plain relative "
                                        "root path")
                                name = "/".join(parts)
                                row_parts = parts
                        elif member.name.startswith("/") or any(
                                part in ("", ".", "..")
                                for part in parts):
                            return None, (
                                f"{what} member "
                                f"{member.name!r} has no plain "
                                "relative top directory"
                            )
                        if root:
                            pass
                        elif debian_mode:
                            # The debian tarball shape: the
                            # debian/ tree plus root regular
                            # files (the --include-binaries
                            # payload), rows at full paths.
                            # Another top tree, a root link
                            # or directory, or a regular
                            # debian file is broken evidence.
                            if parts[0] == "debian":
                                if len(parts) == 1 \
                                        and not member.isdir():
                                    return None, (
                                        "debian tarball member "
                                        f"{member.name!r} is not "
                                        "the debian directory")
                                name = "/".join(parts)
                            elif len(parts) == 1 \
                                    and member.isfile():
                                name = parts[0]
                            else:
                                return None, (
                                    "debian tarball member "
                                    f"{member.name!r} is outside "
                                    "the debian tree and root "
                                    "regular files")
                            row_parts = parts
                        else:
                            if top is None:
                                top = parts[0]
                            elif parts[0] != top:
                                return None, (
                                    f"{what} member "
                                    f"{member.name!r} does not "
                                    "share the top directory "
                                    f"{top!r}"
                                )
                            name = "/".join(parts[1:])
                            row_parts = parts[1:]
                        if conflict_problem is None and (
                                member.name.endswith("/")
                                and not member.isdir()):
                            conflict_problem = (
                                f"{what} member "
                                f"{member.name!r} is not a "
                                "directory but carries a "
                                "trailing slash"
                            )
                        if conflict_problem is None \
                                and not name \
                                and not member.isdir():
                            conflict_problem = (
                                f"{what} member "
                                f"{member.name!r} is not the "
                                "top directory"
                            )
                        # Stock appends the stamped
                        # debian/changelog and
                        # debian/source/format to the
                        # generated .debian.tar.gz after the
                        # FILES-TAR entries, so those two
                        # exact names may repeat there; the
                        # appended (last) row wins below.
                        # Every other duplicate, in any
                        # other compression included, stays
                        # conflicting evidence.
                        appended_duplicate = (
                            appended_waiver
                            and name in ("debian/changelog",
                                         "debian/source/format")
                            and member.isfile()
                            and name in regular_paths
                            and name not in appended_seen)
                        if appended_duplicate:
                            appended_seen.add(name)
                        if conflict_problem is None \
                                and name in member_paths \
                                and not appended_duplicate \
                                and not (member_paths[name]
                                         and member.isdir()):
                            conflict_problem = (
                                f"{what} member "
                                f"{member.name!r} duplicates "
                                "an earlier member path"
                            )
                        # Charge every ancestor prefix
                        # arithmetically, from component
                        # lengths alone, before building
                        # any prefix string: a deeply
                        # nested name's prefixes are
                        # quadratic storage the retained
                        # name charge counts once. Past
                        # the evidence bound the tarball
                        # is unreadable evidence, never
                        # retained whole.
                        prefix_bytes = 0
                        for index, component in enumerate(
                                row_parts[:-1]):
                            if index:
                                prefix_bytes += 1
                            prefix_bytes += len(
                                component.encode(
                                    "utf-8", "surrogatepass"))
                            ancestor_bytes += prefix_bytes
                        if ancestor_bytes > MAX_EVIDENCE_BYTES:
                            return None, (
                                f"{what} member path "
                                "ancestors expand over "
                                f"{MAX_EVIDENCE_BYTES} bytes")
                        ancestors = [
                            "/".join(row_parts[:index])
                            for index in range(1, len(row_parts))]
                        if conflict_problem is None and (
                                any(ancestor in member_paths
                                    and not member_paths[ancestor]
                                    for ancestor in ancestors)
                                or (not member.isdir()
                                    and name
                                    in member_ancestors)):
                            conflict_problem = (
                                f"{what} member "
                                f"{member.name!r} conflicts "
                                "with a non-directory member "
                                "on its path"
                            )
                        member_paths.setdefault(
                            name, member.isdir())
                        member_ancestors.update(ancestors)
                        if name and (root or name != "debian"):
                            payload_rows += 1
                        # The row model is the central
                        # tar_model validation, streaming:
                        # unsupported types, unmodelled pax
                        # keywords, stray link/device fields,
                        # and data on a non-file member are
                        # content the rows do not carry, so
                        # they refuse instead of comparing
                        # clean on a partial row.
                        if member.type not in tar_model.TAR_TYPES:
                            return None, (
                                f"{what} member "
                                f"{member.name!r} has unsupported "
                                f"tar type {member.type!r}")
                        allowed_keywords = \
                            tar_model.PAX_MEMBER_KEYWORDS
                        if root:
                            allowed_keywords = (
                                allowed_keywords | {
                                    keyword for keyword
                                    in member.pax_headers
                                    if keyword.startswith((
                                        "SCHILY.xattr.",
                                        "LIBARCHIVE.xattr."))
                                })
                        try:
                            tar_model.validate_pax_keywords(
                                what,
                                member.pax_headers,
                                allowed_keywords,
                                f"member {member.name!r}")
                        except tar_model.TarError as error:
                            return None, str(error)
                        xattrs = ()
                        if root:
                            xattrs, problem = _root_xattrs(
                                member)
                            if problem is not None:
                                return None, problem
                            if not (0 <= member.uid
                                    <= 2**32 - 1) or not (
                                    0 <= member.gid
                                    <= 2**32 - 1):
                                return None, (
                                    f"{what} member "
                                    f"{member.name!r} owner "
                                    "ids out of range: "
                                    f"{member.uid!r}, "
                                    f"{member.gid!r}")
                        if member.mode & ~0o7777:
                            return None, (
                                f"{what} member "
                                f"{member.name!r} mode out of "
                                f"range: {member.mode!r}")
                        if not (0 <= member.devmajor
                                <= 2**32 - 1) or not (
                                0 <= member.devminor
                                <= 2**32 - 1):
                            return None, (
                                f"{what} member "
                                f"{member.name!r} device numbers "
                                "out of range: "
                                f"{member.devmajor!r},"
                                f"{member.devminor!r}")
                        if member.type not in (
                                tarfile.CHRTYPE,
                                tarfile.BLKTYPE) and (
                                member.devmajor
                                or member.devminor):
                            return None, (
                                f"{what} member "
                                f"{member.name!r} carries device "
                                "numbers but is not a device")
                        if member.type not in (
                                tarfile.SYMTYPE,
                                tarfile.LNKTYPE) \
                                and member.linkname:
                            return None, (
                                f"{what} member "
                                f"{member.name!r} carries a link "
                                "target but is not a link")
                        if member.size < 0 or (
                                member.size
                                and not member.isfile()):
                            return None, (
                                f"{what} member "
                                f"{member.name!r} is not a "
                                "regular file but carries data")
                        if member.isfile():
                            if member.size < 0:
                                return None, (
                                    f"{what} member "
                                    f"{member.name!r} size is "
                                    "negative"
                                )
                            payload += member.size
                            if payload > max_expanded:
                                return None, (
                                    f"{what} expands over "
                                    f"{max_expanded} "
                                    "bytes"
                                )
                            handle = archive.extractfile(member)
                            if handle is None:
                                return None, (
                                    f"{what} member "
                                    f"{member.name!r} is unreadable"
                                )
                            digest = hashlib.sha256()
                            read = 0
                            # The stamped changelog member is
                            # retained within the evidence
                            # bound so its row can digest
                            # the normalized bytes; every
                            # other file hashes streaming.
                            retained_content = (
                                bytearray()
                                if changelog_stamp is not None
                                and name == "debian/changelog"
                                and member.size
                                <= MAX_EVIDENCE_BYTES
                                else None
                            )
                            for chunk in iter(
                                    lambda: handle.read(65536), b""):
                                read += len(chunk)
                                if read > member.size:
                                    return None, (
                                        f"{what} member "
                                        f"{member.name!r} expands past "
                                        "its declared size"
                                    )
                                digest.update(chunk)
                                if retained_content is not None:
                                    retained_content += chunk
                            if read != member.size:
                                return None, (
                                    f"{what} member "
                                    f"{member.name!r} is truncated"
                                )
                            row_size = read
                            row_digest = digest.hexdigest()
                            if retained_content is not None:
                                normalized = \
                                    normalized_changelog_bytes(
                                        bytes(retained_content),
                                        changelog_package,
                                        changelog_base,
                                        changelog_stamp)
                                if normalized is not None:
                                    row_size = len(normalized)
                                    row_digest = hashlib.sha256(
                                        normalized).hexdigest()
                            if root:
                                rows.append((
                                    name, "file", member.mode,
                                    member.uid, member.gid,
                                    xattrs, row_size,
                                    row_digest))
                            else:
                                rows.append(
                                    (name, "file", row_size,
                                     row_digest)
                                )
                            regular_paths.add(name)
                        elif member.issym():
                            if root:
                                # Symlink mode is tool
                                # framing (extraction ignores
                                # it); ownership compares.
                                rows.append((
                                    name, "symlink",
                                    member.uid, member.gid,
                                    xattrs, member.linkname))
                            else:
                                rows.append((name, "symlink", member.linkname))
                        elif member.islnk():
                            link_parts = member.linkname \
                                .rstrip("/").split("/")
                            if root:
                                # Targets normalize like
                                # member names: one leading
                                # ./ drops, the rest is a
                                # plain relative root path.
                                target_name = \
                                    member.linkname[2:] \
                                    if member.linkname \
                                    .startswith("./") \
                                    else member.linkname
                                link_parts = target_name \
                                    .rstrip("/").split("/")
                                target_ok = bool(
                                    target_name.rstrip("/"))
                                target = "/".join(link_parts)
                            elif debian_mode:
                                # Targets are full row paths:
                                # inside debian/ or a root
                                # regular file.
                                target_ok = (
                                    link_parts[0] == "debian"
                                    and len(link_parts) >= 2
                                ) or len(link_parts) == 1
                                target = "/".join(link_parts)
                            else:
                                target_ok = \
                                    link_parts[0] == top \
                                    and len(link_parts) >= 2
                                target = "/".join(link_parts[1:])
                            if member.linkname.startswith("/") \
                                    or any(part in ("", ".", "..")
                                           for part in link_parts) \
                                    or not target_ok:
                                return None, (
                                    f"{what} hardlink "
                                    f"{member.name!r} target "
                                    f"{member.linkname!r} is not "
                                    + ("a plain relative root "
                                       "path" if root else
                                       "below the top directory")
                                )
                            if root:
                                rows.append((
                                    name, "hardlink",
                                    member.mode, member.uid,
                                    member.gid, xattrs, target))
                            else:
                                rows.append(
                                    (name, "hardlink", target)
                                )
                            hardlink_rows.append(
                                (member.name, member.linkname,
                                 name, target))
                        elif member.isdir():
                            if root:
                                # Every root directory
                                # compares, top-level
                                # included; only the `.`
                                # entry (name "") drops.
                                if name:
                                    rows.append((
                                        name, "dir",
                                        member.mode,
                                        member.uid,
                                        member.gid, xattrs))
                            # The top directory is the waived entry
                            # prefix; nested dirs compare.
                            elif "/" in member.name.rstrip("/"):
                                rows.append((name, "dir"))
                        else:
                            # Fifo/device members encode
                            # fully (type and device numbers;
                            # size is zero by the validation
                            # above), never a partial row two
                            # different members share.
                            if root:
                                rows.append((
                                    name, "other", member.mode,
                                    member.uid, member.gid,
                                    xattrs, member.type,
                                    member.devmajor,
                                    member.devminor))
                            else:
                                rows.append(
                                    (name, "other", member.type,
                                     member.devmajor,
                                     member.devminor))
                if bounded.last_block != b"\x00" * 512:
                    raise ValueError(
                        "archive ends at an invalid header block")
                bounded.drain()
                if conflict_problem is not None:
                    return None, conflict_problem
                # Judge hardlink targets now every member
                # is known. Each name resolves once
                # (memoized), so a long chain stays linear
                # at the member bound; a cycle, a trailing
                # slash naming the target as a directory,
                # or a chain ending anywhere but a
                # regular-file member refuses.
                hardlink_targets = {}
                for _, _, link_name, target in hardlink_rows:
                    hardlink_targets.setdefault(link_name, target)
                resolves = {}
                for member_name, linkname, link_name, _ \
                        in hardlink_rows:
                    if linkname.endswith("/"):
                        return None, (
                            f"{what} hardlink "
                            f"{member_name!r} target "
                            f"{linkname!r} does not resolve "
                            "to a regular-file member")
                    chain = []
                    chain_set = set()
                    current = link_name
                    while True:
                        if current in regular_paths:
                            outcome = True
                            break
                        if current in resolves:
                            outcome = resolves[current]
                            break
                        if current not in hardlink_targets \
                                or current in chain_set:
                            outcome = False
                            break
                        chain.append(current)
                        chain_set.add(current)
                        current = hardlink_targets[current]
                    for node in chain:
                        resolves[node] = outcome
                    if not outcome:
                        return None, (
                            f"{what} hardlink "
                            f"{member_name!r} target "
                            f"{linkname!r} does not resolve "
                            "to a regular-file member")
                if not payload_rows:
                    return None, (
                        f"{what} carries no payload entries"
                        + ("" if root else
                           " below its top directory"))
                if appended_waiver:
                    # Appended stamped changelog/format
                    # rows win over the FILES-TAR rows
                    # they repeat (see appended_duplicate).
                    seen = set()
                    kept = []
                    for row in reversed(rows):
                        if row[0] in ("debian/changelog",
                                      "debian/source/format"):
                            if row[0] in seen:
                                continue
                            seen.add(row[0])
                        kept.append(row)
                    rows = kept
                # An explicit directory entry whose payload
                # rows already imply it carries no content:
                # stock's appended debian tarball omits the
                # debian/patches entry its files imply, the
                # regenerated one carries it. Empty dirs
                # (no descendant row) still compare.
                paths = [row[0] for row in rows]
                rows = [
                    row for row in rows
                    if row[1] != "dir" or not any(
                        path.startswith(row[0] + "/")
                        for path in paths)
                ]
                return sorted(rows), None
            except _SourceTarballExpandedTooLarge:
                return None, (
                    f"{what} expands over "
                    f"{max_expanded} "
                    "bytes"
                )
    except (OSError, ValueError, OverflowError, RecursionError,
            EOFError, tarfile.TarError, lzma.LZMAError,
            zlib.error) as error:
        return None, f"{what} is not readable evidence: {error!r}"


def differing_lines_detail(stock_lines, engine_lines):
    """Capped differing normalized lines for a verdict.

    An opaque "meta differs" sends the reader back to the
    snapshots to find which line moved; the verdict names
    the stock-only and engine-only lines instead, capped
    per side with the overflow counted and long lines
    truncated, so a wholesale meta change cannot flood
    the verdict. A pure reorder has no stock/engine-only
    lines, so it names the first position that moved.
    """
    def capped(lines):
        shown = [
            line if len(line) <= 160 else line[:157] + "..."
            for line in lines[:6]
        ]
        detail = repr(shown)
        if len(lines) > 6:
            detail += f" (+{len(lines) - 6} more)"
        return detail

    def only(lines, other):
        remaining = {}
        for line in other:
            remaining[line] = remaining.get(line, 0) + 1
        out = []
        for line in lines:
            if remaining.get(line):
                remaining[line] -= 1
            else:
                out.append(line)
        return out

    stock_only = only(stock_lines, engine_lines)
    engine_only = only(engine_lines, stock_lines)
    if stock_only or engine_only:
        return (
            f"stock-only {capped(stock_only)} "
            f"engine-only {capped(engine_only)}"
        )
    for position, (stock_line, engine_line) in enumerate(
            zip(stock_lines, engine_lines)):
        if stock_line != engine_line:
            return (
                "same lines in different order at "
                f"{position}: stock "
                f"{capped(stock_lines[position:position + 6])} "
                f"engine "
                f"{capped(engine_lines[position:position + 6])}"
            )
    return "same lines in different order"


def compare(
    stock_dir,
    engine_dir,
    project=None,
    repository=EXPECTED_REPOSITORY,
    arch=EXPECTED_ARCH,
    backend="rpm",
    aux_project=None,
    repro_epoch=None,
):
    """Return (package, differences); empty differences is clean.

    backend selects the corpus project (unless project is
    given) and the format evidence model; project/
    repository/arch are the expected corpus identity
    threaded into the _buildenv/_statistics evidence checks.
    An unmodelled backend is a difference, never a
    comparison under another backend's model.
    """
    if backend not in BACKEND_DESCRIPTORS:
        return "?", [f"backend is not modelled: {backend!r}"]
    if repro_epoch is not None:
        # The matched-profile declaration is judged before
        # any evidence: an implausible epoch, or a backend
        # with no modelled waiver to shrink, refuses instead
        # of silently comparing under the waivers.
        if backend != "rpm":
            return "?", [
                f"matched repro profile is not modelled for "
                f"backend {backend!r}; refusing"
            ]
        if (
            not isinstance(repro_epoch, int)
            or isinstance(repro_epoch, bool)
            or not EPOCH_MIN <= repro_epoch <= EPOCH_MAX
        ):
            return "?", [
                f"declared repro epoch is implausible: "
                f"{repro_epoch!r}"
            ]
    if project is None:
        project = BACKEND_PROJECTS[backend]
    # An absent snapshot directory is one diff per
    # arm/package: the arm was not attempted (or its
    # snapshot never landed), and the cascade of
    # unreadable-evidence diffs a missing directory
    # otherwise produces only buries that fact. A present
    # arm still reports its own malformation beside the
    # absent diff; only the cross-arm cascade is skipped.
    absent = []
    for label, snap_dir in (("stock", stock_dir),
                            ("engine", engine_dir)):
        _info, error = safe_lstat(Path(snap_dir))
        if error is not None and error.errno == errno.ENOENT:
            absent.append(label)
    if absent:
        package = None
        present_problems = []
        for label, snap_dir in (("stock", stock_dir),
                                ("engine", engine_dir)):
            if label in absent:
                continue
            snap, problems = load_snapshot(snap_dir)
            present_problems += [
                f"{label} snapshot: {problem}"
                for problem in problems
            ]
            if not package:
                package = snap["result"].get("package")
        if not package:
            for snap_dir in (stock_dir, engine_dir):
                if IDENTITY_RE.fullmatch(Path(snap_dir).name):
                    package = Path(snap_dir).name
                    break
            else:
                package = "?"
        return package, [
            f"{label} snapshot is absent" for label in absent
        ] + present_problems
    stock, stock_problems = load_snapshot(stock_dir)
    engine, engine_problems = load_snapshot(engine_dir)
    package = stock["result"].get("package") or engine["result"].get("package")
    if not package:
        # result.json unreadable in both arms: the driver layout
        # names the snapshot directory for the package, so the
        # verdict lines stay attributable to it. Validated like a
        # package name, so a crafted directory cannot forge one.
        for snap in (stock, engine):
            if IDENTITY_RE.fullmatch(snap["dir"].name):
                package = snap["dir"].name
                break
        else:
            package = "?"
    diffs = [f"stock snapshot: {p}" for p in stock_problems]
    diffs += [f"engine snapshot: {p}" for p in engine_problems]
    # Post-build-checks and brp verdicts in the logs are
    # judged findings, not waived log text: see
    # postcheck_model.py and post-build-checks.md. Both
    # suites are rpm-domain by definition (post-build-checks
    # after rpmbuild, brp inside rpmbuild %install), so the
    # judging applies to the rpm backend only: a deb, arch,
    # flatpak or apk log carries neither section, and its
    # absence there is not Unknown evidence.
    if backend == "rpm":
        diffs += postcheck_model.diffs(
            stock["log.txt"], stock["result"].get("result_code"),
            engine["log.txt"], engine["result"].get("result_code"),
        )

    sres, eres = stock["result"], engine["result"]
    if sres.get("package") != eres.get("package"):
        diffs.append(
            f"package differs: stock {sres.get('package')!r} "
            f"engine {eres.get('package')!r}"
        )
    for label, snap in (("stock", stock), ("engine", engine)):
        code = snap["result"].get("result_code")
        if code not in CLAIMABLE_RESULTS:
            diffs.append(
                f"{label} result_code is not a claimable result: {code!r}"
            )
    if sres.get("result_code") != eres.get("result_code"):
        diffs.append(
            f"result differs: stock {sres.get('result_code')!r} "
            f"engine {eres.get('result_code')!r}"
        )
    if job_class(sres.get("job_code")) != job_class(eres.get("job_code")):
        diffs.append(
            f"job code differs: stock {sres.get('job_code')!r} "
            f"engine {eres.get('job_code')!r}"
        )
    if exit_class(sres.get("exit_code")) != exit_class(eres.get("exit_code")):
        diffs.append(
            f"engine exit differs: stock {sres.get('exit_code')!r} "
            f"engine {eres.get('exit_code')!r}"
        )
    # Result, job, and exit must agree inside each arm: a success
    # result backed by a failed job or exit is not evidence.
    for label, snap in (("stock", stock), ("engine", engine)):
        result = snap["result"]
        code, job, exit_code = (
            result.get("result_code"),
            result.get("job_code"),
            result.get("exit_code"),
        )
        if code == "succeeded" and (
            job_class(job) != "success" or exit_class(exit_code) != "success"
        ):
            diffs.append(
                f"{label} succeeded but job {job!r} exit {exit_code!r} disagree"
            )
        if code == "failed" and (
            job != "failed" or exit_class(exit_code) in (None, "success")
        ):
            diffs.append(
                f"{label} failed but job {job!r} exit {exit_code!r} disagree"
            )
        if code == "unresolvable" and (job is not None or exit_code is not None):
            diffs.append(
                f"{label} unresolvable but a job dispatched: "
                f"job {job!r} exit {exit_code!r}"
            )

    for label, snap in (("stock", stock), ("engine", engine)):
        # An unresolvable package dispatched no job and produced
        # no binaries; its binary list may legitimately 404.
        # The empty-list requirement below is the evidence.
        if (
            snap["result"].get("result_code") != "unresolvable"
            and snap["result"].get("binaries_list_ok") is not True
        ):
            diffs.append(f"{label} binary list request failed")
        if (
            snap["result"].get("result_code") == "unresolvable"
            and snap["binaries"]
        ):
            diffs.append(
                f"{label} unresolvable but binaries exist: "
                f"{snap['binaries']!r}"
            )
        # An unresolvable package has no log; every dispatched
        # package must have fetched one.
        if (
            snap["result"].get("result_code") != "unresolvable"
            and snap["result"].get("log_ok") is not True
        ):
            diffs.append(f"{label} log request failed")
    # Binaries predating the arm's rebuild request are the
    # previous arm's leftovers (OBS keeps the last successful
    # binaries listed after a failure, and an unchanged job
    # retains them), not this arm's output. The grace covers
    # clock skew between the driver and OBS.
    for label, snap in (("stock", stock), ("engine", engine)):
        result = snap["result"]
        requested_at = result.get("requested_at")
        if not isinstance(requested_at, int) or isinstance(requested_at, bool):
            diffs.append(f"{label} result.json lacks a requested_at epoch")
            continue
        job_endtime = result.get("job_endtime")
        if result.get("result_code") == "unresolvable":
            if job_endtime is not None:
                diffs.append(
                    f"{label} unresolvable but job_endtime is {job_endtime!r}"
                )
            continue
        if not isinstance(job_endtime, int) or isinstance(job_endtime, bool):
            diffs.append(f"{label} result.json lacks a job_endtime epoch")
        elif job_endtime < requested_at - 5:
            # The job backing this result ended before the arm
            # asked for it: a previous run's job, not this
            # arm's evidence. Grace covers clock skew.
            diffs.append(
                f"{label} job ended before the rebuild request "
                f"(stale evidence)"
            )
        elif job_endtime - requested_at > MAX_JOB_SPAN:
            diffs.append(
                f"{label} job span is implausible "
                f"(stale or shaped evidence)"
            )
        if isinstance(job_endtime, int) and not isinstance(
            job_endtime, bool
        ):
            for name, mtime in sorted(snap["binary_mtimes"].items()):
                if mtime > job_endtime + 300:
                    diffs.append(
                        f"{label} binary {name!r} postdates the job "
                        f"end (shaped evidence)"
                    )
        for name, mtime in sorted(snap["binary_mtimes"].items()):
            if mtime < requested_at - 5:
                # Stock dsc_move_build_result links the used
                # sources beside the built packages with
                # their source mtimes preserved: the recipe
                # .dsc and the source files it lists (orig,
                # component, debian tarball, diff, native
                # tarball) legitimately predate the rebuild
                # in both arms. Their identity and content
                # still compare below; only the mtime is
                # modelled. Built artifacts (.deb, .changes,
                # .buildinfo) stay stale-checked.
                if backend == "deb":
                    bookkeeping = parse_deb_bookkeeping_name(
                        name, package)
                    if bookkeeping is not None and bookkeeping[0] in (
                            "dsc", "orig", "component", "debian",
                            "diff", "tarball"):
                        continue
                diffs.append(
                    f"{label} binary {name!r} predates the rebuild "
                    f"request (stale evidence)"
                )
    # Each arm's scheduler stamp is validated against its
    # own _buildenv first: only that verified stamp drops
    # from binary identity and meta lines below. The
    # problems themselves append at their usual place
    # after the per-binary evidence.
    # The one cross-arch bdep, granted only to the exact
    # factory-i586 identity: the maintained config's
    # VMinstall kernel is the x86_64 kernel-obs-build
    # exported from the kernel auxiliary to i586, so that
    # single bdep closes on x86_64 from the auxiliary
    # project. Every other identity -- and every other
    # name, arch, or project under this one -- keeps the
    # build-arch/noarch closure.
    cross_arch_bdeps = ()
    if (
        backend == "rpm"
        and arch == "i586"
        and project == FIXTURE_PROJECTS[
            ("rpm", "factory-i586")]
        and aux_project == FIXTURE_AUX_PROJECTS[
            ("rpm", "factory-i586")]
        and repository == EXPECTED_REPOSITORY
    ):
        cross_arch_bdeps = (
            ("kernel-obs-build", "x86_64", aux_project),)
    buildenv_by_label = {}
    for label, snap in (("stock", stock), ("engine", engine)):
        expected = {
            "package": snap["result"].get("package") or package,
            "project": project,
            "repository": repository,
            "arch": arch,
            # Bdep arch spellings per backend, mapped from
            # the fixture arch (deb arm64 on aarch64, never
            # amd64 beside it).
            "bdep_arches": bdep_arches(backend, arch),
            "cross_arch_bdeps": cross_arch_bdeps,
            "backend": backend,
            # Bdep provenance projects: the corpus project,
            # plus the auxiliary path project where the
            # backend closure spans two sources. The aux
            # names are single-sourced in corpus.sh
            # (fixture_aux_project); the comparator copies
            # are drift-checked against it in test-shims.sh.
            # The variant aux identity (kiwi
            # factory-aarch64) arrives as aux_project;
            # absent, the backend aux project stands.
            "bdep_projects": (project,) + (
                ((aux_project
                  if aux_project is not None
                  else BACKEND_AUX_PROJECTS[backend]),)
                if (aux_project
                    if aux_project is not None
                    else BACKEND_AUX_PROJECTS[backend])
                else ()
            ),
        }
        buildenv_by_label[label] = buildenv_problems_and_stamp(
            snap, expected)
    # Fresh fixture per arm: the counter resets to the same
    # value for the same source and the closure resolves
    # against the same repositories, so counter, srcmd5,
    # and bdep closure are exact across arms and only the
    # bcnt drops. A differing counter is a retained fixture
    # project; a differing srcmd5 or closure is fixture
    # drift. Either is broken evidence, never parity --
    # without this assert the normalized names pair clean
    # over it. An arm with no problem-free _buildenv has no
    # identity to assert; its absence or problems diff at
    # their usual places.
    stock_identity = buildenv_by_label["stock"][2]
    engine_identity = buildenv_by_label["engine"][2]
    if stock_identity is not None and engine_identity is not None:
        if stock_identity["counter"] != engine_identity["counter"]:
            diffs.append(
                f"scheduler counter differs: stock "
                f"{stock_identity['counter']!r} engine "
                f"{engine_identity['counter']!r} (retained "
                f"fixture project)"
            )
        if stock_identity["srcmd5"] != engine_identity["srcmd5"]:
            diffs.append(
                f"_buildenv srcmd5 differs: stock "
                f"{stock_identity['srcmd5']!r} engine "
                f"{engine_identity['srcmd5']!r} (fixture drift)"
            )
        if stock_identity["bdeps"] != engine_identity["bdeps"]:
            drifted = sorted({
                dict(entry)["name"]
                for entry in (
                    set(stock_identity["bdeps"])
                    ^ set(engine_identity["bdeps"])
                )
            })
            diffs.append(
                f"_buildenv bdep closure differs: {drifted!r} "
                f"(fixture drift)"
            )
    # Arch pkgrel parity-compat pin: stock leaves the
    # recipe pkgrel (openSUSE/obs-build#984) and the
    # comparison drops the slot, so the engine arm is
    # pinned here -- every engine arch artifact carries
    # exactly the engine arm's scheduler stamp, or the
    # unstamped engine would hide inside the waiver.
    if backend == "arch":
        engine_stamp = buildenv_by_label["engine"][1]
        for name, _version, release, _required in \
                stamped_artifacts(engine["binaries"]):
            if binary_format(name) == "arch" and (
                engine_stamp is not None and release != engine_stamp
            ):
                diffs.append(
                    f"engine arch pkgrel is not the scheduler "
                    f"stamp: {name!r} pkgrel {release!r} stamp "
                    f"{engine_stamp!r}"
                )
    # Binary identity drops the verified scheduler stamp:
    # the sequential arms rebuild at the same counter for
    # the same recipe release, with a settle-dependent
    # bcnt. One arm
    # carrying two incarnations, or two names normalizing
    # to one identity, is broken evidence, not a pair to
    # compare.
    # Apk waived differences, named: the engine returns
    # APKINDEX.tar.gz and the ephemeral signing public
    # key beside the .apk files; stock discards both.
    # Exactly one of each in the engine arm, downloaded
    # and non-empty, is waived as a difference; its
    # content is still judged -- the index signature
    # verifies against the carried key and its records
    # name exactly the engine packages, field for field
    # (apk_index_problems). Any other shape (stock
    # carrying them, duplicates, missing download, an
    # index without its key or a key without its index)
    # diffs.
    waived_engine = set()
    if backend == "apk":
        for name in engine["binaries"]:
            if apk_waived_artifact(name):
                waived_engine.add(name)
        indexes = [n for n in waived_engine
                   if n == "APKINDEX.tar.gz"]
        keys = [n for n in waived_engine if n.endswith(".rsa.pub")]
        # Duplicate rows are the snapshot loader's refusal;
        # waived_engine is a set and indexes selects one
        # exact filename, so only distinct keys can repeat.
        if len(keys) > 1:
            diffs.append(
                f"engine apk waived artifacts duplicated: "
                f"{sorted(waived_engine)!r}"
            )
        # The engine declares index and key required
        # outputs: a succeeded engine arm carries exactly
        # one of each; a failing arm legitimately lists
        # none.
        if engine["result"].get("result_code") == "succeeded" and (
            len(indexes) != 1 or len(keys) != 1
        ):
            diffs.append(
                "engine apk succeeded without exactly one "
                f"APKINDEX.tar.gz and one public key: "
                f"{sorted(waived_engine)!r}"
            )
        waived_content = {}
        for name in sorted(waived_engine):
            path = engine["dir"] / "files" / name
            try:
                content = read_regular_bytes(path)
            except (OSError, ValueError):
                content = None
            if not content:
                diffs.append(
                    f"engine apk waived artifact {name!r} "
                    "listed but not downloaded non-empty"
                )
            elif len(content) != engine["binary_sizes"].get(name):
                diffs.append(
                    f"engine apk waived artifact {name!r} size "
                    f"{len(content)} does not match the binary "
                    f"list {engine['binary_sizes'].get(name)}"
                )
            else:
                waived_content[name] = content
        if len(indexes) == 1 and len(keys) == 1 \
                and len(waived_content) == 2:
            packages = []
            retained = 0
            for name in engine["binaries"]:
                if binary_format(name) != "apk":
                    continue
                # An unsafe listed name is never opened,
                # here as in the per-binary loop: the
                # loader already diffs it, and its content
                # must not be read from outside the
                # snapshot or echoed in index diffs.
                # Retained package evidence is total-capped
                # at the evidence cap, not per package:
                # once the cap trips, later packages are
                # not read at all.
                content = None
                meta = None
                if safe_binary_name(name) and \
                        retained <= MAX_EVIDENCE_BYTES:
                    try:
                        content = read_regular_bytes(
                            engine["dir"] / "files" / name)
                    except (OSError, ValueError):
                        content = None
                    try:
                        meta = read_regular_text(
                            engine["dir"] / "apk" / f"{name}.meta")
                    except (OSError, ValueError):
                        meta = None
                    retained += len(content or b"") \
                        + len((meta or "").encode("utf-8"))
                    if retained > MAX_EVIDENCE_BYTES:
                        diffs.append(
                            "engine apk package evidence "
                            "exceeds the aggregate "
                            f"{MAX_EVIDENCE_BYTES}-byte cap")
                        content = None
                        meta = None
                packages.append({
                    "filename": name,
                    "size": engine["binary_sizes"].get(name),
                    "content": content,
                    "meta": meta,
                })
            diffs.extend(apk_index_problems(
                waived_content["APKINDEX.tar.gz"],
                keys[0],
                waived_content[keys[0]],
                packages,
            ))
        elif waived_engine and len(waived_content) == \
                len(waived_engine):
            diffs.append(
                "engine apk waived artifacts are not exactly "
                f"one APKINDEX.tar.gz and one public key: "
                f"{sorted(waived_engine)!r}"
            )
    normalized = {}
    for label, snap in (("stock", stock), ("engine", engine)):
        incarnations = {
            release
            for _name, _version, release, _required
            in stamped_artifacts(snap["binaries"])
            if release is not None
            and release_incarnation(release)[0] is not None
        }
        if len(incarnations) > 1:
            diffs.append(
                f"{label} binaries carry mixed release "
                f"incarnations: {sorted(incarnations)!r}"
            )
        stamp = buildenv_by_label[label][1]
        mapping = {}
        for name in snap["binaries"]:
            if label == "engine" and name in waived_engine:
                continue
            if label == "engine" and backend == "rpm" and \
                    name == "rpmcrab.json":
                # The engine-only machine lint artifact:
                # modelled and required below, never a
                # binary-list difference against stock.
                continue
            key = normalized_binary_name(
                name, stamp,
                snap["result"].get("package") or package)
            if backend == "preinstallimage" and name in \
                    PREINSTALLIMAGE_ARCHIVES:
                # One archive identity across the
                # compression choice (stock host, engine
                # closure), so payload rows pair zst
                # against gz.
                key = "preinstallimage.tar"
            if key in mapping:
                diffs.append(
                    f"{label} binaries {mapping[key]!r} and "
                    f"{name!r} normalize to one identity"
                )
            mapping[key] = name
        normalized[label] = mapping
    if sorted(normalized["stock"]) != sorted(normalized["engine"]):
        only_stock = sorted(
            set(normalized["stock"]) - set(normalized["engine"])
        )
        only_engine = sorted(
            set(normalized["engine"]) - set(normalized["stock"])
        )
        diffs.append(
            f"binary list differs: only stock {only_stock!r} "
            f"only engine {only_engine!r}"
        )

    # Every listed name must be modelled evidence for this
    # package and backend: its bookkeeping files or its
    # own format artifacts.
    for label, snap in (("stock", stock), ("engine", engine)):
        arm_package = snap["result"].get("package") or package
        for name in snap["binaries"]:
            if safe_binary_name(name) and not binary_name_ok(
                name, arm_package, backend,
                listed=set(snap["binaries"]),
            ):
                diffs.append(
                    f"{label} binary name is not modelled evidence "
                    f"for {arm_package!r}: {name!r}"
                )

    # One main Name variant per arm, selected from the
    # listed rpms: the source rpm and the main binary must
    # carry the same variant, and every SOURCERPM reference
    # is judged against the selection below. Mixed variants
    # identical in both arms are broken evidence, not parity.
    selected_main = {}
    sourcerpm_refs = {"stock": set(), "engine": set()}
    # (binary, sourcerpm) for binary rpms whose name carries
    # no source prefix: their belonging to this build is
    # anchored only by the meta SOURCERPM naming a listed
    # source rpm, checked after the meta pass.
    unprefixed_refs = {"stock": [], "engine": []}
    for label, snap in (("stock", stock), ("engine", engine)):
        arm_package = snap["result"].get("package") or package
        variants = main_name_variants(arm_package, snap["binaries"])
        if len(variants) > 1:
            diffs.append(
                f"{label} binaries carry mixed main name "
                f"variants: {sorted(variants)!r}"
            )
        selected_main[label] = (
            variants.pop() if len(variants) == 1 else None
        )

    # The machine record selects the lint validator: a
    # legitimate old-distro skip (absent status, exit 0,
    # the log carrying just its note) has no findings to
    # compare against the stock arm's full lint, so the
    # rpmlint.log content comparison below is waived for
    # exactly that shape. An absent status that fails
    # (enforced distro) or a broken status keeps the
    # content comparison: neither is a clean skip.
    engine_lint_skip = False
    if backend == "rpm" and "rpmcrab.json" in engine["binaries"] \
            and "rpmlint.log" in engine["binaries"]:
        try:
            status = rpmcrab_status_document(read_regular_text(
                engine["dir"] / "files" / "rpmcrab.json"))
            skip_log = read_regular_text(
                engine["dir"] / "files" / "rpmlint.log")
        except (OSError, ValueError):
            status = None
            skip_log = None
        engine_lint_skip = (
            status is not None
            and status["status"] == "absent"
            and status["exit_code"] == 0
            and skip_log is not None
            and skip_log.strip() == status["note"].strip()
        )

    # Per-binary evidence for every identity either arm
    # produced, paired by normalized name so meta and
    # payload compare across the incarnation change.
    for identity in sorted(
        set(normalized["stock"]) | set(normalized["engine"])
    ):
        raw_names = {
            label: normalized[label].get(identity)
            for label in ("stock", "engine")
        }
        if any(
            raw is not None and not safe_binary_name(raw)
            for raw in raw_names.values()
        ):
            # Already a load problem in the arm listing it;
            # the path is never opened, so it cannot read
            # evidence from outside the snapshot.
            continue
        for label, snap in (("stock", stock), ("engine", engine)):
            name = raw_names[label]
            if name is None:
                continue
            path = snap["dir"] / "files" / name
            info, error = safe_lstat(path)
            if error is not None or not stat.S_ISREG(info.st_mode):
                diffs.append(
                    f"{label} binary {name!r} listed but not downloaded"
                )
            elif not is_readable_regular(path):
                diffs.append(
                    f"{label} binary {name!r} listed but unreadable"
                )
            elif info.st_size == 0:
                diffs.append(f"{label} binary {name!r} listed but empty")
            elif info.st_size != snap["binary_sizes"].get(name):
                diffs.append(
                    f"{label} binary {name!r} size {info.st_size} "
                    f"does not match the binary list "
                    f"{snap['binary_sizes'].get(name)}"
                )
        if identity in PRESENCE_ONLY or identity in SHAPE_ONLY:
            continue
        fmt = binary_format(identity)
        if fmt == "rpm":
            for kind in ("meta", "payload"):
                texts = {}
                for label, snap in (
                    ("stock", stock), ("engine", engine)
                ):
                    raw = raw_names[label]
                    if raw is None:
                        texts[label] = None
                        continue
                    path = snap["dir"] / "rpm" / f"{raw}.{kind}"
                    try:
                        texts[label] = read_regular_text(path)
                    except (OSError, ValueError):
                        texts[label] = None
                        diffs.append(
                            f"{label} rpm {kind} missing for {raw!r}"
                        )
                parsed = {}
                for label in ("stock", "engine"):
                    if texts[label] is None:
                        parsed[label] = None
                        continue
                    raw = raw_names[label]
                    if kind == "meta":
                        raw_parsed = parse_rpm_filename(raw)
                        base = source_package(package)
                        for line in texts[label].splitlines():
                            if line.startswith("SOURCERPM "):
                                ref_name = line[len("SOURCERPM "):]
                                ref = parse_rpm_filename(ref_name)
                                if ref is not None and ref["name"] in \
                                        main_package_names(package):
                                    sourcerpm_refs[label].add(ref["name"])
                                if raw_parsed is not None and \
                                        not raw_parsed["src"] and \
                                        raw_parsed["name"] != base and \
                                        not raw_parsed["name"].startswith(
                                            f"{base}-"):
                                    unprefixed_refs[label].append(
                                        (raw, ref_name))
                    problems, value = EVIDENCE_VALIDATORS[kind](
                        texts[label], raw, package,
                        selected_main[label],
                        repro_epoch=repro_epoch,
                    )
                    for problem in problems:
                        diffs.append(
                            f"{label} rpm {kind} shape error "
                            f"for {raw!r}: {problem}"
                        )
                    stamp = buildenv_by_label[label][1]
                    snap = stock if label == "stock" else engine
                    if kind == "meta":
                        parsed[label] = normalized_meta(
                            value, raw, package, stamp,
                            own_names={
                                parse_rpm_filename(name)["name"]
                                for name in snap["binaries"]
                                if parse_rpm_filename(name)
                                is not None
                            },
                            repro_epoch=repro_epoch)
                    else:
                        parsed[label], spec_problems = \
                            normalized_payload_rows(
                                value, raw, package, stamp,
                                snap["dir"] / "files" / raw,
                            )
                        for problem in spec_problems:
                            diffs.append(
                                f"{label} rpm payload shape "
                                f"error for {raw!r}: {problem}"
                            )
                if parsed["stock"] is None or parsed["engine"] is None:
                    continue
                if parsed["stock"] != parsed["engine"]:
                    diffs.append(
                        f"rpm {kind} differs for {identity!r}"
                    )
        elif fmt is not None:
            for kind in ("meta", "payload"):
                texts = {}
                for label, snap in (
                    ("stock", stock), ("engine", engine)
                ):
                    raw = raw_names[label]
                    if raw is None:
                        texts[label] = None
                        continue
                    path = snap["dir"] / fmt / f"{raw}.{kind}"
                    try:
                        texts[label] = read_regular_text(path)
                    except (OSError, ValueError):
                        texts[label] = None
                        diffs.append(
                            f"{label} {fmt} {kind} missing for {raw!r}"
                        )
                if kind == "meta":
                    for label in ("stock", "engine"):
                        if texts[label] is None:
                            continue
                        raw = raw_names[label]
                        if not texts[label].strip():
                            diffs.append(
                                f"{label} {fmt} meta empty for {raw!r}"
                            )
                        for problem in meta_identity_problems(
                            fmt, raw, texts[label]
                        ):
                            diffs.append(
                                f"{label} {problem} for {raw!r}"
                            )
                if texts["stock"] is None or texts["engine"] is None:
                    continue
                if kind == "payload":
                    parsed = {}
                    for label, snap in (
                            ("stock", stock), ("engine", engine)):
                        rows, problems = common_payload_rows(
                            texts[label]
                        )
                        if fmt == "deb":
                            rows, changelog_problems = \
                                normalized_deb_payload_rows(
                                    rows,
                                    snap["dir"] / "files"
                                    / raw_names[label],
                                    raw_names[label],
                                    buildenv_by_label[label][1],
                                    package,
                                )
                            problems = problems + changelog_problems
                        parsed[label] = rows
                        for problem in problems:
                            diffs.append(
                                f"{label} {fmt} {problem} "
                                f"for {raw_names[label]!r}"
                            )
                    same = parsed["stock"] == parsed["engine"]
                    detail_lines = parsed
                else:
                    own_names = {
                        parsed["name"]
                        for snap in (stock, engine)
                        for name in snap["binaries"]
                        if (parsed := parse_arch_filename(name))
                    }
                    meta_texts = {}
                    for label, snap in (
                            ("stock", stock), ("engine", engine)):
                        text = texts[label]
                        if fmt == "deb":
                            text, problems = \
                                normalized_deb_meta_changelog(
                                    text,
                                    snap["dir"] / "files"
                                    / raw_names[label],
                                    raw_names[label],
                                    buildenv_by_label[label][1],
                                    package,
                                )
                            for problem in problems:
                                diffs.append(
                                    f"{label} {problem} "
                                    f"for {raw_names[label]!r}"
                                )
                        meta_texts[label] = normalized_format_meta(
                            fmt, text,
                            buildenv_by_label[label][1], own_names,
                        )
                    same = meta_texts["stock"] == meta_texts["engine"]
                    detail_lines = {
                        label: meta_texts[label].splitlines()
                        for label in ("stock", "engine")
                    }
                if not same:
                    diffs.append(
                        f"{fmt} {kind} differs for {identity!r}: "
                        + differing_lines_detail(
                            detail_lines["stock"],
                            detail_lines["engine"],
                        )
                    )
        else:
            contents = {}
            reported = set()
            for label, snap in (("stock", stock), ("engine", engine)):
                raw = raw_names[label]
                if raw is None:
                    contents[label] = None
                    continue
                path = snap["dir"] / "files" / raw
                info, error = safe_lstat(path)
                if error is not None or not stat.S_ISREG(info.st_mode):
                    contents[label] = None
                    continue
                if identity.endswith((".buildinfo", ".changes", ".dsc")):
                    try:
                        contents[label] = normalized_deb_bookkeeping(
                            read_regular_text(path), package, raw,
                            buildenv_by_label[label][1],
                        )
                    except (OSError, ValueError):
                        contents[label] = None
                elif identity.endswith(".diff.gz"):
                    # Regenerated diff: judged unified-diff
                    # text, or the named problem.
                    text, problem = normalized_diff_gz(
                        path, raw, buildenv_by_label[label][1])
                    contents[label] = text
                    if problem is not None:
                        diffs.append(
                            f"{label} binary {raw!r} {problem}"
                        )
                        reported.add(label)
                elif backend == "preinstallimage" and \
                        identity == "preinstallimage.tar":
                    # Root archive: payload rows within
                    # the root bounds, or the named
                    # problem as the difference.
                    rows, problem = \
                        preinstallimage_archive_rows(
                            path, raw)
                    contents[label] = rows
                    if problem is not None:
                        diffs.append(
                            f"{label} binary {raw!r} {problem}"
                        )
                        reported.add(label)
                elif backend == "preinstallimage" and \
                        identity == "preinstallimage.info":
                    # Info file: modelled line-shape rows,
                    # or the named problem.
                    rows, problem = \
                        preinstallimage_info_rows(path)
                    contents[label] = rows
                    if problem is not None:
                        diffs.append(
                            f"{label} binary {raw!r} {problem}"
                        )
                        reported.add(label)
                elif identity.endswith(
                        (".cdx.json", ".spdx.json", ".spdx3.json")):
                    try:
                        contents[label] = normalized_sbom(
                            read_regular_text(path))
                    except (OSError, ValueError):
                        contents[label] = None
                elif identity.endswith(".report"):
                    try:
                        contents[label] = normalized_report(
                            read_regular_text(path))
                    except (OSError, ValueError):
                        contents[label] = None
                elif not identity.endswith(".sha256") and \
                        parse_kiwi_artifact_name(
                            raw, package) is not None:
                    # Kiwi primary/bundle/meta evidence is
                    # the artifact bytes themselves; a
                    # bundle tar is never judged as a
                    # regenerated source tarball.
                    contents[label] = file_digest(path)
                elif SOURCE_TARBALL_RE.search(identity):
                    # Regenerated source tarball: payload rows
                    # within the evidence bounds, or the
                    # named problem as the difference.
                    rows, problem = source_tarball_rows(
                        path, raw, buildenv_by_label[label][1])
                    contents[label] = rows
                    if problem is not None:
                        diffs.append(
                            f"{label} binary {raw!r} {problem}"
                        )
                        reported.add(label)
                elif identity == "_modulemd.yaml":
                    try:
                        contents[label] = normalized_modulemd(
                            read_regular_text(path),
                            buildenv_by_label[label][1],
                        )
                    except (OSError, ValueError):
                        contents[label] = None
                elif identity.endswith(".sha256") and \
                        parse_kiwi_artifact_name(
                            raw, package) is not None:
                    # Sidecar text is "<digest>  <name>";
                    # only the verified stamp in the name
                    # normalizes, the digest compares
                    # exact (and is pinned to the primary
                    # per arm in the presence check).
                    try:
                        text = read_regular_text(path)
                    except (OSError, ValueError):
                        text = None
                    match = re.fullmatch(
                        r"([0-9a-f]{64})  ([^\n]+)\n",
                        text or "")
                    contents[label] = (
                        (match.group(1), normalized_kiwi_name(
                            match.group(2),
                            buildenv_by_label[label][1]))
                        if match is not None else text
                    )
                elif identity == "rpmlint.log":
                    try:
                        contents[label] = normalized_rpmlint(
                            read_regular_text(path), label
                        )
                    except (OSError, ValueError):
                        contents[label] = None
                elif identity == "makepkg.conf":
                    try:
                        contents[label] = normalized_makepkg_conf(
                            read_regular_text(path)
                        )
                    except (OSError, ValueError):
                        contents[label] = None
                else:
                    contents[label] = file_digest(path)
                if contents[label] is None and label not in reported:
                    diffs.append(
                        f"{label} binary {raw!r} listed but unreadable"
                    )
            if (
                contents["stock"] is not None
                and contents["engine"] is not None
                and contents["stock"] != contents["engine"]
                and not (identity == "rpmlint.log" and engine_lint_skip)
            ):
                diffs.append(
                    f"artifact content differs for {identity!r}"
                )

    for label, snap in (("stock", stock), ("engine", engine)):
        for raw, ref_name in unprefixed_refs[label]:
            if ref_name not in snap["binaries"]:
                diffs.append(
                    f"{label} binary rpm {raw!r} SOURCERPM "
                    f"{ref_name!r} is not a listed source rpm"
                )
    for label in ("stock", "engine"):
        if len(sourcerpm_refs[label]) > 1:
            diffs.append(
                f"{label} SOURCERPM references carry mixed "
                f"main name variants: "
                f"{sorted(sourcerpm_refs[label])!r}"
            )

    for label, snap in (("stock", stock), ("engine", engine)):
        for problem in buildenv_by_label[label][0]:
            diffs.append(f"{label} {problem}")
        if backend == "rpm":
            for problem in ccache_archive_problems(snap):
                diffs.append(f"{label} {problem}")
        if backend == "rpm":
            # The log and the machine document are judged
            # independently, each whenever listed: neither
            # one's absence or unreadability skips the
            # other's checks. An unreadable rpmlint.log is
            # already reported by the normal binary loop,
            # so it is not reported again here; agreement
            # checks run only against a readable log.
            rpmlint_text = None
            if "rpmlint.log" in snap["binaries"]:
                try:
                    rpmlint_text = read_regular_text(
                        snap["dir"] / "files" / "rpmlint.log"
                    )
                except (OSError, ValueError):
                    rpmlint_text = None
            json_text = None
            if "rpmcrab.json" in snap["binaries"]:
                # The machine document is excluded from
                # normal binary validation in the engine
                # arm, so it is judged here whole: a
                # readable, nonempty regular file of the
                # listed size and decodable shape,
                # agreeing with the log when one is
                # readable. A failed read is a difference,
                # never a skipped comparison.
                try:
                    json_bytes = read_regular_bytes(
                        snap["dir"] / "files" / "rpmcrab.json"
                    )
                except (OSError, ValueError) as error:
                    if label == "engine":
                        diffs.append(
                            "engine binary 'rpmcrab.json' listed "
                            f"but unreadable: {error}")
                    json_bytes = None
                if json_bytes is not None:
                    listed_size = snap["binary_sizes"].get(
                        "rpmcrab.json")
                    # Decoded even when a size/empty check
                    # fails, so a status document still
                    # selects the note validator below
                    # instead of piling full-session frame
                    # diffs onto the real one. The stock
                    # arm's copy already diffs on the binary
                    # list and the normal binary loop, so
                    # only its shape is judged here, never
                    # a second presence/size diagnostic.
                    try:
                        decoded = json_bytes.decode("utf-8")
                    except ValueError:
                        decoded = None
                    if label == "engine" and not json_bytes:
                        diffs.append(
                            "engine binary 'rpmcrab.json' is empty")
                    elif label == "engine" and \
                            len(json_bytes) != listed_size:
                        diffs.append(
                            "engine binary 'rpmcrab.json' size "
                            f"{len(json_bytes)} does not match "
                            f"the binary list {listed_size}")
                    elif decoded is None:
                        if label == "engine":
                            diffs.append(
                                "engine binary 'rpmcrab.json' "
                                "is not UTF-8")
                    else:
                        json_text = decoded
                        for problem in rpmcrab_json_problems(
                            json_text, rpmlint_text
                        ):
                            diffs.append(f"{label} {problem}")
                    if json_text is None:
                        json_text = decoded
            if rpmlint_text is not None:
                # The machine record selects the validator:
                # an absent/broken status document requires
                # a note-only log (judged by the agreement
                # check above), never the full session
                # banner/version/checks/summary frame.
                status = (
                    rpmcrab_status_document(json_text)
                    if json_text is not None else None
                )
                if status is None:
                    # The record's validator selects the
                    # log frame: the fallback's rpmlint
                    # report is judged as rpmlint's own,
                    # never demanded in rpmcrab's frame.
                    tool = (
                        lint_record_validator_from_text(json_text)
                        if json_text is not None else None
                    )
                    for problem in rpmlint_problems(
                            rpmlint_text, label, tool):
                        diffs.append(f"{label} {problem}")
                else:
                    # The note log skips the session frame,
                    # never the common text shape: a note
                    # missing its final newline or carrying
                    # control characters still diffs.
                    for problem in rpmlint_text_problems(rpmlint_text):
                        diffs.append(f"{label} {problem}")

    skeys, sproblem = statistics_shape(stock, package, arch, backend)
    ekeys, eproblem = statistics_shape(engine, package, arch, backend)
    if sproblem:
        diffs.append(f"stock {sproblem}")
    if eproblem:
        diffs.append(f"engine {eproblem}")
    if skeys != ekeys:
        diffs.append(
            f"_statistics shape differs: stock "
            f"{sorted(skeys) if skeys is not None else None!r} engine "
            f"{sorted(ekeys) if ekeys is not None else None!r}"
        )

    smarkers, s_log_problems = log_markers(
        stock["log.txt"], package, backend, "stock",
        listed=set(stock["binaries"]))
    emarkers, e_log_problems = log_markers(
        engine["log.txt"], package, backend,
        listed=set(engine["binaries"]))
    for problem in s_log_problems:
        diffs.append(f"stock {problem}")
    for problem in e_log_problems:
        diffs.append(f"engine {problem}")
    # An unresolvable package dispatched no job and has no
    # log; log content identical in both arms is not parity.
    for label, snap in (("stock", stock), ("engine", engine)):
        if (
            snap["result"].get("result_code") == "unresolvable"
            and snap["log.txt"]
        ):
            diffs.append(f"{label} unresolvable but a log exists")
    if sres.get("result_code") != "unresolvable" and not smarkers:
        diffs.append("stock log has no stage markers")
    if eres.get("result_code") != "unresolvable" and not emarkers:
        diffs.append("engine log has no stage markers")
    stock_markers = canonical_markers(
        smarkers, buildenv_by_label["stock"][1], "stock",
        backend)
    engine_markers = canonical_markers(
        emarkers, buildenv_by_label["engine"][1],
        backend=backend)
    if stock_markers != engine_markers:
        diffs.append(
            f"log markers differ: stock {stock_markers!r} "
            f"engine {engine_markers!r}"
        )
    # The Wrote names carry the arm's one main Name variant
    # whatever the result: a log that wrote the other
    # variant's rpm beside this variant's is mixed evidence
    # identical in both arms, not parity. The full
    # wrote-equals-listed check stays success-only below,
    # where the listed rpms are this build's output.
    for label, snap, markers in (
        ("stock", stock, smarkers),
        ("engine", engine, emarkers),
    ):
        arm_package = snap["result"].get("package") or package
        wrote = [
            name.split(" ", 1)[1]
            for name in markers if name.startswith("wrote ")
        ]
        wrote_variants = main_name_variants(arm_package, wrote)
        selected = selected_main_name(arm_package, snap["binaries"])
        # Selection is shared across surfaces: with no main
        # binary or source rpm listed there is no selected
        # variant, and the Wrote and SOURCERPM variants
        # must still agree with each other.
        surfaces = wrote_variants | sourcerpm_refs[label]
        if selected is not None:
            surfaces.add(selected)
        if len(surfaces) > 1:
            # Each surface separately: a uniform Wrote
            # set is not blamed for a SOURCERPM or
            # selection disagreement, and vice versa.
            diffs.append(
                f"{label} main name surfaces carry mixed main name "
                f"variants: Wrote variants "
                f"{sorted(wrote_variants)!r}, SOURCERPM "
                f"variants {sorted(sourcerpm_refs[label])!r}, "
                f"selected {selected!r}"
            )
    # The failing corpus package must fail at its fixture, in
    # both arms: matching stage markers and status alone let an
    # unrelated failure in the same section look equivalent.
    # Kiwi carries no modelled deliberate-failure
    # marker: stock kiwi-ng failure text is not a
    # stable marker, so its failing shape judges by
    # result and the started/failed markers.
    if (source_package(package) == "buildcrab-failing"
            and backend not in ("kiwi", "docker",
                                "productcompose")):
        for label, snap in (("stock", stock), ("engine", engine)):
            if "buildcrab harness deliberate failure" not in snap["log.txt"]:
                diffs.append(
                    f"{label} log lacks the deliberate failure message"
                )
    # The terminal marker must agree with the result in each arm.
    for label, snap, markers in (
        ("stock", stock, smarkers),
        ("engine", engine, emarkers),
    ):
        code = snap["result"].get("result_code")
        if code in ("succeeded", "failed") and "started" not in markers:
            diffs.append(f"{label} {code} but log lacks started marker")
        if code == "succeeded" and "finished" not in markers:
            diffs.append(f"{label} succeeded but log lacks finished marker")
        if code == "failed" and "failed" not in markers:
            diffs.append(f"{label} failed but log lacks failed marker")
    # Kiwi sidecar pairing, artifact identity
    # coherence, and cell arch, per arm whatever the
    # result (the presence checks below are
    # success-only; broken or wrong-cell artifact
    # evidence is not).
    if backend == "kiwi":
        for label, snap in (("stock", stock),
                            ("engine", engine)):
            arm_package = (
                snap["result"].get("package") or package)
            # One recipe builds one image identity: every
            # stamped-shape artifact in an arm carries the
            # same base/arch/version/-Build release, so a
            # meta or bundle from another version beside
            # the primary is broken evidence identical in
            # both arms, never parity. The recipe-stem
            # SBOM carries no identity slot and is exempt.
            identities = {
                parsed[1:5]
                for name in snap["binaries"]
                if (parsed := parse_kiwi_artifact_name(
                        name, arm_package)) is not None
                and parsed[2] is not None
            }
            if len(identities) > 1:
                diffs.append(
                    f"{label} kiwi artifacts carry mixed "
                    f"image identities: "
                    f"{sorted(identities, key=repr)!r}"
                )
            # The image identity anchors to this cell
            # whatever the result: a failed arm listing
            # a coherent wrong-arch identity identical
            # in both arms is wrong-cell evidence, never
            # parity (an x86_64 image is not aarch64 leg
            # evidence). The recipe-stem SBOM carries no
            # arch slot and is exempt.
            for name in snap["binaries"]:
                parsed = parse_kiwi_artifact_name(
                    name, arm_package)
                if parsed is None or parsed[2] is None:
                    continue
                if parsed[2] != arch:
                    diffs.append(
                        f"{label} kiwi artifact {name!r} "
                        f"arch is not the cell arch {arch!r}"
                    )
            # One container type per arm, and container
            # meta/SBOM pairs with its own type's archive:
            # a .docker SBOM/containerinfo beside an .oci
            # archive, or container meta beside a raw
            # primary with no container archive, is broken
            # evidence identical in both arms, never
            # parity. The .sha256 sidecar already pairs
            # with its exact primary/bundle below.
            container = []
            for name in snap["binaries"]:
                parsed = parse_kiwi_artifact_name(
                    name, arm_package)
                if parsed is None:
                    continue
                imgtype = kiwi_container_type(parsed[5])
                if imgtype is not None:
                    container.append((name, parsed[0], imgtype))
            container_types = {
                imgtype for _name, _kind, imgtype in container}
            if len(container_types) > 1:
                diffs.append(
                    f"{label} kiwi artifacts carry mixed "
                    f"container types: "
                    f"{sorted(container_types)!r}"
                )
            archives = {
                imgtype for _name, kind, imgtype in container
                if kind in ("primary", "bundle")}
            for name, kind, imgtype in container:
                if kind in ("meta", "sbom") \
                        and imgtype not in archives:
                    diffs.append(
                        f"{label} kiwi container artifact "
                        f"{name!r} lists no {imgtype} "
                        f"container archive"
                    )
            # A .sha256 sidecar must sit beside its
            # listed primary/bundle and carry that
            # file's digest; an orphan or mismatched
            # sidecar is broken evidence in either arm,
            # whatever the result: a failed arm listing
            # one is judged the same as a succeeded arm.
            for name in snap["binaries"]:
                parsed = parse_kiwi_artifact_name(
                    name, arm_package)
                if parsed is None or parsed[0] != "sidecar":
                    continue
                primary = name[: -len(".sha256")]
                if primary not in snap["binaries"]:
                    diffs.append(
                        f"{label} kiwi sidecar {name!r} lists "
                        f"no primary {primary!r}"
                    )
                    continue
                try:
                    text = read_regular_text(
                        snap["dir"] / "files" / name)
                except (OSError, ValueError):
                    continue
                match = re.fullmatch(
                    r"([0-9a-f]{64})  ([^\n]+)\n", text)
                digest = file_digest(
                    snap["dir"] / "files" / primary)
                if match is None or match.group(2) != primary \
                        or digest is None \
                        or match.group(1) != digest:
                    diffs.append(
                        f"{label} kiwi sidecar {name!r} does "
                        f"not carry the digest of {primary!r}"
                    )
    # Presence on the success shape, per arm: succeeded means
    # all required evidence for the backend is listed -- on
    # rpm the package's own binary rpm, its own source rpm,
    # _buildenv, _statistics, and the postchecks'
    # rpmlint.log, with the log showing the build that
    # produced exactly the listed rpms; on deb/arch/flatpak/apk
    # its own format artifact, _buildenv, and _statistics,
    # with a wrote marker per listed artifact. A
    # bookkeeping-only list, a subpackage-only list, an
    # empty list, or a started/finished-only log is absence
    # in both arms, never parity -- bar the stock
    # preinstallimage log, whose started/finished shape is
    # the modelled stock shape (see canonical_markers).
    for label, snap, markers in (
        ("stock", stock, smarkers),
        ("engine", engine, emarkers),
    ):
        if snap["result"].get("result_code") != "succeeded":
            continue
        arm_package = snap["result"].get("package") or package
        if backend == "kiwi":
            # Succeeded means the bookkeeping pair plus
            # at least one primary image artifact in the
            # modelled stock shape; a sidecar/meta-only
            # list is absence, never parity. Stock kiwi
            # writes no Wrote marker, so none is judged.
            artifacts = [
                name for name in snap["binaries"]
                if (parse_kiwi_artifact_name(
                        name, arm_package) or (None,))[0]
                == "primary"
            ]
            if not artifacts:
                diffs.append(
                    f"{label} succeeded but lists no kiwi "
                    f"image artifact of {arm_package!r}: "
                    f"{snap['binaries']!r}"
                )
            # Beside an incarnation _buildenv release
            # the primary carries the -Build stamp;
            # identical unstamped arms are not parity.
            # Cell arch judges above, whatever the
            # result.
            for name in snap["binaries"]:
                parsed = parse_kiwi_artifact_name(
                    name, arm_package)
                if parsed is None or parsed[2] is None:
                    # The recipe-stem SBOM carries no arch
                    # or stamp slot to anchor.
                    continue
                stamp = buildenv_by_label[label][1]
                if stamp is not None and parsed[4] is None:
                    diffs.append(
                        f"{label} kiwi artifact {name!r} "
                        f"lacks the -Build stamp beside "
                        f"release {stamp!r}"
                    )
            for required in ("_buildenv", "_statistics"):
                if required not in snap["binaries"]:
                    diffs.append(
                        f"{label} succeeded but lists no {required}: "
                        f"{snap['binaries']!r}"
                    )
            if "building" not in markers:
                diffs.append(
                    f"{label} succeeded but log lacks building marker"
                )
            continue
        if backend == "preinstallimage":
            # Succeeded means the bookkeeping pair, the
            # info file, and exactly one host-compressed
            # tar archive; payload rows and info shape
            # compare cross-arm above. A bookkeeping-only
            # or info-only success is absence in both
            # arms, never parity.
            archives = [
                name for name in snap["binaries"]
                if name in PREINSTALLIMAGE_ARCHIVES
            ]
            if len(archives) != 1:
                diffs.append(
                    f"{label} succeeded but lists "
                    f"{len(archives)} preinstallimage tar "
                    f"archives of {arm_package!r}: "
                    f"{snap['binaries']!r}"
                )
            for required in ("_buildenv", "_statistics",
                             "preinstallimage.info"):
                if required not in snap["binaries"]:
                    diffs.append(
                        f"{label} succeeded but lists no {required}: "
                        f"{snap['binaries']!r}"
                    )
            # The stock preinstallimage log carries no
            # building marker (see canonical_markers);
            # the engine header prints one and a succeeded
            # engine log without it is still absence.
            if label != "stock" and "building" not in markers:
                diffs.append(
                    f"{label} succeeded but log lacks building marker"
                )
            continue
        if backend in ("docker", "productcompose"):
            parse = (parse_docker_artifact_name
                     if backend == "docker"
                     else parse_productcompose_artifact_name)
            artifacts = [
                name for name in snap["binaries"]
                if parse(name, arm_package) is not None
            ]
            if not artifacts:
                diffs.append(
                    f"{label} succeeded but lists no {backend} "
                    f"artifact of {arm_package!r}: "
                    f"{snap['binaries']!r}"
                )
            if backend == "docker":
                for suffix in (".tar", ".containerinfo",
                               ".packages"):
                    if not any(name.endswith(suffix)
                               for name in artifacts):
                        diffs.append(
                            f"{label} succeeded but lists no "
                            f"docker {suffix} artifact: "
                            f"{snap['binaries']!r}"
                        )
            # Stock productcompose publishes no _buildenv
            # (no outbuildinfo for the type); docker does.
            required_names = (("_statistics",)
                              if backend == "productcompose"
                              else ("_buildenv", "_statistics"))
            for required in required_names:
                if required not in snap["binaries"]:
                    diffs.append(
                        f"{label} succeeded but lists no {required}: "
                        f"{snap['binaries']!r}"
                    )
            if "building" not in markers:
                diffs.append(
                    f"{label} succeeded but log lacks building marker"
                )
            continue
        if backend != "rpm":
            artifacts = [
                name for name in snap["binaries"]
                if binary_format(name) == backend
                and binary_name_ok(name, arm_package, backend)
            ]
            own = [
                name for name in artifacts
                if (
                    name.rsplit("_", 2)[0] == arm_package
                    if backend == "deb"
                    else name.rsplit("-", 3)[0] == arm_package
                    if backend == "arch"
                    else name.rsplit("-", 2)[0] == arm_package
                    if backend == "apk"
                    else (
                        flatpak_bundle_parts(name) or (None,)
                    )[0]
                    == FLATPAK_APP_IDS.get(arm_package)
                )
            ]
            if not own:
                diffs.append(
                    f"{label} succeeded but lists no {backend} "
                    f"artifact of {arm_package!r}: "
                    f"{snap['binaries']!r}"
                )
            for required in ("_buildenv", "_statistics"):
                if required not in snap["binaries"]:
                    diffs.append(
                        f"{label} succeeded but lists no {required}: "
                        f"{snap['binaries']!r}"
                    )
            if "building" not in markers:
                diffs.append(
                    f"{label} succeeded but log lacks building marker"
                )
            wrote = sorted(
                name.split(" ", 1)[1]
                for name in markers if name.startswith("wrote ")
            )
            # Wrote markers name the binary package (deb/
            # arch/apk) or app id (flatpak); pair them with the
            # listed artifacts' package parts exactly.
            if backend == "deb":
                listed = sorted(
                    name.rsplit("_", 2)[0] for name in artifacts
                )
            elif backend == "arch":
                # makepkg's Finished making line names the
                # pkgbase once, split packages included; the
                # listed artifacts pin the split set itself.
                listed_names = sorted(
                    name.rsplit("-", 3)[0] for name in artifacts
                )
                listed = (
                    [source_package(package)]
                    if source_package(package) in listed_names
                    else listed_names
                )
            elif backend == "apk":
                listed = sorted(
                    name.rsplit("-", 2)[0] for name in artifacts
                )
            else:
                listed = sorted(
                    (flatpak_bundle_parts(name) or (name,))[0]
                    for name in artifacts
                )
            if wrote != listed:
                diffs.append(
                    f"{label} succeeded but log wrote markers "
                    f"{wrote!r} do not match listed {backend} "
                    f"artifacts {listed!r}"
                )
            continue
        rpms = [
            name for name in snap["binaries"]
            if parse_rpm_filename(name) is not None
        ]
        variants = main_name_variants(arm_package, snap["binaries"])
        main_name = selected_main_name(arm_package, snap["binaries"])
        own_binary = [
            name for name in rpms
            if not parse_rpm_filename(name)["src"]
            and parse_rpm_filename(name)["name"] == main_name
        ]
        if not own_binary and len(variants) <= 1:
            diffs.append(
                f"{label} succeeded but lists no binary rpm of "
                f"{arm_package!r}: {snap['binaries']!r}"
            )
        own_source = [
            name for name in rpms
            if parse_rpm_filename(name)["src"]
            and parse_rpm_filename(name)["name"] == main_name
        ]
        if not own_source and len(variants) <= 1:
            diffs.append(
                f"{label} succeeded but lists no source rpm of "
                f"{arm_package!r}: {snap['binaries']!r}"
            )
        required_evidence = ("_buildenv", "_statistics", "rpmlint.log")
        if label == "engine":
            required_evidence += ("rpmcrab.json",)
        for required in required_evidence:
            if required not in snap["binaries"]:
                diffs.append(
                    f"{label} succeeded but lists no {required}: "
                    f"{snap['binaries']!r}"
                )
        if source_package(arm_package) == GENBUILDREQS_PACKAGE:
            # The build itself runs %generate_buildrequires
            # once; a succeeded arm without that section did
            # not prove the generated set survived the build,
            # however exact the file beside it. Identical
            # omission in both arms diffs per arm.
            if "section %generate_buildrequires" not in markers:
                diffs.append(
                    f"{label} log lacks the "
                    f"%generate_buildrequires section"
                )
            if "_generated_buildreqs" not in snap["binaries"]:
                diffs.append(
                    f"{label} succeeded but lists no "
                    f"_generated_buildreqs: {snap['binaries']!r}"
                )
            else:
                try:
                    generated = read_regular_text_bounded(
                        snap["dir"] / "files" / "_generated_buildreqs",
                        4096,
                    )
                    # LF-terminated lines only, like every
                    # other text evidence: CRLF/CR/control
                    # separators or a missing final newline
                    # are shaped garbage, never the set.
                    if (
                        terminator_problem(
                            generated, "_generated_buildreqs")
                        is not None
                        or not all(
                            printable_line(line)
                            for line in generated.split("\n")
                        )
                    ):
                        lines = None
                    else:
                        lines = generated[:-1].split("\n")
                except (OSError, ValueError):
                    lines = None
                if (
                    lines is None
                    or len(lines) != len(set(lines))
                    or set(lines) != GENBUILDREQS_SET
                ):
                    shown = lines[:8] if lines is not None else None
                    diffs.append(
                        f"{label} _generated_buildreqs set is not "
                        f"the additional generated set "
                        f"{sorted(GENBUILDREQS_SET)!r}: {shown!r}"
                    )
        if source_package(arm_package) == MODULEMD_PACKAGE:
            if "_modulemd.yaml" not in snap["binaries"]:
                diffs.append(
                    f"{label} succeeded but lists no "
                    f"_modulemd.yaml: {snap['binaries']!r}"
                )
            else:
                try:
                    modulemd = read_regular_text_bounded(
                        snap["dir"] / "files" / "_modulemd.yaml",
                        65536,
                    )
                except (OSError, ValueError):
                    modulemd = None
                problem = (
                    modulemd_problem(
                        modulemd,
                        buildenv_by_label[label][1],
                    )
                    if modulemd is not None
                    else "_modulemd.yaml is unreadable"
                )
                if problem is not None:
                    diffs.append(f"{label} {problem}")
        if source_package(arm_package) == PYTHON_PACKAGE:
            for name in own_binary:
                try:
                    meta_lines = read_regular_text_bounded(
                        snap["dir"] / "rpm" / f"{name}.meta", 65536
                    ).splitlines()
                except (OSError, ValueError):
                    meta_lines = []
                # Scoped to the SCRIPTS section with each
                # header immediately followed by its echo:
                # the lines relocated into free text, or
                # bodies swapped between headers, are not
                # the install scriptlets.
                try:
                    start = meta_lines.index("SCRIPTS") + 1
                    end = meta_lines.index("TRIGGERS", start)
                    section = meta_lines[start:end]
                except ValueError:
                    section = []
                pairs = list(zip(
                    PYTHON_SCRIPTLET_LINES[::2],
                    PYTHON_SCRIPTLET_LINES[1::2],
                ))
                if not all(
                    any(
                        section[i:i + 2] == [header, body]
                        for i in range(len(section) - 1)
                    )
                    for header, body in pairs
                ):
                    diffs.append(
                        f"{label} succeeded but {name!r} lacks "
                        f"the python install scriptlets"
                    )
        if "building" not in markers:
            diffs.append(f"{label} succeeded but log lacks building marker")
        for section in ("%prep", "%build", "%install"):
            if f"section {section}" not in markers:
                diffs.append(
                    f"{label} succeeded but log lacks {section} section"
                )
        wrote = [
            name.split(" ", 1)[1]
            for name in markers if name.startswith("wrote ")
        ]
        if not any(
            not parse_rpm_filename(name)["src"] for name in wrote
            if parse_rpm_filename(name) is not None
        ):
            diffs.append(
                f"{label} succeeded but log lacks a Wrote binary rpm"
            )
        # 50-check-debuginfo deletes empty debuginfo and
        # debugsource packages after rpmbuild wrote them;
        # a wrote-only debug package is that deletion only
        # with per-arm evidence the cleanup check ran
        # after the Wrote line (its running marker or
        # header, elapsed-prefixed). Without it, both arms
        # losing the package in collection would read as
        # the deletion. Every other wrote/listed mismatch
        # diffs.
        def wrote_only_debug(name):
            # The 50-check-debuginfo deletion removes binary
            # debug packages only; a wrote-only debug source
            # rpm is not that deletion and still diffs.
            parsed = parse_rpm_filename(name)
            return (
                parsed is not None
                and not parsed["src"]
                and parsed["name"].endswith(
                    ("-debuginfo", "-debugsource")
                )
            )

        log_lines = [
            re.sub(r"^\[\s*[0-9]+s\]\s?", "", raw).strip()
            if re.match(r"^\[\s*[0-9]+s\]", raw) else None
            for raw in snap["log.txt"].splitlines()
        ]
        cleanup_at = [
            index for index, line in enumerate(log_lines)
            if line in (
                "... running 50-check-debuginfo",
                "... testing for empty debuginfo packages",
            )
        ]
        wrote_at = {}
        for index, line in enumerate(log_lines):
            match = re.match(r"^Wrote:\s+(\S+)$", line or "")
            if match:
                wrote_at[Path(match.group(1)).name] = index

        def debug_deleted(name):
            return wrote_only_debug(name) and any(
                index > wrote_at.get(name, -1)
                for index in cleanup_at
            )

        unproven_debug = [
            name for name in wrote
            if name not in rpms and wrote_only_debug(name)
            and not debug_deleted(name)
        ]
        if unproven_debug:
            diffs.append(
                f"{label} succeeded but wrote-only debug rpms "
                f"{sorted(unproven_debug)!r} carry no "
                f"50-check-debuginfo cleanup evidence"
            )
        wrote_kept = [
            name for name in wrote
            if name in rpms or not debug_deleted(name)
        ]
        # A baselibs-generated rpm is listed without a
        # Wrote line: mkbaselibs creates it after rpmbuild
        # (the 32bit package on the i586 leg, x86_64).
        listed_generated = [
            name for name in rpms
            if name not in wrote
            and (parsed := parse_rpm_filename(name)) is not None
            and arch == "i586"
            and parsed["name"].endswith("-32bit")
            and parsed["arch"] == "x86_64"
        ]
        if sorted(wrote_kept + listed_generated) != sorted(rpms):
            diffs.append(
                f"{label} succeeded but log Wrote rpms {sorted(wrote)!r} "
                f"do not match listed rpms {sorted(rpms)!r}"
            )

    return package, diffs


def main(argv):
    if len(argv) != 3:
        print(
            "usage: dualrun-compare.py <stock-snapshot> <engine-snapshot>",
            file=sys.stderr,
        )
        return 2
    # The driver's backend knob (run-harness.sh BACKEND),
    # refused by name when unmodelled, like everywhere a
    # backend is taken.
    backend = os.environ.get("FIXTURE_BACKEND") or "rpm"
    if backend not in BACKEND_DESCRIPTORS:
        print(f"dualrun: ?: FIXTURE_BACKEND is not modelled: {backend!r}")
        return 1
    # The driver's fixture identity (run-harness.sh
    # VARIANT/ARCH, propagated as FIXTURE_VARIANT/
    # FIXTURE_ARCH): validated through the corpus.sh
    # mirror, fail-closed on an unknown variant or an
    # arch outside the modelled set, never defaulting to
    # the tumbleweed identity on a typo.
    repro_raw = os.environ.get("FIXTURE_REPRO_EPOCH") or ""
    repro_epoch = None
    if repro_raw:
        # Canonical decimal in the modelled epoch window,
        # the same domain compare() judges; anything else
        # refuses by name instead of comparing waived.
        if not re.fullmatch(r"[0-9]+", repro_raw) or not (
            EPOCH_MIN <= int(repro_raw) <= EPOCH_MAX
        ) or str(int(repro_raw)) != repro_raw:
            print(
                "dualrun: ?: FIXTURE_REPRO_EPOCH is not a "
                f"modelled epoch: {repro_raw!r}"
            )
            return 1
        repro_epoch = int(repro_raw)
    variant = os.environ.get("FIXTURE_VARIANT") or "tumbleweed"
    arch, refusal = resolve_fixture_arch(
        backend, variant, os.environ.get("FIXTURE_ARCH") or "")
    if refusal is not None:
        print(f"dualrun: ?: {refusal}")
        return 1
    try:
        package, diffs = compare(
            argv[1],
            argv[2],
            project=FIXTURE_PROJECTS.get((backend, variant)),
            arch=arch,
            backend=backend,
            aux_project=FIXTURE_AUX_PROJECTS.get(
                (backend, variant)),
            repro_epoch=repro_epoch,
        )
    except Exception as error:  # noqa: BLE001 - verdict, never a crash
        # Total validation should make this unreachable; if an
        # unforeseen malformed shape still breaks comparison,
        # it is a difference with a verdict line, never a
        # traceback the report loop cannot attribute.
        print(f"dualrun: ?: comparator failed on malformed evidence: {error!r}")
        return 1
    for diff in diffs:
        print(f"dualrun: {package}: {diff}")
    if diffs:
        return 1
    print(f"dualrun: {package}: clean")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
