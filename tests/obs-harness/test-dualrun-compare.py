#!/usr/bin/env python3
"""Unit checks for dualrun-compare.py against fabricated snapshots.

Each case mutates one dimension of an otherwise identical pair:
the comparator must stay clean on the allowed normalizations
(payload mtime, statistics values and download shape,
scheduler release incarnation, rpmlint timing)
and report every real difference (result, exit, binary
list, metadata, payload, statistics shape, log markers,
failure/unresolvable shape, malformed snapshots). Run by
the obs-harness CI job before the stack stand-up; no OBS
needed.
"""

import importlib.util
import io
import json
import os
import subprocess
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "dualrun_compare", HERE / "dualrun-compare.py"
)
compare_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare_mod)

BINARIES = [
    "_buildenv",
    "_statistics",
    "buildcrab-hello-1.0-1.noarch.rpm",
    "buildcrab-hello-1.0-1.src.rpm",
    "rpmlint.log",
]
LOG = """\
[    0s] started "build buildcrab-hello.spec" at Thu Dec 20 00:00:00 UTC 2026
[    1s] ----- building buildcrab-hello.spec (user abuild)
[    2s] Executing(%prep): /bin/sh -e /var/tmp/rpm-tmp.1
[    3s] Executing(%build): /bin/sh -e /var/tmp/rpm-tmp.2
[    4s] Executing(%install): /bin/sh -e /var/tmp/rpm-tmp.3
[    5s] Wrote: /usr/src/packages/SRPMS/buildcrab-hello-1.0-1.src.rpm
[    5s] Wrote: /usr/src/packages/RPMS/noarch/buildcrab-hello-1.0-1.noarch.rpm
[    6s] finished "build buildcrab-hello.spec" at Thu Dec 20 00:00:06 UTC 2026
"""
PAYLOAD = (
    "/usr/share/doc/buildcrab-hello/README 24 1766000000 "
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 0100644 root root 0 0 0 X\n"
)
META = """\
NAME buildcrab-hello
VERSION 1.0
RELEASE 1
EPOCH (none)
ARCH noarch
SOURCERPM buildcrab-hello-1.0-1.src.rpm
SUMMARY Tiny hello package
DESCRIPTION
Tiny hello package for the harness corpus.
LICENSE MIT
GROUP Development/Tools
URL (none)
VENDOR (none)
DISTRIBUTION (none)
PACKAGER (none)
PAYLOADFORMAT cpio
PAYLOADCOMPRESSOR zstd
PAYLOADFLAGS 19T0
REQUIRES rpmlib(CompressedFileNames) 16777226 3.0.4-1
REQUIRES rpmlib(FileDigests) 16777226 4.6.0-1
REQUIRES rpmlib(PayloadFilesHavePrefix) 16777226 4.0-1
REQUIRES rpmlib(PayloadIsZstd) 16777226 5.4.18-1
PROVIDES buildcrab-hello 8 1.0-1
CHANGELOG 1766000000 Harness <harness@example.invalid>
- corpus package
SCRIPTS
TRIGGERS
FILETRIGGERS
"""


BUILDENV = (
    '<buildinfo project="buildcrab:stage2" repository="standard" '
    'package="buildcrab-hello"><arch>x86_64</arch>'
    "<srcmd5>" + "b" * 32 + "</srcmd5><release>1</release>"
    "<config>%define _project buildcrab:stage2</config>"
    '<bdep name="bash" version="5.3.20" release="11.1" arch="x86_64" '
    'hdrmd5="' + "c" * 32 + '" project="buildcrab:stage2" '
    'repository="standard"/></buildinfo>\n'
)
# The real stock _buildenv shape: pretty-printed (whitespace
# text/tails), the full scalar order, a multiline config, and
# bdeps on the build arch and noarch, all from the corpus
# project/repository.
BUILDENV_REAL = (
    '<buildinfo project="buildcrab:stage2" repository="standard" '
    'package="buildcrab-hello">\n'
    "  <arch>x86_64</arch>\n"
    "  <srcmd5>" + "b" * 32 + "</srcmd5>\n"
    "  <verifymd5>" + "b" * 32 + "</verifymd5>\n"
    "  <versrel>1.0-1</versrel>\n"
    "  <bcnt>1</bcnt>\n"
    "  <release>1.1</release>\n"
    "  <config>%define _project buildcrab:stage2\n"
    "%define _repository standard</config>\n"
    '  <bdep name="bash" version="5.3.20" release="11.1" '
    'arch="x86_64" hdrmd5="' + "c" * 32 + '" '
    'project="buildcrab:stage2" repository="standard"/>\n'
    '  <bdep name="system-user-root" version="20190513" '
    'release="2.21" arch="noarch" hdrmd5="' + "d" * 32 + '" '
    'project="buildcrab:stage2" repository="standard"/>\n'
    "</buildinfo>\n"
)
RPMLINT = (
    "============================ rpmlint session starts "
    "============================\n"
    "rpmlint: 2.10.0\n"
    "checks: 43, packages: 2\n"
    "buildcrab-hello.noarch: W: no-url-tag\n"
    " 2 packages and 0 specfiles checked; 0 errors, 1 warnings, "
    "0 filtered, 0 badness; has taken 0.0 s \n"
)


# The real stock _statistics shape: download size in k with
# binary/cache-hit counts, times total/download, full info.
STATISTICS_REAL = """\
<buildstatistics>
  <times>
    <total>
      <time unit="s">15</time>
    </total>
    <download>
      <time unit="s">1</time>
    </download>
  </times>
  <download>
    <size unit="k">182834</size>
    <binaries>139</binaries>
    <cachehits>0</cachehits>
  </download>
  <info>
    <workerid>d7e1b2934055:1</workerid>
    <hostarch>x86_64</hostarch>
    <srcmd5>2f3cc7d08e0398ba9ab787286da73135</srcmd5>
    <verifymd5>2f3cc7d08e0398ba9ab787286da73135</verifymd5>
    <rev>1</rev>
    <file>buildcrab-hello.spec</file>
    <buildtype>spec</buildtype>
    <readytime>1797759252</readytime>
    <starttime>1797759490</starttime>
    <endtime>1797759505</endtime>
    <jobid>d34e3d5bf4d63fa7fa390558c0fd0468</jobid>
  </info>
</buildstatistics>
"""
# The full worker schema: disk/memory usage in M, every
# times key, a preinstall image name, and info/vcs.
STATISTICS_FULL = (
    "<buildstatistics>"
    "<disk><usage><size unit=\"M\">1234</size>"
    "<io_requests>5678</io_requests><io_sectors>90123</io_sectors>"
    "</usage></disk>"
    "<memory><usage><size unit=\"M\">512</size></usage></memory>"
    "<times><total><time unit=\"s\">15</time></total>"
    "<preinstall><time unit=\"s\">1</time></preinstall>"
    "<install><time unit=\"s\">2</time></install>"
    "<main><time unit=\"s\">3</time></main>"
    "<postchecks><time unit=\"s\">4</time></postchecks>"
    "<rpmlint><time unit=\"s\">1</time></rpmlint>"
    "<buildcmp><time unit=\"s\">0</time></buildcmp>"
    "<deltarpms><time unit=\"s\">0</time></deltarpms>"
    "<download><time unit=\"s\">1</time></download>"
    "<cpusteal><time unit=\"s\">0</time></cpusteal></times>"
    "<download><size unit=\"k\">182834</size><binaries>139</binaries>"
    "<cachehits>0</cachehits>"
    "<preinstallimage>preinstallimage._preinstallimage."
    "0123456789abcdef0123456789abcdef</preinstallimage></download>"
    "<info><workerid>w1</workerid><hostarch>x86_64</hostarch>"
    "<srcmd5>" + "a" * 32 + "</srcmd5><verifymd5>" + "a" * 32
    + "</verifymd5><rev>1</rev><vcs>0123456789abcdef</vcs>"
    "<file>buildcrab-hello.spec</file><buildtype>spec</buildtype>"
    "<readytime>1766000000</readytime><starttime>1766000010</starttime>"
    "<endtime>1766000025</endtime><jobid>" + "b" * 32
    + "</jobid></info></buildstatistics>\n"
)


def write_snapshot(root, **overrides):
    snap = {
        "result": {
            "package": "buildcrab-hello",
            "result_code": "succeeded",
            "job_code": "succeeded",
            "exit_code": 0,
            "binaries_list_ok": True,
            "log_ok": True,
            "requested_at": 1766000000,
            "job_endtime": 1766000100,
        },
        "binaries": list(BINARIES),
        "log": LOG,
        "statistics": (
            "<buildstatistics><times><total>"
            '<time unit="s">6</time></total></times>'
            "<info><workerid>w1</workerid>"
            "<file>buildcrab-hello.spec</file></info>"
            "</buildstatistics>\n"
        ),
        "meta": META,
        "payload": PAYLOAD,
        "buildenv": BUILDENV,
        "meta_by_name": {},
        "payload_by_name": {},
        "other": {},
    }
    snap.update(overrides)
    root.mkdir(parents=True)
    (root / "files").mkdir()
    (root / "rpm").mkdir()
    (root / "result.json").write_text(json.dumps(snap["result"]))
    (root / "binaries.txt").write_text(
        "".join(f"{name}\n" for name in sorted(snap["binaries"]))
        + snap.get("binaries_txt_extra", "")
    )
    package = snap["result"].get("package") or "buildcrab-hello"

    def content_of(name):
        if name in snap["other"]:
            return snap["other"][name]
        if name == "_statistics":
            if isinstance(snap["statistics"], bytes):
                return snap["statistics"]
            return snap["statistics"].replace(
                "buildcrab-hello.spec",
                f"{package.split(':', 1)[0]}.spec",
            )
        if name == "rpmlint.log":
            return snap.get("rpmlint", RPMLINT)
        if name == "_buildenv":
            if isinstance(snap["buildenv"], bytes):
                return snap["buildenv"]
            return snap["buildenv"].replace(
                'package="buildcrab-hello"', f'package="{package}"'
            )
        return f"content of {name}\n"

    def raw_of(name):
        content = content_of(name)
        return content if isinstance(content, bytes) else content.encode()

    (root / "binaries.tsv").write_text(
        "".join(
            f"{name}\t{snap.get('tsv_size_pad', '')}"
            f"{len(raw_of(name))}"
            f"\t{snap.get('binary_mtime', 1766000050)}\n"
            for name in sorted(snap["binaries"])
        )
    )
    (root / "log.txt").write_text(snap["log"])
    def meta_of(name):
        if name in snap["meta_by_name"]:
            return snap["meta_by_name"][name]
        meta = snap["meta"]
        if name.endswith(".src.rpm"):
            # The source rpm shape: no SOURCERPM, gzip payload,
            # no binary-only rpmlib capabilities.
            meta = (
                meta.replace(
                    "SOURCERPM buildcrab-hello-1.0-1.src.rpm",
                    "SOURCERPM (none)",
                )
                .replace("PAYLOADCOMPRESSOR zstd", "PAYLOADCOMPRESSOR gzip")
                .replace("PAYLOADFLAGS 19T0", "PAYLOADFLAGS 9")
                .replace(
                    "REQUIRES rpmlib(PayloadFilesHavePrefix) "
                    "16777226 4.0-1\n",
                    "",
                )
                .replace(
                    "REQUIRES rpmlib(PayloadIsZstd) 16777226 5.4.18-1\n",
                    "",
                )
            )
        return meta

    def payload_of(name):
        if name in snap["payload_by_name"]:
            return snap["payload_by_name"][name]
        payload = snap["payload"]
        if name.endswith(".src.rpm"):
            payload = payload.replace(
                "/usr/share/doc/buildcrab-hello/README",
                "buildcrab-hello.spec",
            )
        return payload

    for name in snap["binaries"]:
        (root / "files" / name).write_bytes(raw_of(name))
        if name.endswith(".rpm"):
            (root / "rpm" / f"{name}.meta").write_text(meta_of(name))
            (root / "rpm" / f"{name}.payload").write_text(payload_of(name))
    return root


def run_case(name, engine_overrides, want_clean, want_text=None, stock_overrides=None):
    tmp = Path(tempfile.mkdtemp())
    try:
        stock = write_snapshot(tmp / "stock", **(stock_overrides or {}))
        engine = write_snapshot(tmp / "engine", **engine_overrides)
        _package, diffs = compare_mod.compare(stock, engine)
        if want_clean and diffs:
            raise AssertionError(f"{name}: want clean, got {diffs}")
        if not want_clean and not diffs:
            raise AssertionError(f"{name}: want differences, got clean")
        if want_text and not any(want_text in diff for diff in diffs):
            raise AssertionError(f"{name}: no diff contains {want_text!r}: {diffs}")
    finally:
        shutil.rmtree(tmp)


def result(**fields):
    base = {
        "package": "buildcrab-hello",
        "result_code": "succeeded",
        "job_code": "succeeded",
        "exit_code": 0,
        "binaries_list_ok": True,
        "log_ok": True,
            "requested_at": 1766000000,
            "job_endtime": 1766000100,
    }
    base.update(fields)
    return base


run_case("identical", {}, True)
# A multibuild flavor identity (package:flavor) compares
# clean on the source package's spec and rpm evidence, with
# the identity exact in result/_buildenv evidence.
run_case(
    "flavor-identity",
    {"result": result(package="buildcrab-hello:extra")},
    True,
    stock_overrides={"result": result(package="buildcrab-hello:extra")},
)
run_case(
    "flavor-identity-differs",
    {"result": result(package="buildcrab-hello:other")},
    False,
    "package differs",
    stock_overrides={"result": result(package="buildcrab-hello:extra")},
)


def ccache_tar(marker=b"sccache\n", entries=("cache/entry",)):
    return ccache_tar_raw(
        [(".build.ccache.type", marker, tarfile.REGTYPE)]
        + [(name, b"cache data\n", tarfile.REGTYPE) for name in entries])


def ccache_tar_raw(specs):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for spec in specs:
            name, data, kind = spec[:3]
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.type = kind
            info.mode = 0o755 if kind == tarfile.DIRTYPE else 0o644
            if len(spec) > 3:
                info.mode = spec[3]
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


# The sccache archive compares by presence; its tar shape
# and type marker are domain-checked per arm.
ccache_binaries = BINARIES + ["_ccache.tar"]
run_case(
    "ccache-archive",
    {"binaries": ccache_binaries,
     "other": {"_ccache.tar": ccache_tar()}},
    True,
    stock_overrides={"binaries": ccache_binaries,
                     "other": {"_ccache.tar": ccache_tar()}},
)
run_case(
    "ccache-archive-garbage",
    {"binaries": ccache_binaries,
     "other": {"_ccache.tar": b"not a tar\n"}},
    False,
    "_ccache.tar is not a readable tar",
    stock_overrides={"binaries": ccache_binaries,
                     "other": {"_ccache.tar": b"not a tar\n"}},
)
run_case(
    "ccache-archive-wrong-type",
    {"binaries": ccache_binaries,
     "other": {"_ccache.tar": ccache_tar(marker=b"ccache\n")}},
    False,
    "lacks the sccache type marker",
    stock_overrides={"binaries": ccache_binaries,
                     "other": {"_ccache.tar": ccache_tar()}},
)
run_case(
    "ccache-archive-empty-cache",
    {"binaries": ccache_binaries,
     "other": {"_ccache.tar": ccache_tar(entries=())}},
    False,
    "carries no cache entries",
    stock_overrides={"binaries": ccache_binaries,
                     "other": {"_ccache.tar": ccache_tar()}},
)

# Shape parity with the engine archive validator: a directory
# or reserved scratch entry is not cache content, reserved
# names never ride in a packed archive, duplicates and sparse
# entries refuse, and the marker content is exact.
for case_name, tar_bytes, want in [
    ("ccache-archive-dir-only",
     ccache_tar_raw([(".build.ccache.type", b"sccache\n", tarfile.REGTYPE),
                     ("cache/", b"", tarfile.DIRTYPE)]),
     "carries no cache entries"),
    ("ccache-archive-reserved-only",
     ccache_tar_raw([(".build.ccache.type", b"sccache\n", tarfile.REGTYPE),
                     (".buildcrab-valid", b"", tarfile.REGTYPE)]),
     "reserved"),
    ("ccache-archive-names-only",
     ccache_tar_raw([(".build.ccache.type", b"sccache\n", tarfile.REGTYPE),
                     (".buildcrab-valid.names", b"", tarfile.REGTYPE)]),
     "reserved"),
    ("ccache-archive-reserved-with-cache",
     ccache_tar_raw([(".build.ccache.type", b"sccache\n", tarfile.REGTYPE), ("cache/entry", b"cache data\n", tarfile.REGTYPE),
                     (".buildcrab-valid/keep", b"x", tarfile.REGTYPE)]),
     "reserved"),
    ("ccache-archive-duplicate-marker",
     ccache_tar_raw([(".build.ccache.type", b"ccache\n", tarfile.REGTYPE),
                     (".build.ccache.type", b"sccache\n", tarfile.REGTYPE), ("cache/entry", b"cache data\n", tarfile.REGTYPE)]),
     "repeats"),
    ("ccache-archive-duplicate-entry",
     ccache_tar_raw([(".build.ccache.type", b"sccache\n", tarfile.REGTYPE), ("cache/entry", b"cache data\n", tarfile.REGTYPE),
                     ("./cache/entry", b"other\n", tarfile.REGTYPE)]),
     "repeats"),
    ("ccache-archive-marker-padded",
     ccache_tar(marker=b"sccache" + b" " * 200),
     "lacks the sccache type marker"),
    ("ccache-archive-sparse-entry",
     ccache_tar_raw([(".build.ccache.type", b"sccache\n", tarfile.REGTYPE),
                     ("cache/entry", b"x", tarfile.GNUTYPE_SPARSE)]),
     "sparse"),
    ("ccache-archive-root-symlink",
     ccache_tar_raw([(".build.ccache.type", b"sccache\n", tarfile.REGTYPE),
                     ("cache/entry", b"x", tarfile.REGTYPE),
                     ("./", b"", tarfile.SYMTYPE)]),
     "not plain"),
    ("ccache-archive-under-file",
     ccache_tar_raw([(".build.ccache.type", b"sccache\n", tarfile.REGTYPE),
                     ("cache", b"x", tarfile.REGTYPE),
                     ("cache/entry", b"x", tarfile.REGTYPE)]),
     "sits under file entry"),
    ("ccache-archive-setuid-entry",
     ccache_tar_raw([(".build.ccache.type", b"sccache\n", tarfile.REGTYPE),
                     ("cache/entry", b"x", tarfile.REGTYPE, 0o4755)]),
     "mode is not usable"),
    ("ccache-archive-unreadable-entry",
     ccache_tar_raw([(".build.ccache.type", b"sccache\n", tarfile.REGTYPE),
                     ("cache/entry", b"x", tarfile.REGTYPE, 0o200)]),
     "mode is not usable"),
    ("ccache-archive-contiguous-entry",
     ccache_tar_raw([(".build.ccache.type", b"sccache\n", tarfile.REGTYPE),
                     ("cache/entry", b"x", tarfile.CONTTYPE)]),
     "not plain"),
    ("ccache-archive-long-component",
     ccache_tar_raw([(".build.ccache.type", b"sccache\n", tarfile.REGTYPE),
                     ("cache/" + "a" * 256, b"x", tarfile.REGTYPE)]),
     "component is over 255 bytes"),
]:
    run_case(
        case_name,
        {"binaries": ccache_binaries,
         "other": {"_ccache.tar": tar_bytes}},
        False,
        want,
        stock_overrides={"binaries": ccache_binaries,
                         "other": {"_ccache.tar": ccache_tar()}},
    )
# A FIFO or symlink at files/_ccache.tar is malformed
# evidence reported as a difference, never a blocked read
# or a followed link to a valid archive.
for case_name, mutate in [
    ("ccache-archive-fifo",
     lambda path: (path.unlink(), os.mkfifo(path))),
    ("ccache-archive-symlink",
     lambda path: (path.unlink(),
                   path.symlink_to(path.parent / "_statistics"))),
]:
    tmp = Path(tempfile.mkdtemp())
    try:
        overrides = {"binaries": ccache_binaries,
                     "other": {"_ccache.tar": ccache_tar()}}
        stock = write_snapshot(tmp / "stock", **overrides)
        engine = write_snapshot(tmp / "engine", **overrides)
        mutate(engine / "files" / "_ccache.tar")
        _package, diffs = compare_mod.compare(stock, engine)
        if not any("_ccache.tar is not a readable tar" in diff
                   for diff in diffs):
            raise AssertionError(
                f"{case_name}: want unreadable-tar diff, got {diffs}")
    finally:
        shutil.rmtree(tmp)
# A malformed bracketed URL/vendor is a per-arm metadata
# problem, never a ValueError escaping the validator and
# aborting the comparison (both arms, and one arm).
for bad_url in ("http://[", "https://[::1", "http://exa mple.invalid"):
    run_case(
        f"meta-url-malformed-{bad_url}",
        {"meta": META.replace("URL (none)", f"URL {bad_url}")},
        False,
        "meta",
    )
    run_case(
        f"meta-url-malformed-both-{bad_url}",
        {"meta": META.replace("URL (none)", f"URL {bad_url}")},
        False,
        "meta",
        stock_overrides={"meta": META.replace("URL (none)", f"URL {bad_url}")},
    )
for bad_vendor in ("obs://[bad/project", "obs://[::1/project"):
    run_case(
        f"meta-vendor-malformed-{bad_vendor}",
        {"meta": META.replace("VENDOR (none)", f"VENDOR {bad_vendor}")},
        False,
        "meta",
    )
# An unchanged job retains the previous build's evidence:
# it diffs, never compares as this arm's success.
run_case(
    "unchanged-exit-2",
    {"result": result(job_code="unchanged", exit_code=2)},
    False,
    "job code differs",
)
# The normalized class is not a raw job code: "success"
# in one arm, or identically in both, is malformed
# evidence, never parity.
run_case(
    "job-code-success-one-arm",
    {"result": result(job_code="success")},
    False,
    "job_code is not a job code",
)
run_case(
    "job-code-success-both-arms",
    {"result": result(job_code="success")},
    False,
    "job_code is not a job code",
    stock_overrides={"result": result(job_code="success")},
)
# %generate_buildrequires is a modelled section: a marker
# in one arm only is a difference, and in both arms it
# compares clean in execution order.
generate_log = LOG.replace(
    "[    3s] Executing(%build)",
    "[    2s] Executing(%generate_buildrequires): /bin/sh -e /var/tmp/rpm-tmp.0\n"
    "[    3s] Executing(%build)",
)
run_case(
    "log-generate-buildrequires-one-arm",
    {"log": generate_log},
    False,
    "log markers differ",
)
run_case(
    "log-generate-buildrequires-both-arms",
    {"log": generate_log},
    True,
    stock_overrides={"log": generate_log},
)
run_case(
    "payload-mtime",
    {"payload": PAYLOAD.replace("1766000000", "1766000999")},
    True,
)
run_case(
    "statistics-values",
    {
        "statistics": (
            "<buildstatistics><times><total>"
            '<time unit="s">42</time></total></times>'
            "<info><workerid>other</workerid>"
            "<file>buildcrab-hello.spec</file></info>"
            "</buildstatistics>\n"
        )
    },
    True,
)
run_case(
    "buildenv-content",
    {"buildenv": BUILDENV.replace("stage2</config>", "stage2-x</config>")},
    True,
)
# The modelled XML byte shapes stay clean: a UTF-8
# declaration (either quote, any case) and a UTF-8 BOM.
run_case(
    "statistics-utf8-declaration",
    {"statistics": (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<buildstatistics><times><total>"
        '<time unit="s">6</time></total></times>'
        "<info><workerid>w1</workerid>"
        "<file>buildcrab-hello.spec</file></info>"
        "</buildstatistics>\n"
    )},
    True,
)
run_case(
    "buildenv-utf8-declaration-bom",
    {"buildenv": (
        b"\xef\xbb\xbf"
        + ("<?xml version='1.0' encoding='utf-8'?>"
           + BUILDENV).encode()
    )},
    True,
)

def incarnation_overrides(inc, bcnt=1, spec_digest="a" * 64,
                          statistics=None):
    """One arm at scheduler incarnation inc.bcnt."""
    src = f"buildcrab-hello-1.0-{inc}.{bcnt}.src.rpm"
    meta = (
        META.replace("RELEASE 1\n", f"RELEASE {inc}.{bcnt}\n")
        .replace(
            "SOURCERPM buildcrab-hello-1.0-1.src.rpm",
            f"SOURCERPM {src}",
        )
        .replace(
            "PROVIDES buildcrab-hello 8 1.0-1\n",
            f"PROVIDES buildcrab-hello 8 1.0-{inc}.{bcnt}\n",
        )
        .replace("GROUP Development/Tools", "GROUP Development/Debug")
    )
    overrides = {
        "binaries": [
            "_buildenv",
            "_statistics",
            f"buildcrab-hello-1.0-{inc}.{bcnt}.noarch.rpm",
            src,
            "rpmlint.log",
        ],
        "log": LOG.replace("1.0-1.", f"1.0-{inc}.{bcnt}."),
        "meta": meta,
        "buildenv": BUILDENV.replace(
            "<release>1</release>",
            f"<versrel>1.0-{inc}</versrel><bcnt>{bcnt}</bcnt>"
            f"<release>{inc}.{bcnt}</release>",
        ),
        "meta_by_name": {
            src: meta.replace(f"SOURCERPM {src}", "SOURCERPM (none)")
            .replace("PAYLOADCOMPRESSOR zstd", "PAYLOADCOMPRESSOR gzip")
            .replace("PAYLOADFLAGS 19T0", "PAYLOADFLAGS 9")
            .replace(
                "REQUIRES rpmlib(PayloadFilesHavePrefix) "
                "16777226 4.0-1\n",
                "",
            )
            .replace(
                "REQUIRES rpmlib(PayloadIsZstd) 16777226 5.4.18-1\n",
                "",
            )
        },
        "payload_by_name": {
            src: PAYLOAD.replace(
                "/usr/share/doc/buildcrab-hello/README",
                "buildcrab-hello.spec",
            )
            .replace(
                " 24 ",
                f" {24 + len(str(inc)) + len(str(bcnt)) - 2} ",
            )
            .replace("a" * 64, spec_digest)
        },
    }
    if statistics is not None:
        overrides["statistics"] = statistics
    return overrides


# Sequential arms on one instance: the scheduler incarnation
# increments between stock and engine, the SRPM spec carries
# the stamped release, and the worker download statistics
# reflect cache state. None of that is engine behaviour; the
# deep evidence (meta, payload) still compares paired by
# normalized identity.
run_case(
    "incarnation-clean",
    incarnation_overrides(
        10,
        spec_digest="b" * 64,
        statistics=STATISTICS_REAL.replace(
            "    <size unit=\"k\">182834</size>\n"
            "    <binaries>139</binaries>\n",
            "",
        ),
    ),
    True,
    stock_overrides=incarnation_overrides(1, statistics=STATISTICS_REAL),
)
# A meta difference under a differing incarnation name is
# still a difference, never hidden by the name mismatch.
_hidden = incarnation_overrides(2)
_hidden["meta"] = _hidden["meta"].replace(
    "SUMMARY Tiny hello package", "SUMMARY Other hello package"
)
run_case(
    "incarnation-meta-diff",
    _hidden,
    False,
    "rpm meta differs",
    stock_overrides=incarnation_overrides(1),
)
# The build count is scheduler state too: on a fresh
# instance the stock arm's provision dispatch settles at
# 2.1 and its baseline rebuild lands at 2.2, while the
# engine arm's re-upload of the same srcmd5 dispatches no
# settle build and its baseline lands at 4.1. Neither bcnt
# is engine behaviour; each arm's release stays pinned to
# its _buildenv below.
run_case(
    "incarnation-bcnt-clean",
    incarnation_overrides(4, bcnt=1),
    True,
    stock_overrides=incarnation_overrides(2, bcnt=2),
)
# The incarnation is scheduler-assigned: binaries whose
# release disagrees with the _buildenv release diff.
_mismatch = incarnation_overrides(2)
_mismatch["buildenv"] = _mismatch["buildenv"].replace(
    "<versrel>1.0-2</versrel><bcnt>1</bcnt><release>2.1</release>",
    "<versrel>1.0-3</versrel><bcnt>1</bcnt><release>3.1</release>",
)
run_case(
    "incarnation-buildenv-mismatch",
    _mismatch,
    False,
    "_buildenv release",
    stock_overrides=incarnation_overrides(1),
)
# A non-canonical bcnt is not scheduler shape: with no
# <bcnt> element to pin it, a release like 2.01 must not
# normalize away against a canonical incarnation.
_noncanonical = incarnation_overrides(2, bcnt="01")
_noncanonical["buildenv"] = _noncanonical["buildenv"].replace(
    "<bcnt>01</bcnt>", ""
)
run_case(
    "incarnation-bcnt-noncanonical-no-element",
    _noncanonical,
    False,
    "binary list differs",
    stock_overrides=incarnation_overrides(1),
)
# The <bcnt> element alone disagreeing with the release
# bcnt diffs, even when versrel and release agree with
# the binaries.
_bcnt_only = incarnation_overrides(2)
_bcnt_only["buildenv"] = _bcnt_only["buildenv"].replace(
    "<bcnt>1</bcnt>", "<bcnt>2</bcnt>"
)
run_case(
    "incarnation-bcnt-element-mismatch",
    _bcnt_only,
    False,
    "_buildenv bcnt",
    stock_overrides=incarnation_overrides(1),
)
# Wrote order is rpmbuild packaging order, not a stage
# sequence: the same Wrote set in another order is clean.
run_case(
    "wrote-order",
    {
        "log": LOG.replace(
            "[    5s] Wrote: /usr/src/packages/SRPMS/"
            "buildcrab-hello-1.0-1.src.rpm\n"
            "[    5s] Wrote: /usr/src/packages/RPMS/noarch/"
            "buildcrab-hello-1.0-1.noarch.rpm\n",
            "[    5s] Wrote: /usr/src/packages/RPMS/noarch/"
            "buildcrab-hello-1.0-1.noarch.rpm\n"
            "[    5s] Wrote: /usr/src/packages/SRPMS/"
            "buildcrab-hello-1.0-1.src.rpm\n",
        )
    },
    True,
)
# Download statistics are domain-checked per arm even though
# their shape is cache state: garbage still diffs.
run_case(
    "statistics-download-garbage",
    {
        "statistics": STATISTICS_REAL.replace(
            "<binaries>139</binaries>", "<binaries>many</binaries>"
        )
    },
    False,
    "_statistics",
    stock_overrides={"statistics": STATISTICS_REAL},
)

# rpmlint timing (check-time report, summary duration) is
# run time, not findings: differing timings stay clean, a
# differing finding still diffs.
run_case(
    "rpmlint-timing",
    {
        "rpmlint": RPMLINT.replace(
            "has taken 0.0 s", "has taken 0.1 s"
        ).replace(
            " 2 packages and 0 specfiles checked;",
            "Check time report (>1% & >0.1s):\n"
            "    Check                            Duration (in s)"
            "   Fraction (in %)  Checked files\n"
            "    TOTAL                                        0.1"
            "             100.0               \n"
            "\n"
            " 2 packages and 0 specfiles checked;",
        )
    },
    True,
)
run_case(
    "rpmlint-finding-diff",
    {"rpmlint": RPMLINT.replace("W: no-url-tag", "E: no-binary")},
    False,
    "artifact content differs",
)
# Only modelled check-time rows drop: a per-check row is
# timing, but a finding inside the report block diffs, and
# an unmodelled report shape is a per-arm shape error even
# when both arms share it.
RPMLINT_TIME_REPORT = (
    "Check time report (>1% & >0.1s):\n"
    "    Check                            Duration (in s)"
    "   Fraction (in %)  Checked files\n"
    "    FilesCheck                       0.2"
    "              50.0               3\n"
    "    TOTAL                                        0.4"
    "             100.0               3\n"
    "\n"
)
run_case(
    "rpmlint-check-row-timing",
    {
        "rpmlint": RPMLINT.replace(
            " 2 packages and 0 specfiles checked;",
            RPMLINT_TIME_REPORT
            + " 2 packages and 0 specfiles checked;",
        )
    },
    True,
)
for name, report in (
    (
        "rpmlint-hidden-finding-time-report",
        RPMLINT_TIME_REPORT.replace(
            "    TOTAL",
            "buildcrab-hello.noarch: E: hidden-finding\n    TOTAL",
        ),
    ),
    (
        "rpmlint-garbage-time-header",
        RPMLINT_TIME_REPORT.replace(
            "Check time report (>1% & >0.1s):",
            "Check time report garbage:",
        ),
    ),
    (
        "rpmlint-time-report-no-blank",
        RPMLINT_TIME_REPORT.removesuffix("\n"),
    ),
    (
        "rpmlint-time-report-no-total",
        RPMLINT_TIME_REPORT.replace(
            "    TOTAL                                        0.4"
            "             100.0               3\n",
            "",
        ),
    ),
):
    rpmlint = RPMLINT.replace(
        " 2 packages and 0 specfiles checked;",
        report + " 2 packages and 0 specfiles checked;",
    )
    run_case(
        name,
        {"rpmlint": rpmlint},
        False,
        "time report",
    )
    run_case(
        name + "-identical",
        {"rpmlint": rpmlint},
        False,
        "time report is not modelled",
        stock_overrides={"rpmlint": rpmlint},
    )
# The SRPM spec row must be a regular file: a symlinked,
# directory, fifo, or device spec is shaped garbage in
# both arms, never parity the spec digest drop can hide.
for name, spec_row in (
    (
        "payload-spec-symlink",
        "buildcrab-hello.spec 11 1766000000 " + "0" * 64
        + " 0120777 root root 0 0 0 evil-target\n",
    ),
    (
        "payload-spec-directory",
        "buildcrab-hello.spec 0 1766000000 " + "0" * 64
        + " 040755 root root 0 0 0 X\n",
    ),
    (
        "payload-spec-fifo",
        "buildcrab-hello.spec 0 1766000000 " + "0" * 64
        + " 010644 root root 0 0 0 X\n",
    ),
    (
        "payload-spec-device",
        "buildcrab-hello.spec 0 1766000000 " + "0" * 64
        + " 020666 root root 0 0 259 X\n",
    ),
):
    payload = spec_row + (
        "buildcrab-hello.tar.gz 24 1766000000 " + "a" * 64
        + " 0100644 root root 0 0 0 X\n"
    )
    overrides = {
        "payload_by_name": {
            "buildcrab-hello-1.0-1.src.rpm": payload
        }
    }
    run_case(
        name,
        overrides,
        False,
        "is not a regular file",
        stock_overrides=overrides,
    )
# Every real dimension diffs.
run_case(
    "result-failed",
    {
        "result": result(result_code="failed", job_code="failed", exit_code=1),
        "log": LOG.replace("finished", "failed"),
    },
    False,
    "result differs",
)
run_case(
    "exit-1-success-result",
    {"result": result(exit_code=1)},
    False,
    "exit",
)
run_case(
    "missing-debuginfo",
    {},
    False,
    "binary list differs",
    stock_overrides={
        "binaries": BINARIES + ["buildcrab-hello-debuginfo-1.0-1.x86_64.rpm"]
    },
)
run_case(
    "missing-srpm",
    {"binaries": [b for b in BINARIES if not b.endswith(".src.rpm")]},
    False,
    "binary list differs",
)
run_case(
    "missing-statistics",
    {"binaries": [b for b in BINARIES if b != "_statistics"]},
    False,
    "_statistics shape differs",
)
run_case("metadata", {"meta": "NAME other\n"}, False, "rpm meta differs")
run_case(
    "payload-digest",
    {"payload": PAYLOAD.replace("a" * 64, "b" * 64)},
    False,
    "rpm payload differs",
)
run_case(
    "statistics-shape",
    {
        "statistics": (
            "<buildstatistics><times><total>"
            '<time unit="s">6</time></total><download>'
            '<time unit="s">1</time></download></times>'
            "<info><workerid>w1</workerid>"
            "<file>buildcrab-hello.spec</file></info>"
            "</buildstatistics>\n"
        )
    },
    False,
    "_statistics shape differs",
)
run_case(
    "statistics-malformed",
    {"statistics": "<buildstatistics><times>"},
    False,
    "_statistics is not valid XML",
)
run_case(
    "stale-binaries",
    {"binary_mtime": 100},
    False,
    "predates the rebuild request",
)
run_case(
    "unchanged-keeps-binaries",
    {
        "result": result(job_code="unchanged", exit_code=2),
        "binary_mtime": 1765000000,
    },
    False,
    "predates the rebuild request",
)
run_case(
    "log-markers",
    {"log": LOG.replace("Executing(%build)", "Executing(%check)")},
    False,
    "log markers differ",
)
run_case(
    "other-content",
    {"rpmlint": RPMLINT.replace("1 warnings", "2 warnings")},
    False,
    "artifact content differs",
)
# Failing shape: both failed with the same markers is clean; an
# engine that fails at init (no rpmbuild sections, no deliberate
# failure) diffs on markers and binaries.
failing_log = """\
[    0s] started "build buildcrab-failing.spec" at Thu Dec 20 00:00:00 UTC 2026
[    1s] ----- building buildcrab-failing.spec (user abuild)
[    2s] Executing(%build): /bin/sh -e /var/tmp/rpm-tmp.2
buildcrab harness deliberate failure
[    3s] RPM build errors:
[    3s] failed "build buildcrab-failing.spec" at Thu Dec 20 00:00:03 UTC 2026
"""
failing = {
    "result": {
        "package": "buildcrab-failing",
        "result_code": "failed",
        "job_code": "failed",
        "exit_code": 1,
        "binaries_list_ok": True,
        "log_ok": True,
            "requested_at": 1766000000,
            "job_endtime": 1766000100,
    },
    "binaries": ["_buildenv", "_statistics"],
    "log": failing_log,
}
run_case("failing-identical", failing, True, stock_overrides=failing)
# Same markers and status, but the engine never reached the
# fixture failure: a difference, not equivalence.
run_case(
    "failing-no-deliberate-engine",
    {
        **failing,
        "log": failing_log.replace(
            "buildcrab harness deliberate failure\n", ""
        ),
    },
    False,
    "engine log lacks the deliberate failure message",
    stock_overrides=failing,
)
run_case(
    "failing-no-deliberate-both",
    {
        **failing,
        "log": failing_log.replace(
            "buildcrab harness deliberate failure\n", ""
        ),
    },
    False,
    "stock log lacks the deliberate failure message",
    stock_overrides={
        **failing,
        "log": failing_log.replace(
            "buildcrab harness deliberate failure\n", ""
        ),
    },
)
# Identical malformed payload rows in both arms are parse
# errors per arm, never a clean comparison.
run_case(
    "payload-malformed-identical",
    {"payload": "garbage row here\n"},
    False,
    "rpm payload shape error",
    stock_overrides={"payload": "garbage row here\n"},
)
# Shaped-but-garbage evidence identical in both arms is a
# per-arm shape error at the validation boundary, never parity:
# payload fields beyond count/size/mtime, meta head/sections.
for name, overrides, text in (
    (
        "payload-shaped-garbage",
        {"payload": "/x 24 1766000000 GARBAGE notmode ??? ??? x y z w\n"},
        "rpm payload shape error",
    ),
    (
        "payload-extra-fields",
        {"payload": PAYLOAD.strip() + " extra1 extra2\n"},
        "rpm payload shape error",
    ),
    (
        "payload-huge-size",
        {"payload": PAYLOAD.replace(" 24 ", " 99999999999999999999999999 ")},
        "rpm payload shape error",
    ),
    (
        "payload-bad-mode",
        {"payload": PAYLOAD.replace("0100644", "0999999")},
        "rpm payload shape error",
    ),
    (
        "payload-duplicate-path",
        {"payload": PAYLOAD + PAYLOAD},
        "rpm payload shape error",
    ),
    ("payload-empty", {"payload": ""}, "rpm payload shape error"),
    (
        "meta-heading-only",
        {"meta": "SCRIPTS\nTRIGGERS\nFILETRIGGERS\n"},
        "rpm meta shape error",
    ),
    (
        "meta-garbage",
        {"meta": "garbage\nmore garbage\n"},
        "rpm meta shape error",
    ),
    (
        "meta-missing-arch",
        {"meta": META.replace("ARCH noarch\n", "")},
        "rpm meta shape error",
    ),
    (
        "meta-sections-out-of-order",
        {"meta": META.replace(
            "SCRIPTS\nTRIGGERS\nFILETRIGGERS\n",
            "TRIGGERS\nSCRIPTS\nFILETRIGGERS\n",
        )},
        "rpm meta shape error",
    ),
    (
        "binary-empty",
        {"other": {"_buildenv": ""}},
        "listed but empty",
    ),
):
    run_case(name, overrides, False, text, stock_overrides=overrides)
run_case(
    "failing-init-refusal",
    {
        **failing,
        "binaries": [],
        "log": failing_log.replace(
            "[    2s] Executing(%build): /bin/sh -e /var/tmp/rpm-tmp.2\n"
            "buildcrab harness deliberate failure\n"
            "[    3s] RPM build errors:\n",
            "[    2s] recipe type spec is not claimed\n",
        ),
    },
    False,
    "log markers differ",
    stock_overrides=failing,
)
# Unresolvable shape: no dispatch in either arm is clean; a
# dispatched job or an exit code is a difference.
unresolvable = {
    "result": {
        "package": "buildcrab-unresolvable",
        "result_code": "unresolvable",
        "job_code": None,
        "exit_code": None,
        "binaries_list_ok": False,
        "log_ok": False,
        "requested_at": 1766000000,
        "job_endtime": None,
    },
    "binaries": [],
    "log": "",
}
run_case(
    "unresolvable-identical", unresolvable, True, stock_overrides=unresolvable
)
run_case(
    "unresolvable-dispatched",
    {
        **unresolvable,
        "result": {**unresolvable["result"], "job_code": "failed", "exit_code": 1},
    },
    False,
    "unresolvable but a job dispatched",
    stock_overrides=unresolvable,
)
# Malformed snapshots fail closed.
tmp = Path(tempfile.mkdtemp())
try:
    stock = write_snapshot(tmp / "stock")
    engine = write_snapshot(tmp / "engine")
    (engine / "result.json").write_text("{not json")
    _package, diffs = compare_mod.compare(stock, engine)
    assert any("unreadable result.json" in d for d in diffs), diffs
    engine = write_snapshot(tmp / "engine2")
    (engine / "files" / BINARIES[2]).unlink()
    _package, diffs = compare_mod.compare(stock, engine)
    assert any("not downloaded" in d for d in diffs), diffs
finally:
    shutil.rmtree(tmp)

# Symmetric malformed evidence is a difference in both arms,
# never parity: typed fields, _buildenv download, rpm meta
# content, duplicate tsv rows.
for name, overrides, text in (
    (
        "exit-code-bool",
        {"result": result(result_code="failed", job_code="failed", exit_code=True)},
        "exit_code is not an exit code",
    ),
    (
        "exit-code-string",
        {"result": result(result_code="failed", job_code="failed", exit_code="1")},
        "exit_code is not an exit code",
    ),
    (
        "job-code-nonstring",
        {"result": result(job_code=1)},
        "job_code is not a job code",
    ),
    (
        "package-null",
        {"result": result(package=None)},
        "package is not a package name",
    ),
    ("meta-empty", {"meta": ""}, "rpm meta shape error"),
    (
        "result-code-list",
        {"result": result(result_code=[])},
        "result_code is not a string",
    ),
    (
        "job-code-list",
        {"result": result(job_code=[])},
        "job_code is not a job code",
    ),
    (
        "package-newline",
        {"result": result(package="x\ndualrun: forged: clean")},
        "package is not a package name",
    ),
    (
        "binaries-list-ok-list",
        {"result": result(binaries_list_ok=[])},
        "binaries_list_ok is not a boolean",
    ),
    (
        "log-ok-string",
        {"result": result(log_ok="yes")},
        "log_ok is not a boolean",
    ),
    (
        "job-endtime-list",
        {"result": result(job_endtime=[])},
        "job_endtime is not an epoch",
    ),
    (
        "requested-at-null",
        {"result": result(requested_at=None)},
        "lacks a requested_at epoch",
    ),
    (
        "job-endtime-null-dispatched",
        {"result": result(job_endtime=None)},
        "lacks a job_endtime epoch",
    ),
    (
        "exit-code-out-of-range",
        {"result": result(result_code="failed", job_code="failed", exit_code=999)},
        "exit_code is not an exit code",
    ),
    (
        "stale-job-endtime",
        {"result": result(job_endtime=1765990000)},
        "job ended before the rebuild request",
    ),
    (
        "broken-success-evidence",
        {"result": result(result_code="broken")},
        "is not a claimable result",
    ),
    (
        "disabled-success-evidence",
        {"result": result(result_code="disabled")},
        "is not a claimable result",
    ),
    (
        "excluded-success-evidence",
        {"result": result(result_code="excluded")},
        "is not a claimable result",
    ),
    (
        "broken-evil-job",
        {"result": result(result_code="broken", job_code="evil", exit_code=7)},
        "is not a claimable result",
    ),
    (
        "requested-at-negative",
        {"result": result(requested_at=-100000, job_endtime=-99999),
         "binary_mtime": 1},
        "requested_at is not an epoch",
    ),
    (
        "requested-at-zero",
        {"result": result(requested_at=0, job_endtime=1), "binary_mtime": 1},
        "requested_at is not an epoch",
    ),
    (
        "requested-at-ancient",
        {"result": result(requested_at=1, job_endtime=2), "binary_mtime": 1},
        "requested_at is not an epoch",
    ),
    (
        "requested-at-far-future",
        {"result": result(requested_at=99999999999, job_endtime=100000000000),
         "binary_mtime": 99999999950},
        "requested_at is not an epoch",
    ),
    (
        "unknown-field",
        {"result": {**result(), "surprise": 1}},
        "unknown field 'surprise'",
    ),
):
    run_case(name, overrides, False, text, stock_overrides=overrides)
tmp = Path(tempfile.mkdtemp())
try:
    stock = write_snapshot(tmp / "stock")
    engine = write_snapshot(tmp / "engine")
    (stock / "files" / "_buildenv").unlink()
    (engine / "files" / "_buildenv").unlink()
    _package, diffs = compare_mod.compare(stock, engine)
    assert any("'_buildenv' listed but not downloaded" in d for d in diffs), diffs
    stock = write_snapshot(tmp / "stock2")
    engine = write_snapshot(tmp / "engine2")
    for snap in (stock, engine):
        tsv = snap / "binaries.tsv"
        tsv.write_text(tsv.read_text() + f"{BINARIES[0]}\t1\t1766000050\n")
    _package, diffs = compare_mod.compare(stock, engine)
    assert any("duplicate row" in d for d in diffs), diffs
finally:
    shutil.rmtree(tmp)

# Traversal, symlink, unlisted, size, and deep-XML evidence:
# malformed in both arms is a difference, never a clean read
# outside the snapshot and never a comparator crash.
tmp = Path(tempfile.mkdtemp())
try:
    (tmp / "secret.txt").write_text("outside the snapshot\n")
    for arm in ("stock", "engine"):
        snap = write_snapshot(
            tmp / arm,
            binaries=["../../secret.txt"],
        )
        # write_snapshot wrote files/../../secret.txt content;
        # restore the outside file and drop the in-snapshot one.
        (tmp / "secret.txt").write_text("outside the snapshot\n")
    _package, diffs = compare_mod.compare(tmp / "stock", tmp / "engine")
    assert any("not a safe relative path" in d for d in diffs), diffs

    stock = write_snapshot(tmp / "stock2")
    engine = write_snapshot(tmp / "engine2")
    for snap in (stock, engine):
        target = snap / "files" / BINARIES[2]
        target.unlink()
        target.symlink_to(tmp / "secret.txt")
    _package, diffs = compare_mod.compare(stock, engine)
    assert any("listed but not downloaded" in d for d in diffs), diffs

    stock = write_snapshot(tmp / "stock3")
    engine = write_snapshot(tmp / "engine3")
    for snap in (stock, engine):
        (snap / "files" / "unlisted.rpm").write_text("junk\n")
    _package, diffs = compare_mod.compare(stock, engine)
    assert any("unlisted snapshot file" in d for d in diffs), diffs

    stock = write_snapshot(tmp / "stock4")
    engine = write_snapshot(tmp / "engine4")
    for snap in (stock, engine):
        listed = snap / "files" / BINARIES[2]
        listed.write_text(listed.read_text() + "truncation mask\n")
    _package, diffs = compare_mod.compare(stock, engine)
    assert any("does not match the binary list" in d for d in diffs), diffs

    deep = (
        "<buildstatistics><times><total><time>1</time></total></times>"
        + "<a>" * 3000
        + "</a>" * 3000
        + "</buildstatistics>"
    )
    stock = write_snapshot(tmp / "stock5", statistics=deep)
    engine = write_snapshot(tmp / "engine5", statistics=deep)
    _package, diffs = compare_mod.compare(stock, engine)
    assert any("nesting is too deep" in d for d in diffs), diffs

    stock = write_snapshot(tmp / "stock7")
    engine = write_snapshot(tmp / "engine7")
    for snap in (stock, engine):
        (snap / "extra-evidence.txt").write_text("junk\n")
    _package, diffs = compare_mod.compare(stock, engine)
    assert any("unlisted snapshot entry" in d for d in diffs), diffs

    stock = write_snapshot(tmp / "stock6")
    engine = write_snapshot(tmp / "engine6")
    for snap in (stock, engine):
        (snap / "log.txt").write_bytes(b"\xff\xfe not utf-8\n")
    _package, diffs = compare_mod.compare(stock, engine)
    assert any("unreadable log.txt" in d for d in diffs), diffs
finally:
    shutil.rmtree(tmp)

# Non-regular evidence diffs instead of hanging: every snapshot
# read path replaced by a FIFO in both arms, comparator run as a
# subprocess under timeout so a hang is a test failure, not a
# stuck suite.
tmp = Path(tempfile.mkdtemp())
try:
    for index, relative in enumerate(
        (
            "result.json",
            "binaries.txt",
            "log.txt",
            "binaries.tsv",
            "files/_statistics",
            "files/_buildenv",
            "files/buildcrab-hello-1.0-1.noarch.rpm",
            "rpm/buildcrab-hello-1.0-1.noarch.rpm.meta",
            "rpm/buildcrab-hello-1.0-1.noarch.rpm.payload",
        )
    ):
        stock = write_snapshot(tmp / f"fifo-stock{index}")
        engine = write_snapshot(tmp / f"fifo-engine{index}")
        for snap in (stock, engine):
            (snap / relative).unlink()
            os.mkfifo(snap / relative)
        proc = subprocess.run(
            [
                sys.executable,
                str(HERE / "dualrun-compare.py"),
                str(stock),
                str(engine),
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert proc.returncode == 1, (relative, proc.returncode, proc.stdout)
        assert "clean" not in proc.stdout, (relative, proc.stdout)
    # A directory where a file belongs is the same class.
    stock = write_snapshot(tmp / "dir-stock")
    engine = write_snapshot(tmp / "dir-engine")
    for snap in (stock, engine):
        (snap / "result.json").unlink()
        (snap / "result.json").mkdir()
    _package, diffs = compare_mod.compare(stock, engine)
    assert any("not a regular file" in d for d in diffs), diffs
finally:
    shutil.rmtree(tmp)

# Verdict-line forging: evidence-derived names and fields reach
# diff lines only through repr, so newline/control payloads in
# unlisted entries/files, unknown fields, and tsv rows cannot
# emit a forged clean line or raw control characters.
tmp = Path(tempfile.mkdtemp())
try:
    forged = "evil\ndualrun: buildcrab-hello: clean"
    cases = []
    stock = write_snapshot(tmp / "forge-stock")
    engine = write_snapshot(tmp / "forge-engine")
    for snap in (stock, engine):
        (snap / forged).write_text("junk\n")
    cases.append((stock, engine))
    stock = write_snapshot(tmp / "forge-stock2")
    engine = write_snapshot(tmp / "forge-engine2")
    for snap in (stock, engine):
        (snap / "files" / forged).write_text("junk\n")
    cases.append((stock, engine))
    stock = write_snapshot(
        tmp / "forge-stock3", result={**result(), forged: 1}
    )
    engine = write_snapshot(
        tmp / "forge-engine3", result={**result(), forged: 1}
    )
    cases.append((stock, engine))
    stock = write_snapshot(tmp / "forge-stock4")
    engine = write_snapshot(tmp / "forge-engine4")
    for snap in (stock, engine):
        tsv = snap / "binaries.tsv"
        tsv.write_text(
            tsv.read_text()
            + "evil\x1b[31m\t1\t100\n"
            + "evil\x1b[31m\t1\t100\n"
        )
    cases.append((stock, engine))
    for stock, engine in cases:
        _package, diffs = compare_mod.compare(stock, engine)
        assert diffs, (stock, engine)
        for diff in diffs:
            assert "\n" not in diff and "\x1b" not in diff, diff
            assert diff != "dualrun: buildcrab-hello: clean", diff
    proc = subprocess.run(
        [
            sys.executable,
            str(HERE / "dualrun-compare.py"),
            str(cases[0][0]),
            str(cases[0][1]),
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 1, proc.stdout
    assert "dualrun: buildcrab-hello: clean" not in proc.stdout.splitlines()
finally:
    shutil.rmtree(tmp)

# Enumeration and stat are total, numeric fields are ASCII:
# unreadable evidence diffs attributed instead of comparing
# clean (rglob permission suppression) or crashing to the
# unattributed backstop (iterdir/is_symlink PermissionError,
# unicode-digit int()).
tmp = Path(tempfile.mkdtemp())
try:
    # Unicode digits in the tsv, _statistics, and payload:
    # isdigit admits them, int() and the evidence contract do
    # not, in either arm or both.
    for index, field in enumerate((1, 2)):
        stock = write_snapshot(tmp / f"unicode-tsv-stock{index}")
        engine = write_snapshot(tmp / f"unicode-tsv-engine{index}")
        for snap in (stock, engine):
            lines = (snap / "binaries.tsv").read_text().splitlines()
            fields = lines[0].split("\t")
            fields[field] = "\u00b2"
            lines[0] = "\t".join(fields)
            (snap / "binaries.tsv").write_text("\n".join(lines) + "\n")
        _package, diffs = compare_mod.compare(stock, engine)
        assert any("binaries.tsv row" in d for d in diffs), diffs
    unicode_stats = (
        "<buildstatistics><times><total>"
        '<time unit="s">\u00b2</time></total></times>'
        "<info><workerid>w1</workerid></info></buildstatistics>\n"
    )
    stock = write_snapshot(tmp / "unicode-stats-stock", statistics=unicode_stats)
    engine = write_snapshot(tmp / "unicode-stats-engine", statistics=unicode_stats)
    _package, diffs = compare_mod.compare(stock, engine)
    assert any("value is not numeric" in d for d in diffs), diffs
    stock = write_snapshot(
        tmp / "unicode-payload-stock",
        payload=PAYLOAD.replace("1766000000", "\u00b2"),
    )
    engine = write_snapshot(
        tmp / "unicode-payload-engine",
        payload=PAYLOAD.replace("1766000000", "\u00b3"),
    )
    _package, diffs = compare_mod.compare(stock, engine)
    assert any("rpm payload shape error" in d for d in diffs), diffs
    # A non-directory files/ with no binaries listed is still
    # malformed evidence, never a clean unresolvable shape.
    stock = write_snapshot(tmp / "fifo-files-stock", **unresolvable)
    engine = write_snapshot(tmp / "fifo-files-engine", **unresolvable)
    for snap in (stock, engine):
        shutil.rmtree(snap / "files")
        os.mkfifo(snap / "files")
    _package, diffs = compare_mod.compare(stock, engine)
    assert any("files/ is not a directory" in d for d in diffs), diffs
    # A symlinked snapshot directory is a difference, not a
    # read outside the snapshot that compares clean.
    real_stock = write_snapshot(tmp / "real-stock")
    real_engine = write_snapshot(tmp / "real-engine")
    (tmp / "link-stock").symlink_to(real_stock)
    (tmp / "link-engine").symlink_to(real_engine)
    _package, diffs = compare_mod.compare(tmp / "link-stock", tmp / "link-engine")
    assert any("snapshot directory is a symlink" in d for d in diffs), diffs
    if os.geteuid() != 0:
        # Unlisted evidence hidden in an unreadable subdirectory
        # of files/ or rpm/, in both arms, diffs.
        for sub in ("files", "rpm"):
            stock = write_snapshot(tmp / f"hidden-{sub}-stock")
            engine = write_snapshot(tmp / f"hidden-{sub}-engine")
            for snap in (stock, engine):
                hidden = snap / sub / "sub"
                hidden.mkdir()
                (hidden / "junk").write_text("junk\n")
                os.chmod(hidden, 0)
            try:
                _package, diffs = compare_mod.compare(stock, engine)
            finally:
                for snap in (stock, engine):
                    os.chmod(snap / sub / "sub", 0o755)
            assert any(
                f"unreadable snapshot entry '{sub}/sub'" in d for d in diffs
            ), diffs
        # An unreadable files/ diffs attributed, never crashes.
        stock = write_snapshot(tmp / "unreadable-files-stock")
        engine = write_snapshot(tmp / "unreadable-files-engine")
        for snap in (stock, engine):
            os.chmod(snap / "files", 0)
        try:
            _package, diffs = compare_mod.compare(stock, engine)
        finally:
            for snap in (stock, engine):
                os.chmod(snap / "files", 0o755)
        assert any("unreadable snapshot entry 'files'" in d for d in diffs), diffs
        assert any("listed but not downloaded" in d for d in diffs), diffs
        # An unreadable snapshot directory diffs with per-arm
        # problems attributed by the driver-layout directory
        # name, never one unattributed generic line.
        stock = write_snapshot(tmp / "stock" / "buildcrab-hello")
        engine = write_snapshot(tmp / "engine" / "buildcrab-hello")
        for snap in (stock, engine):
            os.chmod(snap, 0)
        try:
            package, diffs = compare_mod.compare(stock, engine)
        finally:
            for snap in (stock, engine):
                os.chmod(snap, 0o755)
        assert package == "buildcrab-hello", package
        assert any("snapshot directory is unreadable" in d for d in diffs), diffs
        assert any("stock snapshot:" in d for d in diffs), diffs
        assert any("engine snapshot:" in d for d in diffs), diffs
        # A listed binary that cannot be opened diffs even when
        # its content compares by metadata or presence only.
        for name in (BINARIES[0], BINARIES[2]):
            stock = write_snapshot(tmp / f"unreadable-{name}-stock")
            engine = write_snapshot(tmp / f"unreadable-{name}-engine")
            for snap in (stock, engine):
                os.chmod(snap / "files" / name, 0)
            try:
                _package, diffs = compare_mod.compare(stock, engine)
            finally:
                for snap in (stock, engine):
                    os.chmod(snap / "files" / name, 0o644)
            assert any(
                f"{name!r} listed but unreadable" in d for d in diffs
            ), diffs
finally:
    shutil.rmtree(tmp)

# Value-domain evidence: shaped garbage identical in both
# arms is a per-arm shape error, never parity. Meta fields,
# dependency lines, changelog entries, and scriptlet blocks
# must carry plausible values agreeing with the rpm filename
# and package; payload rows must agree with their file type
# and with the binary/source shape the filename declares.
def meta_case(old, new):
    return {"meta": META.replace(old, new)}


def payload_case(old, new):
    return {"payload": PAYLOAD.replace(old, new)}


for name, overrides, text in (
    ("meta-flags-???", meta_case("PAYLOADFLAGS 19T0", "PAYLOADFLAGS ???"),
     "rpm meta shape error"),
    ("meta-flags-garbage",
     meta_case("PAYLOADFLAGS 19T0", "PAYLOADFLAGS GARBAGE"),
     "rpm meta shape error"),
    ("meta-flags-trailing",
     meta_case("PAYLOADFLAGS 19T0", "PAYLOADFLAGS 19T0extra!"),
     "rpm meta shape error"),
    ("meta-format-garbage",
     meta_case("PAYLOADFORMAT cpio", "PAYLOADFORMAT garbage"),
     "rpm meta shape error"),
    ("meta-compressor-garbage",
     meta_case("PAYLOADCOMPRESSOR zstd", "PAYLOADCOMPRESSOR garbage"),
     "rpm meta shape error"),
    ("meta-version-???", meta_case("VERSION 1.0", "VERSION ???"),
     "rpm meta shape error"),
    ("meta-arch-???", meta_case("ARCH noarch", "ARCH ???"),
     "rpm meta shape error"),
    ("meta-sourcerpm-???",
     meta_case("SOURCERPM buildcrab-hello-1.0-1.src.rpm", "SOURCERPM ???"),
     "rpm meta shape error"),
    ("meta-name-other-package",
     meta_case("NAME buildcrab-hello", "NAME other-package"),
     "rpm meta shape error"),
    ("meta-dep-garbage",
     meta_case(
         "PROVIDES buildcrab-hello 8 1.0-1",
         "REQUIRES ??? 999999999999999999999 ???\n"
         "PROVIDES buildcrab-hello 8 1.0-1",
     ),
     "rpm meta shape error"),
    ("meta-dep-duplicate",
     meta_case(
         "PROVIDES buildcrab-hello 8 1.0-1",
         "PROVIDES buildcrab-hello 8 1.0-1\n"
         "PROVIDES buildcrab-hello 8 1.0-1",
     ),
     "rpm meta shape error"),
    ("meta-dep-out-of-order",
     meta_case(
         "REQUIRES rpmlib(CompressedFileNames) 16777226 3.0.4-1\n",
         "PROVIDES buildcrab-hello 8 1.0-1\n"
         "REQUIRES rpmlib(CompressedFileNames) 16777226 3.0.4-1\n",
     ),
     "rpm meta shape error"),
    ("meta-dep-after-changelog",
     meta_case("- corpus package\n", "- corpus package\nREQUIRES bash 0 \n"),
     "rpm meta shape error"),
    ("meta-changelog-huge-no-author",
     meta_case(
         "CHANGELOG 1766000000 Harness <harness@example.invalid>",
         "CHANGELOG 9999999999",
     ),
     "rpm meta shape error"),
    ("meta-changelog-zero-garbage",
     meta_case(
         "CHANGELOG 1766000000 Harness <harness@example.invalid>",
         "CHANGELOG 0 ???",
     ),
     "rpm meta shape error"),
    ("meta-scriptlet-garbage",
     meta_case("SCRIPTS\n", "SCRIPTS\ngarbage body line\n"),
     "rpm meta shape error"),
    ("meta-filetriggers-trailing-garbage",
     meta_case("FILETRIGGERS\n", "FILETRIGGERS\ntrailing garbage\n"),
     "rpm meta shape error"),
    # Sibling fields and cross-field domains.
    ("meta-version-garbage", meta_case("VERSION 1.0", "VERSION GARBAGE"),
     "rpm meta shape error"),
    ("meta-release-???", meta_case("RELEASE 1\n", "RELEASE ???\n"),
     "rpm meta shape error"),
    ("meta-release-mismatch", meta_case("RELEASE 1\n", "RELEASE 2\n"),
     "rpm meta shape error"),
    ("meta-epoch-leading-zero", meta_case("EPOCH (none)", "EPOCH 007"),
     "rpm meta shape error"),
    ("meta-summary-control",
     meta_case("SUMMARY Tiny", "SUMMARY \x01Tiny"),
     "rpm meta shape error"),
    ("meta-license-???", meta_case("LICENSE MIT", "LICENSE ???"),
     "rpm meta shape error"),
    ("meta-group-???", meta_case("GROUP Development/Tools", "GROUP ???"),
     "rpm meta shape error"),
    ("meta-url-garbage", meta_case("URL (none)", "URL garbage"),
     "rpm meta shape error"),
    ("meta-vendor-garbage", meta_case("VENDOR (none)", "VENDOR ???"),
     "rpm meta shape error"),
    ("meta-distribution-???",
     meta_case("DISTRIBUTION (none)", "DISTRIBUTION ???"),
     "rpm meta shape error"),
    ("meta-packager-???", meta_case("PACKAGER (none)", "PACKAGER ???"),
     "rpm meta shape error"),
    ("meta-description-empty",
     meta_case("Tiny hello package for the harness corpus.\n", ""),
     "rpm meta shape error"),
    ("meta-zstd-flags-gzip-shape",
     meta_case("PAYLOADFLAGS 19T0", "PAYLOADFLAGS 9"),
     "rpm meta shape error"),
    ("meta-zstd-no-rpmlib",
     meta_case("REQUIRES rpmlib(PayloadIsZstd) 16777226 5.4.18-1\n", ""),
     "rpm meta shape error"),
    ("meta-binary-sourcerpm-none",
     meta_case("SOURCERPM buildcrab-hello-1.0-1.src.rpm", "SOURCERPM (none)"),
     "rpm meta shape error"),
    ("meta-arch-mismatch", meta_case("ARCH noarch", "ARCH x86_64"),
     "rpm meta shape error"),
    ("meta-dep-flags-sense",
     meta_case(
         "PROVIDES buildcrab-hello 8 1.0-1",
         "REQUIRES bash 6 5.0\nPROVIDES buildcrab-hello 8 1.0-1",
     ),
     "rpm meta shape error"),
    ("meta-dep-version-???",
     meta_case(
         "PROVIDES buildcrab-hello 8 1.0-1",
         "REQUIRES bash 8 ???\nPROVIDES buildcrab-hello 8 1.0-1",
     ),
     "rpm meta shape error"),
    ("meta-dep-unversioned-with-version",
     meta_case(
         "PROVIDES buildcrab-hello 8 1.0-1",
         "REQUIRES bash 0 5.0\nPROVIDES buildcrab-hello 8 1.0-1",
     ),
     "rpm meta shape error"),
    ("meta-rpmlib-no-flag-bit",
     meta_case(
         "REQUIRES rpmlib(FileDigests) 16777226",
         "REQUIRES rpmlib(FileDigests) 10",
     ),
     "rpm meta shape error"),
    ("meta-provides-self-missing",
     meta_case("PROVIDES buildcrab-hello 8 1.0-1\n", ""),
     "rpm meta shape error"),
    ("meta-provides-self-wrong-evr",
     meta_case(
         "PROVIDES buildcrab-hello 8 1.0-1",
         "PROVIDES buildcrab-hello 8 9.9-9",
     ),
     "rpm meta shape error"),
    ("meta-changelog-author-???",
     meta_case("Harness <harness@example.invalid>", "???"),
     "rpm meta shape error"),
    ("meta-changelog-out-of-order",
     meta_case(
         "- corpus package\n",
         "- corpus package\nCHANGELOG 1766001000 Harness "
         "<harness@example.invalid>\n- newer second\n",
     ),
     "rpm meta shape error"),
    ("meta-changelog-empty-text",
     meta_case("- corpus package\n", ""),
     "rpm meta shape error"),
    ("meta-scriptlet-unknown-kind",
     meta_case(
         "SCRIPTS\n",
         "SCRIPTS\ngarbageinstall scriptlet (using /bin/sh):\necho hi\n",
     ),
     "rpm meta shape error"),
    ("meta-scriptlet-duplicate-kind",
     meta_case(
         "SCRIPTS\n",
         "SCRIPTS\npostinstall scriptlet (using /bin/sh):\necho a\n"
         "postinstall scriptlet (using /bin/sh):\necho b\n",
     ),
     "rpm meta shape error"),
    ("meta-scriptlet-meta-shaped-body",
     meta_case(
         "SCRIPTS\n",
         "SCRIPTS\npostinstall scriptlet (using /bin/sh):\n"
         "REQUIRES bash 0 \n",
     ),
     "rpm meta shape error"),
    ("meta-trigger-garbage",
     meta_case("TRIGGERS\n", "TRIGGERS\ngarbage\n"),
     "rpm meta shape error"),
    ("meta-dep-flags-config-on-requires",
     meta_case(
         "PROVIDES buildcrab-hello 8 1.0-1",
         "REQUIRES bash 268435460 5.0\n"
         "PROVIDES buildcrab-hello 8 1.0-1",
     ),
     "rpm meta shape error"),
    ("meta-dep-flags-unknown-bit",
     meta_case(
         "PROVIDES buildcrab-hello 8 1.0-1",
         "REQUIRES bash 4194308 5.0\n"
         "PROVIDES buildcrab-hello 8 1.0-1",
     ),
     "rpm meta shape error"),
    ("meta-dep-flags-find-provides-on-requires",
     meta_case(
         "PROVIDES buildcrab-hello 8 1.0-1",
         "REQUIRES bash 32772 5.0\n"
         "PROVIDES buildcrab-hello 8 1.0-1",
     ),
     "rpm meta shape error"),
    ("meta-dep-flags-config-nonconfig-provides",
     meta_case(
         "PROVIDES buildcrab-hello 8 1.0-1",
         "PROVIDES buildcrab-hello 8 1.0-1\n"
         "PROVIDES bash 268435464 5.0",
     ),
     "rpm meta shape error"),
    ("meta-dep-config-provides-no-bit",
     meta_case(
         "PROVIDES buildcrab-hello 8 1.0-1",
         "PROVIDES buildcrab-hello 8 1.0-1\n"
         "PROVIDES config(buildcrab-hello) 8 1.0-1",
     ),
     "rpm meta shape error"),
    ("meta-description-???",
     meta_case(
         "Tiny hello package for the harness corpus.", "???"),
     "rpm meta shape error"),
    ("meta-description-garbage-word",
     meta_case(
         "Tiny hello package for the harness corpus.", "GARBAGE"),
     "rpm meta shape error"),
    ("meta-changelog-body-???",
     meta_case("- corpus package", "???"),
     "rpm meta shape error"),
    ("meta-changelog-body-garbage",
     meta_case("- corpus package", "GARBAGE"),
     "rpm meta shape error"),
    ("meta-scriptlet-body-???",
     meta_case(
         "SCRIPTS\n",
         "SCRIPTS\npostinstall scriptlet (using /bin/sh):\n???\n",
     ),
     "rpm meta shape error"),
    ("meta-scriptlet-interpreter-garbage",
     meta_case(
         "SCRIPTS\n",
         "SCRIPTS\npostinstall scriptlet (using /garbage/path):\n"
         "echo hi\n",
     ),
     "rpm meta shape error"),
    ("meta-scriptlet-program-garbage",
     meta_case(
         "SCRIPTS\n",
         "SCRIPTS\npostinstall program: /garbage/path\n",
     ),
     "rpm meta shape error"),
    ("meta-license-garbage",
     meta_case("LICENSE MIT", "LICENSE GARBAGE"),
     "rpm meta shape error"),
    ("meta-license-with-garbage",
     meta_case("LICENSE MIT", "LICENSE GPL-2.0-only WITH GARBAGE"),
     "rpm meta shape error"),
    ("meta-summary-a",
     meta_case("SUMMARY Tiny hello package", "SUMMARY a"),
     "rpm meta shape error"),
    ("meta-summary-garbage",
     meta_case("SUMMARY Tiny hello package", "SUMMARY GARBAGE"),
     "rpm meta shape error"),
    ("meta-summary-punct-token",
     meta_case("SUMMARY Tiny hello package",
               "SUMMARY Tiny ?? hello package"),
     "rpm meta shape error"),
    ("meta-group-garbage",
     meta_case("GROUP Development/Tools", "GROUP Garbage"),
     "rpm meta shape error"),
    ("meta-group-garbage-top",
     meta_case("GROUP Development/Tools", "GROUP Garbage/Tools"),
     "rpm meta shape error"),
    ("meta-dep-config-less-than-no-bit",
     meta_case(
         "PROVIDES buildcrab-hello 8 1.0-1",
         "PROVIDES buildcrab-hello 8 1.0-1\n"
         "PROVIDES config(buildcrab-hello) 2 1.0-1"),
     "rpm meta shape error"),
    ("meta-dep-config-other-name-bit",
     meta_case(
         "PROVIDES buildcrab-hello 8 1.0-1",
         "PROVIDES buildcrab-hello 8 1.0-1\n"
         "PROVIDES config(other-package) 268435464 1.0-1"),
     "rpm meta shape error"),
    ("meta-dep-config-empty-bit",
     meta_case(
         "PROVIDES buildcrab-hello 8 1.0-1",
         "PROVIDES buildcrab-hello 8 1.0-1\n"
         "PROVIDES config() 268435464 1.0-1"),
     "rpm meta shape error"),
    ("meta-group-system-garbage",
     meta_case("GROUP Development/Tools", "GROUP System/Garbage"),
     "rpm meta shape error"),
    ("meta-group-system-g",
     meta_case("GROUP Development/Tools", "GROUP System/G"),
     "rpm meta shape error"),
    ("meta-group-below-leaf-garbage",
     meta_case("GROUP Development/Tools",
               "GROUP Development/Tools/Garbage"),
     "rpm meta shape error"),
    ("meta-description-??-token",
     meta_case("Tiny hello package for the harness corpus.",
               "Tiny hello package ?? for the harness corpus."),
     "rpm meta shape error"),
    ("meta-changelog-??-token",
     meta_case("- corpus package", "- corpus ?? package"),
     "rpm meta shape error"),
    ("meta-scriptlet-??-token",
     meta_case(
         "SCRIPTS\n",
         "SCRIPTS\npostinstall scriptlet (using /bin/sh):\n"
         "echo ?? hi\n"),
     "rpm meta shape error"),
    ("meta-scriptlet-program-garbage-helper",
     meta_case(
         "SCRIPTS\n",
         "SCRIPTS\npostinstall program: /usr/sbin/garbage-helper\n"),
     "rpm meta shape error"),
    ("meta-scriptlet-program-libexec-garbage",
     meta_case(
         "SCRIPTS\n",
         "SCRIPTS\npostinstall program: /usr/libexec/garbage/helper\n"),
     "rpm meta shape error"),
    # Payload value domains.
    ("payload-regular-target-garbage",
     payload_case(" 0 X\n", " 0 GARBAGE\n"),
     "rpm payload shape error"),
    ("payload-regular-target-???",
     payload_case(" 0 X\n", " 0 ???\n"),
     "rpm payload shape error"),
    ("payload-regular-rdev-huge",
     payload_case(" 0 0 0 X", " 0 0 9999999999 X"),
     "rpm payload shape error"),
    ("payload-owner-dot", payload_case("root root", ". root"),
     "rpm payload shape error"),
    ("payload-owner-dotdot", payload_case("root root", ".. root"),
     "rpm payload shape error"),
    ("payload-owner-garbage", payload_case("root root", "GARBAGE root"),
     "rpm payload shape error"),
    ("payload-digest-uppercase",
     payload_case("a" * 64, "A" * 64),
     "rpm payload shape error"),
    ("payload-digest-zeros-regular",
     payload_case("a" * 64, "0" * 64),
     "rpm payload shape error"),
    ("payload-digest-short",
     payload_case("a" * 64, "a" * 40),
     "rpm payload shape error"),
    ("payload-mtime-ancient",
     payload_case("1766000000", "100000000"),
     "rpm payload shape error"),
    ("payload-size-leading-zero",
     payload_case(" 24 ", " 024 "),
     "rpm payload shape error"),
    ("payload-path-garbage-component",
     payload_case("/usr/share", "/???"),
     "rpm payload shape error"),
    ("payload-isconfig-and-isdoc",
     payload_case("0 0 0 X", "1 1 0 X"),
     "rpm payload shape error"),
    # Other evidence kinds.
    ("binary-name-garbage-rpm",
     {"binaries": BINARIES + ["???.rpm"]},
     "binary name is not modelled"),
    ("binary-other-package-rpm",
     {"binaries": BINARIES + ["other-1.0-1.noarch.rpm"]},
     "binary name is not modelled"),
    ("binary-other-note",
     {"binaries": BINARIES + ["OTHER-note.txt"],
      "other": {"OTHER-note.txt": "note\n"}},
     "binary name is not modelled"),
    ("statistics-garbage-element",
     {"statistics": (
         "<buildstatistics><times><total>"
         '<time unit="s">6</time></total></times>'
         "<info><workerid>w1</workerid>"
         "<file>buildcrab-hello.spec</file>"
         "<garbage>???</garbage></info></buildstatistics>\n"
     )},
     "_statistics element is unmodelled"),
    ("statistics-unit-garbage",
     {"statistics": (
         "<buildstatistics><times><total>"
         '<time unit="garbage">6</time></total></times>'
         "<info><file>buildcrab-hello.spec</file></info>"
         "</buildstatistics>\n"
     )},
     "_statistics"),
    ("statistics-download-size-unit-b",
     {"statistics": STATISTICS_REAL.replace('unit="k"', 'unit="b"')},
     "_statistics 'buildstatistics/download/size'"),
    ("statistics-binaries-???",
     {"statistics": STATISTICS_REAL.replace(
         "<binaries>139</binaries>", "<binaries>???</binaries>")},
     "_statistics 'buildstatistics/download/binaries'"),
    ("statistics-preinstallimage-???",
     {"statistics": STATISTICS_FULL.replace(
         "preinstallimage._preinstallimage."
         "0123456789abcdef0123456789abcdef", "???")},
     "_statistics 'buildstatistics/download/preinstallimage'"),
    ("statistics-disk-size-unit-k",
     {"statistics": STATISTICS_FULL.replace(
         '<size unit="M">1234', '<size unit="k">1234')},
     "_statistics 'buildstatistics/disk/usage/size'"),
    ("statistics-times-garbage-key",
     {"statistics": STATISTICS_FULL.replace(
         "<preinstall>", "<garbage>").replace(
         "</preinstall>", "</garbage>")},
     "_statistics element is unmodelled"),
    ("statistics-out-of-order",
     {"statistics": STATISTICS_REAL.replace(
         "<times>",
         "<download><cachehits>0</cachehits></download><times>")},
     "_statistics 'buildstatistics' elements are out of order"),
    ("buildenv-garbage", {"buildenv": "garbage host and time\n"},
     "_buildenv is not valid XML"),
    ("buildenv-wrong-package",
     {"buildenv": BUILDENV.replace(
         'package="buildcrab-hello"', 'package="other"')},
     "_buildenv package is"),
    # XML text/tail model, both documents: container and root
    # text, every element tail, and the unmodelled XML bytes
    # and constructs (comment, processing instruction, CDATA,
    # DOCTYPE, markup declarations, namespace declarations,
    # UTF-16/32 with or without a BOM, a declaration naming
    # another encoding, an XML 1.1 or standalone declaration)
    # are garbage even when identical.
    ("statistics-root-text",
     {"statistics": STATISTICS_REAL.replace(
         "<buildstatistics>\n", "<buildstatistics>garbage\n")},
     "_statistics 'buildstatistics' carries text"),
    ("statistics-container-text",
     {"statistics": STATISTICS_REAL.replace(
         "<times>\n", "<times>garbage\n")},
     "_statistics 'buildstatistics/times' carries text"),
    ("statistics-leaf-tail",
     {"statistics": STATISTICS_REAL.replace(
         "</time>\n    </total>", "</time>garbage\n    </total>", 1)},
     "_statistics 'buildstatistics/times/total/time' carries tail text"),
    ("statistics-container-tail",
     {"statistics": STATISTICS_REAL.replace(
         "</times>\n  <download>", "</times>garbage\n  <download>")},
     "_statistics 'buildstatistics/times' carries tail text"),
    ("statistics-last-leaf-tail",
     {"statistics": STATISTICS_REAL.replace(
         "</jobid>\n  </info>", "</jobid>garbage\n  </info>")},
     "_statistics 'buildstatistics/info/jobid' carries tail text"),
    ("statistics-info-tail",
     {"statistics": STATISTICS_REAL.replace(
         "</info>\n</buildstatistics>",
         "</info>garbage\n</buildstatistics>")},
     "_statistics 'buildstatistics/info' carries tail text"),
    ("statistics-comment",
     {"statistics": STATISTICS_REAL.replace(
         "</buildstatistics>", "<!-- garbage --></buildstatistics>")},
     "_statistics carries a comment"),
    ("statistics-prolog-comment",
     {"statistics": "<!-- garbage -->\n" + STATISTICS_REAL},
     "_statistics carries a comment"),
    ("statistics-processing-instruction",
     {"statistics": STATISTICS_REAL.replace(
         "</buildstatistics>", "<?garbage x?></buildstatistics>")},
     "_statistics carries a processing instruction"),
    ("statistics-cdata",
     {"statistics": STATISTICS_REAL.replace(
         "<workerid>d7e1b2934055:1</workerid>",
         "<workerid><![CDATA[d7e1b2934055:1]]></workerid>")},
     "_statistics carries a CDATA section"),
    ("statistics-utf16",
     {"statistics": STATISTICS_REAL.encode("utf-16")},
     "_statistics encoding is unmodelled"),
    ("statistics-utf16le-no-bom",
     {"statistics": STATISTICS_REAL.encode("utf-16-le")},
     "_statistics encoding is unmodelled"),
    ("statistics-utf16be-no-bom",
     {"statistics": STATISTICS_REAL.encode("utf-16-be")},
     "_statistics encoding is unmodelled"),
    ("statistics-utf32",
     {"statistics": STATISTICS_REAL.encode("utf-32")},
     "_statistics encoding is unmodelled"),
    ("statistics-utf32le-no-bom",
     {"statistics": STATISTICS_REAL.encode("utf-32-le")},
     "_statistics encoding is unmodelled"),
    ("statistics-utf32be-no-bom",
     {"statistics": STATISTICS_REAL.encode("utf-32-be")},
     "_statistics encoding is unmodelled"),
    ("statistics-latin1-declaration",
     {"statistics": (
         '<?xml version="1.0" encoding="ISO-8859-1"?>'
         + STATISTICS_REAL.replace(
             "<workerid>d7e1b2934055:1</workerid>",
             "<workerid>worker\xe9</workerid>")
     ).encode("iso-8859-1")},
     "_statistics encoding is unmodelled"),
    ("statistics-version-1.1",
     {"statistics": (
         '<?xml version="1.1" encoding="UTF-8"?>'
         + STATISTICS_REAL)},
     "_statistics XML declaration is unmodelled"),
    ("statistics-standalone-declaration",
     {"statistics": (
         '<?xml version="1.0" encoding="UTF-8" '
         'standalone="yes"?>' + STATISTICS_REAL)},
     "_statistics XML declaration is unmodelled"),
    ("statistics-doctype",
     {"statistics": (
         "<!DOCTYPE buildstatistics>" + STATISTICS_REAL)},
     "_statistics carries a DOCTYPE"),
    ("statistics-markup-declaration",
     {"statistics": STATISTICS_REAL.replace(
         "</buildstatistics>",
         "<![INCLUDE[garbage]]></buildstatistics>")},
     "_statistics carries a markup declaration"),
    ("statistics-epilog-comment",
     {"statistics": STATISTICS_REAL + "<!-- garbage -->\n"},
     "_statistics carries a comment"),
    ("statistics-epilog-pi",
     {"statistics": STATISTICS_REAL + "<?garbage x?>\n"},
     "_statistics carries a processing instruction"),
    ("statistics-default-namespace",
     {"statistics": STATISTICS_REAL.replace(
         "<buildstatistics>",
         "<buildstatistics xmlns='urn:garbage'>")},
     "_statistics carries a namespace declaration"),
    ("statistics-unused-namespace",
     {"statistics": STATISTICS_REAL.replace(
         "<buildstatistics>",
         "<buildstatistics xmlns:p='urn:garbage'>")},
     "_statistics carries a namespace declaration"),
    ("statistics-xml-lang",
     {"statistics": STATISTICS_REAL.replace(
         "<buildstatistics>",
         "<buildstatistics xml:lang='en'>")},
     "_statistics carries a namespace declaration"),
    ("statistics-wrong-hostarch",
     {"statistics": STATISTICS_REAL.replace(
         "<hostarch>x86_64</hostarch>", "<hostarch>aarch64</hostarch>")},
     "_statistics 'buildstatistics/info/hostarch'"),
    ("buildenv-root-text",
     {"buildenv": BUILDENV.replace(
         'package="buildcrab-hello">', 'package="buildcrab-hello">garbage')},
     "_buildenv 'buildinfo' carries text"),
    ("buildenv-arch-tail",
     {"buildenv": BUILDENV.replace(
         "</arch><srcmd5>", "</arch>garbage<srcmd5>")},
     "_buildenv 'buildinfo/arch' carries tail text"),
    ("buildenv-config-tail",
     {"buildenv": BUILDENV.replace(
         "</config><bdep", "</config>garbage<bdep")},
     "_buildenv 'buildinfo/config' carries tail text"),
    ("buildenv-bdep-tail",
     {"buildenv": BUILDENV.replace(
         'repository="standard"/></buildinfo>',
         'repository="standard"/>garbage</buildinfo>')},
     "_buildenv 'buildinfo/bdep' carries tail text"),
    ("buildenv-comment",
     {"buildenv": BUILDENV.replace(
         "</buildinfo>", "<!-- garbage --></buildinfo>")},
     "_buildenv carries a comment"),
    ("buildenv-prolog-comment",
     {"buildenv": "<!-- garbage -->\n" + BUILDENV},
     "_buildenv carries a comment"),
    ("buildenv-processing-instruction",
     {"buildenv": BUILDENV.replace(
         "</buildinfo>", "<?garbage x?></buildinfo>")},
     "_buildenv carries a processing instruction"),
    ("buildenv-cdata",
     {"buildenv": BUILDENV.replace(
         "<arch>x86_64</arch>", "<arch><![CDATA[x86_64]]></arch>")},
     "_buildenv carries a CDATA section"),
    ("buildenv-utf16le-no-bom",
     {"buildenv": BUILDENV.encode("utf-16-le")},
     "_buildenv encoding is unmodelled"),
    ("buildenv-utf32be-no-bom",
     {"buildenv": BUILDENV.encode("utf-32-be")},
     "_buildenv encoding is unmodelled"),
    ("buildenv-latin1-declaration",
     {"buildenv": (
         '<?xml version="1.0" encoding="ISO-8859-1"?>'
         + BUILDENV.replace(
             "%define _project", "%define worker\xe9 _project")
     ).encode("iso-8859-1")},
     "_buildenv encoding is unmodelled"),
    ("buildenv-version-1.1",
     {"buildenv": '<?xml version="1.1"?>' + BUILDENV},
     "_buildenv XML declaration is unmodelled"),
    ("buildenv-doctype",
     {"buildenv": "<!DOCTYPE buildinfo>" + BUILDENV},
     "_buildenv carries a DOCTYPE"),
    ("buildenv-unused-namespace",
     {"buildenv": BUILDENV.replace(
         'package="buildcrab-hello">',
         'package="buildcrab-hello" xmlns:p="urn:garbage">')},
     "_buildenv carries a namespace declaration"),
    ("buildenv-xml-lang",
     {"buildenv": BUILDENV.replace(
         'package="buildcrab-hello">',
         'package="buildcrab-hello" xml:lang="en">')},
     "_buildenv carries a namespace declaration"),
    # Buildenv identity is exact, not plausible: the corpus
    # project/repository/arch, in the root attributes, the
    # arch element, and every bdep's provenance.
    ("buildenv-wrong-project",
     {"buildenv": BUILDENV.replace(
         'project="buildcrab:stage2"', 'project="other:proj"', 1)},
     "_buildenv project is"),
    ("buildenv-wrong-repository",
     {"buildenv": BUILDENV.replace(
         'repository="standard"', 'repository="other"', 1)},
     "_buildenv repository is"),
    ("buildenv-wrong-arch",
     {"buildenv": BUILDENV.replace(
         "<arch>x86_64</arch>", "<arch>aarch64</arch>")},
     "_buildenv arch is"),
    ("buildenv-bdep-wrong-project",
     {"buildenv": BUILDENV.replace(
         'project="buildcrab:stage2" repository="standard"/>',
         'project="other:proj" repository="standard"/>')},
     "_buildenv bdep is implausible"),
    ("buildenv-bdep-wrong-repository",
     {"buildenv": BUILDENV.replace(
         'project="buildcrab:stage2" repository="standard"/>',
         'project="buildcrab:stage2" repository="other"/>')},
     "_buildenv bdep is implausible"),
    ("buildenv-bdep-wrong-arch",
     {"buildenv": BUILDENV.replace(
         'arch="x86_64" hdrmd5=', 'arch="aarch64" hdrmd5=')},
     "_buildenv bdep is implausible"),
    ("rpmlint-garbage",
     {"rpmlint": "garbage\n"},
     "rpmlint.log lacks"),
    ("log-wrote-other",
     {"log": LOG.replace(
         "buildcrab-hello-1.0-1.noarch.rpm", "other-1.0-1.noarch.rpm")},
     "log Wrote line names another rpm"),
    ("log-section-garbage",
     {"log": LOG.replace("Executing(%build)", "Executing(%garbage)")},
     "log section is unmodelled"),
    ("log-duplicate-started",
     {"log": LOG.replace(
         "[    1s] ----- building",
         '[    1s] started "build buildcrab-hello.spec" again\n'
         "[    1s] ----- building")},
     "log markers do not start"),
    ("job-span-huge",
     {"result": result(job_endtime=4000000000)},
     "job span is implausible"),
    ("binary-mtime-after-job-end",
     {"binary_mtime": 1766009999},
     "postdates the job end"),
    ("binaries-txt-blank-line",
     {"binaries_txt_extra": "\n"},
     "binaries.txt carries a blank line"),
    ("tsv-size-leading-zero",
     {"tsv_size_pad": "0"},
     "binaries.tsv row is not name/size/mtime"),
):
    run_case(name, overrides, False, text, stock_overrides=overrides)

# Filename context: the SRPM relative-path allowance and the
# gzip flag domain belong to the source rpm only; the binary
# rpm with the same shapes diffs.
run_case(
    "payload-relative-path-binary",
    {"payload_by_name": {
        "buildcrab-hello-1.0-1.noarch.rpm": PAYLOAD.replace(
            "/usr/share", "usr/share")}},
    False,
    "rpm payload shape error",
    stock_overrides={"payload_by_name": {
        "buildcrab-hello-1.0-1.noarch.rpm": PAYLOAD.replace(
            "/usr/share", "usr/share")}},
)
run_case(
    "payload-absolute-path-source",
    {"payload_by_name": {"buildcrab-hello-1.0-1.src.rpm": PAYLOAD}},
    False,
    "rpm payload shape error",
    stock_overrides={
        "payload_by_name": {"buildcrab-hello-1.0-1.src.rpm": PAYLOAD}},
)
run_case(
    "payload-symlink-target-x",
    {"payload_by_name": {
        "buildcrab-hello-1.0-1.noarch.rpm":
            "/usr/bin/link 1 1766000000 " + "0" * 64
            + " 0120777 root root 0 0 0 X\n"}},
    False,
    "rpm payload shape error",
    stock_overrides={"payload_by_name": {
        "buildcrab-hello-1.0-1.noarch.rpm":
            "/usr/bin/link 1 1766000000 " + "0" * 64
            + " 0120777 root root 0 0 0 X\n"}},
)
run_case(
    "meta-source-sourcerpm-present",
    {"meta_by_name": {
        "buildcrab-hello-1.0-1.src.rpm": META.replace(
            "PAYLOADCOMPRESSOR zstd", "PAYLOADCOMPRESSOR gzip"
        ).replace("PAYLOADFLAGS 19T0", "PAYLOADFLAGS 9")}},
    False,
    "rpm meta shape error",
    stock_overrides={"meta_by_name": {
        "buildcrab-hello-1.0-1.src.rpm": META.replace(
            "PAYLOADCOMPRESSOR zstd", "PAYLOADCOMPRESSOR gzip"
        ).replace("PAYLOADFLAGS 19T0", "PAYLOADFLAGS 9")}},
)
run_case(
    "unresolvable-log-exists",
    {**unresolvable, "log": "garbage log\n"},
    False,
    "unresolvable but a log exists",
    stock_overrides={**unresolvable, "log": "garbage log\n"},
)

# Valid corpus shapes stay clean: install scriptlets,
# trigger and filetrigger blocks, a subpackage with its own
# NAME/SOURCERPM context, and a symlink payload row.
scriptlet_meta = META.replace(
    "SCRIPTS\n",
    "SCRIPTS\n"
    "postinstall scriptlet (using /bin/sh):\n"
    'echo "buildcrab-hello installed" >/dev/null\n'
    "preuninstall scriptlet (using /bin/sh):\n"
    'echo "buildcrab-hello removed" >/dev/null\n',
).replace(
    "TRIGGERS\n",
    "TRIGGERS\n"
    "triggerin scriptlet (using /bin/sh) -- bash >= 5.0:\n"
    "echo triggered\n",
).replace(
    "FILETRIGGERS\n",
    "FILETRIGGERS\n"
    "filetriggerin scriptlet (using /bin/sh) -- /usr/share/icons:\n"
    "echo filetriggered\n",
)
run_case(
    "scriptlet-blocks-clean",
    {"meta": scriptlet_meta},
    True,
    stock_overrides={"meta": scriptlet_meta},
)
devel_name = "buildcrab-hello-devel-1.0-1.noarch.rpm"
devel_meta = META.replace(
    "NAME buildcrab-hello", "NAME buildcrab-hello-devel"
).replace(
    "PROVIDES buildcrab-hello 8 1.0-1",
    "REQUIRES buildcrab-hello 8 1.0-1\n"
    "PROVIDES buildcrab-hello-devel 8 1.0-1",
)
symlink_payload = (
    "/usr/bin/buildcrab-hello 28 1766000000 " + "0" * 64
    + " 0120777 root root 0 0 0 ../share/doc/buildcrab-hello\n"
    + PAYLOAD
)
devel_log = LOG.replace(
    "[    6s] finished",
    "[    5s] Wrote: /usr/src/packages/RPMS/noarch/"
    + devel_name
    + "\n[    6s] finished",
)
run_case(
    "subpackage-and-symlink-clean",
    {"binaries": BINARIES + [devel_name],
     "log": devel_log,
     "meta_by_name": {devel_name: devel_meta},
     "payload_by_name": {
         "buildcrab-hello-1.0-1.noarch.rpm": symlink_payload}},
    True,
    stock_overrides={
        "binaries": BINARIES + [devel_name],
        "log": devel_log,
        "meta_by_name": {devel_name: devel_meta},
        "payload_by_name": {
            "buildcrab-hello-1.0-1.noarch.rpm": symlink_payload}},
)

# Presence is modelled on the success shape: absence
# identical in both arms (no binary rpm, a subpackage-only
# list, a started/finished-only log, Wrote lines that do
# not match the listed rpms) diffs per arm, never parity.
for name, overrides, text in (
    ("succeeded-only-srpm-bookkeeping",
     {"binaries": ["_buildenv", "_statistics",
                   "buildcrab-hello-1.0-1.src.rpm"]},
     "succeeded but lists no binary rpm"),
    ("succeeded-no-rpmlint",
     {"binaries": [b for b in BINARIES if b != "rpmlint.log"]},
     "succeeded but lists no rpmlint.log"),
    # All required evidence, not just the binary rpm and
    # rpmlint.log: the SRPM, _statistics, and _buildenv are
    # part of the succeeded shape in each arm.
    ("succeeded-only-binary-and-rpmlint",
     {"binaries": ["buildcrab-hello-1.0-1.noarch.rpm", "rpmlint.log"],
      "log": LOG.replace(
          "[    5s] Wrote: /usr/src/packages/SRPMS/"
          "buildcrab-hello-1.0-1.src.rpm\n", "")},
     "succeeded but lists no source rpm"),
    ("succeeded-no-srpm",
     {"binaries": [b for b in BINARIES if not b.endswith(".src.rpm")],
      "log": LOG.replace(
          "[    5s] Wrote: /usr/src/packages/SRPMS/"
          "buildcrab-hello-1.0-1.src.rpm\n", "")},
     "succeeded but lists no source rpm"),
    ("succeeded-no-statistics",
     {"binaries": [b for b in BINARIES if b != "_statistics"]},
     "succeeded but lists no _statistics"),
    ("succeeded-no-buildenv",
     {"binaries": [b for b in BINARIES if b != "_buildenv"]},
     "succeeded but lists no _buildenv"),
    ("succeeded-empty-binaries",
     {"binaries": []},
     "succeeded but lists no binary rpm"),
    ("succeeded-only-subpackage",
     {"binaries": ["_buildenv", "_statistics", devel_name,
                   "buildcrab-hello-1.0-1.src.rpm"],
      "log": devel_log.replace(
          "[    5s] Wrote: /usr/src/packages/RPMS/noarch/"
          "buildcrab-hello-1.0-1.noarch.rpm\n", ""),
      "meta_by_name": {devel_name: devel_meta}},
     "succeeded but lists no binary rpm"),
    ("succeeded-log-started-finished-only",
     {"log": '[    0s] started "build buildcrab-hello.spec" at x\n'
             '[    6s] finished "build buildcrab-hello.spec" at y\n'},
     "succeeded but log lacks building marker"),
    ("succeeded-log-no-sections",
     {"log": "".join(
         line for line in LOG.splitlines(True)
         if "Executing" not in line)},
     "succeeded but log lacks %prep section"),
    ("succeeded-log-no-wrote-binary",
     {"log": LOG.replace(
         "[    5s] Wrote: /usr/src/packages/RPMS/noarch/"
         "buildcrab-hello-1.0-1.noarch.rpm\n", "")},
     "succeeded but log lacks a Wrote binary rpm"),
    ("succeeded-log-wrote-unlisted",
     {"log": devel_log},
     "do not match listed rpms"),
    ("succeeded-log-wrote-before-install",
     {"log": LOG.replace(
         "[    2s] Executing(%prep): /bin/sh -e /var/tmp/rpm-tmp.1\n",
         "[    2s] Wrote: /usr/src/packages/SRPMS/"
         "buildcrab-hello-1.0-1.src.rpm\n"
         "[    2s] Wrote: /usr/src/packages/RPMS/noarch/"
         "buildcrab-hello-1.0-1.noarch.rpm\n"
         "[    2s] Executing(%prep): /bin/sh -e /var/tmp/rpm-tmp.1\n",
     ).replace(
         "[    5s] Wrote: /usr/src/packages/SRPMS/"
         "buildcrab-hello-1.0-1.src.rpm\n", "",
     ).replace(
         "[    5s] Wrote: /usr/src/packages/RPMS/noarch/"
         "buildcrab-hello-1.0-1.noarch.rpm\n", "")},
     "log Wrote markers precede %install"),
):
    run_case(name, overrides, False, text, stock_overrides=overrides)

# Buildenv/statistics identity differing between arms diffs
# too: presence-only content still names the corpus
# project/repository/arch in each arm.
for name, overrides, text in (
    ("buildenv-project-differs",
     {"buildenv": BUILDENV.replace(
         'project="buildcrab:stage2"', 'project="other:proj"', 1)},
     "engine _buildenv project is"),
    ("buildenv-repository-differs",
     {"buildenv": BUILDENV.replace(
         'repository="standard"', 'repository="other"', 1)},
     "engine _buildenv repository is"),
    ("buildenv-arch-differs",
     {"buildenv": BUILDENV.replace(
         "<arch>x86_64</arch>", "<arch>aarch64</arch>")},
     "engine _buildenv arch is"),
    ("statistics-hostarch-differs",
     {"statistics": STATISTICS_REAL.replace(
         "<hostarch>x86_64</hostarch>", "<hostarch>aarch64</hostarch>")},
     "engine _statistics 'buildstatistics/info/hostarch'"),
    ("statistics-tail-differs",
     {"statistics": STATISTICS_REAL.replace(
         "</info>\n</buildstatistics>",
         "</info>garbage\n</buildstatistics>")},
     "engine _statistics 'buildstatistics/info' carries tail text"),
    ("buildenv-root-text-differs",
     {"buildenv": BUILDENV.replace(
         'package="buildcrab-hello">', 'package="buildcrab-hello">garbage')},
     "engine _buildenv 'buildinfo' carries text"),
):
    run_case(name, overrides, False, text)

# Plausible domain values stay clean: known license
# expressions, a taxonomy group, config/meta/script dep
# flag bits on the kinds they belong to.
for name, overrides in (
    ("license-expression-clean",
     meta_case("LICENSE MIT",
               "LICENSE Apache-2.0 AND GPL-2.0-or-later")),
    ("license-with-exception-clean",
     meta_case("LICENSE MIT",
               "LICENSE GPL-2.0-only WITH Classpath-exception-2.0")),
    ("group-taxonomy-clean",
     meta_case("GROUP Development/Tools", "GROUP System/Base")),
    ("dep-config-provides-clean",
     meta_case(
         "PROVIDES buildcrab-hello 8 1.0-1",
         "PROVIDES buildcrab-hello 8 1.0-1\n"
         "PROVIDES config(buildcrab-hello) 268435464 1.0-1")),
    ("group-leaf-space-clean",
     meta_case("GROUP Development/Tools",
               "GROUP Productivity/Graphics/Bitmap Editors")),
    ("group-metapackages-clean",
     meta_case("GROUP Development/Tools", "GROUP Metapackages")),
    ("scriptlet-program-ldconfig-clean",
     meta_case("SCRIPTS\n",
               "SCRIPTS\npostinstall program: /sbin/ldconfig\n")),
    ("statistics-real-stock-clean",
     {"statistics": STATISTICS_REAL}),
    ("statistics-full-schema-clean",
     {"statistics": STATISTICS_FULL}),
    ("buildenv-real-stock-clean",
     {**incarnation_overrides(1), "buildenv": BUILDENV_REAL}),
    ("real-stock-xml-clean",
     {**incarnation_overrides(1), "statistics": STATISTICS_REAL,
      "buildenv": BUILDENV_REAL}),
    ("summary-double-space-clean",
     meta_case("SUMMARY Tiny hello package",
               "SUMMARY Tiny  hello package")),
    ("description-prose-punct-clean",
     meta_case("Tiny hello package for the harness corpus.",
               "Tiny hello package -- for the harness corpus ...")),
    ("dep-meta-and-script-requires-clean",
     meta_case(
         "PROVIDES buildcrab-hello 8 1.0-1",
         "REQUIRES /bin/sh 3328\n"
         "REQUIRES bash 536870916 5.0\n"
         "PROVIDES buildcrab-hello 8 1.0-1")),
):
    run_case(name, overrides, True, stock_overrides=overrides)

# The comparator validates the arch domain it holds at
# load: a string ARCHES (substring membership) or one
# widened with banana/src refuses instead of comparing
# with a widened filename/meta domain.
for arch_case, mutation in (
    ("string", 'ARCHES = "x86_64"\n'),
    ("banana-src", 'ARCHES = set(ARCHES) | {"banana", "src"}\n'),
):
    with tempfile.TemporaryDirectory() as arch_tmp:
        arch_dir = Path(arch_tmp)
        for name in ("dualrun-compare.py", "obs_model.py",
                     "fixture_model.py"):
            shutil.copy(HERE / name, arch_dir / name)
        with open(arch_dir / "obs_model.py", "a",
                  encoding="utf-8") as handle:
            handle.write(mutation)
        proc = subprocess.run(
            [sys.executable, str(arch_dir / "dualrun-compare.py"),
             str(arch_dir), str(arch_dir)],
            capture_output=True, text=True, timeout=60)
        assert proc.returncode != 0, arch_case
        assert "not exactly the modelled arch domain" in (
            proc.stdout + proc.stderr), (
            arch_case, proc.stdout, proc.stderr)

print("dualrun compare tests passed")
sys.exit(0)
