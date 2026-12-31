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

import gzip
import hashlib
import importlib.util
import io
import json
import os
import re
import subprocess
import shutil
import sys
import tarfile
import tempfile
import types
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
[    5s] calling /usr/lib/rpm/brp-suse.d/brp-25-symlink
[    5s] calling /usr/lib/rpm/brp-suse.d/brp-50-generate-fips-hmac
[    5s] Wrote: /usr/src/packages/SRPMS/buildcrab-hello-1.0-1.src.rpm
[    5s] Wrote: /usr/src/packages/RPMS/noarch/buildcrab-hello-1.0-1.noarch.rpm
[    6s] ... running 00-check-install-rpms
[    6s] ... installing all built rpms
[    6s] ... running 99-check-remove-rpms
[    6s] ... removing all built rpms
[    6s] finished "build buildcrab-hello.spec" at Thu Dec 20 00:00:06 UTC 2026
"""
PAYLOAD = (
    "/usr/share/doc/buildcrab-hello/README 24 1766000000 "
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 0100644 root root 0 0 0 X -\n"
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
# The engine arm lints with rpmcrab: same findings, tool
# frame spelled rpmcrab (banner, version, check count,
# no summary badness), rendered from the machine
# document beside it.
RPMCRAB = (
    "============================ rpmcrab session starts "
    "============================\n"
    "rpmcrab: 0.4.8\n"
    "checks: 48, packages: 2\n"
    "\n"
    "buildcrab-hello.noarch: W: no-url-tag\n"
    " 2 packages and 0 specfiles checked; 0 errors, 1 warnings, "
    "0 filtered; has taken 0.1 s \n"
)
RPMCRAB_JSON = (
    "{\n"
    '  "checks": 48,\n'
    '  "duration_secs": 0.1,\n'
    '  "findings": [\n'
    "    {\n"
    '      "arch": "noarch",\n'
    '      "check": "no-url-tag",\n'
    '      "details": [],\n'
    '      "level": "W",\n'
    '      "line": null,\n'
    '      "package": "buildcrab-hello"\n'
    "    }\n"
    "  ],\n"
    '  "packages": 2,\n'
    '  "program": "rpmcrab",\n'
    '  "summary": {\n'
    '    "errors": 0,\n'
    '    "exit_code": 0,\n'
    '    "filtered": 0,\n'
    '    "packages": 2,\n'
    '    "specfiles": 0,\n'
    '    "warnings": 1\n'
    "  },\n"
    '  "version": "0.4.8"\n'
    "}\n"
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


def write_snapshot(root, arm=None, **overrides):
    if arm is None:
        arm = "engine" if "engine" in root.name else "stock"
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
    # The engine arm lints with rpmcrab and lists the
    # machine document beside the rendered log.
    if arm == "engine" and "rpmlint.log" in snap["binaries"] and \
            "rpmcrab.json" not in snap["binaries"] and \
            not snap.get("no_rpmcrab_json"):
        snap["binaries"] = list(snap["binaries"]) + ["rpmcrab.json"]
    root.mkdir(parents=True)
    # Only the directories the binary list needs, as the
    # driver writes them: an unneeded top-level directory
    # is unlisted evidence the comparator diffs.
    if snap["binaries"]:
        (root / "files").mkdir()
    if any(name.endswith(".rpm") for name in snap["binaries"]):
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
            return snap.get(
                "rpmlint", RPMCRAB if arm == "engine" else RPMLINT)
        if name == "rpmcrab.json":
            return snap.get("rpmcrab_json", RPMCRAB_JSON)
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
            f"{len(raw_of(name)) + snap.get('tsv_size_delta', {}).get(name, 0)}"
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
        if name in snap.get("omit_files", ()):
            continue
        (root / "files" / name).write_bytes(raw_of(name))
        if name.endswith(".rpm"):
            (root / "rpm" / f"{name}.meta").write_text(meta_of(name))
            (root / "rpm" / f"{name}.payload").write_text(payload_of(name))
    return root


def run_case(name, engine_overrides, want_clean, want_text=None, stock_overrides=None):
    tmp = Path(tempfile.mkdtemp())
    try:
        stock = write_snapshot(
            tmp / "stock", arm="stock", **(stock_overrides or {}))
        engine = write_snapshot(
            tmp / "engine", arm="engine", **engine_overrides)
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
# A flavor spec whose Name carries the flavor segment
# builds the flavor-suffixed main package and SRPM from the
# source package's spec; that identity compares clean.
flavor_binaries = [
    name.replace("buildcrab-hello-1.0", "buildcrab-hello-extra-1.0")
    for name in BINARIES]
flavor_meta = META.replace("buildcrab-hello", "buildcrab-hello-extra")
flavor_src_meta = (
    flavor_meta
    .replace(
        "SOURCERPM buildcrab-hello-extra-1.0-1.src.rpm",
        "SOURCERPM (none)")
    .replace("PAYLOADCOMPRESSOR zstd", "PAYLOADCOMPRESSOR gzip")
    .replace("PAYLOADFLAGS 19T0", "PAYLOADFLAGS 9")
    .replace(
        "REQUIRES rpmlib(PayloadFilesHavePrefix) 16777226 4.0-1\n", "")
    .replace(
        "REQUIRES rpmlib(PayloadIsZstd) 16777226 5.4.18-1\n", ""))
flavor_snapshot = {
    "result": result(package="buildcrab-hello:extra"),
    "binaries": flavor_binaries,
    "log": LOG.replace(
        "buildcrab-hello-1.0", "buildcrab-hello-extra-1.0"),
    "meta_by_name": {
        "buildcrab-hello-extra-1.0-1.noarch.rpm": flavor_meta,
        "buildcrab-hello-extra-1.0-1.src.rpm": flavor_src_meta,
    },
}
run_case(
    "flavor-suffixed-name",
    dict(flavor_snapshot),
    True,
    stock_overrides=dict(flavor_snapshot),
)
run_case(
    "flavor-identity-differs",
    {"result": result(package="buildcrab-hello:other")},
    False,
    "package differs",
    stock_overrides={"result": result(package="buildcrab-hello:extra")},
)

# One main Name variant per arm: the source rpm, the main
# binary, and every SOURCERPM reference must agree on it.
# Mixed variants identical in both arms are broken evidence,
# never parity -- each check choosing its own variant would
# pass every pair below.
mixed_suffixed_binary = {
    "result": result(package="buildcrab-hello:extra"),
    "binaries": [
        "_buildenv",
        "_statistics",
        "buildcrab-hello-extra-1.0-1.noarch.rpm",
        "buildcrab-hello-1.0-1.src.rpm",
        "rpmlint.log",
    ],
    "log": LOG.replace(
        "buildcrab-hello-1.0-1.noarch.rpm",
        "buildcrab-hello-extra-1.0-1.noarch.rpm"),
    "meta_by_name": {
        "buildcrab-hello-extra-1.0-1.noarch.rpm": flavor_meta.replace(
            "SOURCERPM buildcrab-hello-extra-1.0-1.src.rpm",
            "SOURCERPM buildcrab-hello-1.0-1.src.rpm"),
    },
}
run_case(
    "flavor-mixed-suffixed-binary-unsuffixed-source",
    dict(mixed_suffixed_binary),
    False,
    "mixed main name variants",
    stock_overrides=dict(mixed_suffixed_binary),
)
mixed_unsuffixed_binary = {
    "result": result(package="buildcrab-hello:extra"),
    "binaries": [
        "_buildenv",
        "_statistics",
        "buildcrab-hello-1.0-1.noarch.rpm",
        "buildcrab-hello-extra-1.0-1.src.rpm",
        "rpmlint.log",
    ],
    "log": LOG.replace(
        "buildcrab-hello-1.0-1.src.rpm",
        "buildcrab-hello-extra-1.0-1.src.rpm"),
    "meta_by_name": {
        "buildcrab-hello-1.0-1.noarch.rpm": META.replace(
            "SOURCERPM buildcrab-hello-1.0-1.src.rpm",
            "SOURCERPM buildcrab-hello-extra-1.0-1.src.rpm"),
        "buildcrab-hello-extra-1.0-1.src.rpm": flavor_src_meta,
    },
}
run_case(
    "flavor-mixed-unsuffixed-binary-suffixed-source",
    dict(mixed_unsuffixed_binary),
    False,
    "mixed main name variants",
    stock_overrides=dict(mixed_unsuffixed_binary),
)
mixed_sourcerpm_ref = dict(flavor_snapshot)
mixed_sourcerpm_ref["meta_by_name"] = {
    "buildcrab-hello-extra-1.0-1.noarch.rpm": flavor_meta.replace(
        "SOURCERPM buildcrab-hello-extra-1.0-1.src.rpm",
        "SOURCERPM buildcrab-hello-1.0-1.src.rpm"),
    "buildcrab-hello-extra-1.0-1.src.rpm": flavor_src_meta,
}
run_case(
    "flavor-mixed-sourcerpm-reference",
    dict(mixed_sourcerpm_ref),
    False,
    "SOURCERPM",
    stock_overrides=dict(mixed_sourcerpm_ref),
)
mixed_both_binaries = {
    "result": result(package="buildcrab-hello:extra"),
    "binaries": flavor_binaries + ["buildcrab-hello-1.0-1.noarch.rpm"],
    "log": flavor_snapshot["log"].replace(
        "[    6s] ... running 00-check-install-rpms\n",
        "[    5s] Wrote: /usr/src/packages/RPMS/noarch/"
        "buildcrab-hello-1.0-1.noarch.rpm\n"
        "[    6s] ... running 00-check-install-rpms\n"),
    "meta_by_name": {
        "buildcrab-hello-1.0-1.noarch.rpm": META.replace(
            "SOURCERPM buildcrab-hello-1.0-1.src.rpm",
            "SOURCERPM buildcrab-hello-extra-1.0-1.src.rpm"),
        "buildcrab-hello-extra-1.0-1.noarch.rpm": flavor_meta,
        "buildcrab-hello-extra-1.0-1.src.rpm": flavor_src_meta,
    },
}
subpackage_meta = (
    flavor_meta
    .replace(
        "NAME buildcrab-hello-extra",
        "NAME buildcrab-hello-extra-devel")
    .replace(
        "PROVIDES buildcrab-hello-extra",
        "PROVIDES buildcrab-hello-extra-devel"))
flavor_subpackage = {
    "result": result(package="buildcrab-hello:extra"),
    "binaries": flavor_binaries + [
        "buildcrab-hello-extra-devel-1.0-1.noarch.rpm"],
    "log": flavor_snapshot["log"].replace(
        "[    6s] ... running 00-check-install-rpms\n",
        "[    5s] Wrote: /usr/src/packages/RPMS/noarch/"
        "buildcrab-hello-extra-devel-1.0-1.noarch.rpm\n"
        "[    6s] ... running 00-check-install-rpms\n"),
    "meta_by_name": {
        "buildcrab-hello-extra-1.0-1.noarch.rpm": flavor_meta,
        "buildcrab-hello-extra-1.0-1.src.rpm": flavor_src_meta,
        "buildcrab-hello-extra-devel-1.0-1.noarch.rpm": subpackage_meta,
    },
}
run_case(
    "flavor-suffixed-with-subpackage",
    dict(flavor_subpackage),
    True,
    stock_overrides=dict(flavor_subpackage),
)
mixed_subpackage_ref = dict(flavor_subpackage)
mixed_subpackage_ref["meta_by_name"] = dict(
    flavor_subpackage["meta_by_name"],
    **{
        "buildcrab-hello-extra-devel-1.0-1.noarch.rpm":
            subpackage_meta.replace(
                "SOURCERPM buildcrab-hello-extra-1.0-1.src.rpm",
                "SOURCERPM buildcrab-hello-1.0-1.src.rpm"),
    })
run_case(
    "flavor-mixed-subpackage-sourcerpm-reference",
    dict(mixed_subpackage_ref),
    False,
    "SOURCERPM",
    stock_overrides=dict(mixed_subpackage_ref),
)
# The Wrote names carry the arm's one main Name variant
# whatever the result: a failed arm whose log wrote the
# other variant's source rpm beside this variant's binary
# is mixed evidence identical in both arms, not parity.
mixed_wrote_failed = dict(flavor_snapshot)
mixed_wrote_failed["result"] = result(
    package="buildcrab-hello:extra",
    result_code="failed", job_code="failed", exit_code=1)
mixed_wrote_failed["log"] = (
    flavor_snapshot["log"]
    .replace(
        "buildcrab-hello-extra-1.0-1.src.rpm",
        "buildcrab-hello-1.0-1.src.rpm")
    .replace(
        'finished "build buildcrab-hello.spec"',
        'failed "build buildcrab-hello.spec"'))
run_case(
    "flavor-mixed-wrote-failed",
    dict(mixed_wrote_failed),
    False,
    "mixed main name variants",
    stock_overrides=dict(mixed_wrote_failed),
)
# Selection is shared across surfaces even when no main
# binary or source rpm is listed: the Wrote variant and
# the SOURCERPM variant must still agree with each other.
mixed_wrote_sourcerpm = {
    "result": result(
        package="buildcrab-hello:extra",
        result_code="failed", job_code="failed", exit_code=1),
    "binaries": [
        "_buildenv",
        "_statistics",
        "buildcrab-hello-devel-1.0-1.noarch.rpm",
        "rpmlint.log",
    ],
    "log": flavor_snapshot["log"].replace(
        'finished "build buildcrab-hello.spec"',
        'failed "build buildcrab-hello.spec"'),
    "meta_by_name": {
        "buildcrab-hello-devel-1.0-1.noarch.rpm": META.replace(
            "NAME buildcrab-hello", "NAME buildcrab-hello-devel"
        ).replace(
            "PROVIDES buildcrab-hello", "PROVIDES buildcrab-hello-devel"),
    },
}
run_case(
    "flavor-mixed-wrote-sourcerpm-no-main-listed",
    dict(mixed_wrote_sourcerpm),
    False,
    "mixed main name variants",
    stock_overrides=dict(mixed_wrote_sourcerpm),
)
# A flavor-suffixed binary beside the unsuffixed main
# binary and unsuffixed source rpm is a subpackage of the
# unsuffixed main (buildcrab-c:devel building buildcrab-c
# plus buildcrab-c-devel), not a second main variant.
unsuffixed_subpackage = {
    "result": result(package="buildcrab-hello:devel"),
    "binaries": BINARIES + ["buildcrab-hello-devel-1.0-1.noarch.rpm"],
    "log": LOG.replace(
        "[    6s] ... running 00-check-install-rpms\n",
        "[    5s] Wrote: /usr/src/packages/RPMS/noarch/"
        "buildcrab-hello-devel-1.0-1.noarch.rpm\n"
        "[    6s] ... running 00-check-install-rpms\n"),
    "meta_by_name": {
        "buildcrab-hello-devel-1.0-1.noarch.rpm": META.replace(
            "NAME buildcrab-hello", "NAME buildcrab-hello-devel"
        ).replace(
            "PROVIDES buildcrab-hello", "PROVIDES buildcrab-hello-devel"),
    },
}
run_case(
    "flavor-unsuffixed-main-suffixed-subpackage",
    dict(unsuffixed_subpackage),
    True,
    stock_overrides=dict(unsuffixed_subpackage),
)
run_case(
    "flavor-mixed-both-main-binaries",
    dict(mixed_both_binaries),
    False,
    "mixed main name variants",
    stock_overrides=dict(mixed_both_binaries),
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
# A successful genbuildreqs probe plus the build log is
# generate_log above: one %generate_buildrequires section
# (the build's) and no temporary buildreqs Wrote line.
# Probe output leaking into the engine log repeats the
# section and names the temporary nosrc rpm: that log
# shape is rejected, never modelled away.
probe_leak_log = generate_log.replace(
    "[    2s] Executing(%prep)",
    "[    2s] Executing(%generate_buildrequires): /bin/sh -e /var/tmp/rpm-tmp.0\n"
    "[    2s] Wrote: /usr/src/packages/SRPMS/"
    "buildcrab-hello-1.0-1.buildreqs.nosrc.rpm\n"
    "[    2s] Executing(%prep)",
)
run_case(
    "log-genbuildreqs-probe-leak",
    {"log": probe_leak_log},
    False,
    "log Wrote buildreqs intermediate",
    stock_overrides={"log": generate_log},
)
run_case(
    "log-genbuildreqs-probe-leak-both-arms",
    {"log": probe_leak_log},
    False,
    "log section markers are duplicated",
    stock_overrides={"log": probe_leak_log},
)
ghost_payload = {
    "buildcrab-hello-1.0-1.noarch.rpm": (
        "/usr/lib/hello.so.1 28 1766000000 " + "0" * 64
        + " 0120777 root root 0 0 0 /etc/alternatives/hello.so.1 -\n"
        + PAYLOAD
        + "/var/log/attr000 6 1766000000 " + "d" * 64
        + " 0100000 root root 0 0 0 X -\n"
        + "/var/log/attr000-empty 0 1766000000 "
        + "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        + " 0100000 root root 0 0 0 X -\n"
        + "/var/log/ghost-attr 0 1766000000 " + "0" * 64
        + " 0100000 root root 0 0 0 X -\n"
        + "/var/log/ghost.log 11 1766000000 " + "0" * 64
        + " 0100644 root root 0 0 0 X -\n"
        + "/var/log/ghostdir 0 1766000000 " + "0" * 64
        + " 040000 root root 0 0 0 X -\n"
        + "/var/log/ghostfifo 0 1766000000 " + "0" * 64
        + " 010000 root root 0 0 0 X -\n"
        + "/var/log/xnull 0 1766000000 " + "0" * 64
        + " 020000 root root 0 0 259 X -\n"
    )
}
run_case(
    "payload-ghost-rows",
    {"payload_by_name": ghost_payload},
    True,
    stock_overrides={"payload_by_name": ghost_payload},
)
zero_perms_payload = {
    "buildcrab-hello-1.0-1.noarch.rpm": (
        PAYLOAD
        + "/var/log/empty-000 0 1766000000 "
        + "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        + " 0100000 root root 0 0 0 X -\n"
        + "/var/log/full-000 6 1766000000 " + "d" * 64
        + " 0100000 root root 0 0 0 X -\n"
    )
}
for src_name, src_row in (
        ("payload-src-ghost-row",
         "z.log 11 1766000000 " + "0" * 64
         + " 0100644 root root 0 0 0 X -\n"),
        ("payload-src-zero-perms-row",
         "z.log 6 1766000000 " + "d" * 64
         + " 0100000 root root 0 0 0 X -\n"),
        ("payload-src-dir-row",
         "zdir 0 1766000000 " + "0" * 64
         + " 040755 root root 0 0 0 X -\n"),
        ("payload-src-fifo-row",
         "z.fifo 0 1766000000 " + "0" * 64
         + " 010644 root root 0 0 0 X -\n"),
        ("payload-src-device-row",
         "zdev 0 1766000000 " + "0" * 64
         + " 020644 root root 0 0 259 X -\n"),
        ("payload-src-symlink-row",
         "zlink 10 1766000000 " + "0" * 64
         + " 0120777 root root 0 0 0 /etc/hosts -\n"),
        ("payload-src-config-row",
         "z.conf 6 1766000000 " + "d" * 64
         + " 0100644 root root 1 0 0 X -\n"),
        ("payload-src-doc-row",
         "z.txt 6 1766000000 " + "d" * 64
         + " 0100644 root root 0 1 0 X -\n"),
        ("payload-src-owner-row",
         "z.txt 6 1766000000 " + "d" * 64
         + " 0100644 alice root 0 0 0 X -\n"),
        ("payload-src-group-row",
         "z.txt 6 1766000000 " + "d" * 64
         + " 0100644 root alice 0 0 0 X -\n"),
):
    src_payload = {
        "buildcrab-hello-1.0-1.src.rpm": (
            "buildcrab-hello.spec 24 1766000000 " + "a" * 64
            + " 0100644 root root 0 0 0 X -\n" + src_row
        )
    }
    run_case(
        src_name,
        {"payload_by_name": src_payload},
        False,
        "rpm payload shape error",
        stock_overrides={"payload_by_name": src_payload},
    )
run_case(
    "payload-src-empty-spec",
    {"payload_by_name": {
        "buildcrab-hello-1.0-1.src.rpm": (
            "buildcrab-hello.spec 0 1766000000 "
            + "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            + " 0100644 root root 0 0 0 X -\n"
        )}},
    False,
    "rpm payload shape error",
    stock_overrides={"payload_by_name": {
        "buildcrab-hello-1.0-1.src.rpm": (
            "buildcrab-hello.spec 0 1766000000 "
            + "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            + " 0100644 root root 0 0 0 X -\n"
        )}},
)
run_case(
    "payload-zero-perms-rows",
    {"payload_by_name": zero_perms_payload},
    True,
    stock_overrides={"payload_by_name": zero_perms_payload},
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

def _cpio_entry(name, content, mode=0o100644, ino=1,
                magic=b"070701", check=None):
    name_bytes = name.encode() + b"\0"
    if check is None:
        check = sum(content) & 0xFFFFFFFF \
            if magic == b"070702" else 0
    fields = [ino, mode, 0, 0, 1, 1766000000, len(content),
              0, 0, 0, 0, len(name_bytes), check]
    blob = magic + b"".join(
        b"%08x" % field for field in fields) + name_bytes
    blob += b"\0" * (-len(blob) % 4)
    return blob + content + b"\0" * (-len(content) % 4)


def _srpm_bytes(spec, tags=None, payload=None, signature_tags=None):
    """Fabricated source rpm carrying `spec` as its spec.

    The comparator reads the stamped spec out of the
    source rpm payload, so the fixture package must be
    a real rpm container: lead, signature header,
    main header naming the cpio/gzip payload, and the
    gzip cpio carrying the spec.
    """
    def header(tags):
        store = b""
        index = b""
        for tag, kind, value, count in tags:
            index += b"".join(
                part.to_bytes(4, "big")
                for part in (tag, kind, len(store), count))
            store += value
        return b"\x8e\xad\xe8\x01" + b"\0" * 4 \
            + len(tags).to_bytes(4, "big") \
            + len(store).to_bytes(4, "big") + index + store

    if payload is None:
        payload = _cpio_entry("buildcrab-hello.spec", spec) \
            + _cpio_entry("TRAILER!!!", b"", mode=0, ino=0)
    signature = header(
        signature_tags if signature_tags is not None else [])
    signature += b"\0" * (-len(signature) % 8)
    main = header(tags if tags is not None else
                  [(1124, 6, b"cpio\0", 1),
                   (1125, 6, b"gzip\0", 1)])
    return b"\xed\xab\xee\xdb" + b"\0" * 92 + signature + main \
        + gzip.compress(payload, mtime=0)


def incarnation_overrides(inc, bcnt=1,
                          spec_summary="Tiny hello package",
                          spec_release=None, statistics=None):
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
    # The stamped spec the source rpm carries: the
    # preamble Release token is the incarnation, every
    # other byte is the recipe.
    spec = (
        "Name: buildcrab-hello\n"
        "Version: 1.0\n"
        f"Release: {spec_release or f'{inc}.{bcnt}'}\n"
        f"Summary: {spec_summary}\n"
        "License: MIT\n"
        "\n"
        "%description\n"
        "Tiny hello package for the harness corpus.\n"
        "\n"
        "%files\n"
        "/usr/share/doc/buildcrab-hello/README\n"
    ).encode()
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
            .replace(" 24 ", f" {len(spec)} ")
            .replace("a" * 64, hashlib.sha256(spec).hexdigest())
        },
        "other": {src: _srpm_bytes(spec)},
    }
    if statistics is not None:
        overrides["statistics"] = statistics
    return overrides


# Sequential arms on one instance, each provisioning a
# fresh fixture project: the scheduler counter resets to
# the same value for the same srcmd5, only the build count
# can differ with settle dispatch, the SRPM spec carries
# the stamped release, and the worker download statistics
# reflect cache state. None of that is engine behaviour; the
# deep evidence (meta, payload) still compares paired by
# normalized identity.
run_case(
    "incarnation-clean",
    incarnation_overrides(
        1, bcnt=2,
        statistics=STATISTICS_REAL.replace(
            "    <size unit=\"k\">182834</size>\n"
            "    <binaries>139</binaries>\n",
            "",
        ),
    ),
    True,
    stock_overrides=incarnation_overrides(1, statistics=STATISTICS_REAL),
)
# The stamped spec content compares through its
# stamp-normalized digest: a same-size spec with
# different content diffs even though the incarnation
# waiver covers the Release token, a spec not carrying
# the verified stamp diffs, and a payload row whose
# digest does not name the source rpm content diffs.
run_case(
    "incarnation-spec-content-diff",
    incarnation_overrides(
        1, bcnt=2, spec_summary="Tiny hello packagf"),
    False,
    "rpm payload differs",
    stock_overrides=incarnation_overrides(1),
)
run_case(
    "incarnation-spec-unstamped",
    incarnation_overrides(1, bcnt=2, spec_release="1"),
    False,
    "does not carry the verified stamp",
    stock_overrides=incarnation_overrides(1),
)
_lying_spec = incarnation_overrides(1, bcnt=2)
_lying_src = "buildcrab-hello-1.0-1.2.src.rpm"
_lying_row = _lying_spec["payload_by_name"][_lying_src].split()
_lying_row[3] = "b" * 64
_lying_spec["payload_by_name"][_lying_src] = \
    " ".join(_lying_row) + "\n"
run_case(
    "incarnation-spec-row-lying",
    _lying_spec,
    False,
    "does not match the source rpm content",
    stock_overrides=incarnation_overrides(1),
)
# SRPM container canonicality: a present-but-malformed
# payloadformat tag, a non-hex cpio header spelling, a
# 070702 check that does not match its entry data, a
# nonzero 070701 check, and nonzero cpio name/data or
# signature-header padding refuse; a correct 070702
# check extracts.
_srpm_tmp = Path(tempfile.mkdtemp())
try:
    _spec_bytes = b"Name: buildcrab-hello\nRelease: 1.1\n"
    def _spec_problem(blob):
        _path = _srpm_tmp / "x.src.rpm"
        _path.write_bytes(blob)
        return compare_mod._srpm_spec_content(
            _path, "buildcrab-hello.spec")
    _content, _problem = _spec_problem(_srpm_bytes(
        _spec_bytes,
        tags=[(1124, 4, b"\0\0\0\1", 1),
              (1125, 6, b"gzip\0", 1)]))
    assert _content is None and "malformed" in _problem, _problem
    _bad_field = _cpio_entry(
        "buildcrab-hello.spec", _spec_bytes).replace(
            b"00000001", b"0000_001", 1) \
        + _cpio_entry("TRAILER!!!", b"", mode=0, ino=0)
    _content, _problem = _spec_problem(
        _srpm_bytes(_spec_bytes, payload=_bad_field))
    assert _content is None and "malformed" in _problem, _problem
    _bad_check = _cpio_entry(
        "buildcrab-hello.spec", _spec_bytes,
        magic=b"070702", check=12345) \
        + _cpio_entry("TRAILER!!!", b"", mode=0, ino=0,
                      magic=b"070702")
    _content, _problem = _spec_problem(
        _srpm_bytes(_spec_bytes, payload=_bad_check))
    assert _content is None and "check" in _problem, _problem
    _good_check = _cpio_entry(
        "buildcrab-hello.spec", _spec_bytes,
        magic=b"070702") \
        + _cpio_entry("TRAILER!!!", b"", mode=0, ino=0,
                      magic=b"070702")
    _content, _problem = _spec_problem(
        _srpm_bytes(_spec_bytes, payload=_good_check))
    assert _content == _spec_bytes and _problem is None, _problem
    _trailer = _cpio_entry("TRAILER!!!", b"", mode=0, ino=0)
    _bad_070701_check = _cpio_entry(
        "buildcrab-hello.spec", _spec_bytes, check=999) \
        + _trailer
    _content, _problem = _spec_problem(
        _srpm_bytes(_spec_bytes, payload=_bad_070701_check))
    assert _content is None and "check" in _problem, _problem
    # Nonzero name padding: the spec name leaves one pad
    # byte before its data; the trailer name leaves three.
    _name_pad = bytearray(_cpio_entry(
        "buildcrab-hello.spec", _spec_bytes))
    _data_start = -(-(110 + len("buildcrab-hello.spec") + 1)
                    // 4) * 4
    assert _name_pad[_data_start - 1] == 0
    _name_pad[_data_start - 1] = 1
    _content, _problem = _spec_problem(_srpm_bytes(
        _spec_bytes, payload=bytes(_name_pad) + _trailer))
    assert _content is None and "padding" in _problem, _problem
    _trailer_pad = bytearray(_trailer)
    _trailer_data_start = -(-(110 + len("TRAILER!!!") + 1)
                            // 4) * 4
    assert _trailer_pad[_trailer_data_start - 1] == 0
    _trailer_pad[_trailer_data_start - 1] = 1
    _content, _problem = _spec_problem(_srpm_bytes(
        _spec_bytes,
        payload=_cpio_entry("buildcrab-hello.spec", _spec_bytes)
        + bytes(_trailer_pad)))
    assert _content is None and "padding" in _problem, _problem
    # Nonzero data padding after the spec entry data.
    _padded_spec = _spec_bytes + b"#x\n"
    assert len(_padded_spec) % 4
    _data_pad = bytearray(_cpio_entry(
        "buildcrab-hello.spec", _padded_spec))
    assert _data_pad[-1] == 0
    _data_pad[-1] = 1
    _content, _problem = _spec_problem(_srpm_bytes(
        _padded_spec, payload=bytes(_data_pad) + _trailer))
    assert _content is None and "padding" in _problem, _problem
    # Nonzero signature-header alignment padding: one
    # signature tag leaves five pad bytes before the main
    # header; the first pad byte sits right after the
    # signature header (lead 96 + header 16 + index 16 +
    # store 3).
    _sig_pad = bytearray(_srpm_bytes(
        _spec_bytes, signature_tags=[(999, 6, b"ab\0", 1)]))
    assert _sig_pad[96 + 35] == 0
    _sig_pad[96 + 35] = 1
    _content, _problem = _spec_problem(bytes(_sig_pad))
    assert _content is None and "padding" in _problem, _problem
    # The payload compressor tag pins the encoding: an
    # xz-tagged payload in lzma-alone encoding (which the
    # default FORMAT_AUTO decoder accepts) refuses, as
    # does every other encoding under a mismatched tag;
    # each tag reads its own encoding whole.
    import bz2 as _bz2
    import lzma as _lzma

    _plain = b"payload bytes " * 100
    _encodings = {
        "gzip": gzip.compress(_plain, mtime=0),
        "xz": _lzma.compress(_plain, format=_lzma.FORMAT_XZ),
        "bzip2": _bz2.compress(_plain),
        "lzma": _lzma.compress(
            _plain, format=_lzma.FORMAT_ALONE),
    }
    for _tag, _encoded in _encodings.items():
        assert compare_mod._decompress_bounded(
            _tag, _encoded) == _plain, _tag
        for _other_tag in _encodings:
            if _other_tag == _tag:
                continue
            assert compare_mod._decompress_bounded(
                _other_tag, _encoded) is None, \
                (_other_tag, _tag)
finally:
    shutil.rmtree(_srpm_tmp, ignore_errors=True)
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
# The build count is scheduler state: the stock arm's
# provision dispatch settles and its baseline rebuild lands
# at 2.2, while the engine arm's fresh fixture dispatches
# no settle build and its baseline lands at 2.1. Neither
# bcnt is engine behaviour; each arm's release stays pinned
# to its _buildenv below, and the counter both arms reset
# to is the same.
run_case(
    "incarnation-bcnt-clean",
    incarnation_overrides(2, bcnt=1),
    True,
    stock_overrides=incarnation_overrides(2, bcnt=2),
)
# A differing counter is a retained fixture project (the
# #164 root cause): the arms did not build the same source
# revision, however clean the normalized evidence pairs.
run_case(
    "incarnation-counter-differs",
    incarnation_overrides(2),
    False,
    "counter differs",
    stock_overrides=incarnation_overrides(1),
)
# A differing srcmd5 is fixture drift: the arms built
# different sources, never parity.
_srcmd5 = incarnation_overrides(1)
_srcmd5["buildenv"] = _srcmd5["buildenv"].replace(
    "<srcmd5>" + "b" * 32 + "</srcmd5>",
    "<srcmd5>" + "e" * 32 + "</srcmd5>",
)
run_case(
    "buildenv-srcmd5-differs",
    _srcmd5,
    False,
    "srcmd5 differs",
    stock_overrides=incarnation_overrides(1),
)
# A differing bdep closure is fixture drift the same way:
# the arms resolved different build inputs.
_bdep = incarnation_overrides(1)
_bdep["buildenv"] = _bdep["buildenv"].replace(
    'version="5.3.20"', 'version="5.3.21"')
run_case(
    "buildenv-bdep-closure-differs",
    _bdep,
    False,
    "bdep closure differs",
    stock_overrides=incarnation_overrides(1),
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
# Direct bdeps precede the sorted closure: unsorted but
# unique name+project+arch identities are scheduler shape;
# an exact duplicate identity diffs.
_bdep_lines = BUILDENV_REAL.splitlines(keepends=True)
_bdeps = [line for line in _bdep_lines if "<bdep " in line]
_rest = [line for line in _bdep_lines if "<bdep " not in line]
_unsorted = "".join(
    _rest[:-1] + list(reversed(_bdeps)) + _rest[-1:])
run_case(
    "buildenv-bdep-direct-first-clean",
    {**incarnation_overrides(1), "buildenv": _unsorted},
    True,
    stock_overrides={**incarnation_overrides(1),
                     "buildenv": _unsorted},
)
_dup = "".join(_rest[:-1] + _bdeps + _bdeps[:1] + _rest[-1:])
run_case(
    "buildenv-bdep-duplicate-identity",
    {**incarnation_overrides(1), "buildenv": _dup},
    False,
    "_buildenv bdep identities are duplicated",
    stock_overrides={**incarnation_overrides(1),
                     "buildenv": BUILDENV_REAL},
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
# A real extra Wrote artifact is a difference, never
# normalized away as packaging order.
run_case(
    "wrote-extra-artifact",
    {
        "log": LOG.replace(
            "[    6s] ... running 00-check-install-rpms\n",
            "[    5s] Wrote: /usr/src/packages/RPMS/noarch/"
            "buildcrab-hello-doc-1.0-1.noarch.rpm\n"
            "[    6s] ... running 00-check-install-rpms\n",
        )
    },
    False,
    "Wrote",
)
# Wrote-only debug outputs are the empty-debuginfo
# deletion only with per-arm evidence the cleanup check
# ran after the Wrote line, for both debug suffixes; the
# same Wrote-only debug rpm with no cleanup marker (both
# arms losing it in collection) still diffs. A non-debug
# name merely containing the marker still diffs, and a
# listed debug rpm with no Wrote line still diffs.
for debug_name in (
    "buildcrab-hello-debuginfo-1.0-1.noarch.rpm",
    "buildcrab-hello-debugsource-1.0-1.noarch.rpm",
):
    debug_log = LOG.replace(
        "[    6s] ... running 00-check-install-rpms\n",
        "[    5s] Wrote: /usr/src/packages/RPMS/noarch/"
        f"{debug_name}\n"
        "[    6s] ... running 50-check-debuginfo\n"
        "[    6s] ... testing for empty debuginfo packages\n"
        "[    6s] ... running 00-check-install-rpms\n",
    )
    run_case(
        f"wrote-only-{debug_name.split('-')[2]}",
        {"log": debug_log},
        True,
        stock_overrides={"log": debug_log},
    )
    unproven_log = LOG.replace(
        "[    6s] ... running 00-check-install-rpms\n",
        "[    5s] Wrote: /usr/src/packages/RPMS/noarch/"
        f"{debug_name}\n"
        "[    6s] ... running 00-check-install-rpms\n",
    )
    run_case(
        f"wrote-only-{debug_name.split('-')[2]}-no-cleanup",
        {"log": unproven_log},
        False,
        "50-check-debuginfo",
        stock_overrides={"log": unproven_log},
    )
tools_log = LOG.replace(
    "[    6s] ... running 00-check-install-rpms\n",
    "[    5s] Wrote: /usr/src/packages/RPMS/noarch/"
    "foo-debuginfo-tools-1.0-1.x86_64.rpm\n"
    "[    6s] ... running 00-check-install-rpms\n",
)
run_case(
    "wrote-only-debuginfo-tools",
    {"log": tools_log},
    False,
    "Wrote",
    stock_overrides={"log": tools_log},
)
src_debug_log = LOG.replace(
    "[    6s] ... running 00-check-install-rpms\n",
    "[    5s] Wrote: /usr/src/packages/SRPMS/"
    "buildcrab-hello-debuginfo-1.0-1.src.rpm\n"
    "[    6s] ... running 00-check-install-rpms\n",
)
run_case(
    "wrote-only-debuginfo-src",
    {"log": src_debug_log},
    False,
    "Wrote",
    stock_overrides={"log": src_debug_log},
)
listed_debug = {
    "binaries": BINARIES + [
        "buildcrab-hello-debuginfo-1.0-1.noarch.rpm"
    ]
}
run_case(
    "listed-debuginfo-no-wrote",
    listed_debug,
    False,
    "Wrote",
    stock_overrides=listed_debug,
)
# Leap release grammar: only lp160.<counter>.<bcnt> with
# canonical counters is a scheduler incarnation; every
# malformed lp160 shape compares exact.
assert compare_mod.release_incarnation("lp160.1.2") == (1, "2")
for malformed_release in (
    "lp160.1", "lp160.0.1", "lp160.1.0", "lp160.01.1",
    "lp160.1.01", "lp161.1.1", "lp160.1.1.1",
    "lp160.a.1", "lp160.1000001.1", "lp160.1.1000001",
):
    counter, _rest = compare_mod.release_incarnation(
        malformed_release)
    assert counter is None, malformed_release
# Binary identity: a plain counter.bcnt release and an
# lp160 release both keep exact identity without the
# verified stamp -- two unstamped lp160 binaries never
# collapse to one identity. The verified stamp drops;
# a wrong stamp does not. The stamp-less lp160 waiver
# reaches failed-arm Wrote markers only.
assert compare_mod.normalized_binary_name(
    "demo-1.0-1.2.x86_64.rpm") == "demo-1.0-1.2.x86_64.rpm"
assert compare_mod.normalized_binary_name(
    "demo-1.0-lp160.1.2.x86_64.rpm"
) == "demo-1.0-lp160.1.2.x86_64.rpm"
assert compare_mod.normalized_binary_name(
    "demo-1.0-lp160.2.1.x86_64.rpm"
) != compare_mod.normalized_binary_name(
    "demo-1.0-lp160.1.2.x86_64.rpm")
assert compare_mod.normalized_binary_name(
    "demo-1.0-lp160.1.2.x86_64.rpm", "lp160.1.2"
) == "demo-1.0-incarnation.x86_64.rpm"
assert compare_mod.normalized_binary_name(
    "demo-1.0-lp160.1.2.x86_64.rpm", "lp160.9.9"
) == "demo-1.0-lp160.1.2.x86_64.rpm"
assert compare_mod.normalized_binary_name(
    "demo-1.0-1.2.x86_64.rpm", "1.2"
) == "demo-1.0-incarnation.x86_64.rpm"
assert compare_mod.canonical_markers(
    ["wrote demo-1.0-lp160.1.2.x86_64.rpm"]
) == compare_mod.canonical_markers(
    ["wrote demo-1.0-lp160.2.1.x86_64.rpm"])
assert compare_mod.canonical_markers(
    ["wrote demo-1.0-1.2.x86_64.rpm"]
) != compare_mod.canonical_markers(
    ["wrote demo-1.0-2.1.x86_64.rpm"])
# Two-pass log normalization: the stock dynamic
# buildrequires prefix (mkbuilddir/prep/
# generate_buildrequires twice) collapses to the
# engine single pass; a third pass, a duplicated prep
# alone, or the two-pass shape in the engine arm is
# duplicated-section evidence, never collapsed.
# Validation and normalization derive the waived prefix
# from the one ordered tuple: its sections are the
# first LOG_SECTIONS in order.
assert compare_mod.STOCK_TWO_PASS_SECTIONS == (
    "%mkbuilddir", "%prep", "%generate_buildrequires")
assert [
    compare_mod.LOG_SECTIONS[name]
    for name in compare_mod.STOCK_TWO_PASS_SECTIONS
] == list(range(len(compare_mod.STOCK_TWO_PASS_SECTIONS)))
def _gen_log(passes):
    sections = "".join(
        f"[    {i}s] Executing({section}): /bin/sh -e /tmp/x\n"
        for i, section in enumerate(
            list(compare_mod.STOCK_TWO_PASS_SECTIONS) * passes
            + ["%build", "%install"], start=2)
    )
    return (
        "[    0s] started \"build buildcrab-hello.spec\" "
        "at Thu Dec 20 00:00:00 UTC 2026\n"
        "[    1s] ----- building buildcrab-hello.spec "
        "(user abuild)\n"
        + sections
        + "[    9s] Wrote: /usr/src/packages/RPMS/noarch/"
          "buildcrab-hello-1.0-1.noarch.rpm\n"
          "[   10s] finished \"build buildcrab-hello.spec\" "
          "at Thu Dec 20 00:00:10 UTC 2026\n"
    )
_stock_markers, _stock_problems = compare_mod.rpm_log_markers(
    _gen_log(2), "buildcrab-hello", arm="stock")
_engine_markers, _engine_problems = compare_mod.rpm_log_markers(
    _gen_log(1), "buildcrab-hello", arm="engine")
assert not _stock_problems, _stock_problems
assert not _engine_problems, _engine_problems
assert compare_mod.canonical_markers(
    _stock_markers, arm="stock"
) == compare_mod.canonical_markers(
    _engine_markers, arm="engine")
for _passes, _arm in ((3, "stock"), (2, "engine")):
    _markers, _problems = compare_mod.rpm_log_markers(
        _gen_log(_passes), "buildcrab-hello", arm=_arm)
    assert any("duplicated" in problem for problem in _problems), \
        (_passes, _arm, _problems)
# The stock buildreqs intermediate is waived only in the
# dynamic-buildrequires stage that produces it, with the
# elapsed prefix, exactly once. After %install, without
# the prefix, duplicated, or in the engine arm it stays
# log evidence.
_nosrc = (
    "[    4s] Wrote: /usr/src/packages/SRPMS/"
    "buildcrab-hello-1.0-1.buildreqs.nosrc.rpm\n"
)
_gen_wrote_log = _gen_log(2).replace(
    "[    5s] Executing(%mkbuilddir)",
    _nosrc + "[    5s] Executing(%mkbuilddir)", 1)
_markers, _problems = compare_mod.rpm_log_markers(
    _gen_wrote_log, "buildcrab-hello", arm="stock")
assert not _problems, _problems
assert not any("buildreqs" in marker for marker in _markers), _markers
for _bad_log, _arm in (
    # No %generate_buildrequires stage at all: the extra
    # intermediate after %install is not waived.
    (LOG.replace(
        "[    6s] ... running 00-check-install-rpms\n",
        _nosrc + "[    6s] ... running 00-check-install-rpms\n"),
     "stock"),
    # In the stage but without the elapsed prefix.
    (_gen_log(2).replace(
        "[    5s] Executing(%mkbuilddir)",
        _nosrc.split("] ", 1)[1]
        + "[    5s] Executing(%mkbuilddir)", 1),
     "stock"),
    # Duplicated in the stage.
    (_gen_log(2).replace(
        "[    5s] Executing(%mkbuilddir)",
        _nosrc + _nosrc + "[    5s] Executing(%mkbuilddir)", 1),
     "stock"),
    # The engine arm never waives it.
    (_gen_wrote_log, "engine"),
):
    _markers, _problems = compare_mod.rpm_log_markers(
        _bad_log, "buildcrab-hello", arm=_arm)
    assert any("buildreqs" in problem for problem in _problems), \
        (_arm, _problems)
_dup_prep_log = _gen_log(1).replace(
    "Executing(%build)",
    "Executing(%prep): /bin/sh -e /tmp/x\n"
    "[    8s] Executing(%build)", 1)
for _arm in ("stock", "engine"):
    _markers, _problems = compare_mod.rpm_log_markers(
        _dup_prep_log, "buildcrab-hello", arm=_arm)
    assert any("duplicated" in problem for problem in _problems), \
        (_arm, _problems)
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
        "rpmlint": RPMCRAB.replace(
            "has taken 0.1 s", "has taken 0.2 s"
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
    {"rpmlint": RPMCRAB.replace("W: no-url-tag", "E: no-binary")},
    False,
    "artifact content differs",
)
# The header position parses once per normalization,
# however long the configuration block and report are:
# recomputing it per line walks the block every time.
_header_end = compare_mod.rpmlint_header_end
_header_calls = []
def _counting_header_end(lines):
    _header_calls.append(1)
    return _header_end(lines)
compare_mod.rpmlint_header_end = _counting_header_end
try:
    _long_log = "\n".join(
        [
            "=" * 28 + " rpmlint session starts " + "=" * 28,
            "rpmlint: 2.10.0",
            "configuration:",
            *["  key = value"] * 50,
            "checks: 3, packages: 1",
            *["demo.noarch: W: no-url-tag"] * 20,
            "1 packages and 0 specfiles checked; 0 errors, "
            "1 warnings, 0 filtered, 0 badness; has taken 0.1 s",
        ]
    ) + "\n"
    _normalized = compare_mod.normalized_rpmlint(_long_log)
finally:
    compare_mod.rpmlint_header_end = _header_end
assert len(_header_calls) == 1, _header_calls
assert "checks: <count>, packages: 1" in _normalized, _normalized
assert "key = value" not in _normalized, _normalized
# The rpmcrab frame in the engine arm compares clean
# against the stock rpmlint frame when findings agree; a
# differing rpmcrab finding still diffs.
run_case("rpmcrab-frame", {"rpmlint": RPMCRAB}, True)
run_case(
    "rpmcrab-finding-diff",
    {"rpmlint": RPMCRAB.replace("W: no-url-tag", "E: no-binary")},
    False,
    "artifact content differs",
)
# A frame borrowed from the other arm is cross-accepted
# evidence, never parity: stock spelling rpmcrab and
# engine spelling rpmlint both diff, as does a missing
# or summary-disagreeing machine document.
run_case(
    "rpmcrab-frame-in-stock",
    {},
    False,
    "lacks the rpmlint session banner",
    stock_overrides={"rpmlint": RPMCRAB},
)
run_case(
    "rpmlint-frame-in-engine",
    {"rpmlint": RPMLINT},
    False,
    "lacks the rpmcrab session banner",
)
run_case(
    "rpmcrab-json-missing",
    {"no_rpmcrab_json": True},
    False,
    "lists no rpmcrab.json",
)
run_case(
    "rpmcrab-json-listed-but-missing",
    {"omit_files": ("rpmcrab.json",)},
    False,
    "rpmcrab.json' listed but unreadable",
)
run_case(
    "rpmcrab-json-size-mismatch",
    {"tsv_size_delta": {"rpmcrab.json": 1}},
    False,
    "rpmcrab.json' size",
)
run_case(
    "rpmcrab-json-status-beside-summary-log",
    {"rpmcrab_json": (
        '{"program": "rpmcrab", "status": "absent", '
        '"exit_code": 0, "findings": [], "summary": null, '
        '"note": "rpmcrab not installed; skipping"}\n'
    )},
    False,
    "not its note",
)
run_case(
    "rpmcrab-json-summary-disagrees",
    {"rpmcrab_json": RPMCRAB_JSON.replace(
        '"warnings": 1', '"warnings": 2')},
    False,
    "rpmcrab.json summary",
)
# JSON booleans are not counts: false is not zero
# errors or exit code 0, true is not one warning.
for _name, _old, _new in (
    ("rpmcrab-json-bool-errors", '"errors": 0', '"errors": false'),
    ("rpmcrab-json-bool-warnings", '"warnings": 1', '"warnings": true'),
    ("rpmcrab-json-bool-exit", '"exit_code": 0', '"exit_code": false'),
):
    run_case(
        _name,
        {"rpmcrab_json": RPMCRAB_JSON.replace(_old, _new)},
        False,
        "is not an integer",
    )
# Deeply nested JSON is a malformed document, never a
# RecursionError terminating the comparison.
run_case(
    "rpmcrab-json-deeply-nested",
    {"rpmcrab_json": "[" * 100000 + "]" * 100000 + "\n"},
    False,
    "rpmcrab.json is not a JSON",
)
# The old-distro fallback end to end: rpmcrab absent,
# the engine arm runs rpmlint itself, so its log is
# rpmlint's own frame (badness and all) and the machine
# record is only the exit verdict and the log pointer:
# warnings alone exit 0, status pass, no parsed
# findings or summary reinterpreted from the report.
# The stock arm's identical rpmlint log compares clean.
FALLBACK_LOG = RPMLINT.replace(
    " 2 packages and",
    "buildcrab-hello.noarch: I: detail\n 2 packages and")
FALLBACK_JSON = (
    '{"program": "rpmlint", "validator": "rpmlint", '
    '"status": "pass", "exit_code": 0, '
    '"log": "rpmlint.log"}\n'
)
run_case(
    "rpmlint-fallback-record",
    {"rpmlint": FALLBACK_LOG, "rpmcrab_json": FALLBACK_JSON},
    True,
    stock_overrides={"rpmlint": FALLBACK_LOG},
)
# A mismatched program/validator pair is off-schema,
# never a fallback record.
run_case(
    "rpmlint-fallback-mismatched-validator",
    {
        "rpmlint": FALLBACK_LOG,
        "rpmcrab_json": FALLBACK_JSON.replace(
            '"validator": "rpmlint"', '"validator": "rpmcrab"'),
    },
    False,
    "program/validator",
    stock_overrides={"rpmlint": FALLBACK_LOG},
)
# The fallback record beside an rpmcrab-framed log: the
# record selects the frame, so the borrowed frame diffs.
run_case(
    "rpmlint-fallback-record-rpmcrab-frame",
    {"rpmlint": RPMCRAB, "rpmcrab_json": FALLBACK_JSON},
    False,
    "lacks the rpmlint session banner",
)
# A fallback record carrying parsed findings or a
# summary means something reinterpreted rpmlint's
# report: off-schema, however consistent the counts.
run_case(
    "rpmlint-fallback-record-with-findings",
    {
        "rpmlint": FALLBACK_LOG,
        "rpmcrab_json": FALLBACK_JSON.replace(
            '"log": "rpmlint.log"',
            '"log": "rpmlint.log", "findings": [], '
            '"summary": null'),
    },
    False,
    "carries findings/summary",
    stock_overrides={"rpmlint": FALLBACK_LOG},
)
# The log pointer names the raw report beside the
# record, nothing else.
run_case(
    "rpmlint-fallback-record-wrong-log",
    {
        "rpmlint": FALLBACK_LOG,
        "rpmcrab_json": FALLBACK_JSON.replace(
            '"log": "rpmlint.log"', '"log": "other.log"'),
    },
    False,
    "log is not rpmlint.log",
    stock_overrides={"rpmlint": FALLBACK_LOG},
)
# Status is the documented exit verdict: pass only at
# 0, findings only at 64/66, error at 1 and any other
# nonzero, interrupted at 2. A boolean is not an exit.
for _name, _status, _exit in (
    ("rpmlint-fallback-pass-at-64", "pass", "64"),
    ("rpmlint-fallback-findings-at-0", "findings", "0"),
    ("rpmlint-fallback-findings-at-1", "findings", "1"),
    ("rpmlint-fallback-error-at-66", "error", "66"),
    ("rpmlint-fallback-pass-bool-exit", "pass", "false"),
):
    run_case(
        _name,
        {
            "rpmlint": FALLBACK_LOG,
            "rpmcrab_json": FALLBACK_JSON.replace(
                '"status": "pass"', f'"status": "{_status}"'
            ).replace('"exit_code": 0', f'"exit_code": {_exit}'),
        },
        False,
        "status disagrees with exit_code",
        stock_overrides={"rpmlint": FALLBACK_LOG},
    )
# Findings at 64 beside the identical stock log is
# the clean error verdict.
run_case(
    "rpmlint-fallback-findings-record",
    {
        "rpmlint": FALLBACK_LOG,
        "rpmcrab_json": FALLBACK_JSON.replace(
            '"status": "pass"', '"status": "findings"'
        ).replace('"exit_code": 0', '"exit_code": 64'),
    },
    True,
    stock_overrides={"rpmlint": FALLBACK_LOG},
)
# Clean interrupted, error, signal, and no-exit error
# records beside the identical stock log.
for _name, _status, _exit in (
        ("interrupted", "interrupted", 2),
        ("error", "error", 1)):
    run_case(
        f"rpmlint-fallback-{_name}-record",
        {
            "rpmlint": FALLBACK_LOG,
            "rpmcrab_json": FALLBACK_JSON.replace(
                '"status": "pass"', f'"status": "{_status}"'
            ).replace('"exit_code": 0', f'"exit_code": {_exit}'),
        },
        True,
        stock_overrides={"rpmlint": FALLBACK_LOG},
    )
run_case(
    "rpmlint-fallback-signal-record",
    {
        "rpmlint": FALLBACK_LOG,
        "rpmcrab_json": FALLBACK_JSON.replace(
            '"status": "pass"', '"status": "signal"'
        ).replace('"exit_code": 0', '"exit_code": null, "signal": 9'),
    },
    True,
    stock_overrides={"rpmlint": FALLBACK_LOG},
)
run_case(
    "rpmlint-fallback-no-exit-error-record",
    {
        "rpmlint": FALLBACK_LOG,
        "rpmcrab_json": FALLBACK_JSON.replace(
            '"status": "pass"', '"status": "error"'
        ).replace('"exit_code": 0', '"exit_code": null'),
    },
    True,
    stock_overrides={"rpmlint": FALLBACK_LOG},
)
# Both tools absent on the fallback step: the rpmlint
# status document beside its note log is the clean
# skip, exactly as the rpmcrab absent status is.
BOTH_ABSENT_NOTE = (
    "rpmcrab and rpmlint both absent from build root; "
    "no validator ran\n")
run_case(
    "rpmlint-fallback-both-absent",
    {
        "rpmlint": BOTH_ABSENT_NOTE,
        "rpmcrab_json": (
            '{"program": "rpmlint", "validator": "rpmlint", '
            '"status": "absent", "exit_code": 0, '
            '"log": "rpmlint.log", '
            '"note": "rpmcrab and rpmlint both absent from '
            'build root; no validator ran"}\n'
        ),
    },
    True,
)
# Present-but-broken rpmlint on the fallback step: the
# broken status document is a valid record shape, but
# it is no clean skip, so the note log still diffs
# against the stock arm's full lint.
BROKEN_NOTE = "rpmlint: program present but broken: dangling symlink\n"
run_case(
    "rpmlint-fallback-broken",
    {
        "rpmlint": BROKEN_NOTE,
        "rpmcrab_json": (
            '{"program": "rpmlint", "validator": "rpmlint", '
            '"status": "broken", "exit_code": 1, '
            '"log": "rpmlint.log", '
            '"note": "rpmlint: program present but broken: '
            'dangling symlink"}\n'
        ),
    },
    False,
    want_text="artifact content differs for 'rpmlint.log'",
)
# Record-shape pins beside the broken case: broken is
# shape-valid, signal 0 and a missing exit_code key
# are not.
assert compare_mod.rpmcrab_json_problems(
    '{"program": "rpmlint", "validator": "rpmlint", '
    '"status": "broken", "exit_code": 1, '
    '"log": "rpmlint.log", "note": "broken"}\n',
    "broken\n") == []
assert compare_mod.rpmcrab_json_problems(
    FALLBACK_JSON.replace(
        '"status": "pass"', '"status": "signal"'
    ).replace(
        '"exit_code": 0', '"exit_code": null, "signal": 0'),
    FALLBACK_LOG) == ["rpmcrab.json rpmlint signal record shape"]
assert compare_mod.rpmcrab_json_problems(
    FALLBACK_JSON.replace(
        '"status": "pass"', '"status": "error"'
    ).replace('"exit_code": 0, ', ''),
    FALLBACK_LOG) == [
        "rpmcrab.json rpmlint status disagrees with exit_code"]
# A legitimate old-distro skip: the engine arm's machine
# record is an absent status with exit 0 and its log is
# just the note, beside the stock arm's full lint. The
# machine record selects the note validator, so no
# full-session frame is demanded of the note log, and
# there are no engine findings to compare.
SKIP_NOTE = "rpmcrab not installed in build root; skipping rpmcrab\n"
run_case(
    "rpmcrab-old-distro-skip",
    {
        "rpmlint": SKIP_NOTE,
        "rpmcrab_json": (
            '{"program": "rpmcrab", "status": "absent", '
            '"exit_code": 0, "findings": [], "summary": null, '
            '"note": "rpmcrab not installed in build root; '
            'skipping rpmcrab"}\n'
        ),
    },
    True,
)
# A status-note log missing its final newline diffs:
# the note validator skips the session frame, never
# the common text shape.
run_case(
    "rpmcrab-skip-note-no-final-newline",
    {
        "rpmlint": SKIP_NOTE.rstrip("\n"),
        "rpmcrab_json": (
            '{"program": "rpmcrab", "status": "absent", '
            '"exit_code": 0, "findings": [], "summary": null, '
            '"note": "rpmcrab not installed in build root; '
            'skipping rpmcrab"}\n'
        ),
    },
    False,
    "lacks a final newline",
)
# An absent status that fails (a distro that provisions
# rpmcrab) is not a clean skip: the note log still
# differs from the stock arm's lint.
run_case(
    "rpmcrab-absent-enforced-diffs",
    {
        "rpmlint": SKIP_NOTE,
        "rpmcrab_json": (
            '{"program": "rpmcrab", "status": "absent", '
            '"exit_code": 1, "findings": [], "summary": null, '
            '"note": "rpmcrab not installed in build root; '
            'skipping rpmcrab"}\n'
        ),
    },
    False,
    "artifact content differs",
)
# A broken status beside its note log demands no
# full-session frame either; the content difference
# against the stock lint remains the diff.
run_case(
    "rpmcrab-broken-note-log",
    {
        "rpmlint": "rpmlint: program present but broken: dangling\n",
        "rpmcrab_json": (
            '{"program": "rpmcrab", "status": "broken", '
            '"exit_code": 1, "findings": [], "summary": null, '
            '"note": "rpmlint: program present but broken: '
            'dangling"}\n'
        ),
    },
    False,
    "artifact content differs",
)
# A status document carrying findings is not the
# publish_note shape and waives nothing.
run_case(
    "rpmcrab-status-with-findings",
    {
        "rpmlint": SKIP_NOTE,
        "rpmcrab_json": (
            '{"program": "rpmcrab", "status": "absent", '
            '"exit_code": 0, "summary": null, '
            '"findings": [{"level": "W", "check": "x", '
            '"package": "demo"}], '
            '"note": "rpmcrab not installed in build root; '
            'skipping rpmcrab"}\n'
        ),
    },
    False,
    "status carries findings",
)
# The machine file is judged independently of the log
# listing: listing rpmcrab.json alone (no rpmlint.log)
# still runs its download, size, decoding, and shape
# checks instead of bypassing them.
JSON_ONLY_BINARIES = [
    name for name in BINARIES if name != "rpmlint.log"
] + ["rpmcrab.json"]
run_case(
    "rpmcrab-json-alone-missing-file",
    {"binaries": JSON_ONLY_BINARIES, "omit_files": ("rpmcrab.json",)},
    False,
    "rpmcrab.json' listed but unreadable",
)
run_case(
    "rpmcrab-json-alone-size-mismatch",
    {
        "binaries": JSON_ONLY_BINARIES,
        "tsv_size_delta": {"rpmcrab.json": 1},
    },
    False,
    "rpmcrab.json' size",
)
run_case(
    "rpmcrab-json-alone-not-utf8",
    {"binaries": JSON_ONLY_BINARIES, "rpmcrab_json": b"\xff\xfe\n"},
    False,
    "rpmcrab.json' is not UTF-8",
)
run_case(
    "rpmcrab-json-alone-malformed",
    {"binaries": JSON_ONLY_BINARIES, "rpmcrab_json": "not json\n"},
    False,
    "rpmcrab.json is not a JSON document",
)
# An unreadable rpmlint.log is one difference, reported
# by the normal binary loop, never duplicated by the
# machine-record checks beside it.
_unreadable_tmp = Path(tempfile.mkdtemp())
try:
    _stock = write_snapshot(_unreadable_tmp / "stock", arm="stock")
    _engine = write_snapshot(
        _unreadable_tmp / "engine",
        arm="engine",
        rpmlint=b"\xff\xfe not utf-8\n",
    )
    _package, _diffs = compare_mod.compare(_stock, _engine)
    _unreadable = [
        diff for diff in _diffs if "rpmlint.log" in diff
        and "unreadable" in diff
    ]
    assert len(_unreadable) == 1, _diffs
finally:
    shutil.rmtree(_unreadable_tmp)
# A frame-shaped finding compares verbatim: a second
# checks line in the findings is not canonicalized away.
run_case(
    "rpmlint-frame-shaped-finding",
    {"rpmlint": RPMCRAB.replace(
        "buildcrab-hello.noarch: W: no-url-tag\n",
        "buildcrab-hello.noarch: W: no-url-tag\n"
        "checks: 1, packages: 99\n",
    )},
    False,
    "artifact content differs",
)
# A configuration block longer than any fixed header
# index still frames the header checks line: the
# tool-specific count normalizes at the parsed header
# position in both arms, and a later checks-shaped
# finding still compares verbatim.
_long_config = "configuration:\n" + "".join(
    f"  option-{index}: value\n" for index in range(50))
run_case(
    "rpmlint-long-configuration",
    {"rpmlint": RPMCRAB.replace(
        "rpmcrab: 0.4.8\n", "rpmcrab: 0.4.8\n" + _long_config)},
    True,
    stock_overrides={"rpmlint": RPMLINT.replace(
        "rpmlint: 2.10.0\n", "rpmlint: 2.10.0\n" + _long_config)},
)
run_case(
    "rpmlint-long-configuration-frame-finding",
    {"rpmlint": RPMCRAB.replace(
        "rpmcrab: 0.4.8\n", "rpmcrab: 0.4.8\n" + _long_config).replace(
        "buildcrab-hello.noarch: W: no-url-tag\n",
        "buildcrab-hello.noarch: W: no-url-tag\n"
        "checks: 1, packages: 99\n",
    )},
    False,
    "artifact content differs",
    stock_overrides={"rpmlint": RPMLINT.replace(
        "rpmlint: 2.10.0\n", "rpmlint: 2.10.0\n" + _long_config)},
)
# Post-build-checks and brp verdicts are judged, not waived
# with the rest of the log text: a clean postcheck section
# passes, a failure the upstream scripts ignore (a
# %posttrans scriptlet warning in a succeeded build) diffs
# even when both arms carry it, a matched brp failure in
# two failed arms is parity, and an infra failure that
# stops a check running (/dev/fd missing) is Unknown in
# either arm, never a silent pass.
POSTCHECK_LINES = (
    "[    6s] calling /usr/lib/rpm/brp-suse.d/brp-25-symlink\n"
    "[    6s] calling /usr/lib/rpm/brp-suse.d/"
    "brp-50-generate-fips-hmac\n"
    "[    6s] ... running 00-check-install-rpms\n"
    "[    6s] ... installing all built rpms\n"
    "[    6s] ... running 50-check-filelist\n"
    "[    6s] ... checking filelist\n"
    "[    6s] ... running 50-check-installtest\n"
    "[    6s] ... testing for pre/postinstall scripts "
    "that are not idempotent\n"
    "[    6s] ... running 99-check-remove-rpms\n"
    "[    6s] ... removing all built rpms\n"
)


def postcheck_log(extra=""):
    return LOG.replace(
        "[    6s] finished",
        POSTCHECK_LINES + extra + "[    7s] finished",
    )


def markerless_log(extra):
    # The shape sits after the Wrote boundary and before
    # the first running marker, so no check or brp scope
    # is in force for it; the presence bracket and brp
    # calls elsewhere in the log still judge clean.
    return LOG.replace(
        "[    6s] ... running 00-check-install-rpms\n",
        extra + "[    6s] ... running 00-check-install-rpms\n",
    )


run_case(
    "postcheck-clean",
    {"log": postcheck_log()},
    True,
    stock_overrides={"log": postcheck_log()},
)
POSTTRANS_LINE = (
    "[    6s] warning: %posttrans(buildcrab-hello-1.0-1.1.noarch) "
    "scriptlet failed, exit status 1\n"
)
run_case(
    "postcheck-posttrans-ignored-both",
    {"log": postcheck_log(POSTTRANS_LINE)},
    False,
    "posttrans",
    stock_overrides={"log": postcheck_log(POSTTRANS_LINE)},
)
run_case(
    "postcheck-posttrans-stock-only",
    {"log": postcheck_log()},
    False,
    "posttrans",
    stock_overrides={"log": postcheck_log(POSTTRANS_LINE)},
)
# The scheduler incarnation in the scriptlet warning is
# not a finding difference: the same %posttrans failure at
# differing incarnations is one finding, judged in both.
run_case(
    "postcheck-posttrans-incarnation",
    {"log": postcheck_log(POSTTRANS_LINE.replace("-1.1.", "-2.1."))},
    False,
    "succeeded but post-build/brp check failed",
    stock_overrides={"log": postcheck_log(POSTTRANS_LINE)},
)
run_case(
    "postcheck-posttrans-repeated-counted",
    {"log": postcheck_log(POSTTRANS_LINE * 2)},
    False,
    "x2",
    stock_overrides={"log": postcheck_log(POSTTRANS_LINE * 2)},
)
BRP_FAILED_LOG = (
    "[    0s] started \"build buildcrab-hello.spec\" at "
    "Thu Dec 20 00:00:00 UTC 2026\n"
    "[    1s] ----- building buildcrab-hello.spec (user abuild)\n"
    "[    2s] Executing(%prep): /bin/sh -e /var/tmp/rpm-tmp.1\n"
    "[    3s] Executing(%build): /bin/sh -e /var/tmp/rpm-tmp.2\n"
    "[    4s] Executing(%install): /bin/sh -e /var/tmp/rpm-tmp.3\n"
    "[    5s] calling /usr/lib/rpm/brp-suse.d/brp-25-symlink\n"
    "[    5s] ERROR: link target doesn\'t exist (neither in "
    "build root nor in installed system):\n"
    "[    5s]   usr/share/doc/buildcrab-hello/dangling -> "
    "/usr/share/doc/buildcrab-hello/missing\n"
    "[    5s] RPM build errors:\n"
    "[    6s] failed \"build buildcrab-hello.spec\" at "
    "Thu Dec 20 00:00:06 UTC 2026\n"
)
brp_failed = {
    "result": result(
        result_code="failed", job_code="failed", exit_code=1
    ),
    "binaries": ["_buildenv", "_statistics"],
    "log": BRP_FAILED_LOG,
}
run_case(
    "brp-symlink-failed-both",
    brp_failed,
    True,
    stock_overrides=brp_failed,
)
run_case(
    "brp-symlink-engine-succeeded",
    {"log": postcheck_log()},
    False,
    "brp-25-symlink",
    stock_overrides=brp_failed,
)
DEVFD_LINE = (
    "[    6s] /usr/lib/rpm/brp-suse.d/brp-25-symlink: line 77: "
    "/dev/fd/63: No such file or directory\n"
)
run_case(
    "brp-devfd-unknown-both",
    {"log": postcheck_log(DEVFD_LINE)},
    False,
    "unknown (infra)",
    stock_overrides={"log": postcheck_log(DEVFD_LINE)},
)
run_case(
    "brp-devfd-unknown-failed",
    {
        **brp_failed,
        "log": BRP_FAILED_LOG.replace(
            "ERROR: link target",
            "/usr/lib/rpm/brp-suse.d/brp-75-ar: line 18: "
            "/dev/fd/63: No such file or directory\n"
            "[    5s] ERROR: link target",
        ),
    },
    False,
    "unknown (infra)",
    stock_overrides=brp_failed,
)
# rpm --verify evidence in the postcheck section is judged:
# a verify row after the checks start is a finding, and
# the installtest filelist diff names the verify verdict.
VERIFY_LINE = "[    6s] S.5....T.  c /etc/buildcrab-hello.conf\n"
run_case(
    "postcheck-rpm-verify-row",
    {"log": postcheck_log(VERIFY_LINE)},
    False,
    "rpm-verify",
    stock_overrides={"log": postcheck_log(VERIFY_LINE)},
)
run_case(
    "postcheck-installtest-filelist",
    {
        "log": postcheck_log(
            "[    6s] pre/postinstall/uninstall script of "
            "buildcrab-hello-1.0-1.1.noarch.rpm modifies filelist!\n"
        )
    },
    False,
    "50-check-installtest",
    stock_overrides={"log": postcheck_log()},
)
# Each rpm --verify header keeps its own check scope: the
# permissions diff detail judges under the permissions
# catch-all (unmodelled detail Unknown, generic ERROR
# attributed to permissions), while the installtest
# filelist diff keeps scriptlet scope (unmodelled detail
# is scriptlet chatter, generic ERROR attributed to
# installtest).
for header, check, want_unknown in (
    ("diff for both runs of rpm -V:",
     "50-check-permissions", True),
    ("filelist diff:", "50-check-installtest", False),
):
    judged = compare_mod.postcheck_model.findings(
        f"{header}\n"
        "unmodelled detail line\n"
        "ERROR: something unexpected\n"
    )
    assert judged[0] == ("rpm-verify", "fail", ""), judged
    assert (check, "fail", "something unexpected") in judged, judged
    unknowns = [f for f in judged if f.kind == "unknown"]
    assert bool(unknowns) == want_unknown, judged
    if want_unknown:
        assert unknowns == [
            (check, "unknown", "unmodelled detail line")
        ], judged
# Log framing inside a running catch-all check is not a
# finding, but a nearby unknown line still is.
framing = compare_mod.postcheck_model.findings(
    "... running 50-check-filelist\n"
    'worker1 failed "build buildcrab-hello.spec" at '
    "Thu Dec 20 00:00:06 UTC 2026\n"
    'worker1 finished "build buildcrab-hello.spec" at '
    "Thu Dec 20 00:00:06 UTC 2026\n"
    "partial artifact collection: 2 of 5\n"
    "build failed stage install\n"
    "unmodelled nearby line\n"
)
assert framing == [
    ("50-check-filelist", "unknown", "unmodelled nearby line")
], framing
# A control character in a running marker reaches no
# verdict line raw: the check name is repr-escaped like
# the subject at every print site.
evil_log = postcheck_log(
    "[    6s] ... running 50-check-x\x1b[31mRED\n"
    "[    6s] ERROR: boom\x07bell\n"
)
tmp = Path(tempfile.mkdtemp())
try:
    stock = write_snapshot(tmp / "stock", log=postcheck_log())
    engine = write_snapshot(tmp / "engine", log=evil_log)
    _package, diffs = compare_mod.compare(stock, engine)
    assert diffs
    for diff in diffs:
        assert "\x1b" not in diff and "\x07" not in diff, diff
    assert any("50-check-x\\x1b[31mRED" in diff for diff in diffs), diffs
finally:
    shutil.rmtree(tmp)
# A skipped postcheck section is not a clean verdict: the
# checks never ran, so a succeeded arm diffs as Unknown.
run_case(
    "postcheck-skipped-cross",
    {
        "log": postcheck_log(
            "[    6s] skipping installation due to "
            "cross_sysroot being set.\n"
        )
    },
    False,
    "unknown (infra)",
    stock_overrides={"log": postcheck_log()},
)
# Every judged signature diffs in a succeeded arm, both
# arms identical: the check verdict is the finding, not a
# cross-arm difference.
for check, line in (
    ("00-check-install-rpms",
     "failed to install rpms, aborting build"),
    ("99-check-remove-rpms",
     "failed to remove rpms, aborting build"),
    ("50-check-installtest",
     "postinstall script of buildcrab-hello-1.0-1.noarch.rpm "
     "failed"),
    ("50-check-filelist",
     "buildcrab-hello.rpm: directories not owned by a package:"),
    ("50-check-gconf-scriptlets",
     "ERROR: Missing or incorrectly used "
     "%gconf_schemas_prereq"),
    ("50-check-invalid-requires",
     '"/usr/local/bin/foo" is not allowed as Requires.'),
    ("50-check-kernel-build-id",
     "... BuildID Mismatch vmlinux=abc vmlinuz=def"),
    ("50-check-packaged-twice",
     "found conflict of buildcrab-hello-1.0-1.noarch with "
     "buildcrab-other-1.0-1.noarch:"),
    ("50-check-permissions",
     "ERROR: chkstat --level secure modified package "
     "buildcrab-hello"),
    ("50-check-invalid-provides",
     "       has an unversioned self-provide. "),
    ("brp-25-symlink",
     "ERROR: usr/share/doc/buildcrab-hello/README points to "
     "itself (as /usr/share/doc/buildcrab-hello/README)"),
    ("brp-50-generate-fips-hmac",
     "fipshmac (/usr/bin/fipshmac) is not executable"),
    ("50-check-gconf-scriptlets",
     "ERROR: buildcrab-hello: Missing or incorrect schemas "
     "installation for /etc/gconf/schemas/buildcrab-hello.schemas"),
    ("brp-25-symlink",
     "ERROR: Link usr/bin/buildcrab-hello -> "
     "/home/abuild/rpmbuild/BUILDROOT/usr/bin/buildcrab-hello "
     "points inside build root!"),
    ("brp-25-symlink",
     "ERROR: link target usr/share/aclocal/buildcrab.m4 "
     "points into automake directory"),
    ("brp-50-generate-fips-hmac",
     "brp-50-generate-fips-hmac (using /usr/bin/fipshmac) "
     "failed"),
    ("50-check-permissions",
     "ERROR: expected permission level to be set to secure ?!"),
    ("99-check-remove-rpms",
     "proc is not mounted"),
    ("brp-25-symlink",
     "brp-symlink.prg: Segmentation fault"),
    ("scriptlet",
     "warning: %post(buildcrab-hello-1.0-1.noarch) scriptlet "
     "failed, exit status 1"),
):
    log = postcheck_log(f"[    6s] {line}\n")
    run_case(
        f"postcheck-signature-{check}",
        {"log": log},
        False,
        check,
        stock_overrides={"log": log},
    )
# Warning-only and declared opt-out lines carry no finding:
# libtool errors are warnings upstream, NO_BRP_* skips are
# package choices the payload comparison judges.
for name, line in (
    ("libtool-warning",
     "Error: Required library foo not found (required by "
     "/usr/lib/libfoo.la from buildcrab-hello.rpm)."),
    ("no-brp-skip", "NO_BRP_AR is set: skipping ar"),
    ("lanana-warning",
     'buildcrab-hello: Name of init script "foo" is not '
     "LSB conform"),
):
    log = postcheck_log(f"[    6s] {line}\n")
    run_case(
        f"postcheck-no-finding-{name}",
        {"log": log},
        True,
        stock_overrides={"log": log},
    )
# A dependency-install scriptlet warning before the
# postcheck section is base-system noise in both arms, not
# the built package's verdict: it carries no finding.
dep_scriptlet_log = LOG.replace(
    "[    2s] Executing(%prep)",
    "[    1s] warning: %post(polkit-default-privs-1-1.noarch) "
    "scriptlet failed, exit status 2\n"
    "[    2s] Executing(%prep)",
)
run_case(
    "postcheck-dep-scriptlet-noise",
    {"log": dep_scriptlet_log},
    True,
    stock_overrides={"log": dep_scriptlet_log},
)
# An unmodelled ERROR inside the postcheck section is a
# finding, never waived log text.
run_case(
    "postcheck-unmodelled-error",
    {
        "log": postcheck_log(
            "[    6s] ERROR: frobnicate check exploded\n"
        )
    },
    False,
    "99-check-remove-rpms",
    stock_overrides={"log": postcheck_log()},
)
# Declared opt-outs print their error evidence before
# suppressing the failure upstream: the evidence is an
# opt-out finding, not a succeeded-arm failure. Brp and
# post-build-checks run in both arms, so opt-out
# evidence in one arm only diffs, kernel included.
STALE_LINK_LINES = (
    "[    6s] ERROR: link target doesn't exist (neither in "
    "build root nor in installed system):\n"
    "[    6s]   usr/share/doc/buildcrab-hello/dangling -> "
    "/usr/share/doc/buildcrab-hello/missing\n"
)
run_case(
    "brp-stale-link-opt-out-both",
    {"log": postcheck_log(STALE_LINK_LINES)},
    True,
    stock_overrides={"log": postcheck_log(STALE_LINK_LINES)},
)
run_case(
    "brp-stale-link-opt-out-stock-only",
    {"log": postcheck_log()},
    False,
    "opt-out findings differ",
    stock_overrides={"log": postcheck_log(STALE_LINK_LINES)},
)
KERNEL_OPT_OUT_LINES = (
    "[    6s] ... running 50-check-kernel-build-id\n"
    "[    6s] ... BuildID Mismatch vmlinux=abc vmlinuz=def\n"
    "[    6s] ... Ignoring BuildID mismatch "
    "(IGNORE_BUILDID_MISMATCH exists in kernel source dir)\n"
)
run_case(
    "kernel-buildid-opt-out-stock-only",
    {"log": postcheck_log()},
    False,
    "opt-out findings differ",
    stock_overrides={"log": postcheck_log(KERNEL_OPT_OUT_LINES)},
)
run_case(
    "kernel-buildid-opt-out-both",
    {"log": postcheck_log(KERNEL_OPT_OUT_LINES)},
    True,
    stock_overrides={"log": postcheck_log(KERNEL_OPT_OUT_LINES)},
)
# The debuginfo whatprovides half of invalid-requires: a
# provider line is success evidence, a not-installed line
# under the dependency-check header is the failure, and a
# stock-only failure in two failed arms diffs.
WHATPROVIDES_LINES = (
    "[    6s] ... running 50-check-invalid-requires\n"
    "[    6s] dependency check for "
    "buildcrab-hello-debuginfo-1.0-1.1.x86_64.rpm:\n"
    "[    6s] package libfoo.so.1()(64bit) is not installed\n"
)
failed_log_case = {
    "result": result(
        result_code="failed", job_code="failed", exit_code=1
    ),
    "binaries": ["_buildenv", "_statistics"],
}
run_case(
    "postcheck-whatprovides-stock-only-failed",
    {**failed_log_case, "log": postcheck_log()},
    False,
    "50-check-invalid-requires",
    stock_overrides={
        **failed_log_case,
        "log": postcheck_log(WHATPROVIDES_LINES),
    },
)
run_case(
    "postcheck-whatprovides-provider-clean",
    {"log": postcheck_log(WHATPROVIDES_LINES.replace(
        "package libfoo.so.1()(64bit) is not installed",
        "libfoo1-1.0-1.1.x86_64",
    ))},
    True,
    stock_overrides={"log": postcheck_log()},
)
# The dependency-check scope consumes only whatprovides
# evidence: provider lines stay clean across requirements
# and headers, and a verdict shape of another check after
# the header, with no intervening running marker, judges
# under its own check instead of being swallowed.
DEPENDENCY_LINES = (
    "[    6s] dependency check for "
    "buildcrab-hello-debuginfo-1.0-1.1.x86_64.rpm:\n"
    "[    6s] libfoo1-1.0-1.1.x86_64\n"
)
run_case(
    "postcheck-dependency-providers-clean",
    {"log": postcheck_log(
        DEPENDENCY_LINES
        + "[    6s] libbar2-2.0-3.1.x86_64\n"
        + DEPENDENCY_LINES.replace("hello", "other")
    )},
    True,
    stock_overrides={"log": postcheck_log()},
)
for name, lines, text in (
    ("postcheck-dependency-conflict",
     "[    6s] found conflict of buildcrab-hello-1.0-1.x86_64 "
     "with buildcrab-other-1.0-1.x86_64:\n"
     "[    6s] - /usr/bin/buildcrab-hello\n",
     "50-check-packaged-twice"),
    ("postcheck-dependency-buildid",
     "[    6s] ... BuildID Mismatch vmlinux=abc vmlinuz=def\n",
     "50-check-kernel-build-id"),
    ("postcheck-dependency-gconf-error",
     "[    6s] ERROR: buildcrab-hello: Missing or incorrect "
     "schemas installation for "
     "/etc/gconf/schemas/buildcrab-hello.schemas\n",
     "50-check-gconf-scriptlets"),
    ("postcheck-dependency-generic-error",
     "[    6s] ERROR: frobnicate check exploded\n",
     "50-check-invalid-requires"),
    ("postcheck-dependency-rpm-pipe",
     "[    6s] rpm pipe\n",
     "50-check-filelist"),
    ("postcheck-dependency-giving-up",
     "[    6s] Giving up\n",
     "50-check-kernel-build-id"),
    ("postcheck-dependency-stale-link",
     "[    6s] ERROR: link target doesn't exist (neither in "
     "build root nor in installed system):\n"
     "[    6s]   usr/share/doc/buildcrab-hello/dangling -> "
     "/usr/share/doc/buildcrab-hello/missing\n",
     "brp-25-symlink"),
    ("postcheck-dependency-unowned",
     "[    6s] buildcrab-hello.rpm: directories not owned "
     "by a package:\n"
     "[    6s] - /usr/share/buildcrab-hello\n",
     "50-check-filelist"),
    ("postcheck-dependency-unversioned",
     "[    6s] ERROR: /RPMS/x86_64/"
     "buildcrab-hello-1.0-1.x86_64.rpm\n"
     "[    6s]        has an unversioned self-provide. \n"
     "[    6s]        Remove it, self-provides are done "
     "automatically.\n",
     "50-check-invalid-provides"),
    ("postcheck-dependency-verify-row",
     VERIFY_LINE,
     "rpm-verify"),
    ("postcheck-dependency-fatal",
     "[    6s] Killed\n",
     "50-check-invalid-requires"),
    ("postcheck-dependency-unmodelled",
     "[    6s] some unexpected output\n",
     "50-check-invalid-requires"),
    ("postcheck-dependency-provider-then-fail",
     "[    6s] package libfoo.so.1()(64bit) is not "
     "installed\n",
     "50-check-invalid-requires"),
):
    run_case(
        name,
        {"log": postcheck_log()},
        False,
        text,
        stock_overrides={
            "log": postcheck_log(DEPENDENCY_LINES + lines),
        },
    )
# Detail lines judge only under their header: a conflict
# or unowned list line, or the invalid-provides ERROR
# header, without the verdict line it details is itself
# evidence, never waived.
for name, lines, text in (
    ("postcheck-packaged-twice-list-alone",
     "[    6s] ... running 50-check-packaged-twice\n"
     "[    6s] - /usr/bin/buildcrab-hello\n",
     "50-check-packaged-twice"),
    ("postcheck-filelist-list-alone",
     "[    6s] ... running 50-check-filelist\n"
     "[    6s] - /usr/share/buildcrab-hello\n",
     "50-check-filelist"),
    ("postcheck-invalid-provides-header-alone",
     "[    6s] ... running 50-check-invalid-provides\n"
     "[    6s] ERROR: /RPMS/x86_64/"
     "buildcrab-hello-1.0-1.x86_64.rpm\n",
     "50-check-invalid-provides"),
):
    run_case(
        name,
        {"log": postcheck_log()},
        False,
        text,
        stock_overrides={"log": postcheck_log(lines)},
    )
# packaged-twice exits 1 on any findfileconflicts output,
# not only a conflict header; checkdirs dying on its rpm
# pipe and the kernel check giving up are Unknown.
run_case(
    "postcheck-packaged-twice-bad-rpm-stock-only-failed",
    {**failed_log_case, "log": postcheck_log()},
    False,
    "50-check-packaged-twice",
    stock_overrides={
        **failed_log_case,
        "log": postcheck_log(
            "[    6s] ... running 50-check-packaged-twice\n"
            "[    6s] Bad rpm /usr/src/packages/RPMS/x86_64/"
            "buildcrab-hello-1.0-1.1.x86_64.rpm\n"
        ),
    },
)
# Unique verdict shapes judge with no running marker in
# scope at all (markerless_log puts the shape before the
# first marker, after the Wrote boundary), and a check
# helper that cannot execute is Unknown: the check never
# ran.
for name, lines, text in (
    ("postcheck-packaged-twice-bad-rpm-no-marker",
     "[    6s] Bad rpm /usr/src/packages/RPMS/x86_64/"
     "buildcrab-hello-1.0-1.1.x86_64.rpm\n",
     "50-check-packaged-twice"),
    ("postcheck-packaged-twice-missing-tags-no-marker",
     "[    6s] /usr/src/packages/RPMS/x86_64/"
     "buildcrab-hello-1.0-1.1.x86_64.rpm: missing rpm tags\n",
     "50-check-packaged-twice"),
    ("brp-symlink-helper-permission-denied",
     "[    6s] /usr/lib/rpm/brp-suse.d/brp-25-symlink: "
     "line 77: /usr/lib/rpm/brp-suse.d/brp-symlink.prg: "
     "Permission denied\n",
     "brp-25-symlink"),
    ("postcheck-script-permission-denied",
     "[    6s] /usr/lib/build/checks/50-check-filelist: "
     "Permission denied\n",
     "50-check-filelist"),
    ("postcheck-script-exec-format-error",
     "[    6s] /usr/lib/build/checks/50-check-filelist: "
     "Exec format error\n",
     "50-check-filelist"),
    ("brp-symlink-helper-exec-format-error",
     "[    6s] /usr/lib/rpm/brp-suse.d/brp-symlink.prg: "
     "Exec format error\n",
     "brp-25-symlink"),
    ("postcheck-packaged-twice-died-no-marker",
     "[    6s] Died at /usr/lib/build/checks-data/"
     "findfileconflicts line 10.\n",
     "50-check-packaged-twice"),
    ("postcheck-checkdirs-died-no-marker",
     "[    6s] Died at /usr/lib/build/checks-data/"
     "checkdirs line 38.\n",
     "50-check-filelist"),
    ("postcheck-script-shell-prefixed-exec-failure",
     "[    6s] bash: /usr/lib/build/checks/"
     "50-check-installtest: Permission denied\n",
     "50-check-installtest"),
    ("postcheck-packaged-twice-pathless-die-no-marker",
     "[    6s] open /usr/src/packages/RPMS/packages: "
     "No such file or directory\n",
     "50-check-packaged-twice"),
    ("postcheck-packaged-twice-close-failed-no-marker",
     "[    6s] close failed\n",
     "50-check-packaged-twice"),
    ("postcheck-packaged-twice-rpm-warn-no-marker",
     "[    6s] /usr/src/packages/RPMS/x86_64/"
     "buildcrab-hello-1.0-1.1.x86_64.rpm: Permission denied\n",
     "50-check-packaged-twice"),
):
    run_case(
        name,
        {"log": markerless_log(lines)},
        False,
        text,
        stock_overrides={"log": LOG},
    )
# Unmodelled output in a judge check scope is Unknown;
# scriptlet chatter in install scope is not evidence.
for name, lines, text in (
    ("postcheck-filelist-out-of-memory",
     "[    6s] ... running 50-check-filelist\n"
     "[    6s] Out of memory!\n",
     "50-check-filelist"),
    ("postcheck-installtest-out-of-memory",
     "[    6s] ... running 50-check-installtest\n"
     "[    6s] Out of memory!\n",
     "50-check-installtest"),
    ("postcheck-gconf-unmodelled-output",
     "[    6s] ... running 50-check-gconf-scriptlets\n"
     "[    6s] rpm: some unexpected failure\n",
     "50-check-gconf-scriptlets"),
    ("postcheck-dependency-check-out-of-memory",
     "[    6s] ... running 50-check-invalid-requires\n"
     "[    6s] dependency check for "
     "buildcrab-hello-debuginfo-1.0-1.1.x86_64.rpm:\n"
     "[    6s] Out of memory!\n",
     "50-check-invalid-requires"),
    ("postcheck-packaged-twice-out-of-memory",
     "[    6s] ... running 50-check-packaged-twice\n"
     "[    6s] Out of memory!\n",
     "50-check-packaged-twice"),
    ("postcheck-dependency-check-segfault-core-dumped",
     "[    6s] ... running 50-check-invalid-requires\n"
     "[    6s] dependency check for "
     "buildcrab-hello-debuginfo-1.0-1.1.x86_64.rpm:\n"
     "[    6s] Segmentation fault (core dumped)\n",
     "50-check-invalid-requires"),
    ("postcheck-packaged-twice-segfault-core-dumped",
     "[    6s] ... running 50-check-packaged-twice\n"
     "[    6s] Segmentation fault (core dumped)\n",
     "50-check-packaged-twice"),
    ("postcheck-dependency-check-terminated",
     "[    6s] ... running 50-check-invalid-requires\n"
     "[    6s] dependency check for "
     "buildcrab-hello-debuginfo-1.0-1.1.x86_64.rpm:\n"
     "[    6s] Terminated\n",
     "50-check-invalid-requires"),
):
    run_case(
        name,
        {"log": postcheck_log(lines)},
        False,
        text,
        stock_overrides={"log": postcheck_log()},
    )
run_case(
    "postcheck-scriptlet-chatter-clean",
    {"log": postcheck_log(
        "[    6s] hello from a package scriptlet\n"
    )},
    True,
    stock_overrides={"log": postcheck_log(
        "[    6s] hello from a package scriptlet\n"
    )},
)
for name, lines, text in (
    ("postcheck-checkdirs-rpm-pipe",
     "[    6s] ... running 50-check-filelist\n"
     "[    6s] rpm pipe\n",
     "50-check-filelist"),
    ("postcheck-kernel-giving-up",
     "[    6s] ... running 50-check-kernel-build-id\n"
     "[    6s] ... Unable to find base kernel rpm for "
     "kernel-default\n"
     "[    6s] Giving up\n",
     "50-check-kernel-build-id"),
):
    run_case(
        name,
        {"log": postcheck_log(lines)},
        False,
        text,
        stock_overrides={"log": postcheck_log(lines)},
    )
# A build-log section boundary ends check scope: lines
# after it are not packaged-twice output.
scope_boundary_log = postcheck_log(
    "[    6s] ... running 50-check-packaged-twice\n"
    "[    6s] finished \"build buildcrab-hello.spec\" at "
    "Thu Dec 20 00:00:06 UTC 2026\n"
    "[    6s] some later build output\n"
).replace("[    7s] finished", "[    7s] RPMLINT report:")
run_case(
    "postcheck-scope-ends-at-finished",
    {"log": scope_boundary_log},
    True,
    stock_overrides={"log": scope_boundary_log},
)
# Presence: a succeeded arm without the postcheck
# bracket or the judged brp calls is Unknown, never a
# silent pass: both arms run post-build-checks. Failed
# arms need neither section
# (brp-symlink-failed-both above is that shape).
def log_without(*needles):
    return "".join(
        line for line in LOG.splitlines(True)
        if not any(needle in line for needle in needles)
    )


bare_log = log_without(
    "brp-suse.d", "running 00-check", "running 99-check",
    "installing all built", "removing all built",
)
run_case(
    "postcheck-presence-none-both-succeeded",
    {"log": bare_log},
    False,
    "absent/incomplete (unknown)",
    stock_overrides={"log": bare_log},
)
run_case(
    "postcheck-presence-stock-no-postchecks",
    {"log": LOG},
    False,
    "post-build-checks section absent/incomplete",
    stock_overrides={"log": log_without(
        "running 00-check", "running 99-check",
        "installing all built", "removing all built",
    )},
)
run_case(
    "postcheck-presence-engine-no-brp",
    {"log": log_without("brp-suse.d")},
    False,
    "engine succeeded but brp section absent/incomplete",
    stock_overrides={"log": LOG},
)
run_case(
    "postcheck-presence-engine-no-postchecks",
    {"log": log_without(
        "running 00-check", "running 99-check",
        "installing all built", "removing all built",
    )},
    False,
    "engine succeeded but post-build-checks section "
    "absent/incomplete",
    stock_overrides={"log": LOG},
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
        "rpmlint": RPMCRAB.replace(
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
        "rpmlint-time-report-negative-total",
        RPMLINT_TIME_REPORT.replace(
            "    TOTAL                                        0.4",
            "    TOTAL                                       -0.4",
        ),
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
    rpmlint = RPMCRAB.replace(
        " 2 packages and 0 specfiles checked;",
        report + " 2 packages and 0 specfiles checked;",
    )
    run_case(
        name,
        {"rpmlint": rpmlint},
        False,
        "time report",
    )
    stock_rpmlint = RPMLINT.replace(
        " 2 packages and 0 specfiles checked;",
        report + " 2 packages and 0 specfiles checked;",
    )
    run_case(
        name + "-identical",
        {"rpmlint": rpmlint},
        False,
        "time report is not modelled",
        stock_overrides={"rpmlint": stock_rpmlint},
    )
# The SRPM spec row must be a regular file: a symlinked,
# directory, fifo, or device spec is shaped garbage in
# both arms, never parity the spec digest drop can hide.
for name, spec_row in (
    (
        "payload-spec-symlink",
        "buildcrab-hello.spec 11 1766000000 " + "0" * 64
        + " 0120777 root root 0 0 0 evil-target -\n",
    ),
    (
        "payload-spec-directory",
        "buildcrab-hello.spec 0 1766000000 " + "0" * 64
        + " 040755 root root 0 0 0 X -\n",
    ),
    (
        "payload-spec-fifo",
        "buildcrab-hello.spec 0 1766000000 " + "0" * 64
        + " 010644 root root 0 0 0 X -\n",
    ),
    (
        "payload-spec-device",
        "buildcrab-hello.spec 0 1766000000 " + "0" * 64
        + " 020666 root root 0 0 259 X -\n",
    ),
):
    payload = spec_row + (
        "buildcrab-hello.tar.gz 24 1766000000 " + "a" * 64
        + " 0100644 root root 0 0 0 X -\n"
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
        "payload row does not parse",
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
run_case("metadata", {"meta": "NAME other\nVERSION 1.0\nRELEASE 1\nARCH noarch\n"}, False, "rpm meta differs")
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
    {"rpmlint": RPMCRAB.replace("1 warnings", "2 warnings")},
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
# Genbuildreqs shape: the full-tier case proves the generated
# set survived only if each succeeded arm lists
# _generated_buildreqs carrying exactly the additional set
# (bash >= 1 and coreutils, without the unqualified static
# bash). Identical omission, garbage, or a lost constraint
# in both arms is a per-arm difference, never parity.
genbuildreqs = {
    "result": result(package="buildcrab-genbuildreqs"),
    "binaries": [
        "_buildenv",
        "_statistics",
        "_generated_buildreqs",
        "buildcrab-genbuildreqs-1.0-1.noarch.rpm",
        "buildcrab-genbuildreqs-1.0-1.src.rpm",
        "rpmlint.log",
    ],
    # Successful probe plus build log: exactly one
    # %generate_buildrequires section (the build's), no
    # temporary buildreqs Wrote line from the probe.
    "log": LOG.replace(
        "buildcrab-hello", "buildcrab-genbuildreqs"
    ).replace(
        "[    3s] Executing(%build)",
        "[    2s] Executing(%generate_buildrequires): "
        "/bin/sh -e /var/tmp/rpm-tmp.0\n"
        "[    3s] Executing(%build)",
    ),
    "meta": META.replace("buildcrab-hello", "buildcrab-genbuildreqs"),
    "payload": PAYLOAD.replace(
        "buildcrab-hello", "buildcrab-genbuildreqs"
    ),
    "other": {"_generated_buildreqs": "bash >= 1\ncoreutils\n"},
}
_gen_src = "buildcrab-genbuildreqs-1.0-1.src.rpm"
genbuildreqs["meta_by_name"] = {
    _gen_src: genbuildreqs["meta"].replace(
        "SOURCERPM buildcrab-genbuildreqs-1.0-1.src.rpm",
        "SOURCERPM (none)",
    )
    .replace("PAYLOADCOMPRESSOR zstd", "PAYLOADCOMPRESSOR gzip")
    .replace("PAYLOADFLAGS 19T0", "PAYLOADFLAGS 9")
    .replace(
        "REQUIRES rpmlib(PayloadFilesHavePrefix) 16777226 4.0-1\n", ""
    )
    .replace("REQUIRES rpmlib(PayloadIsZstd) 16777226 5.4.18-1\n", "")
}
genbuildreqs["payload_by_name"] = {
    _gen_src: genbuildreqs["payload"].replace(
        "/usr/share/doc/buildcrab-genbuildreqs/README",
        "buildcrab-genbuildreqs.spec",
    )
}
run_case(
    "genbuildreqs-identical", genbuildreqs, True,
    stock_overrides=genbuildreqs,
)
genbuildreqs_omitted = {
    **genbuildreqs,
    "binaries": [
        name for name in genbuildreqs["binaries"]
        if name != "_generated_buildreqs"
    ],
}
run_case(
    "genbuildreqs-omitted-both", genbuildreqs_omitted, False,
    "lists no _generated_buildreqs",
    stock_overrides=genbuildreqs_omitted,
)
genbuildreqs_no_section = {
    **genbuildreqs,
    "log": genbuildreqs["log"].replace(
        "[    2s] Executing(%generate_buildrequires): "
        "/bin/sh -e /var/tmp/rpm-tmp.0\n",
        "",
    ),
}
run_case(
    "genbuildreqs-section-omitted-both",
    genbuildreqs_no_section, False,
    "log lacks the %generate_buildrequires section",
    stock_overrides=genbuildreqs_no_section,
)
run_case(
    "genbuildreqs-omitted-engine", genbuildreqs_omitted, False,
    "engine succeeded but lists no _generated_buildreqs",
    stock_overrides=genbuildreqs,
)
for name, content in (
    ("genbuildreqs-garbage-both", "content buildcrab-genbuildreqs _generated_buildreqs\n"),
    ("genbuildreqs-lost-constraint-both", "bash\ncoreutils\n"),
    ("genbuildreqs-static-included-both", "bash\nbash >= 1\ncoreutils\n"),
    ("genbuildreqs-duplicate-both", "bash >= 1\nbash >= 1\ncoreutils\n"),
):
    overrides = {
        **genbuildreqs,
        "other": {"_generated_buildreqs": content},
    }
    run_case(
        name, overrides, False,
        "_generated_buildreqs set is not",
        stock_overrides=overrides,
    )
# _generated_buildreqs is modelled only for the genbuildreqs
# package: identical garbage listed by another corpus
# package is unmodelled evidence, never digest parity.
hello_generated = {
    "binaries": BINARIES + ["_generated_buildreqs"],
    "other": {"_generated_buildreqs": "garbage\n"},
}
run_case(
    "hello-generated-buildreqs-garbage-both", hello_generated, False,
    "binary name is not modelled evidence",
    stock_overrides=hello_generated,
)
# Modulemd shape: the full-tier case proves the sidecar
# stamp survived only if each succeeded arm lists
# _modulemd.yaml carrying the fixture module document
# with both built NEVRAs. Identical omission, garbage, or
# a wrong NEVRA release in both arms is a per-arm
# difference, never parity.
MODULEMD_TEXT = (
    "document: modulemd\n"
    "version: 2\n"
    "data:\n"
    "  name: buildcrab-modulemd\n"
    "  stream: stable\n"
    "  license:\n"
    "    module:\n"
    "      - MIT\n"
    "    content:\n"
    "      - MIT\n"
    "  artifacts:\n"
    "    rpms:\n"
    "      - 'buildcrab-modulemd-0:1.0-1.noarch'\n"
    "      - 'buildcrab-modulemd-0:1.0-1.src'\n"
)
modulemd = {
    "result": result(package="buildcrab-modulemd"),
    "binaries": [
        "_buildenv",
        "_modulemd.yaml",
        "_statistics",
        "buildcrab-modulemd-1.0-1.noarch.rpm",
        "buildcrab-modulemd-1.0-1.src.rpm",
        "rpmlint.log",
    ],
    "log": LOG.replace("buildcrab-hello", "buildcrab-modulemd"),
    "meta": META.replace("buildcrab-hello", "buildcrab-modulemd"),
    "payload": PAYLOAD.replace(
        "buildcrab-hello", "buildcrab-modulemd"
    ),
    "other": {"_modulemd.yaml": MODULEMD_TEXT},
}
_mod_src = "buildcrab-modulemd-1.0-1.src.rpm"
modulemd["meta_by_name"] = {
    _mod_src: modulemd["meta"].replace(
        "SOURCERPM buildcrab-modulemd-1.0-1.src.rpm",
        "SOURCERPM (none)",
    )
    .replace("PAYLOADCOMPRESSOR zstd", "PAYLOADCOMPRESSOR gzip")
    .replace("PAYLOADFLAGS 19T0", "PAYLOADFLAGS 9")
    .replace(
        "REQUIRES rpmlib(PayloadFilesHavePrefix) 16777226 4.0-1\n", ""
    )
    .replace("REQUIRES rpmlib(PayloadIsZstd) 16777226 5.4.18-1\n", "")
}
modulemd["payload_by_name"] = {
    _mod_src: modulemd["payload"].replace(
        "/usr/share/doc/buildcrab-modulemd/README",
        "buildcrab-modulemd.spec",
    )
}
run_case(
    "modulemd-identical", modulemd, True,
    stock_overrides=modulemd,
)
modulemd_omitted = {
    **modulemd,
    "binaries": [
        name for name in modulemd["binaries"]
        if name != "_modulemd.yaml"
    ],
}
run_case(
    "modulemd-omitted-both", modulemd_omitted, False,
    "lists no _modulemd.yaml",
    stock_overrides=modulemd_omitted,
)
run_case(
    "modulemd-omitted-engine", modulemd_omitted, False,
    "engine succeeded but lists no _modulemd.yaml",
    stock_overrides=modulemd,
)
for name, content in (
    ("modulemd-garbage-both", "garbage\n"),
    (
        "modulemd-wrong-release-both",
        MODULEMD_TEXT.replace("1.0-1.", "1.0-9.9."),
    ),
    (
        "modulemd-token-hiding-both",
        MODULEMD_TEXT.replace(
            "name: buildcrab-modulemd",
            "name: buildcrab-modulemd-evil",
        ),
    ),
    (
        "modulemd-missing-src-nevra-both",
        MODULEMD_TEXT.replace(
            "      - 'buildcrab-modulemd-0:1.0-1.src'\n", ""
        ),
    ),
):
    overrides = {
        **modulemd,
        "other": {"_modulemd.yaml": content},
    }
    run_case(
        name, overrides, False,
        "_modulemd.yaml does not carry the fixture",
        stock_overrides=overrides,
    )
# _modulemd.yaml listed by another corpus package is
# unmodelled evidence, never digest parity.
hello_modulemd = {
    "binaries": BINARIES + ["_modulemd.yaml"],
    "other": {"_modulemd.yaml": MODULEMD_TEXT},
}
run_case(
    "hello-modulemd-both", hello_modulemd, False,
    "binary name is not modelled evidence",
    stock_overrides=hello_modulemd,
)
# Python shape: the install scriptlets are the package's
# defining evidence; identical omission in both succeeded
# arms diffs per arm, never parity.
python_scripts = (
    "SCRIPTS\n"
    "postinstall scriptlet (using /bin/sh):\n"
    'echo "buildcrab-python installed" >/dev/null\n'
    "preuninstall scriptlet (using /bin/sh):\n"
    'echo "buildcrab-python removed" >/dev/null\n'
)
python_pkg = {
    "result": result(package="buildcrab-python"),
    "binaries": [
        "_buildenv",
        "_statistics",
        "buildcrab-python-1.0-1.noarch.rpm",
        "buildcrab-python-1.0-1.src.rpm",
        "rpmlint.log",
    ],
    "log": LOG.replace("buildcrab-hello", "buildcrab-python"),
    "meta": META.replace(
        "buildcrab-hello", "buildcrab-python"
    ).replace("SCRIPTS\n", python_scripts),
    "payload": PAYLOAD.replace("buildcrab-hello", "buildcrab-python"),
}
_py_src = "buildcrab-python-1.0-1.src.rpm"
python_pkg["meta_by_name"] = {
    _py_src: python_pkg["meta"].replace(python_scripts, "SCRIPTS\n")
    .replace(
        "SOURCERPM buildcrab-python-1.0-1.src.rpm", "SOURCERPM (none)"
    )
    .replace("PAYLOADCOMPRESSOR zstd", "PAYLOADCOMPRESSOR gzip")
    .replace("PAYLOADFLAGS 19T0", "PAYLOADFLAGS 9")
    .replace(
        "REQUIRES rpmlib(PayloadFilesHavePrefix) 16777226 4.0-1\n", ""
    )
    .replace("REQUIRES rpmlib(PayloadIsZstd) 16777226 5.4.18-1\n", "")
}
python_pkg["payload_by_name"] = {
    _py_src: python_pkg["payload"].replace(
        "/usr/share/doc/buildcrab-python/README",
        "buildcrab-python.spec",
    )
}
run_case(
    "python-identical", python_pkg, True, stock_overrides=python_pkg,
)
python_no_scripts = {
    **python_pkg,
    "meta": python_pkg["meta"].replace(python_scripts, "SCRIPTS\n"),
}
run_case(
    "python-scriptlets-omitted-both", python_no_scripts, False,
    "lacks the python install scriptlets",
    stock_overrides=python_no_scripts,
)
# The exact-set check is LF-shaped like every other text
# evidence: identical CRLF or a missing final newline in
# both arms diffs, never clean.
for name, content in (
    ("genbuildreqs-crlf-both", "bash >= 1\r\ncoreutils\r\n"),
    ("genbuildreqs-no-final-newline-both", "bash >= 1\ncoreutils"),
):
    overrides = {
        **genbuildreqs,
        "other": {"_generated_buildreqs": content},
    }
    run_case(
        name, overrides, False,
        "_generated_buildreqs set is not",
        stock_overrides=overrides,
    )
# Python scriptlet lines outside the SCRIPTS section, or
# with swapped bodies, are not the install scriptlets:
# identical relocation/swap in both arms diffs.
python_relocated = {
    **python_pkg,
    "meta": python_pkg["meta"].replace(python_scripts, "SCRIPTS\n")
    .replace(
        "- corpus package\n",
        "- corpus package\n"
        + python_scripts.removeprefix("SCRIPTS\n"),
    ),
}
run_case(
    "python-scriptlets-relocated-both", python_relocated, False,
    "lacks the python install scriptlets",
    stock_overrides=python_relocated,
)
python_swapped = {
    **python_pkg,
    "meta": python_pkg["meta"].replace(
        'echo "buildcrab-python installed" >/dev/null',
        'echo "buildcrab-python removed" >/dev/null',
        1,
    ).replace(
        "preuninstall scriptlet (using /bin/sh):\n"
        'echo "buildcrab-python removed" >/dev/null',
        "preuninstall scriptlet (using /bin/sh):\n"
        'echo "buildcrab-python installed" >/dev/null',
        1,
    ),
}
run_case(
    "python-scriptlets-swapped-both", python_swapped, False,
    "lacks the python install scriptlets",
    stock_overrides=python_swapped,
)
# A flavor identity (package:flavor) carries the source
# package's defining evidence: identical omission in both
# arms diffs per arm, and the evidence present compares
# clean, for each fixture that has defining evidence.
genbuildreqs_flavor = {
    **genbuildreqs,
    "result": result(package="buildcrab-genbuildreqs:extra"),
}
run_case(
    "genbuildreqs-flavor-identical", genbuildreqs_flavor, True,
    stock_overrides=genbuildreqs_flavor,
)
genbuildreqs_flavor_omitted = {
    **genbuildreqs_flavor,
    "binaries": [
        name for name in genbuildreqs["binaries"]
        if name != "_generated_buildreqs"
    ],
}
run_case(
    "genbuildreqs-flavor-omitted-both",
    genbuildreqs_flavor_omitted, False,
    "lists no _generated_buildreqs",
    stock_overrides=genbuildreqs_flavor_omitted,
)
genbuildreqs_flavor_no_section = {
    **genbuildreqs_flavor,
    "log": genbuildreqs_no_section["log"],
}
run_case(
    "genbuildreqs-flavor-section-omitted-both",
    genbuildreqs_flavor_no_section, False,
    "log lacks the %generate_buildrequires section",
    stock_overrides=genbuildreqs_flavor_no_section,
)
genbuildreqs_flavor_garbage = {
    **genbuildreqs_flavor,
    "other": {"_generated_buildreqs": "bash\ncoreutils\n"},
}
run_case(
    "genbuildreqs-flavor-garbage-both",
    genbuildreqs_flavor_garbage, False,
    "_generated_buildreqs set is not",
    stock_overrides=genbuildreqs_flavor_garbage,
)
hello_flavor_generated = {
    **hello_generated,
    "result": result(package="buildcrab-hello:extra"),
}
run_case(
    "hello-flavor-generated-buildreqs-garbage-both",
    hello_flavor_generated, False,
    "binary name is not modelled evidence",
    stock_overrides=hello_flavor_generated,
)
python_flavor = {
    **python_pkg,
    "result": result(package="buildcrab-python:extra"),
}
run_case(
    "python-flavor-identical", python_flavor, True,
    stock_overrides=python_flavor,
)
python_flavor_no_scripts = {
    **python_no_scripts,
    "result": result(package="buildcrab-python:extra"),
}
run_case(
    "python-flavor-scriptlets-omitted-both",
    python_flavor_no_scripts, False,
    "lacks the python install scriptlets",
    stock_overrides=python_flavor_no_scripts,
)
failing_flavor = {
    **failing,
    "result": {
        **failing["result"], "package": "buildcrab-failing:extra",
    },
}
run_case(
    "failing-flavor-identical", failing_flavor, True,
    stock_overrides=failing_flavor,
)
failing_flavor_no_deliberate = {
    **failing_flavor,
    "log": failing_log.replace(
        "buildcrab harness deliberate failure\n", ""
    ),
}
run_case(
    "failing-flavor-no-deliberate-both",
    failing_flavor_no_deliberate, False,
    "stock log lacks the deliberate failure message",
    stock_overrides=failing_flavor_no_deliberate,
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
    # CRLF binary listings in both arms: splitlines strips
    # the CR, so without the terminator check the listing
    # judges as the LF list the driver writes.
    for index, listing in enumerate(("binaries.txt", "binaries.tsv")):
        stock = write_snapshot(tmp / f"crlf-stock{index}")
        engine = write_snapshot(tmp / f"crlf-engine{index}")
        for snap in (stock, engine):
            listing_path = snap / listing
            listing_path.write_bytes(
                listing_path.read_bytes().replace(b"\n", b"\r\n"))
        _package, diffs = compare_mod.compare(stock, engine)
        assert any(
            f"{listing} lacks a final newline or carries CR" in d
            for d in diffs
        ), (listing, diffs)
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
        # Nested driver-layout paths end in the package
        # name, so the arm is explicit: root.name alone
        # would select the stock arm for both snapshots
        # and the engine evidence shape never applies.
        stock = write_snapshot(tmp / "stock" / "buildcrab-hello", arm="stock")
        engine = write_snapshot(
            tmp / "engine" / "buildcrab-hello", arm="engine")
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
     payload_case(" 0 X -\n", " 0 GARBAGE -\n"),
     "rpm payload shape error"),
    ("payload-regular-target-???",
     payload_case(" 0 X -\n", " 0 ??? -\n"),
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
    # A listed rpm whose meta does not name it is broken
    # evidence; a coherent non-prefixed subpackage is the
    # real shape pinned clean below, anchored by SOURCERPM.
    ("binary-other-package-rpm",
     {"binaries": BINARIES + ["other-1.0-1.noarch.rpm"]},
     "meta NAME value is implausible"),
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
    # CRLF evidence in both arms diffs at every validator:
    # splitlines strips the CR and normalization would
    # erase CRLF-vs-LF, so the terminator check is the
    # only thing between CRLF and parity.
    ("rpmlint-crlf",
     {"rpmlint": RPMCRAB.replace("\n", "\r\n")},
     "rpmlint.log lacks a final newline or carries CR"),
    ("rpm-meta-crlf",
     {"meta": META.replace("\n", "\r\n")},
     "meta lacks a final newline or carries CR"),
    ("rpm-payload-crlf",
     {"payload": PAYLOAD.replace("\n", "\r\n")},
     "payload lacks a final newline or carries CR"),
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
            + " 0120777 root root 0 0 0 X -\n"}},
    False,
    "rpm payload shape error",
    stock_overrides={"payload_by_name": {
        "buildcrab-hello-1.0-1.noarch.rpm":
            "/usr/bin/link 1 1766000000 " + "0" * 64
            + " 0120777 root root 0 0 0 X -\n"}},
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
    + " 0120777 root root 0 0 0 ../share/doc/buildcrab-hello -\n"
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

# Real Factory shapes: non-prefixed subpackages anchored by
# SOURCERPM, %doc/%license packaging sections interleaved
# with Wrote lines, scriptlet tab indentation, a compound
# CC-BY-3.0 license, a perl(:MODULE_COMPAT_) requires, an
# em-dash description, and doc/config symlink payload rows.
lib_name = "libhello1-1.0-1.noarch.rpm"
lib_meta = META.replace(
    "NAME buildcrab-hello", "NAME libhello1"
).replace(
    "DESCRIPTION\nTiny hello package for the harness corpus.\n",
    "DESCRIPTION\nA lightweight library \u2014 the shared part.\n"
    "\tIndented detail line for the library.\n",
).replace(
    "LICENSE MIT", "LICENSE CC-BY-3.0 AND MIT"
).replace(
    "REQUIRES rpmlib(CompressedFileNames)",
    "REQUIRES perl(:MODULE_COMPAT_5.38.2) 16384\n"
    "REQUIRES rpmlib(CompressedFileNames)",
).replace(
    "PROVIDES buildcrab-hello 8 1.0-1",
    "PROVIDES libhello1 8 1.0-1",
).replace(
    "SCRIPTS\n",
    "SCRIPTS\n"
    "postinstall scriptlet (using /bin/sh):\n"
    "\t/usr/sbin/ldconfig\n",
)
lib_payload = (
    "/etc/hello.conf 15 1766000000 " + "0" * 64
    + " 0120777 root root 1 0 0 hello.conf.real -\n"
    "/usr/lib64/libhello.so.1 15 1766000000 " + "0" * 64
    + " 0120777 root root 0 0 0 libhello.so.1.0 -\n"
    "/usr/lib64/libhello.so.1.0 24 1766000000 " + "a" * 64
    + " 0100644 root root 0 0 0 X -\n"
    "/usr/share/doc/packages/libhello1/README 15 1766000000 "
    + "0" * 64
    + " 0120777 root root 0 1 0 ../hello/README -\n"
)
real_log = LOG.replace(
    "[    5s] Wrote: /usr/src/packages/SRPMS/"
    "buildcrab-hello-1.0-1.src.rpm\n",
    "[    5s] Executing(%doc): /bin/sh -e /var/tmp/rpm-tmp.4\n"
    "[    5s] Wrote: /usr/src/packages/RPMS/noarch/" + lib_name + "\n"
    "[    5s] Executing(%license): /bin/sh -e /var/tmp/rpm-tmp.5\n"
    "[    5s] Executing(%doc): /bin/sh -e /var/tmp/rpm-tmp.6\n"
    "[    5s] Wrote: /usr/src/packages/SRPMS/"
    "buildcrab-hello-1.0-1.src.rpm\n",
)
real_shape = {
    "binaries": BINARIES + [lib_name],
    "log": real_log,
    "meta_by_name": {lib_name: lib_meta},
    "payload_by_name": {lib_name: lib_payload},
}
run_case(
    "real-rpm-shapes-clean", dict(real_shape), True,
    stock_overrides=dict(real_shape),
)
# The same subpackage with its SOURCERPM naming a source rpm
# the arm does not list is unanchored foreign evidence.
unanchored = {
    **real_shape,
    "binaries": [b for b in real_shape["binaries"]
                 if not b.endswith(".src.rpm")],
    "log": real_log.replace(
        "[    5s] Wrote: /usr/src/packages/SRPMS/"
        "buildcrab-hello-1.0-1.src.rpm\n", ""),
}
run_case(
    "real-subpackage-unanchored", unanchored, False,
    "is not a listed source rpm",
    stock_overrides=unanchored,
)
# Packaging sections outside packaging placement refuse.
for name, log in (
    ("doc-section-before-install",
     real_log.replace(
         "[    4s] Executing(%install)",
         "[    3s] Executing(%doc): /bin/sh -e /var/tmp/rpm-tmp.9\n"
         "[    4s] Executing(%install)")),
    ("doc-section-before-check",
     real_log.replace(
         "[    5s] Executing(%doc)",
         "[    5s] Executing(%check): /bin/sh -e /var/tmp/rpm-tmp.9\n"
         "[    5s] Executing(%doc)", 1).replace(
         "[    4s] Executing(%install): /bin/sh -e /var/tmp/rpm-tmp.3\n",
         "[    4s] Executing(%install): /bin/sh -e /var/tmp/rpm-tmp.3\n"
         "[    4s] Executing(%doc): /bin/sh -e /var/tmp/rpm-tmp.10\n")),
    ("license-section-after-clean",
     real_log.replace(
         "[    6s] finished",
         "[    6s] Executing(%clean): /bin/sh -e /var/tmp/rpm-tmp.7\n"
         "[    6s] Executing(%license): /bin/sh -e /var/tmp/rpm-tmp.8\n"
         "[    6s] finished")),
):
    overrides = {**real_shape, "log": log}
    run_case(
        name, overrides, False,
        "packaging section is out of place",
        stock_overrides=overrides,
    )
# Unit pins for the widened domains and their bounds.
assert compare_mod.license_ok("CC-BY-3.0 AND MIT")
assert compare_mod.license_ok("(CC-BY-SA-3.0 OR MIT)")
assert not compare_mod.license_ok("CC-BY-3.0 AND ShapedWord")
assert compare_mod.dep_name_ok("perl(:MODULE_COMPAT_5.38.2)")
assert compare_mod.dep_name_ok("perl(File::Spec)")
assert not compare_mod.dep_name_ok("perl(:MODULE COMPAT)")
assert compare_mod.script_line_ok("\t/usr/sbin/ldconfig")
assert not compare_mod.script_line_ok("\x01/usr/sbin/ldconfig")
assert compare_mod.text_block_ok(
    ["A lightweight processor \u2014 like sed for data."], 3)
assert not compare_mod.text_block_ok(
    ["A lightweight processor ?? like sed for data."], 3)
assert compare_mod.license_ok("CC-BY-NC-SA-4.0")
assert compare_mod.license_ok("CC-BY-2.5")
assert compare_mod.dep_name_ok("mimehandler(application/pdf)")
assert compare_mod.dep_name_ok("golang(github.com/foo/bar)")
assert compare_mod.dep_name_ok("font(:lang=en)")
assert compare_mod.dep_name_ok("python3dist(foo[bar])")
assert not compare_mod.dep_name_ok("perl(:)")
assert not compare_mod.dep_name_ok("perl(_)")
assert not compare_mod.dep_name_ok("perl(...)")
assert compare_mod.summary_ok("A processor \u2014 like sed")
assert not compare_mod.text_block_ok(
    ["Real description text here.", "\tLICENSE MIT"], 3)
assert not compare_mod.script_line_ok("\tLICENSE MIT")
# A stamped own dependency normalizes by listed non-prefixed
# name and by source prefix for an unlisted sibling alike.
stamped_meta = (
    "RELEASE 2.1\n"
    "REQUIRES libhello1 8 1.0-2.1\n"
    "REQUIRES buildcrab-hello-devel 8 1.0-2.1\n"
    "REQUIRES external 8 1.0-2.1\n"
)
normalized = compare_mod.normalized_meta(
    stamped_meta, "libhello1-1.0-2.1.noarch.rpm",
    "buildcrab-hello", stamp="2.1", own_names={"libhello1"})
assert "REQUIRES libhello1 8 1.0-incarnation" in normalized
assert "REQUIRES buildcrab-hello-devel 8 1.0-incarnation" in normalized
assert "REQUIRES external 8 1.0-2.1" in normalized
assert compare_mod.license_ok("CC-BY-NC-ND-1.0")
assert compare_mod.dep_name_ok("npm(@babel/core)")
assert compare_mod.dep_name_ok("python3dist(foo[bar,baz])")
assert not compare_mod.text_block_ok(
    ["Real description text here.", "LICENSE\tMIT"], 3)
assert not compare_mod.text_block_ok(
    ["Real description text here.", "\u00a0LICENSE MIT"], 3)
# The buildinfo dep validator models the same capability
# domain as the meta REQUIRES validator.
import obs_model as _obs_model
assert _obs_model._dep_name_ok("perl(:MODULE_COMPAT_5.38.2)")
assert _obs_model._dep_name_ok("npm(@babel/core)")
assert not _obs_model._dep_name_ok("perl(:)")
# A %config directory payload row parses; a %config fifo
# row still refuses.
_config_dir = (
    "/etc/hello.d 0 1766000000 " + "0" * 64
    + " 040755 root root 1 0 0 X -\n"
    "/usr/bin/hello 3 1766000000 " + "a" * 64
    + " 0100755 root root 0 0 0 X -\n"
)
assert not compare_mod.payload_problems_and_rows(
    _config_dir, "buildcrab-hello-1.0-1.noarch.rpm",
    "buildcrab-hello")[0]
assert compare_mod.payload_problems_and_rows(
    _config_dir.replace("040755", "010644"),
    "buildcrab-hello-1.0-1.noarch.rpm", "buildcrab-hello")[0]
# Packaging repeats bound by the listed binary count, and a
# packaging section after the last Wrote line refuses.
_repeat_log = real_log.replace(
    "[    5s] Executing(%license)",
    "[    5s] Executing(%doc): /bin/sh -e /var/tmp/rpm-tmp.11\n"
    "[    5s] Executing(%doc): /bin/sh -e /var/tmp/rpm-tmp.12\n"
    "[    5s] Executing(%license)")
_markers, _problems = compare_mod.rpm_log_markers(
    _repeat_log, "buildcrab-hello",
    listed=set(real_shape["binaries"]))
assert any("exceed the listed binary" in p for p in _problems), _problems
_after_log = real_log.replace(
    "[    6s] finished",
    "[    6s] Executing(%doc): /bin/sh -e /var/tmp/rpm-tmp.13\n"
    "[    6s] finished")
_markers, _problems = compare_mod.rpm_log_markers(
    _after_log, "buildcrab-hello",
    listed=set(real_shape["binaries"]))
assert any("follows the last Wrote" in p for p in _problems), _problems
# A stamped capability wrapping an own name normalizes.
_wrapped = compare_mod.normalized_meta(
    "RELEASE 2.1\nREQUIRES python3dist(buildcrab-hello) 8 1.0-2.1\n"
    "REQUIRES python3dist(external) 8 1.0-2.1\n",
    "buildcrab-hello-1.0-2.1.noarch.rpm", "buildcrab-hello",
    stamp="2.1", own_names={"buildcrab-hello"})
assert "python3dist(buildcrab-hello) 8 1.0-incarnation" in _wrapped
assert "python3dist(external) 8 1.0-2.1" in _wrapped
# Judged baselibs divergences canonicalize in both arms:
# stock shell post-only ldconfig + version-only devel
# requires, and the program pair + exact-EVR requires,
# compare equal; any other scriptlet shape still diffs.
_stock_base = (
    "EPOCH 2\n"
    "REQUIRES /bin/sh 1280\n"
    "REQUIRES demo-devel 8 1\n"
    "SCRIPTS\n"
    "postinstall scriptlet (using /bin/sh):\n"
    "/sbin/ldconfig\n"
    "TRIGGERS\nFILETRIGGERS\n"
)
_engine_base = (
    "EPOCH 2\n"
    "REQUIRES /sbin/ldconfig 1280\n"
    "REQUIRES /sbin/ldconfig 4352\n"
    "REQUIRES demo-devel 8 2:1-1\n"
    "SCRIPTS\n"
    "postinstall program: /sbin/ldconfig\n"
    "postuninstall program: /sbin/ldconfig\n"
    "TRIGGERS\nFILETRIGGERS\n"
)
assert compare_mod.normalized_meta(
    _stock_base, "demo-devel-32bit-1-1.x86_64.rpm", "demo",
) == compare_mod.normalized_meta(
    _engine_base, "demo-devel-32bit-1-1.x86_64.rpm", "demo")
_other_script = _engine_base.replace(
    "postuninstall program: /sbin/ldconfig",
    "postuninstall scriptlet (using /bin/sh):\n/bin/true")
assert compare_mod.normalized_meta(
    _other_script, "demo-devel-32bit-1-1.x86_64.rpm", "demo",
) != compare_mod.normalized_meta(
    _stock_base, "demo-devel-32bit-1-1.x86_64.rpm", "demo")
# A %ghost update-alternatives symlink canonicalizes in
# a generated baselibs package: stock 0-byte regular
# file, engine ghost symlink with recorded target. A
# non-generated package, or another symlink target,
# compares verbatim.
_zero = "0" * 64
_stock_ghost = [
    f"/usr/lib/libdemo.so.1 0 {_zero} 0100644 "
    "root root 0 0 0 X -"]
_engine_ghost = [
    f"/usr/lib/libdemo.so.1 30 {_zero} 0120777 "
    "root root 0 0 0 /etc/alternatives/libdemo.so.1 -"]
assert compare_mod.normalized_payload_rows(
    _stock_ghost, "demo-32bit-1-1.x86_64.rpm", "demo",
) == compare_mod.normalized_payload_rows(
    _engine_ghost, "demo-32bit-1-1.x86_64.rpm", "demo")
assert compare_mod.normalized_payload_rows(
    _stock_ghost, "demo-1-1.x86_64.rpm", "demo",
) != compare_mod.normalized_payload_rows(
    _engine_ghost, "demo-1-1.x86_64.rpm", "demo")
assert compare_mod.normalized_payload_rows(
    _stock_ghost, "demo-32bit-1-1.x86_64.rpm", "demo",
) != compare_mod.normalized_payload_rows(
    [row.replace("/etc/alternatives/", "/etc/other/")
     for row in _engine_ghost],
    "demo-32bit-1-1.x86_64.rpm", "demo")
# A wrong alternatives target name, or a size that is
# not the target length, is a payload regression and
# compares verbatim.
for _bad_ghost in (
    [row.replace("libdemo.so.1 -", "WRONGNAME -")
     for row in _engine_ghost],
    [row.replace(" 30 ", " 999 ") for row in _engine_ghost],
):
    assert compare_mod.normalized_payload_rows(
        _stock_ghost, "demo-32bit-1-1.x86_64.rpm", "demo",
    ) != compare_mod.normalized_payload_rows(
        _bad_ghost, "demo-32bit-1-1.x86_64.rpm", "demo"), _bad_ghost
# The i586 exceptions are narrow: i686 bdeps beside i586,
# x86_64 hostarch only on the i586 leg.
assert compare_mod.bdep_arches("rpm", "i586") == (
    "i586", "i686", "noarch")
assert compare_mod.bdep_arches("rpm", "x86_64") == (
    "x86_64", "noarch")
# The same exceptions through compare() on whole
# snapshots: a baselibs-generated x86_64 -32bit rpm
# listed without a Wrote line compares clean on the
# i586 leg (mkbaselibs creates it after rpmbuild, and
# _statistics hostarch names the x86_64 build host),
# while a different suffix, a different output arch, or
# the same shape on another leg diffs on the Wrote
# mismatch, and an i586/i686 hostarch diffs on
# _statistics. Other legs keep the normal hostarch
# rule: the build arch itself, nothing else.
def _baselibs_arm(arch, project, aux_project, generated,
                  generated_arch, hostarch,
                  wrote_generated=False):
    base = f"buildcrab-hello-1.0-1.{arch}.rpm"
    gen = f"{generated}-1.0-1.{generated_arch}.rpm"
    bdeps = [("bash", arch, project)]
    if arch == "i586":
        bdeps += [("glibc", "i686", project),
                  ("kernel-obs-build", "x86_64", aux_project)]
    buildenv = (
        f'<buildinfo project="{project}" '
        'repository="standard" '
        f'package="buildcrab-hello"><arch>{arch}</arch>'
        '<srcmd5>' + "b" * 32 + "</srcmd5><release>1</release>"
        f"<config>%define _project {project}</config>"
        + "".join(
            f'<bdep name="{name}" version="1" release="1" '
            f'arch="{dep_arch}" hdrmd5="' + "c" * 32 + '" '
            f'project="{dep_project}" '
            'repository="standard"/>'
            for name, dep_arch, dep_project in bdeps)
        + "</buildinfo>\n")
    log = LOG.replace(
        "buildcrab-hello-1.0-1.noarch.rpm", base)
    if wrote_generated:
        log = log.replace(
            "[    6s] ... running 00-check-install-rpms",
            f"[    5s] Wrote: /usr/src/packages/RPMS/"
            f"{generated_arch}/{gen}\n"
            "[    6s] ... running 00-check-install-rpms")
    kwargs = dict(
        binaries=["_buildenv", "_statistics", base, gen,
                  "buildcrab-hello-1.0-1.src.rpm",
                  "rpmlint.log"],
        buildenv=buildenv,
        statistics=(
            "<buildstatistics><times><total>"
            '<time unit="s">6</time></total></times>'
            "<info><workerid>w1</workerid>"
            f"<hostarch>{hostarch}</hostarch>"
            "<file>buildcrab-hello.spec</file></info>"
            "</buildstatistics>\n"),
        log=log,
        meta_by_name={
            base: META.replace("ARCH noarch", f"ARCH {arch}"),
            gen: META.replace(
                "NAME buildcrab-hello\n",
                f"NAME {generated}\n").replace(
                "ARCH noarch",
                f"ARCH {generated_arch}").replace(
                "PROVIDES buildcrab-hello",
                f"PROVIDES {generated}"),
        },
    )
    return kwargs, dict(project=project, arch=arch,
                        backend="rpm", aux_project=aux_project)


def _baselibs_diffs(*arm_args, **arm_kwargs):
    kwargs, compare_kwargs = _baselibs_arm(
        *arm_args, **arm_kwargs)
    tmp = Path(tempfile.mkdtemp())
    try:
        stock = write_snapshot(tmp / "stock", **kwargs)
        engine = write_snapshot(tmp / "engine", **kwargs)
        _package, diffs = compare_mod.compare(
            stock, engine, **compare_kwargs)
        return diffs
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


_i586_project = "buildcrab:stage2-rpm-i586"
_i586_aux = "buildcrab:stage2-rpm-i586-kernel"
_diffs = _baselibs_diffs(
    "i586", _i586_project, _i586_aux,
    "buildcrab-hello-32bit", "x86_64", "x86_64")
assert not _diffs, _diffs
for _label, _generated, _gen_arch in (
        ("suffix", "buildcrab-hello-64bit", "x86_64"),
        ("output-arch", "buildcrab-hello-32bit", "i586")):
    _diffs = _baselibs_diffs(
        "i586", _i586_project, _i586_aux,
        _generated, _gen_arch, "x86_64")
    assert any("Wrote" in diff for diff in _diffs), (
        _label, _diffs)
for _hostarch in ("i586", "i686"):
    _diffs = _baselibs_diffs(
        "i586", _i586_project, _i586_aux,
        "buildcrab-hello-32bit", "x86_64", _hostarch)
    assert any("hostarch" in diff for diff in _diffs), (
        _hostarch, _diffs)
# Another leg: the generated shape without a Wrote line
# diffs, with one it compares clean under the normal
# hostarch rule, and an i586 hostarch there diffs.
_diffs = _baselibs_diffs(
    "x86_64", "buildcrab:stage2", None,
    "buildcrab-hello-32bit", "x86_64", "x86_64")
assert any("Wrote" in diff for diff in _diffs), _diffs
_diffs = _baselibs_diffs(
    "x86_64", "buildcrab:stage2", None,
    "buildcrab-hello-32bit", "x86_64", "x86_64",
    wrote_generated=True)
assert not _diffs, _diffs
_diffs = _baselibs_diffs(
    "x86_64", "buildcrab:stage2",
    None, "buildcrab-hello-32bit", "x86_64", "i586",
    wrote_generated=True)
assert any("hostarch" in diff for diff in _diffs), _diffs
# Job history carries the same hostarch exception as
# _statistics: x86_64 on the i586 leg, never i586/i686
# there, and the build arch itself on other legs.
for _arch, _hostarch, _modelled in (
        ("i586", "x86_64", True),
        ("i586", "i586", False),
        ("i586", "i686", False),
        ("x86_64", "x86_64", True),
        ("x86_64", "i586", False),
        ("aarch64", "aarch64", True),
        ("aarch64", "x86_64", False)):
    _root, _problem = _obs_model.parse_xml_document((
        "<jobhistlist>"
        '<jobhist package="buildcrab-hello" '
        'endtime="1766000000" code="succeeded" '
        f'hostarch="{_hostarch}"/></jobhistlist>').encode())
    assert _problem is None, _problem
    _jobs = _obs_model.job_history_modelled(
        _root, "buildcrab-hello", _arch, "rpm")
    assert (_jobs == [(1766000000, "succeeded")]) \
        is _modelled, (_arch, _hostarch, _jobs)
# Carried file language and postun placement canonicalize
# for a generated baselibs package: stock drops FILELANGS
# and misplaces postun onto the preun list, the engine
# carries both exactly. A non-generated package keeps
# both verbatim.
_stock_lang_postun = (
    "FILELANG\t/usr/lib/libdemo.so\t\n"
    "SCRIPTS\n"
    "preuninstall scriptlet (using /bin/sh):\n"
    "echo preun-marker\n"
    "echo postun-marker\n"
    "TRIGGERS\nFILETRIGGERS\n"
)
_engine_lang_postun = (
    "FILELANG\t/usr/lib/libdemo.so\tde\n"
    "SCRIPTS\n"
    "preuninstall scriptlet (using /bin/sh):\n"
    "echo preun-marker\n"
    "postuninstall scriptlet (using /bin/sh):\n"
    "echo postun-marker\n"
    "TRIGGERS\nFILETRIGGERS\n"
)
assert compare_mod.normalized_meta(
    _stock_lang_postun, "demo-32bit-1-1.x86_64.rpm", "demo",
) == compare_mod.normalized_meta(
    _engine_lang_postun, "demo-32bit-1-1.x86_64.rpm", "demo")
assert compare_mod.normalized_meta(
    _stock_lang_postun, "demo-1-1.x86_64.rpm", "demo",
) != compare_mod.normalized_meta(
    _engine_lang_postun, "demo-1-1.x86_64.rpm", "demo")
# FILELANG rides source RPMs too, with relative source
# names: the meta shape judges the source/binary path
# distinction, so a relative spec name parses and an
# absolute or escaping name in a source meta refuses.
_src_meta = (
    META.replace(
        "SOURCERPM buildcrab-hello-1.0-1.src.rpm",
        "SOURCERPM (none)")
    .replace("PAYLOADCOMPRESSOR zstd", "PAYLOADCOMPRESSOR gzip")
    .replace("PAYLOADFLAGS 19T0", "PAYLOADFLAGS 9")
    .replace(
        "REQUIRES rpmlib(PayloadFilesHavePrefix) "
        "16777226 4.0-1\n", "")
    .replace(
        "REQUIRES rpmlib(PayloadIsZstd) 16777226 5.4.18-1\n",
        "")
)
_src_lang = _src_meta.replace(
    "CHANGELOG ", "FILELANG\tbuildcrab-hello.spec\t\nCHANGELOG ")
assert not compare_mod.meta_problems(
    _src_lang, "buildcrab-hello-1.0-1.src.rpm",
    "buildcrab-hello"), compare_mod.meta_problems(
        _src_lang, "buildcrab-hello-1.0-1.src.rpm",
        "buildcrab-hello")
for _bad_lang in ("/buildcrab-hello.spec", "../hello.spec",
                  "sub/hello.spec"):
    _bad = _src_meta.replace(
        "CHANGELOG ",
        f"FILELANG\t{_bad_lang}\t\nCHANGELOG ")
    assert any(
        "FILELANG" in p for p in compare_mod.meta_problems(
            _bad, "buildcrab-hello-1.0-1.src.rpm",
            "buildcrab-hello")), _bad_lang
# The binary shape still requires the absolute path.
_bin_lang = META.replace(
    "CHANGELOG ", "FILELANG\thello.spec\t\nCHANGELOG ")
assert any(
    "FILELANG" in p for p in compare_mod.meta_problems(
        _bin_lang, "buildcrab-hello-1.0-1.noarch.rpm",
        "buildcrab-hello"))
# A different postun body still diffs.
assert compare_mod.normalized_meta(
    _stock_lang_postun, "demo-32bit-1-1.x86_64.rpm", "demo",
) != compare_mod.normalized_meta(
    _engine_lang_postun.replace("postun-marker", "other-marker"),
    "demo-32bit-1-1.x86_64.rpm", "demo")
# The exact-EVR form is bound to the package's own EPOCH
# head field: a wrong epoch, or an epochless EVR under a
# present epoch, is wrong metadata and still diffs; under
# EPOCH (none) the exact form is version-release only.
for _bad_evr in ("999:1-1", "1-1"):
    _bad = _engine_base.replace("2:1-1", _bad_evr)
    assert compare_mod.normalized_meta(
        _bad, "demo-devel-32bit-1-1.x86_64.rpm", "demo",
    ) != compare_mod.normalized_meta(
        _stock_base, "demo-devel-32bit-1-1.x86_64.rpm", "demo"), _bad_evr
_stock_none = _stock_base.replace("EPOCH 2", "EPOCH (none)")
_engine_none = _engine_base.replace(
    "EPOCH 2", "EPOCH (none)").replace("2:1-1", "1-1")
assert compare_mod.normalized_meta(
    _stock_none, "demo-devel-32bit-1-1.x86_64.rpm", "demo",
) == compare_mod.normalized_meta(
    _engine_none, "demo-devel-32bit-1-1.x86_64.rpm", "demo")
assert compare_mod.normalized_meta(
    _engine_none.replace("8 1-1", "8 2:1-1"),
    "demo-devel-32bit-1-1.x86_64.rpm", "demo",
) != compare_mod.normalized_meta(
    _stock_none, "demo-devel-32bit-1-1.x86_64.rpm", "demo")
# Only the exact interpreter lines the judged forms
# generate drop: a versioned /bin/sh require, or the other
# form's interpreter line, still diffs.
for _extra in ("REQUIRES /bin/sh 8 999\n",
               "REQUIRES /bin/sh 1280\n",
               "REQUIRES /sbin/ldconfig 1280\n",
               "REQUIRES /sbin/ldconfig 8 999\n"):
    _bad = _engine_base.replace(
        "SCRIPTS\n", _extra + "SCRIPTS\n")
    assert compare_mod.normalized_meta(
        _bad, "demo-devel-32bit-1-1.x86_64.rpm", "demo",
    ) != compare_mod.normalized_meta(
        _stock_base, "demo-devel-32bit-1-1.x86_64.rpm", "demo"), _extra
_bad = _stock_base.replace(
    "SCRIPTS\n", "REQUIRES /sbin/ldconfig 1280\nSCRIPTS\n")
assert compare_mod.normalized_meta(
    _bad, "demo-devel-32bit-1-1.x86_64.rpm", "demo",
) != compare_mod.normalized_meta(
    _engine_base, "demo-devel-32bit-1-1.x86_64.rpm", "demo")
# A judged section whose exact interpreter require is
# missing or duplicated is wrong metadata, not the judged
# divergence: it compares verbatim and still diffs against
# the complete other arm, in both forms.
_bad = _stock_base.replace("REQUIRES /bin/sh 1280\n", "")
assert compare_mod.normalized_meta(
    _bad, "demo-devel-32bit-1-1.x86_64.rpm", "demo",
) != compare_mod.normalized_meta(
    _engine_base, "demo-devel-32bit-1-1.x86_64.rpm", "demo")
for _missing in ("REQUIRES /sbin/ldconfig 1280\n",
                 "REQUIRES /sbin/ldconfig 4352\n"):
    _bad = _engine_base.replace(_missing, "")
    assert compare_mod.normalized_meta(
        _bad, "demo-devel-32bit-1-1.x86_64.rpm", "demo",
    ) != compare_mod.normalized_meta(
        _stock_base, "demo-devel-32bit-1-1.x86_64.rpm", "demo"), _missing
_bad = _engine_base.replace(
    "REQUIRES /sbin/ldconfig 1280\n", "").replace(
    "REQUIRES /sbin/ldconfig 4352\n", "")
assert compare_mod.normalized_meta(
    _bad, "demo-devel-32bit-1-1.x86_64.rpm", "demo",
) != compare_mod.normalized_meta(
    _stock_base, "demo-devel-32bit-1-1.x86_64.rpm", "demo")
for _dup, _arm, _other in (
    ("REQUIRES /bin/sh 1280\n", _stock_base, _engine_base),
    ("REQUIRES /sbin/ldconfig 1280\n", _engine_base, _stock_base),
    ("REQUIRES /sbin/ldconfig 4352\n", _engine_base, _stock_base),
):
    _bad = _arm.replace(_dup, _dup + _dup)
    assert compare_mod.normalized_meta(
        _bad, "demo-devel-32bit-1-1.x86_64.rpm", "demo",
    ) != compare_mod.normalized_meta(
        _other, "demo-devel-32bit-1-1.x86_64.rpm", "demo"), _dup
# A non-generated package never canonicalizes.
assert compare_mod.normalized_meta(
    _engine_base, "demo-devel-1-1.x86_64.rpm", "demo",
) == _engine_base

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
                     "fixture_model.py", "postcheck_model.py",
                     "tar_model.py"):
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


# Format dispatch: fabricated deb/arch/flatpak/apk snapshots.
# Build-specific meta lines (deb Installed-Size, arch/apk
# builddate/packager) may differ; identity, payload paths/
# sizes/modes/digests, and the log markers may not. Malformed
# meta/payload evidence diffs in either arm or both, never
# passes and never crashes or hangs.
# The meta-drop waiver is shape-scoped: a correctly
# shaped builddate/packager/Installed-Size drops, a
# malformed or duplicate one compares as written.
assert compare_mod.normalized_format_meta(
    "arch",
    "pkgname = x\nbuilddate = 1766000000\n"
    "packager = Builder <b@example.invalid>\n",
) == "pkgname = x"
assert "builddate = garbage" in compare_mod.normalized_format_meta(
    "arch", "pkgname = x\nbuilddate = garbage\n")
assert compare_mod.normalized_format_meta(
    "arch",
    "pkgname = x\nbuilddate = 1\nbuilddate = 2\n",
) == "pkgname = x\nbuilddate = 2"
assert "packager =" in compare_mod.normalized_format_meta(
    "arch", "pkgname = x\npackager = \n")
assert compare_mod.normalized_format_meta(
    "deb", "Package: x\nInstalled-Size: 42\n") == "Package: x"
assert "Installed-Size: many" in \
    compare_mod.normalized_format_meta(
        "deb", "Package: x\nInstalled-Size: many\n")
# Generated-by lines drop once each; duplicates compare.
assert compare_mod.normalized_format_meta(
    "arch",
    "# Generated by makepkg 7.0.0\n"
    "# Generated by makepkg 7.0.1\n"
    "# using fakeroot version 1.0\n"
    "# using fakeroot version 1.1\n"
    "pkgname = x\n",
) == ("# Generated by makepkg 7.0.1\n"
      "# using fakeroot version 1.1\npkgname = x")

FORMAT_CASES = {
    "deb": (
        "buildcrab-hello_1.0_all.deb",
        "Package: buildcrab-hello\nVersion: 1.0\n"
        "Architecture: all\nInstalled-Size: {size}\n"
        "Description: corpus\n",
        "buildcrab-hello_1.0.dsc",
        "dpkg-deb: building package 'buildcrab-hello' "
        "in '../buildcrab-hello_1.0_all.deb'.",
    ),
    "arch": (
        "buildcrab-hello-1.0-1-any.pkg.tar.zst",
        "pkgname = buildcrab-hello\npkgver = 1.0-1\narch = any\n"
        "builddate = {size}\npackager = Builder {size}\n",
        "PKGBUILD",
        "==> Finished making: buildcrab-hello 1.0-1 (date)",
    ),
    "apk": (
        "buildcrab-hello-1.0-r0.apk",
        "# Generated by abuild 3.13.0-r3\n"
        "# using fakeroot version 1.34\n"
        "pkgname = buildcrab-hello\npkgver = 1.0-r0\n"
        "pkgdesc = Corpus package\n"
        "url = https://example.invalid/buildcrab-harness\n"
        "builddate = {size}\n"
        "packager = Builder {size}\nsize = 4096\n"
        "arch = noarch\norigin = buildcrab-hello\n"
        "maintainer = Harness <harness@example.invalid>\n"
        "license = MIT\ndatahash = {size:064d}\n",
        "APKBUILD",
        ">>> buildcrab-hello*: Create buildcrab-hello-1.0-r0.apk",
    ),
    "flatpak": (
        "org.buildcrab.Hello-1.0.flatpak",
        "ref=app/org.buildcrab.Hello/x86_64/master\n"
        "[Application]\nname=org.buildcrab.Hello\n"
        "runtime=org.freedesktop.Platform/x86_64/24.08\n",
        "flatpak.yaml",
        "Exporting org.buildcrab.Hello",
    ),
}
FORMAT_PAYLOAD = (
    "/usr/share/buildcrab-hello d 0 0755 0 0 -\n"
    "/usr/share/buildcrab-hello/hello.txt f 24 0644 0 0 "
    + "a" * 64
    + "\n"
)


def frame_deb(segment, extra=None):
    """Framed deb meta as snapshot-extract.py writes it."""
    if extra is None:
        extra = [
            "Ar-Member: control.tar.xz 0644",
            "Ar-Member: data.tar.xz 0644",
            "Ar-Member: debian-binary 0644",
        ]
    data = segment.encode()
    header = (
        f"Control-Meta: {len(data)} 0644 0 0 "
        f"{hashlib.sha256(data).hexdigest()}"
    )
    return header + "\n" + segment + "".join(
        line + "\n" for line in extra
    )


def frame_arch(segment, extra=None):
    """Framed arch meta as snapshot-extract.py writes it."""
    if extra is None:
        extra = [
            "buildinfo = 0644 0 0 " + "c" * 64,
            "mtree = 0644 0 0 " + "d" * 64,
        ]
    data = segment.encode()
    header = (
        f"pkginfo = {len(data)} 0644 0 0 "
        f"{hashlib.sha256(data).hexdigest()}"
    )
    return header + "\n" + segment + "".join(
        line + "\n" for line in extra
    )


def frame_apk(segment, extra=("signature = 0644 0 0",)):
    """Framed apk meta as snapshot-extract.py writes it."""
    data = segment.encode()
    header = (
        f"pkginfo = {len(data)} 0644 0 0 "
        f"{hashlib.sha256(data).hexdigest()}"
    )
    return header + "\n" + segment + "".join(
        line + "\n" for line in extra
    )


def format_meta(fmt, size):
    """Good framed meta for a format, build-specific line sized."""
    _binary, template, _recipe, _wrote = FORMAT_CASES[fmt]
    segment = template.format(size=size)
    if fmt == "deb":
        return frame_deb(segment)
    if fmt == "arch":
        return frame_arch(segment)
    if fmt == "apk":
        return frame_apk(segment)
    return segment


def write_format_snapshot(root, fmt, meta=None, payload=None, log=None,
                          binaries=None, buildenv=None, other=None,
                          meta_by_name=None):
    binary, meta_template, recipe, wrote = FORMAT_CASES[fmt]
    binaries = binaries or ["_buildenv", "_statistics", binary]
    project = f"buildcrab:stage2-{fmt}"
    buildenv = buildenv or BUILDENV.replace("buildcrab:stage2", project)
    if fmt == "deb":
        # A deb closure carries the Debian arch spelling.
        buildenv = buildenv.replace(
            'arch="x86_64"', 'arch="amd64"')
    statistics = (
        "<buildstatistics><times><total>"
        '<time unit="s">6</time></total></times>'
        "<info><workerid>w1</workerid><hostarch>x86_64</hostarch>"
        f"<file>{recipe}</file>"
        "<buildtype>"
        + {"deb": "dsc", "arch": "arch", "flatpak": "flatpak",
           "apk": "apk"}[fmt]
        + "</buildtype>"
        "</info></buildstatistics>\n"
    )
    snap = write_snapshot(
        root,
        binaries=binaries,
        buildenv=buildenv,
        other=other or {},
        statistics=statistics,
        log=log
        or (
            f'[    0s] started "build {recipe}" at now\n'
            f"[    1s] ----- building {recipe} (user abuild)\n"
            f"[    5s] {wrote}\n"
            f'[    6s] finished "build {recipe}" at now\n'
        ),
    )
    evidence = snap / fmt
    evidence.mkdir(exist_ok=True)
    for name in binaries:
        if compare_mod.binary_format(name) != fmt:
            continue
        (evidence / f"{name}.meta").write_text(
            (meta_by_name or {}).get(
                name, meta if meta is not None else format_meta(fmt, 9))
        )
        (evidence / f"{name}.payload").write_text(
            payload if payload is not None else FORMAT_PAYLOAD
        )
    return snap


def _apk_tar_segment(members, end_blocks=True):
    """One gzip tar segment as abuild writes it."""
    import gzip as _gzip
    import io as _io
    import tarfile as _tarfile

    buf = _io.BytesIO()
    with _tarfile.open(fileobj=buf, mode="w") as tar:
        for member in members:
            name, data = member[0], member[1]
            info = _tarfile.TarInfo(name)
            if len(member) > 2:
                info.type = member[2]
            if len(member) > 3:
                info.mode = member[3]
            if info.isfile():
                info.size = len(data)
                tar.addfile(info, _io.BytesIO(data))
            else:
                tar.addfile(info)
    raw = buf.getvalue()
    if not end_blocks:
        raw = raw[:sum(
            512 + -(-len(member[1]) // 512) * 512
            for member in members)]
    return _gzip.compress(raw, mtime=0)


def apk_index_bytes(members):
    """Real abuild APKINDEX.tar.gz bytes for `members`.

    The signature member rides its own concatenated gzip
    segment whose tar record carries no end-of-archive
    blocks (abuild-sign cuts them); DESCRIPTION and
    APKINDEX ride the second segment with the standard
    end blocks. A member list not starting with the
    signature is one plain segment, so refusal cases keep
    the shape they name.
    """
    if members and members[0][0].startswith(".SIGN.RSA."):
        return _apk_tar_segment(members[:1], end_blocks=False) \
            + _apk_tar_segment(members[1:])
    return _apk_tar_segment(members)


# Throwaway RSA keypair for the fabricated apk signing
# evidence: the comparator verifies the index and
# package signatures against the carried public key, so
# the fixture signs with the matching private exponent.
# Test-only key material, generated for this fixture.
APK_TEST_KEY_NAME = "buildcrab-1a2b3c4d.rsa.pub"
APK_TEST_PUBLIC_KEY = (
    b"-----BEGIN PUBLIC KEY-----\n"
    b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAon0zWGcF/cR0ziqUQWEe\n"
    b"CA2N7pKRJe6Im9TkD81tQ0JwEQBHT/t5LxfbP0Du9wpnG9jiVl8lwDOlG+I7PcrN\n"
    b"l0fXJh7k5+sDcI7e6ROS4F3jahD1MKg9agLxbFzHkl3H6hZ54atX47LkLJWcXmxM\n"
    b"4QT0N5cE90bDx9uDOzzp6LOc3w+Rao6niFytNtsi0scOGyWV7nofBhVhlSGVVH8I\n"
    b"lOda9cIjcWyXfbmmdWBU9+gKm+lrDKJkJLrjvDRsLS0d4dTz2y8NYG/mOxlo7ceH\n"
    b"0PSOdLwHiEILjSyypzT66W6f0mNT8hXo5tb143uHCO4zibtcWmA7zTqphyPgPxkY\n"
    b"MQIDAQAB\n"
    b"-----END PUBLIC KEY-----\n"
)
_APK_TEST_MODULUS = int(
    "a27d33586705fdc474ce2a9441611e080d8dee929125ee889bd4e40fcd6d4342"
    "701100474ffb792f17db3f40eef70a671bd8e2565f25c033a51be23b3dcacd97"
    "47d7261ee4e7eb03708edee91392e05de36a10f530a83d6a02f16c5cc7925dc7"
    "ea1679e1ab57e3b2e42c959c5e6c4ce104f4379704f746c3c7db833b3ce9e8b3"
    "9cdf0f916a8ea7885cad36db22d2c70e1b2595ee7a1f061561952195547f0894"
    "e75af5c223716c977db9a6756054f7e80a9be96b0ca26424bae3bc346c2d2d1d"
    "e1d4f3db2f0d606fe63b1968edc787d0f48e74bc0788420b8d2cb2a734fae96e"
    "9fd26353f215e8e6d6f5e37b8708ee3389bb5c5a603bcd3aa98723e03f191831",
    16,
)
_APK_TEST_PRIVATE = int(
    "1063a2c107ec52c7be0056a68b3ac99ef4082f238724fa05bb1fc72a3e974fdf"
    "23a56ec654e65ac9a539ca553932e899b4ac34ba6f39d66915fe4325a443a2af"
    "df984ab6e54d7f26e2cef408577a3914f61b3388630db9b65c3a3486272d5c35"
    "e94b2436dee3be8a9ef929672568227d8fd4a47da03050d780c7f5a256428abf"
    "20cd96604fe4168b7f3aff84d9f16a124e670c562d84aca8a21f195098b3d246"
    "9bd26ed27924d281cc9972bb951a18e6ecb9c74679782009b1fdffe528684c04"
    "1ab8086626848c592c7a01de3c5f9fd24d3c9d286bc5b8c03d816fde452bb5f8"
    "acb91ca25ec01a276cd6eafa9780d980d01f04f195e7116998557ced449801",
    16,
)
# A second valid public key that did not sign the
# fixture index: carrying it must diff, not waive.
APK_OTHER_PUBLIC_KEY = (
    b"-----BEGIN PUBLIC KEY-----\n"
    b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsUT/SHgnyrjWTJu7WfmN\n"
    b"o8J6T37WPvMriERBwJggyjYaTacUIrbiVYO997cjbicq8t2E/dQ9YckMMsw0v3ZK\n"
    b"2GFLjmQ++dfPWiMUfxi19S2ki+QR6dSXtcWp/nvC0DzdmnkLnVJmfJM5ppw9zH2k\n"
    b"zvcid/rpnJeMDRxraBS4EGuuaEwGw/pISxuNet7/berfvbRrVa/S9dTxd3H3gVGz\n"
    b"iMoSQQP3SCSLv3Esyq6c7nPR0yB97C/WOPrfoGs8a4tUWOur0ckdSADd8sarWG+S\n"
    b"H0MCZUh/ob0oN4p8uD2siVrnyJDouHXv/zhl0COeaL9ahfDsTEQjFQ6kS+ww9/tr\n"
    b"9QIDAQAB\n"
    b"-----END PUBLIC KEY-----\n"
)


def _apk_sign(data):
    """abuild-sign's RSA/SHA-1 signature over `data`.

    The DigestInfo literal is deliberately not shared
    with the comparator: the OCTET STRING header declares
    the 20-byte SHA-1 digest (0x14), and the OpenSSL
    vector below pins the comparator independently, so
    this fixture signing through a shared constant could
    mask a wrong length on both sides.
    """
    digest_info = bytes.fromhex(
        "3021300906052b0e03021a05000414") \
        + hashlib.sha1(data).digest()
    size = (_APK_TEST_MODULUS.bit_length() + 7) // 8
    encoded = b"\x00\x01" \
        + b"\xff" * (size - len(digest_info) - 3) \
        + b"\x00" + digest_info
    return pow(
        int.from_bytes(encoded, "big"),
        _APK_TEST_PRIVATE,
        _APK_TEST_MODULUS,
    ).to_bytes(size, "big")


# Interoperability pin: this signature was generated
# independently with `openssl dgst -sha1 -sign` over the
# data below, under a throwaway key whose public half is
# carried here. Neither _apk_sign nor the comparator
# produced it, so a DigestInfo length error shared by
# fixture and comparator fails here instead of passing
# both sides. The fixture cases then pin _apk_sign
# against the comparator this vector pins to OpenSSL.
_OPENSSL_INTEROP_PUBLIC_KEY = (
    b"-----BEGIN PUBLIC KEY-----\n"
    b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwkJR9DA0x/HlzSthFnGk\n"
    b"dECBjBozsuaFT0JgxTe6jabmnLv+G7tAE+4OQSG4jEAblGnp1TOrFj2/fDRf/gaX\n"
    b"VCcoXwF0+c6os56NflcmBWQkvk23DYE338qz4XqpHv/KdCFnTr/aemq3zVBt8w94\n"
    b"nkPZPIWKGg61sxE58xFFjOwK2HYS1SIZPcAHND+tqgUgtwK2Jg3WnG5on+DPyEI+\n"
    b"pA5jswYx1hSqa1BukJWa0fZnXVJ+2xS83lgEiCvRxPTpzLaPnEqA0Fvl/9uUf+kd\n"
    b"eW/zlzK0KGmFJkVimtJG01VspmJUpvLs8wlkEbvsKnxsfXAt5bqlIAyiVuvULAtx\n"
    b"WQIDAQAB\n"
    b"-----END PUBLIC KEY-----\n"
)
_OPENSSL_INTEROP_DATA = b"buildcrab apk openssl interop\n"
_OPENSSL_INTEROP_SIGNATURE = bytes.fromhex(
    "668e38c2a17bfbd4c2e863ad5a5d21d43c43b414755dbe90"
    "9146ff998d7f7cb7e8dedc911ac5a98e38787b4c3bdd80ba"
    "caf96349362c79cce1df53a1e4c9f13e1df8fe228d558a52"
    "b40728553aad954fbb05d61aabd04f539f3cc54c2b5b782c"
    "3a4ff2f088b2b8ae95831c694ba6345e25980088ad6a8337"
    "0399ee584ca20b594678d9b2b400ffce830a0d51e963a761"
    "c46319c5a60ee453b7573008b33c0fabfa0c8f5aa33d779f"
    "468f65f8566a73511c5c3c9739e4ca7bcaf2312168d2d4a0"
    "5a43792d2cc8b47edbfcd7d0e76d7e1c9c17320f12043008"
    "15e3082fed948bc17c800651bb5b5c2df939e581aa9d953e"
    "2ab7166cea67ec7b73638c34e6b9ca6b"
)
_openssl_interop_key = compare_mod.rsa_public_key(
    _OPENSSL_INTEROP_PUBLIC_KEY)
assert _openssl_interop_key is not None
assert compare_mod.rsa_sha1_signature_ok(
    _openssl_interop_key,
    _OPENSSL_INTEROP_SIGNATURE,
    _OPENSSL_INTEROP_DATA,
), "OpenSSL RSA/SHA-1 signature must verify"
assert not compare_mod.rsa_sha1_signature_ok(
    _openssl_interop_key,
    _OPENSSL_INTEROP_SIGNATURE,
    _OPENSSL_INTEROP_DATA + b"tampered",
), "OpenSSL signature must not verify over other data"


def _apk_data_segment():
    return _apk_tar_segment([
        ("usr/share/buildcrab-hello/hello.txt",
         b"buildcrab harness smoke\n"),
    ])


def _apk_package_bytes(pkginfo, sign_data=None, scripts=(),
                       pkginfo_mode=0o644,
                       signature_mode=0o644):
    """Signed three-segment .apk bytes for a .PKGINFO."""
    import tarfile as _tarfile

    control = _apk_tar_segment(
        [(".PKGINFO", pkginfo, _tarfile.REGTYPE,
          pkginfo_mode)] + list(scripts),
        end_blocks=False)
    data = _apk_data_segment()
    signature = _apk_tar_segment(
        [(f".SIGN.RSA.{APK_TEST_KEY_NAME}",
          _apk_sign(control if sign_data is None else sign_data),
          _tarfile.REGTYPE, signature_mode)],
        end_blocks=False,
    )
    return signature + control + data, control


def add_apk_waived(engine, mutate_entries=None,
                   public_key=APK_TEST_PUBLIC_KEY,
                   package_sign_data=None,
                   mutate_pkginfo=None,
                   mutate_package_pkginfo=None,
                   package_scripts=(),
                   package_pkginfo_mode=0o644,
                   package_signature_mode=0o644):
    """Engine-arm waived artifacts: index and public key.

    The engine .apk files are rewritten as real signed
    packages carrying their meta .PKGINFO, and the index
    records name exactly those packages, signed with
    the fixture key: the comparator verifies signature,
    package set, and record fields, so the fixture must
    carry evidence that verifies. mutate_entries may
    rewrite the record list before signing, for the
    wrong-set and wrong-field refusal cases;
    mutate_pkginfo may rewrite the .PKGINFO text the
    package and its meta evidence carry, for the
    datahash and builddate refusal cases.
    mutate_package_pkginfo rewrites only the .PKGINFO
    inside the package control segment, leaving the
    meta evidence and index record naming the original:
    the control segment is then signed and checksummed
    as written, so only a control-to-meta comparison
    can refuse it. package_scripts rides in the control
    segment beside .PKGINFO.
    """
    import base64 as _base64

    rows = dict(
        line.split("\t", 1)
        for line in (engine / "binaries.tsv").read_text().splitlines()
    )
    entries = []
    for name in sorted(rows):
        if not name.endswith(".apk"):
            continue
        meta = (engine / "apk" / f"{name}.meta").read_text()
        segment, extra, framing = compare_mod.framed_meta(
            "apk", meta)
        assert not framing, framing
        # The carried datahash is the real data-segment
        # hash, computed here: gzip bytes differ across
        # zlib builds, so no constant can carry it.
        segment = re.sub(
            r"datahash = [0-9a-f]+",
            "datahash = " + hashlib.sha256(
                _apk_data_segment()).hexdigest(),
            segment)
        if mutate_pkginfo is not None:
            segment = mutate_pkginfo(segment)
        segment_bytes = segment.encode()
        header = (
            f"pkginfo = {len(segment_bytes)} 0644 0 0 "
            f"{hashlib.sha256(segment_bytes).hexdigest()}"
        )
        (engine / "apk" / f"{name}.meta").write_text(
            header + "\n" + segment
            + "".join(line + "\n" for line in extra))
        single, multi = {}, {}
        for line in segment.splitlines():
            match = re.fullmatch(r"([a-z][a-z0-9_]*) = (.*)", line)
            if match is None:
                continue
            key, value = match.group(1), match.group(2).strip()
            if key in ("depend", "provides", "install_if",
                       "replaces"):
                multi.setdefault(key, []).append(value)
            else:
                single[key] = value
        package_segment = segment
        if mutate_package_pkginfo is not None:
            package_segment = mutate_package_pkginfo(segment)
        content, control = _apk_package_bytes(
            package_segment.encode(), package_sign_data,
            scripts=package_scripts,
            pkginfo_mode=package_pkginfo_mode,
            signature_mode=package_signature_mode)
        (engine / "files" / name).write_bytes(content)
        rows[name] = f"{len(content)}\t1766000000"
        entry = {
            "C": "Q1" + _base64.b64encode(
                hashlib.sha1(control).digest()).decode("ascii"),
            "P": single["pkgname"],
            "V": single["pkgver"],
            "A": single["arch"],
            "S": str(len(content)),
            "I": single["size"],
            "T": single.get("pkgdesc"),
            "U": single.get("url"),
            "L": single.get("license"),
            "o": single.get("origin") or single["pkgname"],
            "m": single.get("maintainer"),
            "t": single.get("builddate")
            if single.get("builddate") not in (None, "0") else None,
            "c": single.get("commit"),
            "k": single.get("provider_priority")
            if single.get("provider_priority") not in (None, "0")
            else None,
            "D": " ".join(multi.get("depend", [])) or None,
            "p": " ".join(multi.get("provides", [])) or None,
            "i": " ".join(multi.get("install_if", [])) or None,
            "r": " ".join(multi.get("replaces", [])) or None,
        }
        entries.append({
            field: value for field, value in entry.items()
            if value is not None
        })
    if mutate_entries is not None:
        entries = mutate_entries(entries)
    index_text = "".join(
        "".join(f"{field}:{value}\n"
                for field, value in entry.items()) + "\n"
        for entry in entries
    )
    unsigned = _apk_tar_segment([
        ("DESCRIPTION", b"buildcrab v1-g0123456\n"),
        ("APKINDEX", index_text.encode()),
    ])
    signed = _apk_tar_segment(
        [(f".SIGN.RSA.{APK_TEST_KEY_NAME}", _apk_sign(unsigned))],
        end_blocks=False,
    )
    (engine / "files" / "APKINDEX.tar.gz").write_bytes(
        signed + unsigned)
    (engine / "files" / APK_TEST_KEY_NAME).write_bytes(public_key)
    for name in ["APKINDEX.tar.gz", APK_TEST_KEY_NAME]:
        size = (engine / "files" / name).stat().st_size
        rows[name] = f"{size}\t1766000000"
    names = sorted(rows)
    (engine / "binaries.txt").write_text(
        "".join(f"{name}\n" for name in names))
    (engine / "binaries.tsv").write_text(
        "".join(f"{name}\t{rows[name]}\n" for name in names))


# Real-tier deb: the pinned versioned .dsc recipe name
# (netbase_6.5.dsc, hostname_3.25.dsc) is the modelled
# identity in the log stage/building markers and the
# _statistics info file, so a clean real-deb dual-run
# compares clean. Any other version, the synthetic
# 1.0 spelling, or another package's .dsc diffs per
# arm even when both arms agree on it.
assert compare_mod.recipe_name("deb", "netbase") == \
    "netbase_6.5.dsc"
assert compare_mod.recipe_name("deb", "hostname") == \
    "hostname_3.25.dsc"
assert compare_mod.recipe_name("deb", "buildcrab-hello") == \
    "buildcrab-hello_1.0.dsc"
assert compare_mod.recipe_name("rpm", "cowsay") == "cowsay.spec"


def write_real_deb_snapshot(root, package, version, arch,
                            recipe=None, statistics_recipe=None):
    recipe = recipe or f"{package}_{version}.dsc"
    binary = f"{package}_{version}_{arch}.deb"
    buildenv = BUILDENV.replace(
        "buildcrab:stage2", "buildcrab:stage2-deb").replace(
        'arch="x86_64"', 'arch="amd64"')
    statistics = (
        "<buildstatistics><times><total>"
        '<time unit="s">6</time></total></times>'
        "<info><workerid>w1</workerid><hostarch>x86_64</hostarch>"
        f"<file>{statistics_recipe or recipe}</file>"
        "<buildtype>dsc</buildtype>"
        "</info></buildstatistics>\n"
    )
    snap = write_snapshot(
        root,
        result=result(package=package),
        binaries=["_buildenv", "_statistics", binary],
        buildenv=buildenv,
        statistics=statistics,
        log=(
            f'[    0s] started "build {recipe}" at now\n'
            f"[    1s] ----- building {recipe} (user abuild)\n"
            f"[    5s] dpkg-deb: building package '{package}' "
            f"in '../{binary}'.\n"
            f'[    6s] finished "build {recipe}" at now\n'
        ),
    )
    evidence = snap / "deb"
    evidence.mkdir()
    (evidence / f"{binary}.meta").write_text(frame_deb(
        f"Package: {package}\nVersion: {version}\n"
        f"Architecture: {arch}\nInstalled-Size: 9\n"
        "Description: corpus\n"))
    (evidence / f"{binary}.payload").write_text(
        f"/usr/share/doc/{package} d 0 0755 0 0 -\n"
        f"/usr/share/doc/{package}/README f 24 0644 0 0 "
        + "a" * 64 + "\n")
    return snap


real_deb_tmp = Path(tempfile.mkdtemp())
try:
    for package, version, arch in (
            ("netbase", "6.5", "all"),
            ("hostname", "3.25", "amd64")):
        stock = write_real_deb_snapshot(
            real_deb_tmp / f"{package}-stock",
            package, version, arch)
        engine = write_real_deb_snapshot(
            real_deb_tmp / f"{package}-engine",
            package, version, arch)
        _package, diffs = compare_mod.compare(
            stock, engine, backend="deb")
        assert not diffs, (package, diffs)
    # A wrong version agreed by both arms, and the
    # synthetic spelling, are another recipe: shaped
    # garbage, never parity.
    for label, recipe in (
            ("wrong-version", "netbase_6.6.dsc"),
            ("synthetic", "netbase_1.0.dsc")):
        stock = write_real_deb_snapshot(
            real_deb_tmp / f"{label}-stock",
            "netbase", "6.5", "all", recipe=recipe)
        engine = write_real_deb_snapshot(
            real_deb_tmp / f"{label}-engine",
            "netbase", "6.5", "all", recipe=recipe)
        _package, diffs = compare_mod.compare(
            stock, engine, backend="deb")
        assert any("another recipe" in d for d in diffs), \
            (label, diffs)
        assert any("_statistics" in d for d in diffs), \
            (label, diffs)
    # Cross-arm divergence in one surface only: the
    # _statistics file naming another package's .dsc,
    # and the log naming it, each diff by name.
    stock = write_real_deb_snapshot(
        real_deb_tmp / "diverge-stock", "netbase", "6.5", "all")
    engine = write_real_deb_snapshot(
        real_deb_tmp / "diverge-statistics", "netbase", "6.5",
        "all", statistics_recipe="hostname_3.25.dsc")
    _package, diffs = compare_mod.compare(
        stock, engine, backend="deb")
    assert any("_statistics" in d for d in diffs), diffs
    engine = write_real_deb_snapshot(
        real_deb_tmp / "diverge-log", "netbase", "6.5", "all",
        recipe="hostname_3.25.dsc",
        statistics_recipe="netbase_6.5.dsc")
    _package, diffs = compare_mod.compare(
        stock, engine, backend="deb")
    assert any("another recipe" in d for d in diffs), diffs
finally:
    shutil.rmtree(real_deb_tmp, ignore_errors=True)

# Kiwi prep leg: the modelled stock artifact shape
# compares by content digest; identical arms compare
# clean, a differing image or a bookkeeping-only
# success diffs by name.
kiwi_tmp = Path(tempfile.mkdtemp())
try:
    kiwi_image = "buildcrab-hello.x86_64-1.0.0.raw.xz"
    kiwi_kwargs = dict(
        binaries=["_buildenv", "_statistics", kiwi_image],
        buildenv=BUILDENV.replace(
            "buildcrab:stage2", "buildcrab:stage2-kiwi"),
        statistics=(
            "<buildstatistics><times><total>"
            '<time unit="s">6</time></total></times>'
            "<info><workerid>w1</workerid>"
            "<hostarch>x86_64</hostarch>"
            "<file>buildcrab-hello.kiwi</file>"
            "<buildtype>kiwi</buildtype>"
            "</info></buildstatistics>\n"
        ),
        log=(
            '[    0s] started "build buildcrab-hello.kiwi" at now\n'
            "[    1s] ----- building buildcrab-hello.kiwi "
            "(user abuild)\n"
            '[    6s] finished "build buildcrab-hello.kiwi" at now\n'
        ),
        other={kiwi_image: b"kiwi-image-bytes\n"},
    )
    kiwi_stock = write_snapshot(kiwi_tmp / "stock", **kiwi_kwargs)
    kiwi_engine = write_snapshot(kiwi_tmp / "engine", **kiwi_kwargs)
    _package, diffs = compare_mod.compare(
        kiwi_stock, kiwi_engine, backend="kiwi")
    assert not diffs, diffs
    kiwi_other = write_snapshot(
        kiwi_tmp / "other",
        **{**kiwi_kwargs, "other": {kiwi_image: b"other-bytes\n"}})
    _package, diffs = compare_mod.compare(
        kiwi_stock, kiwi_other, backend="kiwi")
    assert diffs, "kiwi image digest difference compared clean"
    kiwi_bare = write_snapshot(
        kiwi_tmp / "bare",
        **{**kiwi_kwargs,
           "binaries": ["_buildenv", "_statistics"],
           "other": {}})
    _package, diffs = compare_mod.compare(
        kiwi_bare, kiwi_bare, backend="kiwi")
    assert any("no kiwi image artifact" in d for d in diffs), diffs
    # Modelled stock shape: -Build<release> stamp drops
    # only as the arm's verified _buildenv release, the
    # .sha256 sidecar pairs with its primary, and
    # bundle/meta tails are modelled; anything else
    # diffs by name.
    def kiwi_arm(root, release, names, contents):
        env = BUILDENV.replace(
            "buildcrab:stage2", "buildcrab:stage2-kiwi").replace(
            "<release>1</release>", f"<release>{release}</release>")
        return write_snapshot(
            root, **{**kiwi_kwargs, "buildenv": env,
                     "binaries": ["_buildenv", "_statistics"] + names,
                     "other": contents})
    image_bytes = b"kiwi-image-bytes\n"
    digest = hashlib.sha256(image_bytes).hexdigest()
    def kiwi_names(release):
        primary = (
            f"buildcrab-hello.x86_64-1.0.0-Build{release}.raw.xz")
        return primary, [
            primary, primary + ".sha256",
            f"buildcrab-hello.x86_64-1.0.0-Build{release}"
            ".packages",
            f"buildcrab-hello.x86_64-1.0.0-Build{release}"
            ".verified",
            f"buildcrab-hello.x86_64-1.0.0-Build{release}"
            ".report",
        ]
    def kiwi_contents(release):
        primary, names = kiwi_names(release)
        return {
            primary: image_bytes,
            primary + ".sha256":
                f"{digest}  {primary}\n".encode(),
            names[2]: b"pkg-a\npkg-b\n",
            names[3]: b"verified\n",
            names[4]: b"report\n",
        }
    stock_names = kiwi_names("1.1")[1]
    engine_names = kiwi_names("1.2")[1]
    kiwi_stock2 = kiwi_arm(
        kiwi_tmp / "stock2", "1.1", stock_names, kiwi_contents("1.1"))
    kiwi_engine2 = kiwi_arm(
        kiwi_tmp / "engine2", "1.2", engine_names, kiwi_contents("1.2"))
    _package, diffs = compare_mod.compare(
        kiwi_stock2, kiwi_engine2, backend="kiwi")
    assert not diffs, diffs
    # Unverified stamp: engine names carry a stamp its
    # _buildenv does not assign, so they diff exact.
    kiwi_wrong = kiwi_arm(
        kiwi_tmp / "wrong", "1.2", kiwi_names("9.9")[1],
        kiwi_contents("9.9"))
    _package, diffs = compare_mod.compare(
        kiwi_stock2, kiwi_wrong, backend="kiwi")
    assert diffs, "kiwi unverified Build stamp compared clean"
    # Unmodelled suffix and foreign base diff by name.
    for label, bad in (
            ("suffix", "buildcrab-hello.x86_64-1.0.0.raw.zst"),
            ("foreign", "other-image.x86_64-1.0.0.raw.xz"),
            ("foreign-sbom", "other-image.spdx.json"),
            ("recipe-docker-sbom",
             "buildcrab-hello.docker.spdx.json"),
            ("sbom-sidecar",
             "buildcrab-hello.x86_64-1.0.0-Build1.1"
             ".spdx.json.sha256"),
            ("summaries-sidecar",
             "buildcrab-hello.x86_64-1.0.0-Build1.1"
             ".pkgsummaries.sha256")):
        bad_arm = kiwi_arm(
            kiwi_tmp / label, "1.1", stock_names + [bad],
            {**kiwi_contents("1.1"), bad: b"bad\n"})
        _package, diffs = compare_mod.compare(
            kiwi_stock2, bad_arm, backend="kiwi")
        assert any("not modelled" in d for d in diffs), (label, diffs)
    # Compressed primaries align with the stock-shape
    # check: every modelled compressed suffix parses as
    # a primary, equal digests compare clean, and a
    # differing digest diffs instead of comparing clean
    # or falling out as unmodelled.
    for suffix in (
            ".docker.tar.xz", ".oci.tar.xz",
            ".vhd.xz", ".vhd.bz2",
            ".vhdfixed.xz", ".vhdfixed.bz2"):
        compressed = (
            "buildcrab-hello.x86_64-1.0.0-Build1.1"
            + suffix)
        label = suffix.strip(".").replace(".", "-")
        # The .sha256 sidecar pairs with the compressed
        # primary name, as stock writes it.
        comp_names = [compressed, compressed + ".sha256"]
        comp_contents = {
            compressed: image_bytes,
            compressed + ".sha256":
                f"{digest}  {compressed}\n".encode(),
        }
        comp_stock = kiwi_arm(
            kiwi_tmp / f"comp-{label}", "1.1",
            comp_names, comp_contents)
        comp_same = kiwi_arm(
            kiwi_tmp / f"comp-{label}-same", "1.1",
            comp_names, comp_contents)
        _package, diffs = compare_mod.compare(
            comp_stock, comp_same, backend="kiwi")
        assert not diffs, (suffix, diffs)
        other_bytes = b"other-bytes\n"
        comp_other = kiwi_arm(
            kiwi_tmp / f"comp-{label}-other", "1.1",
            comp_names,
            {compressed: other_bytes,
             compressed + ".sha256": (
                 f"{hashlib.sha256(other_bytes).hexdigest()}"
                 f"  {compressed}\n").encode()})
        _package, diffs = compare_mod.compare(
            comp_stock, comp_other, backend="kiwi")
        assert diffs, (
            f"kiwi {suffix} digest difference "
            "compared clean")
    # Unmodelled compression stays unmodelled beside a
    # modelled primary, matching the stock-shape check.
    for label, bad in (
            ("docker-bz2",
             "buildcrab-hello.x86_64-1.0.0-Build1.1"
             ".docker.tar.bz2"),
            ("vhd-gz",
             "buildcrab-hello.x86_64-1.0.0-Build1.1"
             ".vhd.gz")):
        bad_arm = kiwi_arm(
            kiwi_tmp / label, "1.1", stock_names + [bad],
            {**kiwi_contents("1.1"), bad: b"bad\n"})
        _package, diffs = compare_mod.compare(
            kiwi_stock2, bad_arm, backend="kiwi")
        assert any("not modelled" in d for d in diffs), (
            label, diffs)
    # Orphan/mismatched sidecar and sidecar-only success.
    primary = stock_names[0]
    orphan = kiwi_arm(
        kiwi_tmp / "orphan", "1.1", [primary + ".sha256"],
        {primary + ".sha256": f"{digest}  {primary}\n".encode()})
    _package, diffs = compare_mod.compare(
        orphan, orphan, backend="kiwi")
    assert any("no kiwi image artifact" in d for d in diffs), diffs
    assert any("lists no primary" in d for d in diffs), diffs
    mismatch_contents = kiwi_contents("1.1")
    mismatch_contents[primary + ".sha256"] = (
        f"{'0' * 64}  {primary}\n".encode())
    # Wrong-cell arch and missing stamp beside an
    # incarnation release diff in identical arms.
    wrong_arch = "buildcrab-hello.aarch64-1.0.0-Build1.1.raw.xz"
    wrong_arm = kiwi_arm(
        kiwi_tmp / "wrongarch", "1.1", [wrong_arch],
        {wrong_arch: image_bytes})
    _package, diffs = compare_mod.compare(
        wrong_arm, wrong_arm, backend="kiwi")
    assert any("cell arch" in d for d in diffs), diffs
    unstamped = "buildcrab-hello.x86_64-1.0.0.raw.xz"
    unstamped_arm = kiwi_arm(
        kiwi_tmp / "unstamped", "1.1", [unstamped],
        {unstamped: image_bytes})
    _package, diffs = compare_mod.compare(
        unstamped_arm, unstamped_arm, backend="kiwi")
    assert any("lacks the -Build stamp" in d for d in diffs), diffs
    # Legacy bundler meta parses beside modern meta.
    legacy_names = [
        stock_names[0],
        "buildcrab-hello.x86_64-1.0.0-Build1.1-oem.packages",
    ]
    legacy_arm = kiwi_arm(
        kiwi_tmp / "legacy", "1.1", legacy_names,
        {legacy_names[0]: image_bytes,
         legacy_names[1]: b"pkg-a\n"})
    _package, diffs = compare_mod.compare(
        legacy_arm, legacy_arm, backend="kiwi")
    assert not diffs, diffs
    # Bundle meta and SBOM sidecars stock postprocess
    # writes beside the .packages stem compare by digest
    # across the verified stamp, like .packages itself.
    def kiwi_sidecar_names(release):
        stem = f"buildcrab-hello.x86_64-1.0.0-Build{release}"
        return [stem + ".raw.xz", stem + ".pkgsummaries",
                stem + ".basepackages", stem + ".spdx.json",
                stem + ".cdx.json", stem + ".spdx3.json"]
    sidecar_contents = {
        name: f"sidecar {name.rsplit('.', 2)[-2]}\n".encode()
        for name in kiwi_sidecar_names("1.1")}
    sidecar_contents[kiwi_sidecar_names("1.1")[0]] = image_bytes
    engine_sidecar_contents = {
        name: sidecar_contents[stock_name]
        for name, stock_name in zip(
            kiwi_sidecar_names("1.2"), kiwi_sidecar_names("1.1"))}
    sidecar_stock = kiwi_arm(
        kiwi_tmp / "sidecar-stock", "1.1",
        kiwi_sidecar_names("1.1"), sidecar_contents)
    sidecar_engine = kiwi_arm(
        kiwi_tmp / "sidecar-engine", "1.2",
        kiwi_sidecar_names("1.2"), engine_sidecar_contents)
    _package, diffs = compare_mod.compare(
        sidecar_stock, sidecar_engine, backend="kiwi")
    assert not diffs, diffs
    # The engine recipe-stem SBOM is modelled evidence
    # with no arch/stamp slot; against the stock
    # bundle-stem name it diffs by name, never pairs.
    recipe_sbom = "buildcrab-hello.spdx.json"
    recipe_names = [stock_names[0], recipe_sbom]
    recipe_contents = {stock_names[0]: image_bytes,
                       recipe_sbom: b"sbom\n"}
    recipe_arm = kiwi_arm(
        kiwi_tmp / "recipe-sbom", "1.1",
        recipe_names, recipe_contents)
    _package, diffs = compare_mod.compare(
        recipe_arm, recipe_arm, backend="kiwi")
    assert not diffs, diffs
    # Isolated: same primary, same SBOM bytes, same file
    # count; only the SBOM stem differs, so normalizing
    # the recipe stem into the bundle stem would compare
    # clean and redden this assert.
    bundle_sbom = stock_names[0].replace(
        ".raw.xz", ".spdx.json")
    bundle_sbom_arm = kiwi_arm(
        kiwi_tmp / "bundle-sbom", "1.1",
        [stock_names[0], bundle_sbom],
        {stock_names[0]: image_bytes, bundle_sbom: b"sbom\n"})
    _package, diffs = compare_mod.compare(
        bundle_sbom_arm, recipe_arm, backend="kiwi")
    assert any("spdx" in d for d in diffs), diffs
    # The compressed bundle container archive is a
    # primary beside its containerinfo and container
    # SBOM; stock uncompressing it to .docker.tar diffs.
    container_stem = "buildcrab-hello.x86_64-1.0.0-Build1.1"
    container_names = [
        container_stem + ".docker.tar.xz",
        container_stem + ".docker.containerinfo",
        container_stem + ".docker.spdx.json",
    ]
    container_contents = {
        container_names[0]: image_bytes,
        container_names[1]: b"containerinfo\n",
        container_names[2]: b"sbom\n",
    }
    container_arm = kiwi_arm(
        kiwi_tmp / "container", "1.1",
        container_names, container_contents)
    _package, diffs = compare_mod.compare(
        container_arm, container_arm, backend="kiwi")
    assert not diffs, diffs
    # Isolated: same containerinfo/SBOM, same archive
    # bytes, same file count; only .docker.tar.xz vs
    # .docker.tar differs, so normalizing the compressed
    # name into the stock name would compare clean and
    # redden this assert.
    uncompressed = container_stem + ".docker.tar"
    uncompressed_names = [uncompressed] + container_names[1:]
    uncompressed_arm = kiwi_arm(
        kiwi_tmp / "container-tar", "1.1",
        uncompressed_names,
        {uncompressed: image_bytes,
         container_names[1]: b"containerinfo\n",
         container_names[2]: b"sbom\n"})
    _package, diffs = compare_mod.compare(
        uncompressed_arm, uncompressed_arm, backend="kiwi")
    assert not diffs, diffs
    _package, diffs = compare_mod.compare(
        container_arm, uncompressed_arm, backend="kiwi")
    assert any("docker.tar" in d for d in diffs), diffs
    # Container type pairing: a .docker SBOM/containerinfo
    # beside an .oci archive, or container meta beside a
    # raw primary with no container archive, is broken
    # evidence identical in both arms, never parity.
    for label, names, contents in (
            ("docker-meta-oci-archive",
             [container_stem + ".oci.tar.xz",
              container_stem + ".docker.containerinfo",
              container_stem + ".docker.spdx.json"],
             {container_stem + ".oci.tar.xz": image_bytes,
              container_stem + ".docker.containerinfo":
                  b"containerinfo\n",
              container_stem + ".docker.spdx.json":
                  b"sbom\n"}),
            ("docker-meta-raw-primary",
             [stock_names[0],
              container_stem + ".docker.containerinfo"],
             {stock_names[0]: image_bytes,
              container_stem + ".docker.containerinfo":
                  b"containerinfo\n"}),
            ("oci-sbom-docker-archive",
             [container_stem + ".docker.tar",
              container_stem + ".oci.cdx.json"],
             {container_stem + ".docker.tar": image_bytes,
              container_stem + ".oci.cdx.json": b"sbom\n"}),
            ("legacy-docker-meta-raw-primary",
             [stock_names[0],
              container_stem + "-docker.packages"],
             {stock_names[0]: image_bytes,
              container_stem + "-docker.packages":
                  b"pkg-a\n"})):
        pairing_arm = kiwi_arm(
            kiwi_tmp / label, "1.1", names, contents)
        _package, diffs = compare_mod.compare(
            pairing_arm, pairing_arm, backend="kiwi")
        assert any("container" in d for d in diffs), \
            (label, diffs)
    # The same pairing judged clean: oci archive with its
    # own containerinfo/SBOM, and legacy -docker meta
    # beside the docker archive.
    for label, names, contents in (
            ("oci-paired",
             [container_stem + ".oci.tar.xz",
              container_stem + ".oci.containerinfo",
              container_stem + ".oci.spdx.json"],
             {container_stem + ".oci.tar.xz": image_bytes,
              container_stem + ".oci.containerinfo":
                  b"containerinfo\n",
              container_stem + ".oci.spdx.json": b"sbom\n"}),
            ("legacy-docker-paired",
             [container_stem + ".docker.tar",
              container_stem + "-docker.packages"],
             {container_stem + ".docker.tar": image_bytes,
              container_stem + "-docker.packages":
                  b"pkg-a\n"})):
        pairing_arm = kiwi_arm(
            kiwi_tmp / label, "1.1", names, contents)
        _package, diffs = compare_mod.compare(
            pairing_arm, pairing_arm, backend="kiwi")
        assert not diffs, (label, diffs)
    # Stock vmx postprocess compresses vhd/vhdfixed; the
    # compressed primary pairs with its .sha256 sidecar.
    vhd = "buildcrab-hello.x86_64-1.0.0-Build1.1.vhd.xz"
    vhd_arm = kiwi_arm(
        kiwi_tmp / "vhd", "1.1", [vhd, vhd + ".sha256"],
        {vhd: image_bytes,
         vhd + ".sha256": f"{digest}  {vhd}\n".encode()})
    _package, diffs = compare_mod.compare(
        vhd_arm, vhd_arm, backend="kiwi")
    assert not diffs, diffs
    # A sidecar/meta-only success is absence: neither an
    # SBOM nor pkgsummaries is a primary image artifact.
    for label, only in (
            ("sbom-only", recipe_sbom),
            ("summaries-only",
             container_stem + ".pkgsummaries")):
        only_arm = kiwi_arm(
            kiwi_tmp / label, "1.1", [only], {only: b"meta\n"})
        _package, diffs = compare_mod.compare(
            only_arm, only_arm, backend="kiwi")
        assert any("no kiwi image artifact" in d
                   for d in diffs), (label, diffs)
    # One image identity per arm: meta from another
    # version, release, or arch beside the primary is
    # broken evidence identical in both arms.
    for label, meta in (
            ("mixed-version",
             "buildcrab-hello.x86_64-9.9.9-Build1.1.packages"),
            ("mixed-release",
             "buildcrab-hello.x86_64-1.0.0-Build1.2.packages"),
            ("mixed-arch",
             "buildcrab-hello.aarch64-1.0.0-Build1.1.packages")):
        mixed_arm = kiwi_arm(
            kiwi_tmp / label, "1.1", [stock_names[0], meta],
            {stock_names[0]: image_bytes, meta: b"pkg-a\n"})
        _package, diffs = compare_mod.compare(
            mixed_arm, mixed_arm, backend="kiwi")
        assert any("mixed image identities" in d
                   for d in diffs), (label, diffs)
    mismatch = kiwi_arm(
        kiwi_tmp / "mismatch", "1.1", stock_names, mismatch_contents)
    _package, diffs = compare_mod.compare(
        mismatch, mismatch, backend="kiwi")
    assert any("does not carry the digest" in d for d in diffs), diffs
    # Sidecar pairing judges whatever the result: a
    # failed arm listing an orphan or mismatched
    # sidecar diffs the same as a succeeded arm, and a
    # correctly paired sidecar on a failed arm does
    # not diff on pairing.
    def kiwi_failed_arm(root, names, contents):
        env = BUILDENV.replace(
            "buildcrab:stage2", "buildcrab:stage2-kiwi").replace(
            "<release>1</release>", "<release>1.1</release>")
        return write_snapshot(
            root, **{**kiwi_kwargs, "buildenv": env,
                     "result": result(
                         result_code="failed",
                         job_code="failed", exit_code=1),
                     "log": kiwi_kwargs["log"].replace(
                         "finished", "failed"),
                     "binaries": ["_buildenv", "_statistics"]
                     + names,
                     "other": contents})
    failed_orphan = kiwi_failed_arm(
        kiwi_tmp / "failed-orphan", [primary + ".sha256"],
        {primary + ".sha256": f"{digest}  {primary}\n".encode()})
    _package, diffs = compare_mod.compare(
        failed_orphan, failed_orphan, backend="kiwi")
    assert any("lists no primary" in d for d in diffs), diffs
    failed_mismatch = kiwi_failed_arm(
        kiwi_tmp / "failed-mismatch", stock_names,
        mismatch_contents)
    _package, diffs = compare_mod.compare(
        failed_mismatch, failed_mismatch, backend="kiwi")
    assert any("does not carry the digest" in d for d in diffs), diffs
    failed_paired = kiwi_failed_arm(
        kiwi_tmp / "failed-paired", stock_names,
        kiwi_contents("1.1"))
    _package, diffs = compare_mod.compare(
        failed_paired, failed_paired, backend="kiwi")
    assert not any("sidecar" in d for d in diffs), diffs
    # Identity coherence judges whatever the result: a
    # failed arm listing another version's meta beside
    # its primary diffs the same as a succeeded arm.
    failed_mixed_meta = (
        "buildcrab-hello.x86_64-9.9.9-Build1.1.packages")
    failed_mixed = kiwi_failed_arm(
        kiwi_tmp / "failed-mixed",
        [primary, failed_mixed_meta],
        {primary: image_bytes, failed_mixed_meta: b"pkg-a\n"})
    _package, diffs = compare_mod.compare(
        failed_mixed, failed_mixed, backend="kiwi")
    assert any("mixed image identities" in d
               for d in diffs), diffs
    # Container pairing judges whatever the result: a
    # failed arm listing .docker meta beside an .oci
    # archive diffs the same as a succeeded arm.
    failed_container_names = [
        "buildcrab-hello.x86_64-1.0.0-Build1.1.oci.tar.xz",
        "buildcrab-hello.x86_64-1.0.0-Build1.1"
        ".docker.containerinfo",
    ]
    failed_container = kiwi_failed_arm(
        kiwi_tmp / "failed-container",
        failed_container_names,
        {failed_container_names[0]: image_bytes,
         failed_container_names[1]: b"containerinfo\n"})
    _package, diffs = compare_mod.compare(
        failed_container, failed_container, backend="kiwi")
    assert any("container" in d for d in diffs), diffs
    # A container bundle is its type's archive for
    # pairing: .docker meta beside the -docker bundle
    # on a failed arm does not diff on pairing.
    failed_bundle_names = [
        "buildcrab-hello.x86_64-1.0.0-Build1.1"
        "-docker.tar.bz2",
        "buildcrab-hello.x86_64-1.0.0-Build1.1"
        ".docker.containerinfo",
    ]
    failed_bundle = kiwi_failed_arm(
        kiwi_tmp / "failed-bundle",
        failed_bundle_names,
        {failed_bundle_names[0]: image_bytes,
         failed_bundle_names[1]: b"containerinfo\n"})
    _package, diffs = compare_mod.compare(
        failed_bundle, failed_bundle, backend="kiwi")
    assert not any("container" in d for d in diffs), diffs
    # Cell arch judges whatever the result: a failed
    # arm listing a coherent wrong-arch image identity
    # identical in both arms is wrong-cell evidence,
    # never parity; the success-only presence check
    # must not be the only arch judgement.
    failed_wrong_arch_names = [
        "buildcrab-hello.aarch64-1.0.0-Build1.1.raw.xz",
        "buildcrab-hello.aarch64-1.0.0-Build1.1.packages",
    ]
    failed_wrong_arch = kiwi_failed_arm(
        kiwi_tmp / "failed-wrong-arch",
        failed_wrong_arch_names,
        {failed_wrong_arch_names[0]: image_bytes,
         failed_wrong_arch_names[1]: b"pkg-a\n"})
    _package, diffs = compare_mod.compare(
        failed_wrong_arch, failed_wrong_arch,
        backend="kiwi")
    assert any("cell arch" in d for d in diffs), diffs
    # The factory-aarch64 leg identity: its own project
    # and auxiliary project, aarch64 throughout, the
    # arch-filtered image name. Clean only under that
    # identity; the x86_64 auxiliary identity diffs.
    kiwi_aarch64_image = "buildcrab-hello.aarch64-1.0.0.raw.xz"
    kiwi_aarch64_kwargs = dict(
        binaries=["_buildenv", "_statistics",
                  kiwi_aarch64_image],
        buildenv=BUILDENV.replace(
            "buildcrab:stage2",
            "buildcrab:stage2-kiwi-aarch64").replace(
            "x86_64", "aarch64").replace(
            'project="buildcrab:stage2-kiwi-aarch64" '
            'repository="standard"/>',
            'project="buildcrab:stage2-kiwi-tw-aarch64" '
            'repository="standard"/>'),
        statistics=kiwi_kwargs["statistics"].replace(
            "x86_64", "aarch64"),
        log=kiwi_kwargs["log"],
        other={kiwi_aarch64_image: b"kiwi-image-bytes\n"},
    )
    kiwi_aarch64_stock = write_snapshot(
        kiwi_tmp / "aarch64-stock", **kiwi_aarch64_kwargs)
    kiwi_aarch64_engine = write_snapshot(
        kiwi_tmp / "aarch64-engine", **kiwi_aarch64_kwargs)
    _package, diffs = compare_mod.compare(
        kiwi_aarch64_stock, kiwi_aarch64_engine,
        project="buildcrab:stage2-kiwi-aarch64",
        arch="aarch64", backend="kiwi",
        aux_project="buildcrab:stage2-kiwi-tw-aarch64")
    assert not diffs, diffs
    _package, diffs = compare_mod.compare(
        kiwi_aarch64_stock, kiwi_aarch64_engine,
        project="buildcrab:stage2-kiwi-aarch64",
        arch="aarch64", backend="kiwi")
    assert diffs, "kiwi aarch64 aux identity compared clean"
    # The aarch64 cell judges a failed arm the same: an
    # x86_64 image identity identical in both failed
    # arms is not aarch64 leg evidence.
    kiwi_aarch64_failed = write_snapshot(
        kiwi_tmp / "aarch64-failed-x86_64",
        **{**kiwi_aarch64_kwargs,
           "result": result(
               result_code="failed", job_code="failed",
               exit_code=1),
           "log": kiwi_kwargs["log"].replace(
               "finished", "failed"),
           "binaries": ["_buildenv", "_statistics",
                        kiwi_image],
           "other": {kiwi_image: image_bytes}})
    _package, diffs = compare_mod.compare(
        kiwi_aarch64_failed, kiwi_aarch64_failed,
        project="buildcrab:stage2-kiwi-aarch64",
        arch="aarch64", backend="kiwi",
        aux_project="buildcrab:stage2-kiwi-tw-aarch64")
    assert any("cell arch" in d for d in diffs), diffs
finally:
    shutil.rmtree(kiwi_tmp, ignore_errors=True)

# Preinstallimage prep leg: the stock archive/info names
# are the modelled shape. The root archive compares by
# payload rows (path, kind, mode, uid, gid, xattrs, size,
# digest, link/device targets; ./ framing, member order,
# mtimes, and uname/gname normalize), the info file by
# modelled line shape (stock hdrmd5 vs modelled NEVRA rows
# still differ), and the host compression name difference
# reports beside the payload judgement. Malformed shapes
# identical in both arms diff by name, never digest parity.
def root_tar_bytes(specs, fmt=tarfile.PAX_FORMAT):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w",
                      format=fmt) as archive:
        for spec in specs:
            info = tarfile.TarInfo(spec["name"])
            info.type = spec.get("type", tarfile.REGTYPE)
            info.mode = spec.get("mode", 0o644)
            info.uid = spec.get("uid", 0)
            info.gid = spec.get("gid", 0)
            info.uname = spec.get("uname", "root")
            info.gname = spec.get("gname", "root")
            info.mtime = spec.get("mtime", 1766000000)
            info.linkname = spec.get("linkname", "")
            info.devmajor = spec.get("devmajor", 0)
            info.devminor = spec.get("devminor", 0)
            info.pax_headers = spec.get("pax", {})
            data = spec.get("data", b"")
            info.size = len(data) \
                if info.type in (tarfile.REGTYPE,
                                 tarfile.AREGTYPE) else 0
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def root_specs(prefix="", mtime=1766000000, uname="root",
               xattr=True):
    label = "unconfined_u:object_r:etc_t:s0"
    pax = {}
    if xattr:
        import base64 as _base64
        pax = {
            "SCHILY.xattr.security.selinux": label,
            "LIBARCHIVE.xattr.security.selinux":
                _base64.b64encode(
                    label.encode()).decode(),
        }
    return [
        {"name": f"{prefix}etc", "type": tarfile.DIRTYPE,
         "mode": 0o755, "mtime": mtime, "uname": uname},
        {"name": f"{prefix}etc/os-release",
         "data": b"NAME=openSUSE\n", "mode": 0o644,
         "mtime": mtime, "uname": uname, "pax": pax},
        {"name": f"{prefix}usr/bin/hello",
         "data": b"#!/bin/sh\n", "mode": 0o755,
         "mtime": mtime, "uname": uname},
        {"name": f"{prefix}usr/bin/hard",
         "type": tarfile.LNKTYPE,
         "linkname": f"{prefix}usr/bin/hello",
         "mode": 0o755, "mtime": mtime, "uname": uname},
        {"name": f"{prefix}usr/bin/link",
         "type": tarfile.SYMTYPE,
         "linkname": "../../etc/os-release",
         "mode": 0o777, "mtime": mtime, "uname": uname},
        {"name": f"{prefix}dev/console",
         "type": tarfile.CHRTYPE, "mode": 0o600,
         "devmajor": 5, "devminor": 1,
         "mtime": mtime, "uname": uname},
        {"name": f"{prefix}run/fifo",
         "type": tarfile.FIFOTYPE, "mode": 0o644,
         "mtime": mtime, "uname": uname},
    ]


def zstd_bytes(data):
    try:
        from compression import zstd
        return zstd.compress(data)
    except ImportError:
        pass
    try:
        import zstandard
    except ImportError:
        return None
    return zstandard.ZstdCompressor(level=19).compress(data)


pre_tmp = Path(tempfile.mkdtemp())
try:
    stock_tar = root_tar_bytes(root_specs())
    engine_tar = root_tar_bytes(
        [{"name": ".", "type": tarfile.DIRTYPE,
          "mode": 0o755}]
        + root_specs("./", mtime=1766009999,
                     uname="abuild"),
        fmt=tarfile.PAX_FORMAT)
    stock_zst = zstd_bytes(stock_tar)
    engine_zst = zstd_bytes(engine_tar)
    engine_gz = gzip.compress(engine_tar)
    engine_archive_name = (
        "preinstallimage.tar.zst" if engine_zst is not None
        else "preinstallimage.tar.gz")
    engine_archive = (
        engine_zst if engine_zst is not None else engine_gz)
    engine_scope_diffs = []
    stock_info = (
        b"0123456789abcdef0123456789abcdef  bash\n"
        b"fedcba9876543210fedcba9876543210  coreutils\n")
    engine_info = (
        b"bash 5.2-1.1 x86_64\n"
        b"coreutils 9.5-1.1 x86_64\n")

    def pre_kwargs(archive_name, archive, info):
        return dict(
            binaries=[
                "_buildenv", "_statistics",
                "preinstallimage.info", archive_name,
            ],
            buildenv=BUILDENV.replace(
                "buildcrab:stage2",
                "buildcrab:stage2-preinstallimage"),
            statistics=(
                "<buildstatistics><times><total>"
                '<time unit="s">6</time></total></times>'
                "<info><workerid>w1</workerid>"
                "<hostarch>x86_64</hostarch>"
                "<file>_preinstallimage</file>"
                "<buildtype>preinstallimage</buildtype>"
                "</info></buildstatistics>\n"
            ),
            log=(
                '[    0s] started "build _preinstallimage"'
                " at now\n"
                "[    1s] ----- building _preinstallimage "
                "(user abuild)\n"
                '[    6s] finished "build _preinstallimage"'
                " at now\n"
            ),
            other={
                "preinstallimage.info": info,
                archive_name: archive,
            },
        )

    engine_kwargs = pre_kwargs(
        engine_archive_name, engine_archive, engine_info)
    pre_engine = write_snapshot(
        pre_tmp / "engine", **engine_kwargs)
    pre_engine2 = write_snapshot(
        pre_tmp / "engine2", **engine_kwargs)
    _package, diffs = compare_mod.compare(
        pre_engine, pre_engine2, backend="preinstallimage")
    assert diffs == engine_scope_diffs, diffs
    # Either archive name is the modelled shape on
    # either arm (stock host choice, engine closure
    # choice): gzip beside gzip and gzip beside zstd
    # pair by payload rows, never by name.
    pre_stock_gz = write_snapshot(
        pre_tmp / "stock-gz",
        **pre_kwargs("preinstallimage.tar.gz", engine_gz,
                     engine_info))
    pre_engine_gz = write_snapshot(
        pre_tmp / "engine-gz",
        **pre_kwargs("preinstallimage.tar.gz", engine_gz,
                     engine_info))
    _package, diffs = compare_mod.compare(
        pre_stock_gz, pre_engine_gz,
        backend="preinstallimage")
    assert not diffs, diffs
    if engine_zst is not None:
        _package, diffs = compare_mod.compare(
            pre_stock_gz, pre_engine,
            backend="preinstallimage")
        assert not diffs, diffs
    # Stock build-recipe-preinstallimage prints no
    # "----- building" line: the stock log markers are
    # started/finished where the engine header prints
    # building second. That stock shape compares clean
    # against the engine sequence and is no per-arm
    # absence; the same log in the engine arm still
    # diffs, and no other backend or arm gets the marker
    # supplied.
    pre_no_building = write_snapshot(
        pre_tmp / "no-building",
        **dict(engine_kwargs, log=(
            '[    0s] started "build _preinstallimage"'
            " at now\n"
            '[    6s] finished "build _preinstallimage"'
            " at now\n"
        )))
    _package, diffs = compare_mod.compare(
        pre_no_building, pre_engine,
        backend="preinstallimage")
    assert diffs == engine_scope_diffs, diffs
    _package, diffs = compare_mod.compare(
        pre_engine, pre_no_building,
        backend="preinstallimage")
    assert any(
        "engine succeeded but log lacks building marker"
        in d for d in diffs), diffs
    assert any(
        "log markers differ" in d for d in diffs), diffs
    assert compare_mod.canonical_markers(
        ["started", "failed"], None, "stock",
        "preinstallimage") == ["started", "building", "failed"]
    assert compare_mod.canonical_markers(
        ["started", "finished"], None, "engine",
        "preinstallimage") == ["started", "finished"]
    assert compare_mod.canonical_markers(
        ["started", "finished"], None, "stock",
        "kiwi") == ["started", "finished"]
    if stock_zst is not None:
        stock_kwargs = pre_kwargs(
            "preinstallimage.tar.zst", stock_zst,
            stock_info)
        pre_stock = write_snapshot(
            pre_tmp / "stock", **stock_kwargs)
        pre_stock2 = write_snapshot(
            pre_tmp / "stock2", **stock_kwargs)
        _package, diffs = compare_mod.compare(
            pre_stock, pre_stock2,
            backend="preinstallimage")
        assert not diffs, diffs
        # Same payload, stock framing/compression/info
        # shape against modelled: only the info shape
        # differs, payload judges clean across either
        # archive name.
        _package, diffs = compare_mod.compare(
            pre_stock, pre_engine,
            backend="preinstallimage")
        assert not any(
            "archive name differs" in d for d in diffs), diffs
        assert any(
            "preinstallimage.info" in d for d in diffs), diffs
        assert not any(
            "'preinstallimage.tar'" in d
            for d in diffs), diffs
        assert not any(
            "binary list differs" in d
            for d in diffs), diffs
    else:
        # No zstd decoder here: the stock payload is
        # unjudged by name, never digest parity.
        pre_stock = write_snapshot(
            pre_tmp / "stock",
            **pre_kwargs("preinstallimage.tar.zst",
                         b"zstd-bytes\n", stock_info))
        _package, diffs = compare_mod.compare(
            pre_stock, pre_stock, backend="preinstallimage")
        assert any(
            "no zstd decoder" in d for d in diffs), diffs

    # Payload mutations report; framing does not.
    def archive_rows(data, name="preinstallimage.tar.gz"):
        path = pre_tmp / "rows-archive"
        path.write_bytes(data)
        return compare_mod.preinstallimage_archive_rows(
            path, name)

    base_rows, problem = archive_rows(engine_gz)
    assert problem is None and base_rows, problem
    reordered = root_tar_bytes(
        list(reversed(root_specs("./"))),
        fmt=tarfile.PAX_FORMAT)
    rows, problem = archive_rows(gzip.compress(reordered))
    assert problem is None and rows == base_rows, problem
    for label, mutate in (
            ("mode", {"name": "./etc/os-release",
                      "data": b"NAME=openSUSE\n",
                      "mode": 0o600}),
            ("uid", {"name": "./etc/os-release",
                     "data": b"NAME=openSUSE\n", "uid": 1000}),
            ("content", {"name": "./etc/os-release",
                         "data": b"NAME=other\n"}),
            ("symlink", {"name": "./usr/bin/link",
                         "type": tarfile.SYMTYPE,
                         "linkname": "/etc/passwd",
                         "mode": 0o777})):
        specs = [
            mutate if spec["name"] == mutate["name"]
            else spec
            for spec in root_specs("./")]
        rows, problem = archive_rows(gzip.compress(
            root_tar_bytes(specs, fmt=tarfile.PAX_FORMAT)))
        assert problem is None and rows != base_rows, label
    # Xattr value and extra member report.
    specs = root_specs("./")
    specs[1] = {**specs[1], "pax": {
        "SCHILY.xattr.security.selinux": "other_t"}}
    rows, problem = archive_rows(gzip.compress(
        root_tar_bytes(specs)))
    assert problem is None and rows != base_rows, problem
    specs = root_specs("./") + [
        {"name": "./etc/extra", "data": b"x\n"}]
    rows, problem = archive_rows(gzip.compress(
        root_tar_bytes(specs, fmt=tarfile.PAX_FORMAT)))
    assert problem is None and rows != base_rows, problem
    # Stock root-prep framing normalizes in its exact
    # shapes only: prep files/dirs, device nodes, the
    # empty topdir tree, update-messages, and generated
    # database bytes drop or shape-only, while a file
    # in the topdir tree or a wrong device number
    # still compares as payload. Hardlink direction
    # canonicalizes to the first name in byte order.
    prep_specs = root_specs("./") + [
        {"name": "./.guessed_dist", "data": b"unknown\n"},
        {"name": "./.rpmmacros",
         "data": b"%__dbi_other  nofsync\n"},
        {"name": "./etc/HOSTNAME", "data": b"worker\n"},
        {"name": "./etc/fstab", "data": b""},
        {"name": "./build-preinstall",
         "type": tarfile.DIRTYPE, "mode": 0o755},
        {"name": "./dev/fuse", "type": tarfile.CHRTYPE,
         "mode": 0o666, "uid": 65534, "gid": 65534,
         "devmajor": 10, "devminor": 229},
        {"name": "./dev/ptmx", "type": tarfile.SYMTYPE,
         "linkname": "pts/ptmx"},
        {"name": "./dev/fd", "type": tarfile.SYMTYPE,
         "linkname": "../proc/self/fd"},
        {"name": "./usr/src/packages/RPMS/x86_64",
         "type": tarfile.DIRTYPE, "mode": 0o755},
        {"name": "./var/adm/update-messages/pkg-1",
         "data": b"note\n"},
        {"name": "./usr/lib/sysimage/rpm/Packages.db",
         "data": b"db-bytes", "mode": 0o644},
    ]
    rows, problem = archive_rows(gzip.compress(
        root_tar_bytes(prep_specs, fmt=tarfile.PAX_FORMAT)))
    assert problem is None, problem
    names = [row[0] for row in rows]
    for dropped in (".guessed_dist", ".rpmmacros",
                    "etc/HOSTNAME", "etc/fstab",
                    "build-preinstall", "dev/fuse",
                    "dev/ptmx",
                    "usr/src/packages/RPMS/x86_64",
                    "var/adm/update-messages/pkg-1"):
        assert dropped not in names, dropped
    assert ("dev/fd", "symlink", 0, 0, (),
            "/proc/self/fd") in rows, rows
    generated = [row for row in rows
                 if row[0].endswith("Packages.db")]
    assert generated and generated[0][-1] == "generated", \
        generated
    for label, extra in (
            ("topdir file",
             {"name": "./usr/src/packages/SOURCES/x",
              "data": b"x\n"}),
            ("wrong device",
             {"name": "./dev/fuse",
              "type": tarfile.CHRTYPE, "mode": 0o666,
              "devmajor": 10, "devminor": 200}),
            ("prep dir as file",
             {"name": "./build-preinstall",
              "data": b"x\n"})):
        rows, problem = archive_rows(gzip.compress(
            root_tar_bytes(root_specs("./") + [extra],
                           fmt=tarfile.PAX_FORMAT)))
        assert problem is None and rows != base_rows, label
    # Hardlink payload on either member canonicalizes.
    flipped = [
        {"name": "usr/bin/hello", "type": tarfile.LNKTYPE,
         "linkname": "usr/bin/hard", "mode": 0o755},
        {"name": "usr/bin/hard", "data": b"#!/bin/sh\n",
         "mode": 0o755},
    ]
    plain = [
        {"name": "usr/bin/hard", "type": tarfile.LNKTYPE,
         "linkname": "usr/bin/hello", "mode": 0o755},
        {"name": "usr/bin/hello", "data": b"#!/bin/sh\n",
         "mode": 0o755},
    ]
    flipped_rows, problem = archive_rows(
        gzip.compress(root_tar_bytes(flipped)))
    assert problem is None, problem
    plain_rows, problem = archive_rows(
        gzip.compress(root_tar_bytes(plain)))
    assert problem is None and flipped_rows == plain_rows, \
        (flipped_rows, plain_rows)
    # A hardlink chain through another hardlink
    # canonicalizes to the same rows as direct links to
    # the payload-carrying member.
    chained = [
        {"name": "usr/bin/a", "data": b"#!/bin/sh\n",
         "mode": 0o755},
        {"name": "usr/bin/b", "type": tarfile.LNKTYPE,
         "linkname": "usr/bin/a", "mode": 0o755},
        {"name": "usr/bin/c", "type": tarfile.LNKTYPE,
         "linkname": "usr/bin/b", "mode": 0o755},
    ]
    direct = [
        {"name": "usr/bin/a", "data": b"#!/bin/sh\n",
         "mode": 0o755},
        {"name": "usr/bin/b", "type": tarfile.LNKTYPE,
         "linkname": "usr/bin/a", "mode": 0o755},
        {"name": "usr/bin/c", "type": tarfile.LNKTYPE,
         "linkname": "usr/bin/a", "mode": 0o755},
    ]
    chained_rows, problem = archive_rows(
        gzip.compress(root_tar_bytes(chained)))
    assert problem is None, problem
    direct_rows, problem = archive_rows(
        gzip.compress(root_tar_bytes(direct)))
    assert problem is None and chained_rows == direct_rows, \
        (chained_rows, direct_rows)
    # Same with the payload on the last-sorting name and
    # members in forward-reference order: the canonical
    # representative is a hardlink, its payload still
    # resolves through the chain to the root.
    chained = [
        {"name": "usr/bin/a", "type": tarfile.LNKTYPE,
         "linkname": "usr/bin/b", "mode": 0o755},
        {"name": "usr/bin/b", "type": tarfile.LNKTYPE,
         "linkname": "usr/bin/z", "mode": 0o755},
        {"name": "usr/bin/z", "data": b"#!/bin/sh\n",
         "mode": 0o755},
    ]
    direct = [
        {"name": "usr/bin/a", "type": tarfile.LNKTYPE,
         "linkname": "usr/bin/z", "mode": 0o755},
        {"name": "usr/bin/b", "type": tarfile.LNKTYPE,
         "linkname": "usr/bin/z", "mode": 0o755},
        {"name": "usr/bin/z", "data": b"#!/bin/sh\n",
         "mode": 0o755},
    ]
    chained_rows, problem = archive_rows(
        gzip.compress(root_tar_bytes(chained)))
    assert problem is None, problem
    direct_rows, problem = archive_rows(
        gzip.compress(root_tar_bytes(direct)))
    assert problem is None and chained_rows == direct_rows, \
        (chained_rows, direct_rows)
    # libarchive strips base64 padding: a real bsdtar
    # archive carries LIBARCHIVE.xattr values unpadded
    # whenever the xattr length is not a multiple of
    # three ('hello', a 20-byte capability). Unpadded
    # beside raw SCHILY judges and equals the padded
    # encoding of the same payload. The capability
    # value stays UTF-8-safe here because tarfile would
    # add hdrcharset=BINARY for high bytes, which stock
    # bsdtar/GNU tar do not write.
    capability = bytes([0, 1, 2]) + b"cap" \
        + bytes(range(3, 17))

    def xattr_specs(libarchive_txt, libarchive_cap):
        return [{"name": "etc/a", "data": b"x\n", "pax": {
            "SCHILY.xattr.user.txt": "hello",
            "LIBARCHIVE.xattr.user.txt": libarchive_txt,
            "SCHILY.xattr.security.capability":
                capability.decode(
                    "utf-8", "surrogateescape"),
            "LIBARCHIVE.xattr.security.capability":
                libarchive_cap}}]

    unpadded_rows, problem = archive_rows(gzip.compress(
        root_tar_bytes(xattr_specs(
            "aGVsbG8", "AAECY2FwAwQFBgcICQoLDA0ODxA"))))
    assert problem is None, problem
    padded_rows, problem = archive_rows(gzip.compress(
        root_tar_bytes(xattr_specs(
            "aGVsbG8=", "AAECY2FwAwQFBgcICQoLDA0ODxA="))))
    assert problem is None, problem
    assert unpadded_rows == padded_rows
    assert ("security.capability", 20,
            hashlib.sha256(capability).hexdigest()) \
        in unpadded_rows[0][5], unpadded_rows
    assert ("user.txt", 5,
            hashlib.sha256(b"hello").hexdigest()) \
        in unpadded_rows[0][5], unpadded_rows
    # Malformed archives refuse by name.
    for label, data, name in (
            ("plain tar as gz", engine_tar,
             "preinstallimage.tar.gz"),
            ("gzip as zst", engine_gz,
             "preinstallimage.tar.zst"),
            ("truncated gz", engine_gz[:len(engine_gz) // 2],
             "preinstallimage.tar.gz"),
            ("trailing garbage", engine_gz + b"garbage",
             "preinstallimage.tar.gz"),
            ("empty archive",
             gzip.compress(root_tar_bytes([])),
             "preinstallimage.tar.gz"),
            ("traversal", gzip.compress(root_tar_bytes(
                [{"name": "../etc/passwd", "data": b"x"}])),
             "preinstallimage.tar.gz"),
            ("absolute", gzip.compress(root_tar_bytes(
                [{"name": "/etc/passwd", "data": b"x"}])),
             "preinstallimage.tar.gz"),
            ("duplicate", gzip.compress(root_tar_bytes(
                [{"name": "etc/a", "data": b"x"},
                 {"name": "./etc/a", "data": b"x"}])),
             "preinstallimage.tar.gz"),
            ("hardlink missing", gzip.compress(
                root_tar_bytes(
                    [{"name": "usr/bin/hard",
                      "type": tarfile.LNKTYPE,
                      "linkname": "usr/bin/gone"}])),
             "preinstallimage.tar.gz"),
            ("unknown pax", gzip.compress(root_tar_bytes(
                [{"name": "etc/a", "data": b"x",
                  "pax": {"SCHILY.acl.access": "user::rw-"}}])),
             "preinstallimage.tar.gz"),
            ("xattr base64 length",
             gzip.compress(root_tar_bytes(
                 [{"name": "etc/a", "data": b"x",
                   "pax": {
                       "LIBARCHIVE.xattr.user.a": "a",
                   }}])),
             "preinstallimage.tar.gz"),
            ("xattr base64 charset",
             gzip.compress(root_tar_bytes(
                 [{"name": "etc/a", "data": b"x",
                   "pax": {
                       "LIBARCHIVE.xattr.user.a":
                           "aGVs bG8",
                   }}])),
             "preinstallimage.tar.gz"),
            ("xattr base64 excess padding",
             gzip.compress(root_tar_bytes(
                 [{"name": "etc/a", "data": b"x",
                   "pax": {
                       "LIBARCHIVE.xattr.user.a":
                           "aGVsbG8===",
                   }}])),
             "preinstallimage.tar.gz"),
            ("xattr base64 wrong padding",
             gzip.compress(root_tar_bytes(
                 [{"name": "etc/a", "data": b"x",
                   "pax": {
                       "LIBARCHIVE.xattr.user.a":
                           "aGVsbG8==",
                   }}])),
             "preinstallimage.tar.gz"),
            ("xattr encodings disagree",
             gzip.compress(root_tar_bytes(
                 [{"name": "etc/a", "data": b"x",
                   "pax": {
                       "SCHILY.xattr.user.a": "one",
                       "LIBARCHIVE.xattr.user.a": "dHdv",
                   }}])),
             "preinstallimage.tar.gz"),
            ("root entry not dir", gzip.compress(
                root_tar_bytes(
                    [{"name": ".", "data": b"x"}])),
             "preinstallimage.tar.gz"),
            ("root entry repeated", gzip.compress(
                root_tar_bytes(
                    [{"name": ".",
                      "type": tarfile.DIRTYPE},
                     {"name": "./",
                      "type": tarfile.DIRTYPE},
                     {"name": "./etc/a", "data": b"x"}])),
             "preinstallimage.tar.gz")):
        rows, problem = archive_rows(data, name)
        assert rows is None and problem, (label, rows)
    if stock_zst is not None:
        rows, problem = archive_rows(
            stock_zst[:len(stock_zst) // 2],
            "preinstallimage.tar.zst")
        assert rows is None and problem, problem
        rows, problem = archive_rows(
            stock_zst + b"garbage",
            "preinstallimage.tar.zst")
        assert rows is None and problem, problem
        rows, problem = archive_rows(
            stock_zst, "preinstallimage.tar.zst")
        assert problem is None and rows == base_rows, problem
        # A root-sized archive: expanded past one zstd
        # block, so a decompressed block overshoots the
        # read size with compressed input still pending
        # and buffered-output drains interleave with it.
        # Rows judge clean and equal the gzip rows.
        big_specs = [
            {"name": f"usr/share/blob{index}",
             "data": bytes(
                 (index * 131 + offset * 17) % 251
                 for offset in range(100_000))}
            for index in range(20)]
        big_tar = root_tar_bytes(big_specs)
        big_gz_rows, problem = archive_rows(
            gzip.compress(big_tar))
        assert problem is None and big_gz_rows, problem
        big_zst_rows, problem = archive_rows(
            zstd_bytes(big_tar),
            "preinstallimage.tar.zst")
        assert problem is None, problem
        assert big_zst_rows == big_gz_rows

    # Info shape: order normalizes, shape/value report,
    # malformed refuses even identical in both arms.
    def info_rows(data):
        path = pre_tmp / "rows-info"
        path.write_bytes(data)
        return compare_mod.preinstallimage_info_rows(path)

    rows, problem = info_rows(stock_info)
    assert problem is None and rows, problem
    permuted, problem = info_rows(
        b"fedcba9876543210fedcba9876543210  coreutils\n"
        b"0123456789abcdef0123456789abcdef  bash\n")
    assert problem is None and permuted == rows, problem
    modelled, problem = info_rows(engine_info)
    assert problem is None and modelled != rows, problem
    # Caret (and tilde) are rpm version characters: both
    # info shapes carry them instead of refusing.
    caret, problem = info_rows(
        b"pkg 1.0^git1-1.1 x86_64\n")
    assert problem is None, problem
    assert caret == [("nevra", "pkg", "1.0^git1-1.1",
                      "x86_64")], caret
    caret, problem = info_rows(
        b"0123456789abcdef0123456789abcdef  "
        b"pkg-1.0^git1-1.1.x86_64\n")
    assert problem is None, problem
    assert caret == [(
        "hdrmd5", "pkg-1.0^git1-1.1.x86_64",
        "0123456789abcdef0123456789abcdef")], caret
    tilde, problem = info_rows(
        b"0123456789abcdef0123456789abcdef  "
        b"pkg-1.0~rc1-1.1.x86_64\n")
    assert problem is None and tilde, problem
    for label, data in (
            ("short md5", b"abc  bash\n"),
            ("one space",
             b"0123456789abcdef0123456789abcdef bash\n"),
            ("mixed shapes", stock_info + engine_info),
            ("duplicate package",
             stock_info
             + b"0123456789abcdef0123456789abcdef  bash\n"),
            ("no trailing newline", stock_info.rstrip(b"\n")),
            ("empty", b""),
            ("blank line", stock_info + b"\n")):
        rows, problem = info_rows(data)
        assert rows is None and problem, (label, rows)
    pre_bad_info = write_snapshot(
        pre_tmp / "bad-info",
        **pre_kwargs("preinstallimage.tar.gz", engine_gz,
                     b"abc  bash\n"))
    _package, diffs = compare_mod.compare(
        pre_bad_info, pre_bad_info,
        backend="preinstallimage")
    assert any(
        "preinstallimage.info" in d for d in diffs), diffs
    pre_both = write_snapshot(
        pre_tmp / "both",
        **{**engine_kwargs,
           "binaries": [
               "_buildenv", "_statistics",
               "preinstallimage.info",
               "preinstallimage.tar.zst",
               "preinstallimage.tar.gz",
           ],
           "other": {
               "preinstallimage.info": engine_info,
               "preinstallimage.tar.zst": b"zstd-bytes\n",
               "preinstallimage.tar.gz": engine_gz,
           }})
    _package, diffs = compare_mod.compare(
        pre_both, pre_both, backend="preinstallimage")
    assert any(
        "lists 2 preinstallimage tar" in d for d in diffs), diffs
    pre_xz = write_snapshot(
        pre_tmp / "xz",
        **pre_kwargs("preinstallimage.tar.xz",
                     b"tar-bytes\n", engine_info))
    _package, diffs = compare_mod.compare(
        pre_xz, pre_xz, backend="preinstallimage")
    assert any(
        "not modelled evidence" in d
        and "preinstallimage.tar.xz" in d for d in diffs), diffs
    pre_bare = write_snapshot(
        pre_tmp / "bare",
        **{**engine_kwargs,
           "binaries": ["_buildenv", "_statistics"],
           "other": {}})
    _package, diffs = compare_mod.compare(
        pre_bare, pre_bare, backend="preinstallimage")
    assert any(
        "preinstallimage tar" in d for d in diffs), diffs
    assert any(
        "preinstallimage.info" in d for d in diffs), diffs
    # The factory-aarch64 leg identity: its own
    # project, aarch64 throughout. Clean only under
    # that identity; the x86_64 project identity diffs.
    pre_aarch64_kwargs = dict(
        engine_kwargs,
        buildenv=engine_kwargs["buildenv"].replace(
            "buildcrab:stage2-preinstallimage",
            "buildcrab:stage2-preinstallimage-aarch64").replace(
            "x86_64", "aarch64"),
        statistics=engine_kwargs["statistics"].replace(
            "x86_64", "aarch64"),
        other={
            name: content.replace(b"x86_64", b"aarch64")
            for name, content in engine_kwargs["other"].items()
        },
    )
    pre_aarch64_stock = write_snapshot(
        pre_tmp / "aarch64-stock", **pre_aarch64_kwargs)
    pre_aarch64_engine = write_snapshot(
        pre_tmp / "aarch64-engine", **pre_aarch64_kwargs)
    _package, diffs = compare_mod.compare(
        pre_aarch64_stock, pre_aarch64_engine,
        project="buildcrab:stage2-preinstallimage-aarch64",
        arch="aarch64", backend="preinstallimage")
    assert diffs == engine_scope_diffs, diffs
    _package, diffs = compare_mod.compare(
        pre_aarch64_stock, pre_aarch64_engine,
        arch="aarch64", backend="preinstallimage")
    assert diffs, "preinstallimage aarch64 identity compared clean"

    # A versionless preinstallimage recipe stamps versrel
    # unknown-<vrev> in stock buildinfo, job history and
    # _buildenv. That exact shape is modelled for
    # preinstallimage only: evr_ok itself does not relax,
    # another backend carrying it diffs, and a
    # non-canonical vrev (zero, leading zero, suffix, past
    # the counter bound) is shaped garbage everywhere.
    import obs_model as _pre_obs_model

    assert not _pre_obs_model.evr_ok("unknown-1")
    assert not compare_mod.evr_ok("unknown-1")
    assert _pre_obs_model.versrel_ok("unknown-1", "preinstallimage")
    assert _pre_obs_model.versrel_ok("1.0-1", "preinstallimage")
    assert _pre_obs_model.versrel_ok("1.0-1", "rpm")
    for _bad in ("unknown-0", "unknown-01", "unknown-",
                 "unknown-1a", "unknown-1.1", "unknown-1000001",
                 "Unknown-1"):
        assert not _pre_obs_model.versrel_ok(
            _bad, "preinstallimage"), _bad
    for _backend in ("rpm", "deb", "arch", "flatpak", "apk",
                     "kiwi", None, ""):
        assert not _pre_obs_model.versrel_ok(
            "unknown-1", _backend), _backend

    def _pre_buildinfo(versrel):
        root, problem = _pre_obs_model.parse_xml_document((
            '<buildinfo project="buildcrab:stage2-preinstallimage" '
            'repository="standard" package="buildcrab-hello">'
            "<arch>x86_64</arch>"
            f"<versrel>{versrel}</versrel><bcnt>1</bcnt>"
            "<release>1.1</release>"
            '<bdep name="bash" version="5.3.20" release="11.1" '
            'arch="x86_64" hdrmd5="' + "c" * 32 + '" '
            'project="buildcrab:stage2-preinstallimage" '
            'repository="standard"/></buildinfo>').encode())
        assert problem is None, problem
        return root

    def _pre_expect(backend):
        return dict(
            project="buildcrab:stage2-preinstallimage",
            repository="standard", arch="x86_64",
            package="buildcrab-hello", backend=backend)

    assert _pre_obs_model.buildinfo_modelled(
        _pre_buildinfo("unknown-1"),
        _pre_expect("preinstallimage")) is True
    assert _pre_obs_model.buildinfo_problem(
        _pre_buildinfo("unknown-1"),
        _pre_expect("preinstallimage")) is None
    for _backend in ("rpm", "kiwi"):
        assert _pre_obs_model.buildinfo_modelled(
            _pre_buildinfo("unknown-1"),
            _pre_expect(_backend)) is False, _backend
    _problem = _pre_obs_model.buildinfo_problem(
        _pre_buildinfo("unknown-01"),
        _pre_expect("preinstallimage"))
    assert _problem and "versrel" in _problem, _problem
    assert "unknown-01" in _problem, _problem

    def _pre_job_history(versrel):
        root, problem = _pre_obs_model.parse_xml_document((
            "<jobhistlist>"
            '<jobhist package="buildcrab-hello" '
            f'versrel="{versrel}" bcnt="1" '
            'endtime="1766000000" code="succeeded" '
            'hostarch="x86_64"/></jobhistlist>').encode())
        assert problem is None, problem
        return root

    assert _pre_obs_model.job_history_modelled(
        _pre_job_history("unknown-1"), "buildcrab-hello",
        "x86_64", "preinstallimage") == [(1766000000, "succeeded")]
    for _backend in ("rpm", "kiwi", None, ""):
        assert _pre_obs_model.job_history_modelled(
            _pre_job_history("unknown-1"), "buildcrab-hello",
            "x86_64", _backend) is None, _backend
    assert _pre_obs_model.job_history_modelled(
        _pre_job_history("unknown-01"), "buildcrab-hello",
        "x86_64", "preinstallimage") is None

    def _pre_versrel_kwargs(versrel):
        kwargs = pre_kwargs(
            engine_archive_name, engine_archive, engine_info)
        kwargs["buildenv"] = kwargs["buildenv"].replace(
            "<release>1</release>",
            f"<versrel>{versrel}</versrel><bcnt>1</bcnt>"
            "<release>1.1</release>")
        return kwargs

    pre_versrel = write_snapshot(
        pre_tmp / "versrel-stock",
        **_pre_versrel_kwargs("unknown-1"))
    pre_versrel2 = write_snapshot(
        pre_tmp / "versrel-engine",
        **_pre_versrel_kwargs("unknown-1"))
    _package, diffs = compare_mod.compare(
        pre_versrel, pre_versrel2, backend="preinstallimage")
    assert diffs == engine_scope_diffs, diffs
    for _bad in ("unknown-0", "unknown-01", "unknown-1a"):
        pre_bad_versrel = write_snapshot(
            pre_tmp / f"versrel-{_bad}",
            **_pre_versrel_kwargs(_bad))
        _package, diffs = compare_mod.compare(
            pre_bad_versrel, pre_bad_versrel,
            backend="preinstallimage")
        assert any(
            "_buildenv versrel value is implausible" in d
            for d in diffs), (_bad, diffs)
    rpm_versrel = write_snapshot(
        pre_tmp / "versrel-rpm",
        buildenv=BUILDENV.replace(
            "<release>1</release>",
            "<versrel>unknown-1</versrel><bcnt>1</bcnt>"
            "<release>1.1</release>"))
    _package, diffs = compare_mod.compare(
        rpm_versrel, rpm_versrel, backend="rpm")
    assert any(
        "_buildenv versrel value is implausible" in d
        for d in diffs), diffs

    # unknown-<n> is the versionless versrel for source
    # counter n, so the release incarnation counter must
    # be n: unknown-2/999 beside release 1.1 diff even
    # when both arms carry the same mismatch, while the
    # matching counter (unknown-2, release 2.1) is clean.
    for _bad in ("unknown-2", "unknown-999"):
        pre_counter = write_snapshot(
            pre_tmp / f"versrel-counter-{_bad}",
            **_pre_versrel_kwargs(_bad))
        _package, diffs = compare_mod.compare(
            pre_counter, pre_counter,
            backend="preinstallimage")
        assert any(
            "does not match release" in d and _bad in d
            for d in diffs), (_bad, diffs)
    _matched = _pre_versrel_kwargs("unknown-2")
    _matched["buildenv"] = _matched["buildenv"].replace(
        "<release>1.1</release>", "<release>2.1</release>")
    pre_matched = write_snapshot(
        pre_tmp / "versrel-counter-matched", **_matched)
    pre_matched2 = write_snapshot(
        pre_tmp / "versrel-counter-matched2", **_matched)
    _package, diffs = compare_mod.compare(
        pre_matched, pre_matched2, backend="preinstallimage")
    assert diffs == engine_scope_diffs, diffs

    # An absent snapshot is one diff per arm/package, not
    # the cascade of unreadable-evidence diffs a missing
    # directory otherwise produces.
    _package, diffs = compare_mod.compare(
        pre_tmp / "absent-stock", pre_engine,
        backend="preinstallimage")
    assert _package == "buildcrab-hello", _package
    assert diffs == ["stock snapshot is absent"], diffs
    _package, diffs = compare_mod.compare(
        pre_engine, pre_tmp / "absent-engine",
        backend="preinstallimage")
    assert diffs == ["engine snapshot is absent"], diffs
    _package, diffs = compare_mod.compare(
        pre_tmp / "absent-a" / "buildcrab-hello",
        pre_tmp / "absent-b" / "buildcrab-hello",
        backend="preinstallimage")
    assert _package == "buildcrab-hello", _package
    assert diffs == [
        "stock snapshot is absent",
        "engine snapshot is absent",
    ], diffs
    # A present but malformed arm beside an absent one
    # still reports its own malformation; the absent
    # short-circuit must not swallow it.
    malformed_engine = pre_tmp / "malformed-engine"
    malformed_engine.mkdir()
    _package, diffs = compare_mod.compare(
        pre_tmp / "absent-stock-malformed", malformed_engine,
        backend="preinstallimage")
    assert "stock snapshot is absent" in diffs, diffs
    assert any(
        d.startswith("engine snapshot:") for d in diffs), diffs
finally:
    shutil.rmtree(pre_tmp, ignore_errors=True)

tmp = Path(tempfile.mkdtemp())
try:
    for fmt, (binary, meta_template, _recipe, _wrote) in FORMAT_CASES.items():
        # Clean pair: only build-specific meta lines differ.
        stock = write_format_snapshot(tmp / f"{fmt}-stock", fmt)
        engine = write_format_snapshot(
            tmp / f"{fmt}-engine",
            fmt,
            meta=format_meta(fmt, 10),
        )
        if fmt == "apk":
            add_apk_waived(engine)
        _package, diffs = compare_mod.compare(stock, engine, backend=fmt)
        assert not diffs, (fmt, diffs)
        # Post-build-checks/brp judging is rpm-domain: rpm
        # postcheck failure evidence in one arm of a non-rpm
        # pair is not a difference, and neither section is
        # required present (the clean pair above carries
        # neither).
        postcheck_stock = write_format_snapshot(
            tmp / f"{fmt}-postcheck-stock",
            fmt,
            log=(
                f'[    0s] started "build {_recipe}" at now\n'
                f"[    1s] ----- building {_recipe} (user abuild)\n"
                "[    2s] calling /usr/lib/rpm/brp-suse.d/"
                "brp-25-symlink\n"
                f"[    5s] {_wrote}\n"
                "[    6s] ... running 00-check-install-rpms\n"
                "[    6s] failed to install rpms, aborting build\n"
                f'[    7s] finished "build {_recipe}" at now\n'
            ),
        )
        _package, diffs = compare_mod.compare(
            postcheck_stock, engine, backend=fmt
        )
        assert not diffs, (fmt, diffs)
        # Meta identity difference diffs.
        engine = write_format_snapshot(
            tmp / f"{fmt}-meta-engine",
            fmt,
            meta=(
                frame_deb(meta_template.format(size=9).replace(
                    "buildcrab-hello", "buildcrab-other", 1))
                if fmt == "deb" else
                frame_arch(meta_template.format(size=9).replace(
                    "buildcrab-hello", "buildcrab-other", 1))
                if fmt == "arch" else
                frame_apk(meta_template.format(size=9).replace(
                    "buildcrab-hello", "buildcrab-other", 1))
                if fmt == "apk" else
                meta_template.format(size=9).replace(
                    "org.buildcrab.Hello", "org.buildcrab.Other")
            ),
        )
        _package, diffs = compare_mod.compare(stock, engine, backend=fmt)
        assert any(f"{fmt} meta differs" in d for d in diffs), (fmt, diffs)
        # Payload digest difference diffs.
        engine = write_format_snapshot(
            tmp / f"{fmt}-payload-engine",
            fmt,
            payload=FORMAT_PAYLOAD.replace("a" * 64, "b" * 64),
        )
        _package, diffs = compare_mod.compare(stock, engine, backend=fmt)
        assert any(f"{fmt} payload differs" in d for d in diffs), (fmt, diffs)
        # Malformed payload row in both arms diffs, attributed:
        # a unicode-digit size is not ASCII evidence.
        bad_payload = FORMAT_PAYLOAD.replace(" 24 ", " \u00b2 ")
        bad_stock = write_format_snapshot(
            tmp / f"{fmt}-bad-stock", fmt, payload=bad_payload
        )
        bad_engine = write_format_snapshot(
            tmp / f"{fmt}-bad-engine", fmt, payload=bad_payload
        )
        _package, diffs = compare_mod.compare(bad_stock, bad_engine, backend=fmt)
        assert any("payload row malformed" in d for d in diffs), (fmt, diffs)
        # Evidence terminators are evidence: a payload or
        # meta that lost its final newline (or carries CR
        # row endings) in both arms is truncated evidence,
        # never the same rows without formatting. The
        # extractor writes LF-terminated evidence only.
        for label, payload in (
            ("no-final", FORMAT_PAYLOAD.rstrip("\n")),
            ("crlf", FORMAT_PAYLOAD.replace("\n", "\r\n")),
        ):
            term_stock = write_format_snapshot(
                tmp / f"{fmt}-term-{label}-stock", fmt,
                payload=payload,
            )
            term_engine = write_format_snapshot(
                tmp / f"{fmt}-term-{label}-engine", fmt,
                payload=payload,
            )
            _package, diffs = compare_mod.compare(
                term_stock, term_engine, backend=fmt)
            assert any(
                "payload lacks a final newline" in d
                for d in diffs
            ), (fmt, label, diffs)
        unterminated = format_meta(fmt, 9).rstrip("\n")
        term_stock = write_format_snapshot(
            tmp / f"{fmt}-meta-term-stock", fmt, meta=unterminated,
        )
        term_engine = write_format_snapshot(
            tmp / f"{fmt}-meta-term-engine", fmt, meta=unterminated,
        )
        _package, diffs = compare_mod.compare(
            term_stock, term_engine, backend=fmt)
        assert any(
            "meta lacks a final newline" in d
            or "lack a final newline" in d
            for d in diffs
        ), (fmt, diffs)
        # CRLF meta in both arms diffs the same way: for
        # deb/arch/apk the primary segment itself is CRLF and
        # correctly framed over those bytes, so framing
        # and identity parse and only the terminator check
        # refuses it; flatpak meta is CRLF whole.
        crlf_segment = meta_template.format(size=9).replace(
            "\n", "\r\n")
        crlf_meta = (
            frame_deb(crlf_segment) if fmt == "deb" else
            frame_arch(crlf_segment) if fmt == "arch" else
            frame_apk(crlf_segment) if fmt == "apk" else
            crlf_segment
        )
        term_stock = write_format_snapshot(
            tmp / f"{fmt}-meta-crlf-stock", fmt, meta=crlf_meta,
        )
        term_engine = write_format_snapshot(
            tmp / f"{fmt}-meta-crlf-engine", fmt, meta=crlf_meta,
        )
        _package, diffs = compare_mod.compare(
            term_stock, term_engine, backend=fmt)
        assert any(
            f"{fmt} meta lacks a final newline or carries CR" in d
            for d in diffs
        ), (fmt, diffs)
        if fmt == "deb":
            # CRLF in the framed evidence lines after an LF
            # segment is the same class at the framing
            # boundary, not sorted Ar-Member evidence.
            crlf_extra = format_meta(fmt, 9).replace(
                "Ar-Member: control.tar.xz 0644\n",
                "Ar-Member: control.tar.xz 0644\r\n",
            )
            term_stock = write_format_snapshot(
                tmp / f"{fmt}-extra-crlf-stock", fmt,
                meta=crlf_extra,
            )
            term_engine = write_format_snapshot(
                tmp / f"{fmt}-extra-crlf-engine", fmt,
                meta=crlf_extra,
            )
            _package, diffs = compare_mod.compare(
                term_stock, term_engine, backend=fmt)
            assert any(
                "meta identity framing evidence lacks" in d
                for d in diffs
            ), (fmt, diffs)
        # Empty meta in both arms is malformed, never parity.
        empty_stock = write_format_snapshot(
            tmp / f"{fmt}-empty-stock", fmt, meta=""
        )
        empty_engine = write_format_snapshot(
            tmp / f"{fmt}-empty-engine", fmt, meta=""
        )
        _package, diffs = compare_mod.compare(empty_stock, empty_engine, backend=fmt)
        assert any(f"{fmt} meta empty" in d for d in diffs), (fmt, diffs)
        assert any(
            "meta identity" in d or "meta ref" in d for d in diffs
        ), (fmt, diffs)
        # Missing payload evidence diffs.
        missing = write_format_snapshot(tmp / f"{fmt}-missing-engine", fmt)
        (missing / fmt / f"{binary}.payload").unlink()
        _package, diffs = compare_mod.compare(stock, missing, backend=fmt)
        assert any(f"{fmt} payload missing" in d for d in diffs), (fmt, diffs)
        # Unlisted evidence under the format directory diffs.
        extra = write_format_snapshot(tmp / f"{fmt}-extra-engine", fmt)
        (extra / fmt / "junk").write_text("junk\n")
        _package, diffs = compare_mod.compare(stock, extra, backend=fmt)
        assert any(f"unlisted snapshot file '{fmt}/junk'" in d for d in diffs), (
            fmt,
            diffs,
        )
        # A FIFO payload diffs instead of hanging the comparator.
        fifo = write_format_snapshot(tmp / f"{fmt}-fifo-engine", fmt)
        (fifo / fmt / f"{binary}.payload").unlink()
        os.mkfifo(fifo / fmt / f"{binary}.payload")
        _package, diffs = compare_mod.compare(stock, fifo, backend=fmt)
        assert any(f"{fmt} payload missing" in d for d in diffs), (fmt, diffs)
finally:
    shutil.rmtree(tmp)

# Arch pkgrel waiver snapshots: stock leaves the plain
# recipe pkgrel, the engine stamps the scheduler release,
# and only that slot (pkgver plus own/split-sibling pins at
# the package version) drops. An unstamped or mixed-pkgrel
# engine, and an external pin riding the slot, diff.
tmp = Path(tempfile.mkdtemp())
try:
    def arch_snapshot(root, pkgrel, *, sibling_pkgrel=None,
                      external_slot=None, packager=None):
        main = f"buildcrab-hello-1.0-{pkgrel}-any.pkg.tar.zst"
        binaries = ["_buildenv", "_statistics", main]
        meta_by_name = {}
        lines = [
            "pkgname = buildcrab-hello",
            f"pkgver = 1.0-{pkgrel}",
            "arch = any",
            "builddate = 9",
            "packager = Builder 9",
            f"depend = buildcrab-hello=1.0-{pkgrel}",
            f"depend = buildcrab-hello-tools=1.0-{pkgrel}",
            "depend = glibc="
            + (f"1.0-{external_slot}" if external_slot else "2.0-1"),
        ]
        meta_by_name[main] = frame_arch("\n".join(lines) + "\n")
        if sibling_pkgrel is not None:
            sibling = (
                f"buildcrab-hello-tools-1.0-{sibling_pkgrel}"
                "-any.pkg.tar.zst"
            )
            binaries.append(sibling)
            meta_by_name[sibling] = frame_arch(
                "pkgname = buildcrab-hello-tools\n"
                f"pkgver = 1.0-{sibling_pkgrel}\n"
                "arch = any\nbuilddate = 9\npackager = Builder 9\n"
            )
        other = {}
        if packager is not None:
            binaries.append("makepkg.conf")
            other["makepkg.conf"] = (
                "source /etc/makepkg.conf\n"
                "BUILDDIR=/usr/src/packages/BUILD\n"
                "PKGDEST=/usr/src/packages/ARCHPKGS\n"
                f'PACKAGER="{packager}"\n'
            )
        buildenv = BUILDENV.replace(
            "buildcrab:stage2", "buildcrab:stage2-arch"
        ).replace(
            "<release>1</release>",
            "<versrel>1.0-6</versrel><bcnt>1</bcnt>"
            "<release>6.1</release>",
        )
        return write_format_snapshot(
            root, "arch", binaries=binaries, buildenv=buildenv,
            other=other, meta_by_name=meta_by_name,
            log=(
                '[    0s] started "build PKGBUILD" at now\n'
                "[    1s] ----- building PKGBUILD (user abuild)\n"
                f"[    5s] ==> Finished making: "
                f"buildcrab-hello 1.0-{pkgrel} (date)\n"
                '[    6s] finished "build PKGBUILD" at now\n'
            ),
        )

    def arch_case(name, stock_kwargs, engine_kwargs, want_clean,
                  want_text=None):
        stock = arch_snapshot(tmp / f"{name}-stock", **stock_kwargs)
        engine = arch_snapshot(tmp / f"{name}-engine", **engine_kwargs)
        _package, diffs = compare_mod.compare(
            stock, engine, backend="arch")
        if want_clean:
            assert not diffs, (name, diffs)
        else:
            assert diffs, (name, "want differences, got clean")
            assert any(want_text in d for d in diffs), (name, diffs)

    plain = {"pkgrel": "1", "sibling_pkgrel": "1"}
    stamped = {"pkgrel": "6.1", "sibling_pkgrel": "6.1"}
    # Plain stock vs stamped engine: own/sibling pins ride
    # the slot and drop with it.
    arch_case("arch-plain-vs-stamped", plain, stamped, True)
    # An unstamped engine hides inside no waiver.
    arch_case(
        "arch-unstamped-engine", plain, plain, False,
        "engine arch pkgrel is not the scheduler stamp")
    # Mixed pkgrels in the engine arm diff, plain or a
    # stranger incarnation beside the stamp.
    arch_case(
        "arch-mixed-plain", plain,
        {"pkgrel": "6.1", "sibling_pkgrel": "1"}, False,
        "does not match binary releases")
    arch_case(
        "arch-mixed-incarnation", plain,
        {"pkgrel": "6.1", "sibling_pkgrel": "7.1"}, False,
        "mixed release incarnations")
    # An external pin at the package version is not waived:
    # its slot differing between arms is a meta difference.
    arch_case(
        "arch-external-pin",
        {**plain, "external_slot": "1"},
        {**stamped, "external_slot": "6.1"},
        False, "arch meta differs")
    # makepkg.conf PACKAGER host: each arm naming its own
    # worker host compares clean; a host/email mismatch
    # compares verbatim and diffs.
    arch_case(
        "arch-makepkg-host",
        {**plain, "packager": "worker-a <abuild@worker-a>"},
        {**stamped, "packager": "worker-b <abuild@worker-b>"},
        True)
    arch_case(
        "arch-makepkg-host-mismatch",
        {**plain, "packager": "worker-a <abuild@worker-a>"},
        {**stamped, "packager": "worker-b <abuild@other>"},
        False, "artifact content differs for 'makepkg.conf'")
    conf = (
        "source /etc/makepkg.conf\n"
        "BUILDDIR=/usr/src/packages/BUILD\n"
        "PKGDEST=/usr/src/packages/ARCHPKGS\n"
    )
    assert compare_mod.normalized_makepkg_conf(
        conf + 'PACKAGER="worker-a <abuild@worker-a>"\n'
    ) == conf + 'PACKAGER="host <abuild@host>"\n'
    mismatched = conf + 'PACKAGER="worker-a <abuild@other>"\n'
    assert compare_mod.normalized_makepkg_conf(mismatched) == mismatched
finally:
    shutil.rmtree(tmp)

# Meta identity and payload shape are total: identical
# other-package, empty-value, or duplicate identity meta and
# identical malformed payload rows in BOTH arms diff, never
# pass as parity. Payload rows encode type/rdev/link kind,
# so those differences diff too.
tmp = Path(tempfile.mkdtemp())
try:
    # makepkg's generated-by comment and blank lines in
    # .PKGINFO are build-specific, not identity: a commented
    # primary compares clean against a bare one.
    stock = write_format_snapshot(tmp / "makepkg-stock", "arch")
    engine = write_format_snapshot(
        tmp / "makepkg-engine", "arch",
        meta=frame_arch(
            "# Generated by makepkg 7.0.0\n\n"
            + FORMAT_CASES["arch"][1].format(size=9)
        ),
    )
    _package, diffs = compare_mod.compare(
        stock, engine, backend="arch"
    )
    assert not diffs, diffs
    # Any other #-line is package meta, not the makepkg
    # generated-by comment: it diffs across arms and is
    # malformed identity meta, never dropped with it.
    evil = write_format_snapshot(
        tmp / "arch-comment-engine", "arch",
        meta=frame_arch(
            "# evil comment\n"
            + FORMAT_CASES["arch"][1].format(size=9)
        ),
    )
    _package, diffs = compare_mod.compare(
        stock, evil, backend="arch"
    )
    assert any("arch meta" in d for d in diffs), diffs
    assert "# evil comment" in compare_mod.normalized_format_meta(
        "arch", "# evil comment\npkgname = buildcrab-hello\n"
    )
    assert "Generated by" not in \
        compare_mod.normalized_format_meta(
            "arch",
            "# Generated by makepkg 7.0.0\n"
            "pkgname = buildcrab-hello\n",
        )
    # Hyphen in a version component is deb/arch/apk bdep scope
    # only: rpm-shaped version/evr checks stay strict, the
    # bdep spelling passes where it is named.
    assert not compare_mod.version_ok("1-2")
    assert compare_mod.version_ok("1-2", allow_hyphen=True)
    assert not compare_mod.evr_ok("1-2-3")
    assert compare_mod.evr_ok("1.0-1")
    assert compare_mod.evr_ok("2:1.0-1")
    for backend, hyphen_clean in (
        ("deb", True), ("arch", True), ("apk", True),
        ("rpm", False), ("flatpak", False),
    ):
        project = compare_mod.BACKEND_PROJECTS[backend]
        aux = compare_mod.BACKEND_AUX_PROJECTS[backend]
        snap_dir = tmp / f"bdep-{backend}"
        (snap_dir / "files").mkdir(parents=True)
        (snap_dir / "files" / "_buildenv").write_text(
            BUILDENV.replace("buildcrab:stage2", project)
            .replace('version="5.3.20"',
                     'version="4.16.0-2+really2.41.5"')
        )
        problems = compare_mod.buildenv_problems(
            {"dir": snap_dir, "binaries": ["_buildenv"]},
            {
                "package": "buildcrab-hello",
                "project": project,
                "repository": "standard",
                "arch": "x86_64",
                "backend": backend,
                "bdep_arches": ("x86_64", "noarch", "amd64",
                                "all", "any"),
                "bdep_projects": (project,) + (
                    (aux,) if aux else ()),
            },
        )
        implausible = [p for p in problems if "bdep" in p]
        assert bool(implausible) != hyphen_clean, (
            backend, problems)
    # Release is required on an rpm/flatpak bdep (an rpm
    # EVR always carries one): losing it invalidates the
    # whole _buildenv, stamp included, however identical
    # both arms are. A native deb/arch/apk bdep may carry no
    # separate revision and stays valid with its stamp.
    for backend, want_clean in (
        ("rpm", False), ("flatpak", False),
        ("deb", True), ("arch", True), ("apk", True),
    ):
        project = compare_mod.BACKEND_PROJECTS[backend]
        aux = compare_mod.BACKEND_AUX_PROJECTS[backend]
        buildenv = BUILDENV_REAL.replace(
            "buildcrab:stage2", project)
        if backend == "deb":
            buildenv = buildenv.replace(
                'arch="x86_64"', 'arch="amd64"').replace(
                'arch="noarch"', 'arch="all"')
        if backend == "arch":
            buildenv = buildenv.replace(
                'arch="noarch"', 'arch="any"')
        expected = {
            "package": "buildcrab-hello",
            "project": project,
            "repository": "standard",
            "arch": "x86_64",
            "backend": backend,
            "bdep_arches": compare_mod.bdep_arches(
                backend, "x86_64"),
            "bdep_projects": (project,) + (
                (aux,) if aux else ()),
        }
        for label, text, clean in (
            ("intact", buildenv, True),
            ("no-release",
             buildenv.replace(' release="11.1"', "", 1),
             want_clean),
        ):
            snap_dir = tmp / f"bdep-release-{backend}-{label}"
            (snap_dir / "files").mkdir(parents=True)
            (snap_dir / "files" / "_buildenv").write_text(text)
            problems, stamp, _identity = (
                compare_mod.buildenv_problems_and_stamp(
                    {"dir": snap_dir,
                     "binaries": ["_buildenv"]},
                    expected,
                )
            )
            assert bool(problems) != clean, (
                backend, label, problems)
            assert stamp == ("1.1" if clean else None), (
                backend, label, problems, stamp)
    # Deb bdep arch follows the fixture arch's Debian
    # spelling: an aarch64 fixture closes over arm64/all,
    # never amd64; x86_64 closes over amd64/all.
    assert compare_mod.bdep_arches("deb", "aarch64") == (
        "arm64", "all")
    assert compare_mod.bdep_arches("deb", "x86_64") == (
        "amd64", "all")
    assert compare_mod.bdep_arches("deb", "s390") == ("all",)
    for bdep_arch, want_clean in (
            ("arm64", True), ("all", True), ("amd64", False),
            ("aarch64", False)):
        snaps = []
        for label in ("stock", "engine"):
            snap = write_format_snapshot(
                tmp / f"deb-aarch64-{bdep_arch}-{label}", "deb")
            buildenv = snap / "files" / "_buildenv"
            buildenv.write_text(
                buildenv.read_text()
                .replace("<arch>x86_64</arch>",
                         "<arch>aarch64</arch>")
                .replace('arch="amd64"',
                         f'arch="{bdep_arch}"'))
            statistics = snap / "files" / "_statistics"
            statistics.write_text(
                statistics.read_text().replace(
                    "<hostarch>x86_64</hostarch>",
                    "<hostarch>aarch64</hostarch>"))
            # The arch respelling changed file sizes; the
            # binary list carries them exactly.
            listing = snap / "binaries.tsv"
            rows = []
            for row in listing.read_text().splitlines():
                name, _size, mtime = row.split("\t")
                size = (snap / "files" / name).stat().st_size
                rows.append(f"{name}\t{size}\t{mtime}")
            listing.write_text("\n".join(rows) + "\n")
            snaps.append(snap)
        _package, diffs = compare_mod.compare(
            snaps[0], snaps[1], arch="aarch64", backend="deb")
        assert bool(diffs) != want_clean, (bdep_arch, diffs)
    # The factory-i586 kernel vminstall crosses arches:
    # kernel-obs-build on x86_64 from the kernel
    # auxiliary is the one cross-arch bdep the i586
    # closure carries. Any other x86_64 bdep, the kernel
    # from the main project, the kernel on another arch,
    # or the kernel auxiliary unnamed in the comparison
    # identity is another cell's closure and diffs,
    # however identical both arms are.
    i586_project = compare_mod.FIXTURE_PROJECTS[
        ("rpm", "factory-i586")]
    i586_aux = compare_mod.FIXTURE_AUX_PROJECTS[
        ("rpm", "factory-i586")]

    def i586_buildenv(name, arch, project):
        return (
            f'<buildinfo project="{i586_project}" '
            'repository="standard" '
            'package="buildcrab-hello"><arch>i586</arch>'
            "<srcmd5>" + "b" * 32 + "</srcmd5>"
            "<release>1</release>"
            f"<config>%define _project {i586_project}</config>"
            '<bdep name="bash" version="5.3.20" '
            'release="11.1" arch="i586" hdrmd5="'
            + "c" * 32
            + f'" project="{i586_project}" '
            'repository="standard"/>'
            f'<bdep name="{name}" version="6.12.0" '
            f'release="1.1" arch="{arch}" hdrmd5="'
            + "d" * 32
            + f'" project="{project}" '
            'repository="standard"/></buildinfo>\n'
        )

    for label, name, arch, project, aux, want_clean in (
        ("kernel-aux", "kernel-obs-build", "x86_64",
         i586_aux, i586_aux, True),
        ("other-x86-64", "gcc", "x86_64",
         i586_aux, i586_aux, False),
        ("kernel-main", "kernel-obs-build", "x86_64",
         i586_project, i586_aux, False),
        ("kernel-other-arch", "kernel-obs-build",
         "aarch64", i586_aux, i586_aux, False),
        ("kernel-aux-unnamed", "kernel-obs-build",
         "x86_64", i586_aux, None, False),
    ):
        snaps = [
            write_snapshot(
                tmp / f"i586-{label}-{arm}",
                buildenv=i586_buildenv(name, arch, project))
            for arm in ("stock", "engine")
        ]
        _package, diffs = compare_mod.compare(
            snaps[0], snaps[1], project=i586_project,
            arch="i586", backend="rpm", aux_project=aux)
        assert bool(diffs) != want_clean, (label, diffs)
        if not want_clean:
            assert any(
                "bdep is implausible" in diff
                for diff in diffs), (label, diffs)
    # The flatpak bundle release suffix is the scheduler
    # incarnation: arms at differing releases pair clean,
    # and the bare <app-id>.flatpak shape is unmodelled.
    assert compare_mod.binary_name_ok(
        "org.buildcrab.Hello-1.0-2.1.flatpak",
        "buildcrab-hello", "flatpak",
    )
    assert not compare_mod.binary_name_ok(
        "org.buildcrab.Hello.flatpak",
        "buildcrab-hello", "flatpak",
    )
    # Deb/arch/flatpak/apk filename domains, like rpm's:
    # version, release, and arch components are validated
    # per format (a Debian arch is amd64/all, an Arch
    # arch x86_64/any, an apk arch x86_64/noarch; no
    # spelling crosses), and the
    # flatpak release/app-id domains are ASCII only.
    for name, package, backend, want in (
        ("buildcrab-hello_1.0_all.deb",
         "buildcrab-hello", "deb", True),
        ("buildcrab-hello_1.0-1_amd64.deb",
         "buildcrab-hello", "deb", True),
        ("buildcrab-extra-data_1.0_all.deb",
         "buildcrab-extra", "deb", True),
        ("buildcrab-hello_!!!_all.deb",
         "buildcrab-hello", "deb", False),
        ("buildcrab-hello_1.0_evilarch.deb",
         "buildcrab-hello", "deb", False),
        ("buildcrab-hello_1.0_any.deb",
         "buildcrab-hello", "deb", False),
        ("buildcrab-hello_1.0_x86_64.deb",
         "buildcrab-hello", "deb", False),
        ("buildcrab-hello_1.0-1.dsc",
         "buildcrab-hello", "deb", True),
        ("buildcrab-hello_1.0-1_amd64.buildinfo",
         "buildcrab-hello", "deb", True),
        ("buildcrab-hello_1.0_x86_64.buildinfo",
         "buildcrab-hello", "deb", False),
        ("buildcrab-hello_1.0-1.tar.xz",
         "buildcrab-hello", "deb", True),
        ("buildcrab-hello_1.0-1.tar.gz",
         "buildcrab-hello", "deb", True),
        ("buildcrab-hello_1.0-1.tar.bz2",
         "buildcrab-hello", "deb", True),
        ("buildcrab-hello_1.0-1_amd64.changes",
         "buildcrab-hello", "deb", True),
        ("buildcrab-hello_1.0-1.dsc",
         "buildcrab-hello", "rpm", False),
        ("buildcrab-hello_1.0-1.tar.xz",
         "buildcrab-hello", "arch", False),
        ("buildcrab-hello_1.0-1_amd64.buildinfo",
         "buildcrab-hello", "flatpak", False),
        ("buildcrab-hello_1.0-1_amd64.changes",
         "buildcrab-hello", "rpm", False),
        ("buildcrab-hello-1.0-1-any.pkg.tar.zst",
         "buildcrab-hello", "arch", True),
        ("buildcrab-hello-1.0-1-x86_64.pkg.tar.zst",
         "buildcrab-hello", "arch", True),
        ("buildcrab-extra-data-1.0-2.1-any.pkg.tar.zst",
         "buildcrab-extra", "arch", True),
        ("buildcrab-hello-!!!-1-any.pkg.tar.zst",
         "buildcrab-hello", "arch", False),
        ("buildcrab-hello-1.0-!!!-any.pkg.tar.zst",
         "buildcrab-hello", "arch", False),
        ("buildcrab-hello-1.0-0-any.pkg.tar.zst",
         "buildcrab-hello", "arch", False),
        ("buildcrab-hello-1.0-1-evilarch.pkg.tar.zst",
         "buildcrab-hello", "arch", False),
        ("buildcrab-hello-1.0-1-amd64.pkg.tar.zst",
         "buildcrab-hello", "arch", False),
        ("buildcrab-hello-1.0-1-all.pkg.tar.zst",
         "buildcrab-hello", "arch", False),
        ("buildcrab-hello-1.0-r1.apk",
         "buildcrab-hello", "apk", True),
        ("buildcrab-extra-data-1.0-r2.apk",
         "buildcrab-extra", "apk", True),
        ("buildcrab-hello-!!!-r1.apk",
         "buildcrab-hello", "apk", False),
        ("buildcrab-hello-1.0-r1.apk",
         "buildcrab-hello", "arch", False),
        ("org.buildcrab.Hello-1.0-2.\u00b2.flatpak",
         "buildcrab-hello", "flatpak", False),
        ("org.buildcrab.Hello-1.0-\u00b2.flatpak",
         "buildcrab-hello", "flatpak", False),
        # _generated_buildreqs is modelled only for the rpm
        # genbuildreqs corpus package; another package or
        # backend listing it is unmodelled evidence.
        ("_generated_buildreqs",
         "buildcrab-genbuildreqs", "rpm", True),
        ("_generated_buildreqs",
         "buildcrab-hello", "rpm", False),
        ("_generated_buildreqs",
         "buildcrab-genbuildreqs", "deb", False),
        ("_generated_buildreqs",
         "buildcrab-genbuildreqs", "arch", False),
        ("_generated_buildreqs",
         "buildcrab-genbuildreqs", "flatpak", False),
        # _modulemd.yaml is modelled only for the modulemd
        # corpus package, the same way.
        ("_modulemd.yaml",
         "buildcrab-modulemd", "rpm", True),
        ("_modulemd.yaml",
         "buildcrab-hello", "rpm", False),
        ("_modulemd.yaml",
         "buildcrab-modulemd", "deb", False),
        # The other bookkeeping gates are backend-scoped
        # the same way: rpmlint.log and _ccache.tar are
        # rpm evidence, makepkg.conf arch evidence, and
        # _buildenv/_statistics are modelled everywhere.
        ("rpmlint.log", "buildcrab-hello", "rpm", True),
        ("rpmlint.log", "buildcrab-hello", "deb", False),
        ("rpmlint.log", "buildcrab-hello", "arch", False),
        ("rpmlint.log",
         "buildcrab-hello", "flatpak", False),
        ("_ccache.tar", "buildcrab-hello", "rpm", True),
        ("_ccache.tar", "buildcrab-hello", "deb", False),
        ("_ccache.tar", "buildcrab-hello", "arch", False),
        ("_ccache.tar",
         "buildcrab-hello", "flatpak", False),
        ("makepkg.conf", "buildcrab-hello", "arch", True),
        ("makepkg.conf", "buildcrab-hello", "rpm", False),
        ("makepkg.conf", "buildcrab-hello", "deb", False),
        ("makepkg.conf",
         "buildcrab-hello", "flatpak", False),
        ("_buildenv", "buildcrab-hello", "deb", True),
        ("_statistics", "buildcrab-hello", "flatpak", True),
    ):
        got = compare_mod.binary_name_ok(name, package, backend)
        assert got == want, (name, package, backend, got)
    # Scheduler stamps pair clean only when each arm's
    # stamp is verified against its own _buildenv
    # release/bcnt/versrel: arch pkgrel, flatpak suffix,
    # and deb +stamp all normalize by that licence, and a
    # stamp the _buildenv does not assign diffs by name.
    def stamped_snapshot(root, fmt, stamp, buildenv_stamp=None):
        binary, template, _recipe, _wrote = FORMAT_CASES[fmt]
        segment = template.format(size=9)
        if fmt == "arch":
            new = binary.replace("-1-any", f"-{stamp}-any")
            segment = segment.replace(
                "pkgver = 1.0-1", f"pkgver = 1.0-{stamp}")
            meta = frame_arch(segment)
        elif fmt == "deb":
            new = binary.replace("_1.0_", f"_1.0+{stamp}_")
            segment = segment.replace(
                "Version: 1.0\n", f"Version: 1.0+{stamp}\n")
            meta = frame_deb(segment)
        else:
            new = binary.replace(
                "-1.0.flatpak", f"-1.0-{stamp}.flatpak")
            meta = segment
        snap = write_format_snapshot(root, fmt, meta=meta)
        (snap / "files" / binary).rename(snap / "files" / new)
        for kind in ("meta", "payload"):
            (snap / fmt / f"{binary}.{kind}").rename(
                snap / fmt / f"{new}.{kind}"
            )
        assigned = buildenv_stamp or stamp
        counter, bcnt = assigned.split(".")
        buildenv = snap / "files" / "_buildenv"
        buildenv.write_text(
            buildenv.read_text().replace(
                "<release>1</release>",
                f"<versrel>1.0-{counter}</versrel>"
                f"<bcnt>{bcnt}</bcnt>"
                f"<release>{assigned}</release>",
            )
        )
        for listing in ("binaries.txt", "binaries.tsv"):
            listing_path = snap / listing
            listing_path.write_text(
                listing_path.read_text().replace(binary, new))
        rows = []
        for row in (snap / "binaries.tsv").read_text().splitlines():
            name, _size, mtime = row.split("\t")
            size = (snap / "files" / name).stat().st_size
            rows.append(f"{name}\t{size}\t{mtime}")
        (snap / "binaries.tsv").write_text("\n".join(rows) + "\n")
        return snap

    for fmt in ("arch", "flatpak", "deb"):
        stock = stamped_snapshot(
            tmp / f"{fmt}-stamp-stock", fmt, "2.2")
        engine = stamped_snapshot(
            tmp / f"{fmt}-stamp-engine", fmt, "2.1")
        _package, diffs = compare_mod.compare(
            stock, engine, backend=fmt)
        assert not diffs, (fmt, diffs)
        wrong = stamped_snapshot(
            tmp / f"{fmt}-stamp-wrong", fmt, "9.9",
            buildenv_stamp="2.1")
        _package, diffs = compare_mod.compare(
            stock, wrong, backend=fmt)
        assert any(
            "_buildenv release" in d for d in diffs
        ), (fmt, diffs)
    # Deb transform bookkeeping is modelled stamped or
    # not, and pairs across differing verified stamps:
    # .dsc, plain/debian tarballs, .diff.gz, and
    # .buildinfo/.changes normalize the stamp token,
    # the orig tarball (upstream version) is exact.
    for bookkeeping in (
        "buildcrab-hello_1.0-1+9.9.dsc",
        "buildcrab-hello_1.0-1+9.9_amd64.changes",
        "buildcrab-hello_1.0-1+9.9_amd64.buildinfo",
        "buildcrab-hello_1.0-1+9.9.tar.xz",
        "buildcrab-hello_1.0-1+9.9.debian.tar.xz",
        "buildcrab-hello_1.0-1+9.9.debian.tar.gz",
        "buildcrab-hello_1.0-1+9.9.diff.gz",
        "buildcrab-hello_1.0-1.diff.gz",
        "buildcrab-hello_1.0.orig.tar.gz",
        "buildcrab-hello_1.0.orig.tar.xz",
        "buildcrab-hello_1.0.orig-data.tar.gz",
        "buildcrab-hello_1.0.orig-extra-data.tar.xz",
    ):
        assert compare_mod.binary_name_ok(
            bookkeeping, "buildcrab-hello", "deb"), bookkeeping
    assert compare_mod.normalized_binary_name(
        "buildcrab-hello_1.0-1+9.9.debian.tar.xz", "9.9") == \
        compare_mod.normalized_binary_name(
            "buildcrab-hello_1.0-1+8.8.debian.tar.xz", "8.8") == \
        "buildcrab-hello_1.0-1+incarnation.debian.tar.xz"
    assert compare_mod.normalized_binary_name(
        "buildcrab-hello_1.0.orig.tar.gz", "9.9") == \
        "buildcrab-hello_1.0.orig.tar.gz"
    assert compare_mod.normalized_binary_name(
        "buildcrab-hello_1.0.orig-data.tar.gz", "9.9") == \
        "buildcrab-hello_1.0.orig-data.tar.gz"
    # Foreign and stamp-hiding names stay unmodelled and
    # never normalize: another package, a stamped orig or
    # component, a malformed component name, a second
    # stamp, a stamp before an infix token, unmodelled
    # compressions, and a wrong stamp.
    for bookkeeping in (
        "other_1.0-1+9.9.dsc",
        "buildcrab-hello_1.0+9.9.orig.tar.xz",
        "buildcrab-hello_1.0+9.9.orig-data.tar.xz",
        "buildcrab-hello_1.0.orig--data.tar.xz",
        "buildcrab-hello_1.0.orig-data-.tar.xz",
        "buildcrab-hello_1.0.orig-Data.tar.xz",
        "buildcrab-hello_1.0.orig-data_x.tar.xz",
        "buildcrab-hello_1.0.orig-data.tar.zst",
        "buildcrab-hello_1.0-1.debian-foo.tar.xz",
        "buildcrab-hello_1.0-1+8.8+9.9.dsc",
        "buildcrab-hello_1.0.orig+9.9.debian.tar.xz",
        "buildcrab-hello_1.0.debian+9.9.diff.gz",
        "buildcrab-hello_1.0.orig.tar.zst",
        "buildcrab-hello_1.0-1.diff.xz",
        "buildcrab-hello_1.0-1+9.9_evilarch.changes",
    ):
        assert not compare_mod.binary_name_ok(
            bookkeeping, "buildcrab-hello", "deb"), bookkeeping
        assert compare_mod.normalized_binary_name(
            bookkeeping, "9.9", "buildcrab-hello") == \
            bookkeeping, bookkeeping
    assert compare_mod.normalized_binary_name(
        "buildcrab-hello_1.0-1+9.9.dsc", "8.8") == \
        "buildcrab-hello_1.0-1+9.9.dsc"
    # A lib<package> sibling dependency at the stamped
    # version is not the own-name dependency: only the
    # boundary-anchored own name normalizes.
    deb_meta = (
        "Package: buildcrab-hello\nVersion: 1.0+2.2\n"
        "Depends: libbuildcrab-hello (= 1.0+2.2), "
        "buildcrab-hello (= 1.0+2.2)\n"
    )
    normalized = compare_mod.normalized_format_meta(
        "deb", deb_meta, "2.2")
    assert "libbuildcrab-hello (= 1.0+2.2)" in normalized, normalized
    assert "buildcrab-hello (= 1.0+incarnation)" in normalized, normalized
    # A meta stamp the filename/_buildenv do not carry is
    # not normalized away: arch pkgver at another stamp
    # diffs as identity, deb Version likewise.
    stock = stamped_snapshot(tmp / "arch-meta-stamp-stock", "arch", "2.2")
    engine = stamped_snapshot(
        tmp / "arch-meta-stamp-engine", "arch", "2.1")
    meta_path = next((engine / "arch").glob("*.meta"))
    meta_path.write_text(frame_arch(
        FORMAT_CASES["arch"][1].format(size=9).replace(
            "pkgver = 1.0-1", "pkgver = 1.0-9.9")))
    _package, diffs = compare_mod.compare(stock, engine, backend="arch")
    assert any("arch meta" in d for d in diffs), diffs
    # Deb field names are case-insensitive in meta too: a
    # lowercase duplicate or reserved spelling diffs, and
    # lowercase identity fields still judge.
    stock = write_format_snapshot(tmp / "deb-field-stock", "deb")
    segment = FORMAT_CASES["deb"][1].format(size=9)
    for label, bad_segment, needle in (
        ("duplicate", "version: 9.9\n" + segment,
         "duplicate field 'Version'"),
        ("reserved", segment + "ar-member: evil 0644\n",
         "reserved field 'Ar-Member'"),
    ):
        engine = write_format_snapshot(
            tmp / f"deb-field-{label}", "deb",
            meta=frame_deb(bad_segment))
        _package, diffs = compare_mod.compare(
            stock, engine, backend="deb")
        assert any(needle in d for d in diffs), (label, diffs)
    engine = write_format_snapshot(
        tmp / "deb-field-lower", "deb",
        meta=frame_deb(
            segment.replace("Package:", "package:")
            .replace("Version:", "version:")
            .replace("Architecture:", "architecture:")
            .replace("Installed-Size: 9", "installed-size: 10")))
    _package, diffs = compare_mod.compare(stock, engine, backend="deb")
    # Identity judges clean; the field-name case itself is
    # meta text and still diffs, never silently canonical.
    assert not any("identity" in d for d in diffs), diffs
    assert any("deb meta differs" in d for d in diffs), diffs
    good_segment = {
        fmt: template.format(size=9)
        for fmt, (_b, template, _r, _w) in FORMAT_CASES.items()
    }
    good_meta = {fmt: format_meta(fmt, 9) for fmt in FORMAT_CASES}
    ar_extra = [
        "Ar-Member: control.tar.xz 0644",
        "Ar-Member: data.tar.xz 0644",
        "Ar-Member: debian-binary 0644",
    ]
    bad_meta = {
        "deb": [
            frame_deb("Package: other\nVersion: 9\nArchitecture: all\n"),
            frame_deb("Package:\nVersion:\nArchitecture:\n"),
            frame_deb(
                "Package: buildcrab-hello\nPackage: evil\n"
                "Version: 1.0\nArchitecture: all\n"
            ),
            frame_deb("Package: buildcrab-hello\nVersion: 1.0\n"),
            frame_deb(
                "Package: buildcrab-hello\nVersion: 1.0\n"
                "Architecture: amd64\n"
            ),
            # Evidence lines: old unmoded shape, duplicate,
            # unsorted, non-canonical name, reserved field in
            # the segment, unframed meta, digest mismatch.
            frame_deb(good_segment["deb"], ar_extra + [
                "Control-File: postinst nothex",
            ]),
            frame_deb(good_segment["deb"], ar_extra + [
                "Control-File: postinst 0644 0 0 " + "a" * 64,
                "Control-File: postinst 0755 0 0 " + "b" * 64,
            ]),
            frame_deb(good_segment["deb"], ar_extra + [
                "Control-File: prerm 0644 0 0 " + "a" * 64,
                "Control-File: postinst 0644 0 0 " + "b" * 64,
            ]),
            frame_deb(good_segment["deb"], ar_extra + [
                "Control-File: post%69nst 0644 0 0 " + "a" * 64,
            ]),
            frame_deb(good_segment["deb"], ar_extra + [
                "Control-File: control 0644 0 0 " + "a" * 64,
            ]),
            frame_deb(
                good_segment["deb"]
                + "Control-File: postinst 0644 0 0 " + "a" * 64 + "\n"
            ),
            good_segment["deb"],
            "Control-Meta: " + "9" * 5000 + " 0644 0 0 " + "a" * 64
            + "\n" + good_segment["deb"],
            good_meta["deb"].replace(
                hashlib.sha256(
                    good_segment["deb"].encode()
                ).hexdigest(),
                "0" * 64,
            ),
            frame_deb(good_segment["deb"], [
                "Ar-Member: debian-binary 0644",
            ]),
            # Metadata owner is canonical bounded uid/gid,
            # in the framing header and evidence lines.
            good_meta["deb"].replace("0644 0 0", "0644 0399 0", 1),
            frame_deb(good_segment["deb"], ar_extra + [
                "Control-File: postinst 0644 4294967296 0 "
                + "a" * 64,
            ]),
        ],
        "arch": [
            frame_arch("pkgname = other\npkgver = 9-1\narch = any\n"),
            frame_arch("pkgname = \npkgver = \narch = \n"),
            frame_arch(
                "pkgname = buildcrab-hello\npkgname = evil\n"
                "pkgver = 1.0-1\narch = any\n"
            ),
            frame_arch("pkgname = buildcrab-hello\npkgver = 1.0-1\n"),
            frame_arch(
                "pkgname = buildcrab-hello\npkgver = 1.0-1\n"
                "arch = x86_64\n"
            ),
            frame_arch(good_segment["arch"], [
                "install-script = nothex",
            ]),
            frame_arch(good_segment["arch"], [
                "install-script = 0644 0 0 " + "a" * 64,
                "install-script = 0755 0 0 " + "b" * 64,
            ]),
            frame_arch(good_segment["arch"], [
                "mtree = 0644 0 0 " + "a" * 64,
                "mtree = 0755 0 0 " + "b" * 64,
            ]),
            frame_arch(
                good_segment["arch"]
                + "install-script = 0644 0 0 " + "a" * 64 + "\n"
            ),
            good_segment["arch"],
            "pkginfo = " + "9" * 5000 + " 0644 0 0 " + "a" * 64
            + "\n" + good_segment["arch"],
            frame_arch(good_segment["arch"], [
                "buildinfo = 0644 0 0 " + "c" * 64,
                "mtree = 0644 0399 100 " + "d" * 64,
            ]),
            frame_arch(good_segment["arch"], [
                "buildinfo = 0644 0 0 " + "c" * 64,
                "install-script = 0644 0 4294967296 " + "a" * 64,
                "mtree = 0644 0 0 " + "d" * 64,
            ]),
        ],
        "apk": [
            frame_apk(
                "pkgname = other\npkgver = 9-r0\n"
                "arch = noarch\n"),
            frame_apk(
                "pkgname = \npkgver = \narch = \n"),
            frame_apk(good_segment["apk"] + "pkgname = evil\n"),
            frame_apk(
                good_segment["apk"].replace(
                    "arch = noarch\n", "")),
            frame_apk(
                good_segment["apk"].replace(
                    "arch = noarch", "arch = sparc64")),
            # Evidence lines: missing/duplicate signature,
            # malformed, duplicate, unknown-name and
            # unsorted script evidence.
            frame_apk(good_segment["apk"], ()),
            frame_apk(good_segment["apk"], [
                "signature = 0644 0 0",
                "signature = 0644 0 0",
            ]),
            frame_apk(good_segment["apk"], [
                "script = .pre-install nothex",
                "signature = 0644 0 0",
            ]),
            frame_apk(good_segment["apk"], [
                "script = .pre-install 0644 0 0 " + "a" * 64,
                "script = .pre-install 0755 0 0 " + "b" * 64,
                "signature = 0644 0 0",
            ]),
            frame_apk(good_segment["apk"], [
                "script = .bogus 0644 0 0 " + "a" * 64,
                "signature = 0644 0 0",
            ]),
            frame_apk(good_segment["apk"], [
                "signature = 0644 0 0",
                "script = .pre-install 0644 0 0 " + "a" * 64,
            ]),
            # Reserved evidence line inside .PKGINFO and a
            # malformed identity line.
            frame_apk(
                good_segment["apk"] + "signature = 0644 0 0\n"),
            frame_apk(good_segment["apk"], [
                "signature = 0644 4294967296 0",
            ]),
            frame_apk(good_segment["apk"], [
                "script = .pre-install 0644 0399 100 "
                + "a" * 64,
                "signature = 0644 0 0",
            ]),
            frame_apk(
                good_segment["apk"] + "bogus line\n"),
            good_segment["apk"],
        ],
        "flatpak": [
            "ref=app/org.other.App/x86_64/master\n"
            "[Application]\nname=org.other.App\n",
            "ref=\n[Application]\nname=\n",
            "ref=app/org.buildcrab.Hello/x86_64/master\n"
            "ref=app/org.evil.App/x86_64/master\n"
            "[Application]\nname=org.buildcrab.Hello\n",
            "[Application]\nname=org.buildcrab.Hello\n",
            "ref=app/org.buildcrab.Hello/x86_64/master\n"
            "[Application]\nname=org.buildcrab.Hello\n"
            "name=org.evil.App\n",
        ],
    }
    for fmt, metas in bad_meta.items():
        for index, meta in enumerate(metas):
            stock = write_format_snapshot(
                tmp / f"{fmt}-badmeta-stock{index}", fmt, meta=meta
            )
            engine = write_format_snapshot(
                tmp / f"{fmt}-badmeta-engine{index}", fmt, meta=meta
            )
            _package, diffs = compare_mod.compare(stock, engine, backend=fmt)
            assert diffs, (fmt, meta)
            assert any(
                "meta identity" in d or "meta duplicate" in d
                or "meta ref" in d or "Control-File" in d
                or "install-script" in d or "evidence line" in d
                or "reserved" in d or "Ar-Member" in d
                or "mtree/buildinfo" in d
                or "skipped-member" in d or "apk meta" in d
                or "owner malformed" in d
                for d in diffs
            ), (fmt, meta, diffs)
    # The framing header reduces to mode and uid/gid: a
    # build-user-owned primary metadata file diffs even
    # though its length/digest (build-specific lines) drop.
    for fmt in ("deb", "arch", "apk"):
        owned = good_meta[fmt].replace(
            "0644 0 0", "0644 399 100", 1)
        assert compare_mod.normalized_format_meta(
            fmt, owned) != compare_mod.normalized_format_meta(
                fmt, good_meta[fmt]), fmt
        assert "0644 399 100" in \
            compare_mod.normalized_format_meta(fmt, owned), fmt
    bad_payloads = [
        "",                                            # empty payload
        "/../../etc/passwd f 0 0644 0 0 " + "a" * 64 + "\n",
        "//etc/shadow f 0 0000 0 0 " + "a" * 64 + "\n",
        "/./x d 0 7777777 -\n",                       # dot + huge mode
        "/x f 99999999999999999999 0644 0 0 -\n",         # 20-digit, no digest
        "/x f 3 0644 0 0 -\n",                            # file without digest
        "/x d 0 0755 0 0 " + "a" * 64 + "\n",             # dir with digest
        "/x d 5 0755 0 0 -\n",                            # dir with size
        "/x l 0 0777 0 0 -\n",                            # symlink no target
        "/x h 0 0644 0 0 -\n",                            # hardlink no target
        "/x c 0 0666 0 0 -\n",                            # device no rdev
        "/x c 0 0666 0 0 - 1\n",                          # rdev not major,minor
        "/x q 0 0644 0 0 -\n",                            # unknown type
        "/x f 03 0644 0 0 " + "a" * 64 + "\n",            # leading-zero size
        "/x f 3 0644 0399 0 " + "a" * 64 + "\n",          # leading-zero uid
        "/x f 3 0644 0 4294967296 " + "a" * 64 + "\n",    # gid past u32
        "/x f 3 644 " + "a" * 64 + "\n",              # mode not four digits
        "/a%2fb f 3 0644 0 0 " + "a" * 64 + "\n",         # lowercase escape
        "/%41 f 3 0644 0 0 " + "a" * 64 + "\n",           # unnecessary escape
        "/x f " + "9" * 5000 + " 0644 " + "a" * 64 + "\n",  # huge size
        "/x f 3 0644 0 0 " + "a" * 64 + " extra\n",       # file with target
        "/b f 3 0644 0 0 " + "a" * 64 + "\n"
        "/a f 3 0644 0 0 " + "a" * 64 + "\n",             # unsorted
        "/x f 3 0644 0 0 " + "a" * 64 + "\n"
        "/x f 3 0644 0 0 " + "a" * 64 + "\n",             # duplicate path
        "/x 3 0644 " + "a" * 64 + "\n",               # old untyped shape
        "/ f 3 0644 0 0 " + "a" * 64 + "\n",              # root not a directory
        "/ l 0 0777 0 0 - /target\n",                     # root symlink
    ]
    for fmt in FORMAT_CASES:
        for index, payload in enumerate(bad_payloads):
            stock = write_format_snapshot(
                tmp / f"{fmt}-badpay-stock{index}", fmt, payload=payload
            )
            engine = write_format_snapshot(
                tmp / f"{fmt}-badpay-engine{index}", fmt, payload=payload
            )
            _package, diffs = compare_mod.compare(stock, engine, backend=fmt)
            assert any(
                "payload row malformed" in d
                or "payload is empty" in d
                or "payload duplicate" in d
                or "payload rows are not sorted" in d
                for d in diffs
            ), (fmt, payload, diffs)
    # Type, rdev, link-kind, and ownership differences diff
    # between arms: payload uid/gid is package content, not
    # build state, so a build-user-owned payload beside a
    # root-owned one is a difference, never a waiver.
    for index, (stock_payload, engine_payload) in enumerate((
        ("/x d 0 0755 0 0 -\n", "/x p 0 0755 0 0 -\n"),
        ("/x f 3 0644 0 0 " + "a" * 64 + "\n",
         "/x f 3 0644 399 0 " + "a" * 64 + "\n"),
        ("/x f 3 0644 0 0 " + "a" * 64 + "\n",
         "/x f 3 0644 0 399 " + "a" * 64 + "\n"),
        ("/x c 0 0666 0 0 - 1,3\n", "/x c 0 0666 0 0 - 1,5\n"),
        ("/x l 0 0777 0 0 - /target\n", "/x h 0 0777 0 0 - /target\n"),
        ("/x%20y f 3 0644 0 0 " + "a" * 64 + "\n",
         "/z%20y f 3 0644 0 0 " + "a" * 64 + "\n"),
    )):
        stock = write_format_snapshot(
            tmp / f"type-stock{index}", "deb", payload=stock_payload
        )
        engine = write_format_snapshot(
            tmp / f"type-engine{index}", "deb", payload=engine_payload
        )
        _package, diffs = compare_mod.compare(stock, engine, backend="deb")
        assert any("deb payload differs" in d for d in diffs), diffs
    # An empty unlisted directory inside a format dir diffs.
    stock = write_format_snapshot(tmp / "emptydir-stock", "deb")
    engine = write_format_snapshot(tmp / "emptydir-engine", "deb")
    for snap in (stock, engine):
        (snap / "deb" / "empty").mkdir()
    _package, diffs = compare_mod.compare(stock, engine, backend="deb")
    assert any("unlisted snapshot directory" in d for d in diffs), diffs
    # An empty top-level format directory no binary needs
    # diffs, in one arm or both: the driver creates only
    # the directories the binary list names.
    stock = write_format_snapshot(tmp / "topdir-stock", "deb")
    engine = write_format_snapshot(tmp / "topdir-engine", "deb")
    (engine / "arch").mkdir()
    _package, diffs = compare_mod.compare(stock, engine, backend="deb")
    assert any(
        "unneeded snapshot directory 'arch/'" in d for d in diffs
    ), diffs
    (stock / "arch").mkdir()
    (stock / "flatpak").mkdir()
    (engine / "flatpak").mkdir()
    _package, diffs = compare_mod.compare(stock, engine, backend="deb")
    assert any(
        "unneeded snapshot directory 'arch/'" in d for d in diffs
    ), diffs
    assert any(
        "unneeded snapshot directory 'flatpak/'" in d for d in diffs
    ), diffs
    # Framed primary mode diffs through normalization: the
    # header length/digest reduce away, mode/owner do not.
    stock = write_format_snapshot(tmp / "mode-stock", "deb")
    engine = write_format_snapshot(
        tmp / "mode-engine", "deb",
        meta=frame_deb(good_segment["deb"]).replace(
            " 0644 0 0 " + hashlib.sha256(
                good_segment["deb"].encode()
            ).hexdigest(),
            " 0755 0 0 " + hashlib.sha256(
                good_segment["deb"].encode()
            ).hexdigest(),
            1,
        ),
    )
    _package, diffs = compare_mod.compare(stock, engine, backend="deb")
    assert any("deb meta differs" in d for d in diffs), diffs
    # Oversized evidence diffs instead of reading whole:
    # only the deb meta evidence crosses the cap (every
    # other file stays below it), so the assertion tests
    # the format-evidence diagnostic, not the snapshot
    # scaffolding files reporting exceeds first.
    stock = write_format_snapshot(tmp / "big-stock", "deb")
    engine = write_format_snapshot(tmp / "big-engine", "deb")
    big_meta = (stock / "deb"
                / "buildcrab-hello_1.0_all.deb.meta")
    other_max = max(
        path.stat().st_size
        for root in (stock, engine)
        for path in root.rglob("*")
        if path.is_file() and path != big_meta
    )
    with big_meta.open("a") as handle:
        handle.write("x" * (other_max + 100))
    saved_cap = compare_mod.MAX_EVIDENCE_BYTES
    compare_mod.MAX_EVIDENCE_BYTES = other_max
    try:
        _package, diffs = compare_mod.compare(stock, engine, backend="deb")
    finally:
        compare_mod.MAX_EVIDENCE_BYTES = saved_cap
    assert any(
        "stock deb meta missing for "
        "'buildcrab-hello_1.0_all.deb'" in d for d in diffs
    ), diffs
    assert not any(
        "unreadable" in d for d in diffs
    ), diffs
finally:
    shutil.rmtree(tmp)

# Rpm identity/payload siblings: other-package NAME, empty
# payload, and garbage payload rows in both arms diff.
for name, overrides, text in (
    (
        "rpm-meta-other",
        {"meta": "NAME other\nVERSION 9\nRELEASE 1\nARCH noarch\n"},
        "meta NAME value is implausible",
    ),
    (
        "rpm-meta-empty-values",
        {"meta": "NAME \nVERSION \nRELEASE \nARCH \n"},
        "meta NAME value is implausible",
    ),
    ("rpm-payload-empty", {"payload": ""}, "payload is empty"),
    (
        "rpm-payload-garbage",
        {"payload": "garbage row here\n"},
        "payload row is not 12 fields",
    ),
    (
        "rpm-payload-traversal",
        {"payload": "/../../etc/passwd 0 1766000000 " + "a" * 64
         + " 0100644 root root 0 0 0 X -\n"},
        "payload row does not parse",
    ),
    # Type-consistent rpm rows, same standard as the common
    # shape: impossible mode, digest absent/zero on a
    # regular file, nonzero digest or size on a directory,
    # symlink size not the target length, device rdev
    # zero, rdev on a regular file, garbage owner/group,
    # non-canonical mode spelling.
    *(
        (f"rpm-payload-type-{index}", {"payload": row},
         "payload row does not parse")
        for index, row in enumerate((
            "/x 0 1766000000 " + "0" * 64
            + " 0000000 root root 0 0 0 X -\n",
            "/x 0 1766000000 " + "a" * 64
            + " 7777777 root root 0 0 0 X -\n",
            "/x 3 1766000000 - 0100644 root root 0 0 0 X -\n",
            "/x 3 1766000000 " + "0" * 64
            + " 0100644 root root 0 0 0 X -\n",
            "/x 0 1766000000 " + "a" * 64
            + " 040755 root root 0 0 0 X -\n",
            "/x 4096 1766000000 " + "0" * 64
            + " 040755 root root 0 0 0 X -\n",
            "/x 0 1766000000 " + "0" * 64
            + " 0120777 root root 0 0 0 /target -\n",
            "/x 0 1766000000 " + "0" * 64
            + " 020666 root root 0 0 0 X -\n",
            "/x 3 1766000000 " + "a" * 64
            + " 0100644 root root 0 0 5 X -\n",
            "/x 3 1766000000 " + "a" * 64
            + " 0100644 !!! ??? 0 0 0 X -\n",
            "/x 0 1766000000 " + "0" * 64
            + " 040755 root root 0 0 0 X -\n",
            "/x 3 1766000000 " + "a" * 64
            + " 0100644 root root 0 0 0 /target -\n",
        ))
    ),
):
    run_case(name, overrides, False, text, stock_overrides=overrides)


# Rpm hardlink grouping compares exact: a hardlinked
# pair against identical copies diffs, the same group in
# both arms is clean, and a malformed group (canonical
# absent or not first, count below the members, members
# disagreeing on the inode fields, a group on a symlink
# or the ghost shape, the raw eleven-field dump) is a
# shape error in both arms, never parity.
_hard_row = (
    "/usr/bin/a 3 1766000000 " + "a" * 64
    + " 0100644 root root 0 0 0 X h2:/usr/bin/a\n"
    "/usr/bin/b 3 1766000000 " + "a" * 64
    + " 0100644 root root 0 0 0 X h2:/usr/bin/a\n"
)
_copy_row = _hard_row.replace(" h2:/usr/bin/a", " -")
_bin = "buildcrab-hello-1.0-1.noarch.rpm"
run_case("rpm-hardlink-clean",
         {"payload_by_name": {_bin: _hard_row}}, True,
         stock_overrides={"payload_by_name": {_bin: _hard_row}})
run_case("rpm-hardlink-vs-copies",
         {"payload_by_name": {_bin: _copy_row}},
         False, "payload",
         stock_overrides={"payload_by_name": {_bin: _hard_row}})
for _name, _payload in (
        ("canonical-absent",
         _hard_row.replace("h2:/usr/bin/a", "h2:/usr/bin/c")),
        ("canonical-not-first",
         _hard_row.replace("h2:/usr/bin/a", "h2:/usr/bin/b")),
        ("count-below-members",
         _hard_row.replace("h2:", "h1:")),
        ("member-digest-differs",
         _hard_row.replace(
             "/usr/bin/b 3 1766000000 " + "a" * 64,
             "/usr/bin/b 3 1766000000 " + "b" * 64)),
        ("group-on-symlink",
         "/usr/bin/a 3 1766000000 " + "0" * 64
         + " 0120777 root root 0 0 0 /target"
         + " h2:/usr/bin/a\n"),
        ("group-on-ghost",
         "/usr/bin/a 3 1766000000 " + "0" * 64
         + " 0100644 root root 0 0 0 X h2:/usr/bin/a\n"),
        ("raw-dump", _copy_row.replace(" -\n", "\n")),
        ("count-garbage",
         _hard_row.replace("h2:", "h02:"))):
    run_case(f"rpm-hardlink-{_name}",
             {"payload_by_name": {_bin: _payload}}, False,
             "payload",
             stock_overrides={
                 "payload_by_name": {_bin: _payload}})


# Backend threading: a deb snapshot under the apk backend
# diffs as unmodelled evidence (never a comparison under
# another backend's model), a
# format artifact under the wrong backend is unmodelled, and
# a succeeded deb arm without _buildenv or with wrote
# markers not pairing the listed artifacts diffs.
tmp = Path(tempfile.mkdtemp())
try:
    stock = write_format_snapshot(tmp / "apk-stock", "deb")
    engine = write_format_snapshot(tmp / "apk-engine", "deb")
    env = dict(os.environ, FIXTURE_BACKEND="apk")
    proc = subprocess.run(
        [sys.executable, str(HERE / "dualrun-compare.py"),
         str(stock), str(engine)],
        capture_output=True, text=True, env=env, timeout=30,
    )
    assert proc.returncode == 1 and "not modelled" \
        in proc.stdout, proc
    # An unknown fixture variant refuses in main(), never
    # comparing against the tumbleweed identity; the
    # modelled variant with an aarch64 fixture arch (the
    # pre-variant FIXTURE_ARCH knob) resolves.
    env = dict(os.environ, FIXTURE_BACKEND="deb",
               FIXTURE_VARIANT="banana")
    proc = subprocess.run(
        [sys.executable, str(HERE / "dualrun-compare.py"),
         str(stock), str(engine)],
        capture_output=True, text=True, env=env, timeout=30,
    )
    assert proc.returncode == 1 and "FIXTURE_VARIANT" \
        in proc.stdout and "banana" in proc.stdout, proc
    assert compare_mod.resolve_fixture_arch(
        "deb", "tumbleweed", "aarch64") == ("aarch64", None)
    # Tumbleweed stays arch-orthogonal in the mirror like
    # corpus.sh; the fixed-arch rpm variants resolve to
    # their claimed arch.
    for _backend in ("rpm", "arch", "flatpak"):
        assert compare_mod.resolve_fixture_arch(
            _backend, "tumbleweed", "aarch64") == \
            ("aarch64", None)
    assert compare_mod.resolve_fixture_arch(
        "rpm", "factory-aarch64", "") == ("aarch64", None)
    for _variant, _arch in (
            ("factory-ppc64le", "ppc64le"),
            ("factory-s390x", "s390x"),
            ("factory-riscv64", "riscv64")):
        assert compare_mod.resolve_fixture_arch(
            "rpm", _variant, "") == (_arch, None)
        assert compare_mod.resolve_fixture_arch(
            "rpm", _variant, "x86_64")[0] is None
        assert compare_mod.resolve_fixture_arch(
            "deb", _variant, "")[0] is None
    assert compare_mod.resolve_fixture_arch(
        "deb", "tumbleweed", "") == ("x86_64", None)
    # The Leap aarch64 leg is rpm-only and aarch64-fixed;
    # the deb release legs default to aarch64, allow
    # x86_64, and refuse every other arch and backend.
    assert compare_mod.resolve_fixture_arch(
        "rpm", "leap-aarch64", "") == ("aarch64", None)
    assert compare_mod.resolve_fixture_arch(
        "rpm", "leap-aarch64", "x86_64")[0] is None
    assert compare_mod.resolve_fixture_arch(
        "deb", "leap-aarch64", "")[0] is None
    for _variant in ("debian12", "debian-unstable"):
        assert compare_mod.resolve_fixture_arch(
            "deb", _variant, "") == ("aarch64", None)
        assert compare_mod.resolve_fixture_arch(
            "deb", _variant, "x86_64") == ("x86_64", None)
        assert compare_mod.resolve_fixture_arch(
            "deb", _variant, "ppc64le")[0] is None
        assert compare_mod.resolve_fixture_arch(
            "rpm", _variant, "")[0] is None
    assert compare_mod.resolve_fixture_arch(
        "deb", "banana", "")[0] is None
    assert compare_mod.resolve_fixture_arch(
        "deb", "tumbleweed", "noarch")[0] is None
    # Variant/arch identity refuses in main() like the
    # corpus.sh decision provisioning validates against:
    # a non-default variant and an unmodelled arch never
    # reach comparison. Tumbleweed is arch-orthogonal, so
    # a modelled arch (aarch64) is not a mismatch.
    for env_extra, text in (
        ({"FIXTURE_BACKEND": "deb", "FIXTURE_VARIANT": "leap",
          "FIXTURE_ARCH": "x86_64"},
         "not a modelled variant"),
        ({"FIXTURE_BACKEND": "deb", "FIXTURE_VARIANT": "tumbleweed",
          "FIXTURE_ARCH": "banana"},
         "not a modelled arch"),
        ({"FIXTURE_BACKEND": "deb", "FIXTURE_VARIANT": "tumbleweed",
          "FIXTURE_ARCH": "noarch"},
         "not a modelled arch"),
    ):
        proc = subprocess.run(
            [sys.executable, str(HERE / "dualrun-compare.py"),
             str(stock), str(engine)],
            capture_output=True, text=True,
            env=dict(os.environ, **env_extra), timeout=30,
        )
        assert proc.returncode == 1 and text in proc.stdout, proc
    _package, diffs = compare_mod.compare(stock, engine, backend="rpm")
    assert any("not modelled evidence" in d for d in diffs), diffs
    _package, diffs = compare_mod.compare(stock, engine, backend="apk")
    assert any("not modelled" in d for d in diffs), diffs
    # Succeeded deb without _buildenv in both arms.
    for snap in (stock, engine):
        (snap / "files" / "_buildenv").unlink()
        binaries = [
            line for line in
            (snap / "binaries.txt").read_text().splitlines()
            if line != "_buildenv"
        ]
        (snap / "binaries.txt").write_text(
            "".join(f"{name}\n" for name in binaries)
        )
        tsv = [
            line for line in
            (snap / "binaries.tsv").read_text().splitlines()
            if not line.startswith("_buildenv\t")
        ]
        (snap / "binaries.tsv").write_text(
            "".join(f"{line}\n" for line in tsv)
        )
    _package, diffs = compare_mod.compare(stock, engine, backend="deb")
    assert any("lists no _buildenv" in d for d in diffs), diffs
    # Wrote marker naming a split subpackage that is not
    # listed does not pair with the listed artifacts.
    stock = write_format_snapshot(tmp / "wrote-stock", "deb")
    engine = write_format_snapshot(
        tmp / "wrote-engine", "deb",
        log=(
            '[    0s] started "build buildcrab-hello_1.0.dsc" at now\n'
            "[    1s] ----- building buildcrab-hello_1.0.dsc (user abuild)\n"
            "[    5s] dpkg-deb: building package "
            "'buildcrab-hello-data' in '../x.deb'.\n"
            '[    6s] finished "build buildcrab-hello_1.0.dsc" at now\n'
        ),
    )
    _package, diffs = compare_mod.compare(stock, engine, backend="deb")
    assert any("wrote markers" in d for d in diffs), diffs
    # Apk waived differences: engine-only APKINDEX.tar.gz
    # and ephemeral signing public key compare clean;
    # stock carrying the index diffs.
    stock = write_format_snapshot(tmp / "apk-waived-stock", "apk")
    engine = write_format_snapshot(tmp / "apk-waived-engine", "apk")
    add_apk_waived(engine)
    _package, diffs = compare_mod.compare(stock, engine, backend="apk")
    assert not diffs, diffs
    (stock / "files" / "APKINDEX.tar.gz").write_bytes(b"waived\n")
    rows = dict(
        line.split("\t", 1)
        for line in (stock / "binaries.tsv").read_text().splitlines()
    )
    for name in ["APKINDEX.tar.gz"]:
        rows[name] = "7\t1766000000"
    names = sorted(rows)
    (stock / "binaries.txt").write_text(
        "".join(f"{name}\n" for name in names))
    (stock / "binaries.tsv").write_text(
        "".join(f"{name}\t{rows[name]}\n" for name in names))
    _package, diffs = compare_mod.compare(stock, engine, backend="apk")
    assert any("binary list differs" in d for d in diffs), diffs
    # A waived artifact whose listed size lies diffs: the
    # binary-list size check applies to waived artifacts too.
    stock = write_format_snapshot(tmp / "apk-lying-stock", "apk")
    engine = write_format_snapshot(tmp / "apk-lying-engine", "apk")
    add_apk_waived(engine)
    rows = dict(
        line.split("\t", 1)
        for line in (engine / "binaries.tsv").read_text().splitlines()
    )
    rows["APKINDEX.tar.gz"] = "7\t1766000000"
    names = sorted(rows)
    (engine / "binaries.tsv").write_text(
        "".join(f"{name}\t{rows[name]}\n" for name in names))
    _package, diffs = compare_mod.compare(stock, engine, backend="apk")
    assert any("waived artifact" in d and "size" in d for d in diffs), diffs
    # Waived content shapes: a non-gzip index and a
    # non-PEM key, each listed at its true size, fail
    # their shape checks, not the size check.
    def resize_waived(engine, name):
        rows = dict(
            line.split("\t", 1)
            for line in (engine / "binaries.tsv")
            .read_text().splitlines()
        )
        size = (engine / "files" / name).stat().st_size
        rows[name] = f"{size}\t1766000000"
        names = sorted(rows)
        (engine / "binaries.tsv").write_text(
            "".join(f"{n}\t{rows[n]}\n" for n in names))

    stock = write_format_snapshot(tmp / "apk-shape-stock", "apk")
    engine = write_format_snapshot(tmp / "apk-shape-engine", "apk")
    add_apk_waived(engine)
    (engine / "files" / "APKINDEX.tar.gz").write_bytes(
        b"not a gzip tar\n")
    resize_waived(engine, "APKINDEX.tar.gz")
    _package, diffs = compare_mod.compare(stock, engine, backend="apk")
    assert any(
        "APKINDEX.tar.gz is not the signed modelled index shape" in d for d in diffs
    ), diffs
    assert not any(
        "waived artifact" in d and "size" in d for d in diffs
    ), diffs
    stock = write_format_snapshot(tmp / "apk-keyshape-stock", "apk")
    engine = write_format_snapshot(tmp / "apk-keyshape-engine", "apk")
    add_apk_waived(engine)
    (engine / "files" / "buildcrab-1a2b3c4d.rsa.pub").write_bytes(
        b"not a pem key\n")
    resize_waived(engine, "buildcrab-1a2b3c4d.rsa.pub")
    _package, diffs = compare_mod.compare(stock, engine, backend="apk")
    assert any(
        "is not a complete PEM public key" in d for d in diffs
    ), diffs
    assert not any(
        "waived artifact" in d and "size" in d for d in diffs
    ), diffs
    # The waived index content is judged, not just its
    # shape: a record naming another package, an extra
    # record, a wrong control checksum, a carried key
    # that did not sign the index, and a package signed
    # over other bytes all diff instead of waiving clean.
    for _label, _kwargs, _want in [
        ("wrong-set",
         {"mutate_entries": lambda entries: [
             {**entries[0], "P": "buildcrab-other"}]},
         "APKINDEX package set differs"),
        ("extra-entry",
         {"mutate_entries": lambda entries: entries + [
             {**entries[0], "P": "buildcrab-other"}]},
         "APKINDEX package set differs"),
        ("wrong-checksum",
         {"mutate_entries": lambda entries: [
             {**entries[0], "C": "Q1" + "A" * 27 + "="}]},
         "field C is"),
        ("wrong-field",
         {"mutate_entries": lambda entries: [
             {**entries[0], "T": "Other package"}]},
         "field T is"),
        ("wrong-key",
         {"public_key": APK_OTHER_PUBLIC_KEY},
         "signature does not verify"),
        ("package-signature",
         {"package_sign_data": b"other bytes"},
         "signature does not verify"),
        ("wrong-datahash",
         {"mutate_pkginfo": lambda text: re.sub(
             r"datahash = [0-9a-f]+", "datahash = " + "0" * 64,
             text)},
         "datahash does not match"),
        ("malformed-datahash",
         {"mutate_pkginfo": lambda text: re.sub(
             r"datahash = [0-9a-f]+", "datahash = garbage",
             text)},
         "datahash does not match"),
        ("non-numeric-builddate",
         {"mutate_pkginfo": lambda text: re.sub(
             r"builddate = [0-9]+", "builddate = garbage",
             text)},
         "builddate"),
        # The control segment is signed and its checksum
        # is the index C, so a .PKGINFO inside the package
        # that differs from the framed meta evidence --
        # content or mode -- waives clean unless the
        # comparator compares the two. The index record
        # still names the meta fields.
        ("control-pkginfo-mismatch",
         {"mutate_package_pkginfo": lambda text: text.replace(
             "pkgdesc = Corpus package",
             "pkgdesc = Other package")},
         "control .PKGINFO does not match"),
        ("control-pkginfo-mode",
         {"package_pkginfo_mode": 0o755},
         "control .PKGINFO does not match"),
        # A control script the meta evidence does not
        # carry, and a signature member whose mode the
        # evidence line does not name, are the same
        # unbound-evidence shape.
        ("control-script-unlisted",
         {"package_scripts": [
             (".post-install", b"#!/bin/sh\nexit 0\n")]},
         "control evidence does not match"),
        ("signature-mode",
         {"package_signature_mode": 0o755},
         "control evidence does not match"),
    ]:
        stock = write_format_snapshot(
            tmp / f"apk-{_label}-stock", "apk")
        engine = write_format_snapshot(
            tmp / f"apk-{_label}-engine", "apk")
        add_apk_waived(engine, **_kwargs)
        _package, diffs = compare_mod.compare(
            stock, engine, backend="apk")
        assert any(_want in d for d in diffs), (_label, diffs)
    # Zero-valued builddate/provider_priority omit t/k
    # from the index record and a zero size stays a real
    # I:0: those stock shapes compare clean, not as a
    # missing-field diff.
    for _label, _mutate in [
        ("builddate-zero", lambda text: re.sub(
            r"builddate = [0-9]+", "builddate = 0", text)),
        ("provider-priority-zero", lambda text: text.replace(
            "license = MIT\n",
            "license = MIT\nprovider_priority = 0\n")),
        ("provider-priority", lambda text: text.replace(
            "license = MIT\n",
            "license = MIT\nprovider_priority = 3\n")),
        ("size-zero", lambda text: re.sub(
            r"size = [0-9]+", "size = 0", text)),
    ]:
        _stock_segment = compare_mod.framed_meta(
            "apk", format_meta("apk", 9))[0]
        stock = write_format_snapshot(
            tmp / f"apk-{_label}-stock", "apk",
            meta=frame_apk(_mutate(_stock_segment)))
        engine = write_format_snapshot(
            tmp / f"apk-{_label}-engine", "apk")
        add_apk_waived(engine, mutate_pkginfo=_mutate)
        _package, diffs = compare_mod.compare(
            stock, engine, backend="apk")
        assert not diffs, (_label, diffs)
    # A non-canonical size in both arms' meta with a
    # matching non-numeric index I is malformed meta, not
    # a clean compare: abuild writes size as an integer
    # and index generation writes I as an integer.
    for _label, _value in [
        ("size-garbage", "garbage"),
        ("size-negative", "-1"),
        ("size-leading-zero", "00"),
    ]:
        def _mutate_size(text, value=_value):
            return re.sub(
                r"size = [0-9]+", f"size = {value}", text)
        _stock_segment = compare_mod.framed_meta(
            "apk", format_meta("apk", 9))[0]
        stock = write_format_snapshot(
            tmp / f"apk-{_label}-stock", "apk",
            meta=frame_apk(_mutate_size(_stock_segment)))
        engine = write_format_snapshot(
            tmp / f"apk-{_label}-engine", "apk")
        add_apk_waived(engine, mutate_pkginfo=_mutate_size)
        _package, diffs = compare_mod.compare(
            stock, engine, backend="apk")
        assert any("size" in d for d in diffs), (_label, diffs)
    # An unsafe listed .apk name is never opened: the
    # loader diffs it, and content/meta outside the
    # snapshot must not be read or echoed in index diffs.
    stock = write_format_snapshot(tmp / "apk-unsafe-stock", "apk")
    engine = write_format_snapshot(tmp / "apk-unsafe-engine", "apk")
    add_apk_waived(engine)
    _real = "buildcrab-hello-1.0-r0.apk"
    _unsafe = "../" + _real
    (engine / _real).write_bytes(
        (engine / "files" / _real).read_bytes())
    (engine / (_real + ".meta")).write_text(
        (engine / "apk" / (_real + ".meta")).read_text().replace(
            "Corpus package", "OUTSIDE-SNAPSHOT-MARKER"))
    for _listing, _row in (
            ("binaries.txt", _unsafe + "\n"),
            ("binaries.tsv", _unsafe + "\t123\t1766000000\n")):
        with open(engine / _listing, "a") as _handle:
            _handle.write(_row)
    _package, diffs = compare_mod.compare(
        stock, engine, backend="apk")
    assert any("not a safe relative path" in d for d in diffs), diffs
    assert not any(
        "OUTSIDE-SNAPSHOT-MARKER" in d for d in diffs), diffs
    # Aggregate package evidence is total-capped: once
    # the cap trips, later packages are not read at all
    # and the cap diffs once, not per package.
    _two = ["_buildenv", "_statistics",
            "buildcrab-hello-1.0-r0.apk",
            "buildcrab-other-1.0-r0.apk"]
    stock = write_format_snapshot(
        tmp / "apk-aggregate-stock", "apk", binaries=_two)
    engine = write_format_snapshot(
        tmp / "apk-aggregate-engine", "apk", binaries=_two)
    add_apk_waived(engine)
    _pkg = engine / "files" / "buildcrab-hello-1.0-r0.apk"
    _meta = engine / "apk" / "buildcrab-hello-1.0-r0.apk.meta"
    _cap = _pkg.stat().st_size + _meta.stat().st_size - 1
    assert _cap >= max(
        (engine / "files" / "APKINDEX.tar.gz").stat().st_size,
        (engine / "files" / APK_TEST_KEY_NAME).stat().st_size)
    _saved_cap = compare_mod.MAX_EVIDENCE_BYTES
    compare_mod.MAX_EVIDENCE_BYTES = _cap
    try:
        _package, diffs = compare_mod.compare(
            stock, engine, backend="apk")
    finally:
        compare_mod.MAX_EVIDENCE_BYTES = _saved_cap
    assert sum("aggregate" in d for d in diffs) == 1, diffs
    # Install-script evidence: a changed script digest
    # between arms diffs (the corpus extra hook's shape).
    script_stock = frame_apk(
        format_meta("apk", 9).split("\n", 1)[1].rsplit(
            "signature = 0644 0 0\n", 1)[0],
        ["script = .post-install 0644 0 0 " + "a" * 64,
         "signature = 0644 0 0"],
    )
    script_engine = frame_apk(
        format_meta("apk", 9).split("\n", 1)[1].rsplit(
            "signature = 0644 0 0\n", 1)[0],
        ["script = .post-install 0644 0 0 " + "b" * 64,
         "signature = 0644 0 0"],
    )
    stock = write_format_snapshot(
        tmp / "apk-script-stock", "apk", meta=script_stock)
    engine = write_format_snapshot(
        tmp / "apk-script-engine", "apk", meta=script_engine)
    add_apk_waived(engine)
    _package, diffs = compare_mod.compare(stock, engine, backend="apk")
    assert any("apk meta differs" in d for d in diffs), diffs
    # The verdict names the differing normalized lines, not
    # an opaque differs: both arms' script lines are in it.
    assert any(
        "script = .post-install 0644 0 0 " + "a" * 64 in d
        and "script = .post-install 0644 0 0 " + "b" * 64 in d
        for d in diffs), diffs
    # A script the evidence carries and the control
    # segment carries byte-for-byte compares clean: the
    # control-to-evidence binding refuses divergence,
    # not the modelled script shape.
    _script = b"#!/bin/sh\nexit 0\n"
    _script_meta = frame_apk(
        format_meta("apk", 9).split("\n", 1)[1].rsplit(
            "signature = 0644 0 0\n", 1)[0],
        ["script = .post-install 0644 0 0 "
         + hashlib.sha256(_script).hexdigest(),
         "signature = 0644 0 0"],
    )
    stock = write_format_snapshot(
        tmp / "apk-script-clean-stock", "apk",
        meta=_script_meta)
    engine = write_format_snapshot(
        tmp / "apk-script-clean-engine", "apk",
        meta=_script_meta)
    add_apk_waived(
        engine,
        package_scripts=[(".post-install", _script)])
    _package, diffs = compare_mod.compare(
        stock, engine, backend="apk")
    assert not diffs, diffs
    # Duplicate name/version binaries, one meta missing
    # its arch, beside an index record naming another
    # arch: a named arch problem, never a TypeError from
    # sorting a None arch beside a string arch.
    engine = write_format_snapshot(
        tmp / "apk-noarch-engine", "apk")
    add_apk_waived(
        engine,
        mutate_entries=lambda entries: [
            {**entries[0], "A": "x86_64"}])
    _apk_name = "buildcrab-hello-1.0-r0.apk"
    _apk_content = (engine / "files" / _apk_name).read_bytes()
    _apk_meta = (
        engine / "apk" / f"{_apk_name}.meta").read_text()
    _segment, _extra, _framing = compare_mod.framed_meta(
        "apk", _apk_meta)
    assert not _framing, _framing
    _noarch_meta = frame_apk(
        _segment.replace("arch = noarch\n", ""), _extra)
    _problems = compare_mod.apk_index_problems(
        (engine / "files" / "APKINDEX.tar.gz").read_bytes(),
        APK_TEST_KEY_NAME,
        (engine / "files" / APK_TEST_KEY_NAME).read_bytes(),
        [
            {"filename": _apk_name,
             "size": len(_apk_content),
             "content": _apk_content, "meta": _apk_meta},
            {"filename": _apk_name,
             "size": len(_apk_content),
             "content": _apk_content, "meta": _noarch_meta},
        ],
    )
    assert any("arch" in _p for _p in _problems), _problems
    # Differing-line detail is capped per side, with the
    # overflow counted, and a pure reorder still names
    # lines instead of two empty sides.
    _detail = compare_mod.differing_lines_detail(
        [f"stock-{_n}" for _n in range(20)],
        [f"engine-{_n}" for _n in range(20)])
    assert "stock-0" in _detail and "stock-19" not in _detail, _detail
    assert "engine-0" in _detail and "engine-19" not in _detail, _detail
    assert "+14 more" in _detail, _detail
    _detail = compare_mod.differing_lines_detail(
        ["a", "b", "c"], ["a", "c", "b"])
    assert "'b'" in _detail and "'c'" in _detail, _detail
    # A succeeded engine arm missing or emptying the
    # required waived artifacts diffs.
    stock = write_format_snapshot(tmp / "apk-missing-stock", "apk")
    engine = write_format_snapshot(tmp / "apk-missing-engine", "apk")
    _package, diffs = compare_mod.compare(stock, engine, backend="apk")
    assert any("without exactly one" in d for d in diffs), diffs
    # Gzip segment boundaries are exact however the
    # deflate stream splits across feed chunks, and many
    # small members cost linear work: feeding each member
    # the whole remainder copies the unconsumed tail
    # every time. A member whose trailer straddles a
    # feed-chunk boundary and a large member keep their
    # exact raw bytes and payloads, and 200k empty
    # members before a real one read in well under the
    # bound with the final boundary intact.
    import time as _time

    _empty_member = gzip.compress(b"", mtime=0)
    _large_payload = bytes(range(256)) * 400
    _large_member = gzip.compress(_large_payload, mtime=0)
    _straddle_payload = None
    _straddle_member = None
    for _size in range(4000, 9000):
        _candidate = b"".join(
            hashlib.sha256(str(_n).encode()).digest()
            for _n in range(_size // 32 + 1))[:_size]
        _member = gzip.compress(_candidate, mtime=0)
        # Header 10 + trailer 8: the deflate stream ends
        # 1-7 bytes before a 4096 feed-chunk boundary, so
        # the trailer splits across chunks.
        if 4089 <= (len(_member) - 18) % 4096 <= 4095:
            _straddle_payload = _candidate
            _straddle_member = _member
            break
    assert _straddle_member is not None
    _expected = [
        (_empty_member, b""),
        (_straddle_member, _straddle_payload),
        (_large_member, _large_payload),
        (_empty_member, b""),
    ]
    assert compare_mod._gzip_members(
        b"".join(member for member, _raw in _expected)
    ) == _expected
    _started = _time.monotonic()
    _many = compare_mod._gzip_members(
        _empty_member * 200000 + _large_member)
    assert _time.monotonic() - _started < 10, \
        "many small gzip members are not linear"
    assert _many is not None and len(_many) == 200001
    assert _many[0] == (_empty_member, b"")
    assert _many[-1] == (_large_member, _large_payload)
    assert compare_mod._gzip_members(
        _empty_member + b"junk") is None
    assert compare_mod._gzip_members(
        _large_member[:-4]) is None
    # The streaming decoder behind the payload tags has
    # the same bound: many small concatenated gzip
    # streams before a real one read linear, not each
    # copying the unconsumed tail of a large input chunk.
    _started = _time.monotonic()
    assert compare_mod._decompress_bounded(
        "gzip", _empty_member * 200000 + _large_member
    ) == _large_payload
    assert _time.monotonic() - _started < 10, \
        "many small concatenated streams are not linear"
    # The waived index shape is exactly the signed
    # modelled members in abuild order -- signature,
    # DESCRIPTION, APKINDEX -- each regular and non-empty:
    # the two-member shape, empty/duplicate/extra members,
    # a wrong order, and a missing or empty signature all
    # refuse. DESCRIPTION is judged by its printable
    # repository shape (abuild's "$repo $(git describe)"),
    # never by exact text.
    _sig = (".SIGN.RSA.-1a2b.rsa.pub", b"sig")
    _desc = ("DESCRIPTION", b"buildcrab v1-g0123456\n")
    _idx = ("APKINDEX", b"idx")
    assert compare_mod.apk_index_shape(
        apk_index_bytes([_sig, _desc, _idx]))
    assert compare_mod.apk_index_shape(apk_index_bytes([
        _sig,
        ("DESCRIPTION",
         b"community v20210212-7170-g5c9853dc69\n"),
        _idx]))
    assert compare_mod.apk_index_shape(apk_index_bytes([
        _sig, ("DESCRIPTION", b"buildcrab\n"), _idx]))
    for _members in [
        [_idx],
        [_sig, _idx],
        [_desc, _idx],
        [_sig, _idx, _desc],
        [_desc, _sig, _idx],
        [_sig, _desc, ("APKINDEX", b"")],
        [(".SIGN.RSA.-1a2b.rsa.pub", b""), _desc, _idx],
        [_sig, ("DESCRIPTION", b""), _idx],
        [_sig, ("DESCRIPTION", b"\x01\x02\n"), _idx],
        [_sig, ("DESCRIPTION", b"one\ntwo\n"), _idx],
        [_sig, ("DESCRIPTION", b" \n"), _idx],
        [_sig, _desc, _idx, ("extra", b"x")],
        [_sig, _desc, _idx, _idx],
        [_sig, _desc, _desc, _idx],
        [_sig, _sig, _desc, _idx],
        [_sig, ("DESCRIPTION", b"", tarfile.DIRTYPE), _idx],
    ]:
        assert not compare_mod.apk_index_shape(
            apk_index_bytes(_members)), _members
    # A crafted RSA exponent past the modelled bound is
    # not a usable key: verification cost stays trivial.
    def _der(tag, content):
        if len(content) < 128:
            return bytes([tag, len(content)]) + content
        raw = len(content).to_bytes(2, "big")
        return bytes([tag, 0x82]) + raw + content
    def _spki_pem(exponent):
        def _int(value):
            raw = value.to_bytes(
                (value.bit_length() + 8) // 8, "big")
            return _der(0x02, raw)
        algorithm = _der(0x30, _der(
            0x06, bytes.fromhex("2a864886f70d010101"))
            + b"\x05\x00")
        key = _der(0x30, _int(_APK_TEST_MODULUS)
                   + _int(exponent))
        der = _der(0x30, algorithm + _der(0x03, b"\0" + key))
        import base64 as _b64
        encoded = _b64.b64encode(der).decode("ascii")
        body = "".join(
            encoded[at:at + 64] + "\n"
            for at in range(0, len(encoded), 64)).encode("ascii")
        return b"-----BEGIN PUBLIC KEY-----\n" + body \
            + b"-----END PUBLIC KEY-----\n"
    assert compare_mod.rsa_public_key(_spki_pem(65537)) is not None
    assert compare_mod.rsa_public_key(
        _spki_pem(2**65 + 1)) is None
    def sparse_record(keyword, value):
        record = f"{keyword}={value}\n".encode()
        length = len(record) + 2
        while len(str(length)) + 1 + len(record) != length:
            length = len(str(length)) + 1 + len(record)
        return f"{length} ".encode() + record
    def raw_header(name, size, typeflag):
        info = tarfile.TarInfo(name)
        info.size = size
        info.type = typeflag
        return info.tobuf(tarfile.USTAR_FORMAT)
    def pax_raw(records, typeflag):
        info = tarfile.TarInfo("pax")
        info.type = typeflag
        info.size = len(records)
        return info.tobuf(tarfile.USTAR_FORMAT) + records \
            + b"\x00" * (-len(records) % 512)
    sparse_records = b"".join(
        sparse_record(keyword, value)
        for keyword, value in (
            ("GNU.sparse.major", "1"),
            ("GNU.sparse.minor", "0"),
            ("GNU.sparse.name", "top/sparse"),
            ("GNU.sparse.realsize", "1")))
    comment_records = sparse_record(
        "comment", "x\n99 size=1024")
    comment_pax = tarfile.TarInfo("pax")
    comment_pax.type = tarfile.XHDTYPE
    comment_pax.size = len(comment_records)
    comment_raw = comment_pax.tobuf(tarfile.USTAR_FORMAT) \
        + comment_records \
        + b"\x00" * (-len(comment_records) % 512)
    arabic_size = "\u0661\u0660\u0662\u0664"
    # _ccache.tar extended-header metadata is capped
    # before materialization, longlink included: a
    # 70MB GNU longlink is a named problem, not a clean
    # archive with a huge allocation behind it.
    snap_dir = tmp / "ccache-snap"
    (snap_dir / "files").mkdir(parents=True)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w",
                      format=tarfile.GNU_FORMAT) as archive:
        info = tarfile.TarInfo(".build.ccache.type")
        info.size = 8
        info.mode = 0o644
        archive.addfile(info, io.BytesIO(b"sccache\n"))
        link = tarfile.TarInfo("entry-link")
        link.type = tarfile.SYMTYPE
        link.linkname = "x" * (70 * 1024 * 1024)
        link.mode = 0o777
        archive.addfile(link)
        info = tarfile.TarInfo("entry")
        info.size = 1
        info.mode = 0o644
        archive.addfile(info, io.BytesIO(b"x"))
    (snap_dir / "files" / "_ccache.tar").write_bytes(buf.getvalue())
    problems = compare_mod.ccache_archive_problems(
        {"binaries": ["_ccache.tar"], "dir": snap_dir})
    assert any("metadata is over" in problem
               for problem in problems), problems
    # Header recognition matches tarfile acceptance: a
    # base-256 checksum field does not hide a longlink
    # header from the metadata cap, a sparse entry is
    # refused at its header, and one extended header
    # over the per-header cap (tiny-record parse
    # amplification) is refused before its payload.
    def ccache_problems(data):
        (snap_dir / "files" / "_ccache.tar").write_bytes(data)
        return compare_mod.ccache_archive_problems(
            {"binaries": ["_ccache.tar"], "dir": snap_dir})
    raw = bytearray(buf.getvalue())
    # Re-encode the longlink header checksum base-256:
    # find its header block by the GNU longlink name.
    offset = raw.find(b"././@LongLink")
    assert offset >= 0
    block = bytearray(raw[offset:offset + 512])
    block[148:156] = b" " * 8
    checksum = sum(block)
    block[148:156] = b"\x80" + checksum.to_bytes(7, "big")
    raw[offset:offset + 512] = block
    problems = ccache_problems(bytes(raw))
    assert any("metadata is over" in problem
               for problem in problems), problems
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w",
                      format=tarfile.GNU_FORMAT) as archive:
        info = tarfile.TarInfo(".build.ccache.type")
        info.size = 8
        info.mode = 0o644
        archive.addfile(info, io.BytesIO(b"sccache\n"))
        sparse = tarfile.TarInfo("sparse-entry")
        sparse.type = tarfile.GNUTYPE_SPARSE
        sparse.size = 1
        sparse.mode = 0o644
        archive.addfile(sparse, io.BytesIO(b"x"))
    # Trailing garbage or a concatenated archive after
    # the end blocks is broken evidence, as on the
    # source-tarball path.
    clean_buf = io.BytesIO()
    with tarfile.open(fileobj=clean_buf, mode="w") as archive:
        info = tarfile.TarInfo(".build.ccache.type")
        info.size = 8
        info.mode = 0o644
        archive.addfile(info, io.BytesIO(b"sccache\n"))
        info = tarfile.TarInfo("entry")
        info.size = 1
        info.mode = 0o644
        archive.addfile(info, io.BytesIO(b"x"))
    assert ccache_problems(clean_buf.getvalue()) == []
    for tail in (b"GARBAGE", clean_buf.getvalue()):
        problems = ccache_problems(clean_buf.getvalue() + tail)
        assert any("trailing garbage" in problem
                   for problem in problems), problems
    # A partial garbage block, or no terminator at all,
    # is not a clean end either.
    members = clean_buf.getvalue()[:2048]
    for tail in (b"G" * 200, b"G" * 511, b"\x00" * 200 + b"G" * 100,
                 b""):
        problems = ccache_problems(members + tail)
        assert any("invalid header" in problem
                   for problem in problems), (tail[:8], problems)
    problems = ccache_problems(buf.getvalue())
    assert any("sparse-encoded" in problem
               for problem in problems), problems
    # The ccache reader walks no offsets (tarfile seeks,
    # every header block crosses it), so a global or
    # non-ASCII size desyncing the source/snapshot
    # walks does not hide a sparse member from it.
    marker = raw_header(
        ".build.ccache.type", 8, tarfile.REGTYPE) \
        + b"sccache\n" + b"\x00" * 504
    sparse_pax_raw = pax_raw(
        sparse_records, tarfile.XHDTYPE) \
        + raw_header("top/sparse", 4, tarfile.REGTYPE) \
        + b"data" + b"\x00" * 508
    for prefix in (
            pax_raw(sparse_record("size", "0"),
                    tarfile.XGLTYPE)
            + comment_raw
            + raw_header("entry", 1024, tarfile.REGTYPE),
            pax_raw(sparse_record("size", arabic_size),
                    tarfile.XHDTYPE)
            + raw_header("entry", 0, tarfile.REGTYPE)
            + b"x" * 1024,
    ):
        problems = ccache_problems(
            marker + prefix + sparse_pax_raw + b"\x00" * 1024)
        assert any("sparse-encoded" in problem
                   for problem in problems), problems
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w",
                      format=tarfile.PAX_FORMAT) as archive:
        info = tarfile.TarInfo(".build.ccache.type")
        info.size = 8
        info.mode = 0o644
        info.pax_headers = {"comment": "x" * (2 * 1024 * 1024)}
        archive.addfile(info, io.BytesIO(b"sccache\n"))
        info = tarfile.TarInfo("entry")
        info.size = 1
        info.mode = 0o644
        archive.addfile(info, io.BytesIO(b"x"))
    problems = ccache_problems(buf.getvalue())
    assert any("metadata is over" in problem
               for problem in problems), problems
    # A negative signed checksum encoded 0xff base-256
    # (tarfile nti semantics) does not hide an extended
    # header from the cap, and GNU.sparse PAX records
    # are refused as the payload is read, before any
    # sparse map in the data area is consumed.
    raw = bytearray(buf.getvalue())
    offset = next(
        index for index in range(0, len(raw) - 512, 512)
        if raw[index + 156:index + 157] == b"x")
    block = bytearray(raw[offset:offset + 512])
    block[265:329] = bytes([128]) * 64
    block[345:500] = bytes([128]) * 155
    block[148:156] = b" " * 8
    signed = sum(
        byte if byte < 128 else byte - 256
        for byte in block[:148] + block[156:512]) + 8 * 0x20
    assert signed < 0, signed
    block[148:156] = b"\xff" + (256 ** 7 + signed).to_bytes(
        7, "big")
    raw[offset:offset + 512] = block
    problems = ccache_problems(bytes(raw))
    assert any("metadata is over" in problem
               for problem in problems), problems
    records = b""
    for keyword, value in (
            ("GNU.sparse.major", "1"), ("GNU.sparse.minor", "0"),
            ("GNU.sparse.name", "sparse-entry"),
            ("GNU.sparse.realsize", "1")):
        record = f"{keyword}={value}\n".encode()
        length = len(record) + 2
        while len(str(length)) + 1 + len(record) != length:
            length = len(str(length)) + 1 + len(record)
        records += f"{length} ".encode() + record
    sparse_map = b"300000\n" + b"0\n1\n" * 300000
    pax_info = tarfile.TarInfo("pax")
    pax_info.type = tarfile.XHDTYPE
    pax_info.size = len(records)
    member = tarfile.TarInfo("sparse-entry")
    member.size = len(sparse_map) + 1
    member.mode = 0o644
    raw = pax_info.tobuf(tarfile.USTAR_FORMAT) + records
    raw += b"\x00" * (-len(records) % 512)
    raw += member.tobuf(tarfile.USTAR_FORMAT)
    raw += sparse_map + b"x"
    raw += b"\x00" * (-(len(sparse_map) + 1) % 512)
    raw += b"\x00" * 1024
    problems = ccache_problems(raw)
    assert any("sparse-encoded" in problem
               for problem in problems), problems
    # Payload refusal pins before map consumption: the
    # same sparse records with no following member or
    # map still refuse sparse-encoded, where a post-yield
    # check alone would report an unreadable tar.
    raw = pax_info.tobuf(tarfile.USTAR_FORMAT) + records
    raw += b"\x00" * (-len(records) % 512)
    raw += b"\x00" * 1024
    problems = ccache_problems(raw)
    assert any("sparse-encoded" in problem
               for problem in problems), problems
    # Whitespace tarfile nti strips (0x1c-0x1f) does not
    # hide an extended header: checksum and size fields
    # prefixed with it still refuse over the cap.
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w",
                      format=tarfile.PAX_FORMAT) as archive:
        info = tarfile.TarInfo(".build.ccache.type")
        info.size = 8
        info.mode = 0o644
        info.pax_headers = {"comment": "x" * (2 * 1024 * 1024)}
        archive.addfile(info, io.BytesIO(b"sccache\n"))
    for field_slice in (slice(148, 156), slice(124, 136)):
        raw = bytearray(buf.getvalue())
        offset = next(
            index for index in range(0, len(raw) - 512, 512)
            if raw[index + 156:index + 157] == b"x")
        block = bytearray(raw[offset:offset + 512])
        field = bytes(block[field_slice]).lstrip(b"0")
        block[field_slice] = b"\x1c" + field.rjust(
            field_slice.stop - field_slice.start - 1, b"0")
        block[148:156] = b" " * 8
        checksum = sum(block)
        if field_slice.start != 148:
            block[148:156] = f"{checksum:06o}\x00 ".encode()
        else:
            field = f"{checksum:o}".encode()
            block[148:156] = b"\x1c" + field.rjust(7, b"0")
        raw[offset:offset + 512] = block
        problems = ccache_problems(bytes(raw))
        assert any("metadata is over" in problem
                   for problem in problems), (
            field_slice, problems)
    # Many small extended headers are legitimate cache
    # shape: 2100 long-path entries stay clean under
    # the cumulative metadata bound.
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w",
                      format=tarfile.PAX_FORMAT) as archive:
        info = tarfile.TarInfo(".build.ccache.type")
        info.size = 8
        info.mode = 0o644
        archive.addfile(info, io.BytesIO(b"sccache\n"))
        for index in range(2100):
            info = tarfile.TarInfo(
                "cache/" + "d" * 180 + f"/entry{index}")
            info.size = 1
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(b"x"))
    problems = ccache_problems(buf.getvalue())
    assert not problems, problems
finally:
    shutil.rmtree(tmp)



# Cross-corpus waiver regressions: shape-scoped meta drops
# and generated-by duplicates compare as written.
assert compare_mod.normalized_format_meta(
    "arch", "pkgname = x\nbuilddate = 1766000000\n"
    "packager = Builder\n") == "pkgname = x"
assert "builddate = garbage" in \
    compare_mod.normalized_format_meta(
        "arch", "pkgname = x\nbuilddate = garbage\n")
assert compare_mod.normalized_format_meta(
    "arch", "pkgname = x\nbuilddate = 1\nbuilddate = 2\n",
) == "pkgname = x\nbuilddate = 2"
assert compare_mod.normalized_format_meta(
    "arch",
    "# Generated by makepkg 7.0.0\n"
    "# Generated by makepkg 7.0.1\npkgname = x\n",
) == "# Generated by makepkg 7.0.1\npkgname = x"
assert "Installed-Size: many" in \
    compare_mod.normalized_format_meta(
        "deb", "Package: x\nInstalled-Size: many\n")
# Deb artifact normalizations: buildinfo Build-Date, checksum
# lines naming tarball/dsc/buildinfo, and source-tarball
# payload (links included) compare clean; a changed symlink
# target or file content diffs.
def deb_tar(prefix, link_target, content=b"hello\n"):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:xz") as archive:
        top = tarfile.TarInfo(f"{prefix}/")
        top.type = tarfile.DIRTYPE
        archive.addfile(top)
        info = tarfile.TarInfo(f"{prefix}/hello.txt")
        info.size = len(content)
        archive.addfile(info, io.BytesIO(content))
        link = tarfile.TarInfo(f"{prefix}/link")
        link.type = tarfile.SYMTYPE
        link.linkname = link_target
        archive.addfile(link)
    return buf.getvalue()


def add_deb_artifacts(snap, date, tar_bytes, checksum):
    extras = {
        "buildcrab-hello_1.0.dsc": (
            f"Format: 3.0 (native)\nChecksums-Sha256:\n"
            f" {checksum} 10 buildcrab-hello_1.0.tar.xz\n"
        ).encode(),
        "buildcrab-hello_1.0.tar.xz": tar_bytes,
        "buildcrab-hello_1.0_amd64.buildinfo": (
            f"Format: 1.0\nBuild-Date: {date}\n"
            f"Checksums-Sha256:\n {checksum} 10 "
            "buildcrab-hello_1.0.dsc\n"
        ).encode(),
        "buildcrab-hello_1.0_amd64.changes": (
            "Format: 1.8\nChecksums-Sha256:\n"
            f" {checksum} 10 buildcrab-hello_1.0_amd64.buildinfo\n"
            f" {checksum} 10 buildcrab-hello_1.0.tar.xz\n"
        ).encode(),
    }
    names = (snap / "binaries.txt").read_text().splitlines()
    for name, data in extras.items():
        (snap / "files" / name).write_bytes(data)
        names.append(name)
    names.sort()
    (snap / "binaries.txt").write_text(
        "".join(f"{name}\n" for name in names))
    (snap / "binaries.tsv").write_text("".join(
        f"{name}\t{len((snap / 'files' / name).read_bytes())}"
        "\t1766000050\n" for name in names))
    return snap


tmp = Path(tempfile.mkdtemp())
try:
    stock = add_deb_artifacts(
        write_format_snapshot(tmp / "deb-art-stock", "deb"),
        "Thu, 24 Dec 2026 20:00:00 +0000",
        deb_tar("BUILD", "/etc/hosts"), "a" * 64)
    engine = add_deb_artifacts(
        write_format_snapshot(tmp / "deb-art-engine", "deb"),
        "Thu, 24 Dec 2026 21:00:00 +0000",
        deb_tar("deb-source", "/etc/hosts"), "b" * 64)
    _package, diffs = compare_mod.compare(stock, engine, backend="deb")
    assert not diffs, diffs
    engine = add_deb_artifacts(
        write_format_snapshot(tmp / "deb-link-engine", "deb"),
        "Thu, 24 Dec 2026 21:00:00 +0000",
        deb_tar("deb-source", "/etc/passwd"), "b" * 64)
    _package, diffs = compare_mod.compare(stock, engine, backend="deb")
    assert any("tar.xz" in d for d in diffs), diffs
finally:
    shutil.rmtree(tmp)


# The checksum waiver is scoped to correctly shaped rows in
# the deb822 checksum fields: folded Changes text naming a
# .dsc is evidence and a malformed row in a checksum
# field is evidence; regenerated artifact rows waive.
def normalize(text, containing="foo_1.0_amd64.changes"):
    return compare_mod.normalized_deb_bookkeeping(
        text, "foo", containing)
digest64 = "a" * 64
# Canonical locale Environment lines in a .buildinfo are
# profile state: present or absent compares clean, any
# other locale value is evidence.
buildinfo_env = (
    "Format: 1.0\nEnvironment:\n"
    ' DEB_BUILD_OPTIONS="parallel=1"\n')
assert normalize(
    buildinfo_env
    + ' LANG="C.UTF-8"\n LC_ALL="C.UTF-8"\n TZ="UTC"\n',
    "foo_1.0_amd64.buildinfo") == normalize(
        buildinfo_env, "foo_1.0_amd64.buildinfo")
assert ' TZ="Europe/London"' in normalize(
    buildinfo_env + ' TZ="Europe/London"\n',
    "foo_1.0_amd64.buildinfo")
assert ' LANG="en_US.UTF-8"' in normalize(
    buildinfo_env + ' LANG="en_US.UTF-8"\n',
    "foo_1.0_amd64.buildinfo")
assert normalize(
    buildinfo_env + ' LANG="C.UTF-8"\n LANG="C.UTF-8"\n',
    "foo_1.0_amd64.buildinfo") != normalize(
        buildinfo_env, "foo_1.0_amd64.buildinfo")
changes_rebuild = normalize(
    "Format: 1.8\nChanges:\n  * Rebuild foo.dsc\n"
    f"Checksums-Sha256:\n {digest64} 10 foo_1.0.tar.xz\n"
)
changes_remove = normalize(
    "Format: 1.8\nChanges:\n  * Remove bar.dsc\n"
    f"Checksums-Sha256:\n {'b' * 64} 10 foo_1.0.tar.xz\n"
)
assert changes_rebuild != changes_remove, (
    changes_rebuild, changes_remove)
assert "Rebuild foo.dsc" in changes_rebuild
# The waived row stays, digest and size zeroed: the
# name it references is evidence, not dropped.
assert f" {'0' * 64} 0 foo_1.0.tar.xz\n" in changes_rebuild
assert digest64 not in changes_rebuild
files_text = normalize(
    "Files:\n"
    f" {'c' * 32} 10 devel optional foo_1.0_amd64.buildinfo\n"
    f" {'d' * 32} 10 devel optional foo_1.0_amd64.deb\n"
)
assert files_text == (
    "Files:\n"
    f" {'0' * 32} 0 devel optional foo_1.0_amd64.buildinfo\n"
    f" {'0' * 32} 0 devel optional foo_1.0_amd64.deb\n"
), files_text
for malformed in (
        f"Checksums-Sha256:\n abc 10 foo_1.0.tar.xz\n",
        f"Checksums-Sha256:\n {digest64} 10 foo_1.0.tar.xz extra\n",
        f"Description: x\n {digest64} 10 foo_1.0.tar.xz\n",
        f"Files:\n {'c' * 32} 10 devel foo_1.0.tar.xz\n",
        # A .tar. lookalike, a path name, a non-ascii size,
        # a bogus Files priority or section, and a row after
        # a malformed line are all evidence, not waivers.
        f"Checksums-Sha256:\n {digest64} 10 foo_1.0.tar.evil\n",
        f"Checksums-Sha256:\n {digest64} 10 sub/foo_1.0.tar.xz\n",
        f"Checksums-Sha256:\n {digest64} \u00b2 foo_1.0.tar.xz\n",
        f"Files:\n {'c' * 32} 10 devel bogus foo_1.0.tar.xz\n",
        f"Files:\n {'c' * 32} 10 BAD optional foo_1.0.tar.xz\n",
        f"Checksums-Sha256:\nGARBAGE\n {digest64} 10 foo_1.0.tar.xz\n",
):
    assert "tar.xz" in normalize(malformed) or \
        "tar.evil" in normalize(malformed), malformed
# The other checksum fields waive their correctly shaped
# rows, Files "-" section/priority included.
assert normalize(
    f"Checksums-Sha1:\n {'a' * 40} 10 foo_1.0.dsc\n") == \
    f"Checksums-Sha1:\n {'0' * 40} 0 foo_1.0.dsc\n"
# Unmodelled regenerated names are evidence, not
# waivers: orig/debian/diff rows at another version,
# another package's .dsc, and .tar.zst/.tar.lzma
# suffixes the corpus model refuses all compare as
# written, as does a checksum row in a second
# paragraph. At the containing version the orig,
# debian, and diff rows waive (below).
for unmodelled in (
        f"Checksums-Sha512:\n {'a' * 128} 10 foo_9.9.orig.tar.gz\n",
        f"Files:\n {'c' * 32} 10 - - foo_9.9.debian.tar.xz\n",
        f"Files:\n {'c' * 32} 10 - - foo_9.9.diff.gz\n",
        f"Files:\n {'c' * 32} 10 devel optional evil_9.9.dsc\n",
        f"Files:\n {'c' * 32} 10 devel optional foo_1.0.tar.zst\n",
        f"Files:\n {'c' * 32} 10 devel optional foo_1.0.tar.lzma\n",
        "Format: 1.0\n\nFiles:\n"
        f" {'c' * 32} 10 devel optional foo_1.0.dsc\n",
):
    assert unmodelled.split()[-1] in normalize(unmodelled), \
        unmodelled
# The .dsc Files shape (digest, size, name) and the
# .buildinfo Checksums-Md5 field waive the same rows,
# each in its own containing file.
assert normalize(
    f"Files:\n {'c' * 32} 10 foo_1.0.tar.xz\n",
    "foo_1.0.dsc") == \
    f"Files:\n {'0' * 32} 0 foo_1.0.tar.xz\n"
assert normalize(
    f"Checksums-Md5:\n {'c' * 32} 10 foo_1.0.dsc\n",
    "foo_1.0_amd64.buildinfo") == \
    f"Checksums-Md5:\n {'0' * 32} 0 foo_1.0.dsc\n"
# The waiver is scoped to the containing file kind,
# version, and arch: a Build-Date outside a .buildinfo,
# a row naming another version or arch, a row for an
# artifact the containing file does not list, a Files
# row in a .buildinfo, a duplicate row in one field, a
# second source-tarball name, and a containing name
# with no modelled identity all compare as written.
build_date = "Build-Date: Thu, 24 Dec 2026 20:00:00 +0000\n"
for containing in ("foo_1.0.dsc", "foo_1.0_amd64.changes"):
    assert build_date.strip() in normalize(
        f"Format: 1.0\n{build_date}", containing), containing
assert normalize(
    f"Format: 1.0\n{build_date}",
    "foo_1.0_amd64.buildinfo") == \
    "Format: 1.0\nBuild-Date: <normalized>\n"
for containing, row in (
        ("foo_1.0_amd64.changes", "foo_9.9.tar.xz"),
        ("foo_1.0_amd64.changes", "foo_9.9.dsc"),
        ("foo_1.0_amd64.changes", "foo_1.0_arm64.buildinfo"),
        ("foo_1.0.dsc", "foo_1.0.dsc"),
        ("foo_1.0.dsc", "foo_9.9.tar.xz"),
        ("foo_1.0_amd64.buildinfo", "foo_1.0.tar.xz"),
        ("foo_1.0_amd64.buildinfo", "foo_9.9.dsc"),
        ("foo_1.0_amd64.buildinfo", "foo_1.0_arm64.deb"),
        ("foo_1.0_amd64.buildinfo", "foo_9.9_amd64.deb"),
        ("foo_1.0_amd64.buildinfo", "bar_1.0_amd64.deb"),
):
    text = f"Checksums-Sha256:\n {digest64} 10 {row}\n"
    assert row in normalize(text, containing), (containing, row)
# A .buildinfo .deb row at its version and arch (or
# arch-all, a split subpackage included) waives.
for row in ("foo_1.0_amd64.deb", "foo_1.0_all.deb",
            "foo-sub_1.0_amd64.deb"):
    text = f"Checksums-Sha256:\n {digest64} 10 {row}\n"
    assert normalize(text, "foo_1.0_amd64.buildinfo") == \
        f"Checksums-Sha256:\n {'0' * 64} 0 {row}\n", row
assert "foo_1.0.dsc" in normalize(
    f"Files:\n {'c' * 32} 10 foo_1.0.dsc\n",
    "foo_1.0_amd64.buildinfo")
duplicate = normalize(
    "Checksums-Sha256:\n"
    f" {digest64} 10 foo_1.0.tar.xz\n"
    f" {'b' * 64} 10 foo_1.0.tar.xz\n")
# The first row normalizes; the duplicate compares
# exact, name and digest both.
assert duplicate == (
    "Checksums-Sha256:\n"
    f" {'0' * 64} 0 foo_1.0.tar.xz\n"
    f" {'b' * 64} 10 foo_1.0.tar.xz\n"), duplicate
second_tarball = normalize(
    "Checksums-Sha256:\n"
    f" {digest64} 10 foo_1.0.tar.xz\n"
    f" {digest64} 10 foo_1.0.tar.gz\n")
assert second_tarball == (
    "Checksums-Sha256:\n"
    f" {'0' * 64} 0 foo_1.0.tar.xz\n"
    f" {digest64} 10 foo_1.0.tar.gz\n"), second_tarball
for containing in (None, "foo_1.0_amd64.deb",
                   "bar_1.0_amd64.changes",
                   "foo_1.0+6.1_amd64.changes"):
    text = (f"Build-Date: Thu, 24 Dec 2026 20:00:00 +0000\n"
            f"Checksums-Sha256:\n {digest64} 10 foo_1.0.dsc\n")
    assert normalize(text, containing) == text, containing
# Normalizing only digest/size: a changed artifact
# reference, a missing row, and changed Files
# section/priority all still differ, while digest/size
# alone compare clean. A missing Build-Date differs
# from a present one; its value alone compares clean.
assert normalize(
    f"Checksums-Sha256:\n {digest64} 10 foo_1.0.tar.xz\n") != \
    normalize(
        f"Checksums-Sha256:\n {digest64} 10 foo_1.0.tar.gz\n")
assert normalize(
    f"Checksums-Sha256:\n {digest64} 10 foo_1.0.tar.xz\n") != \
    normalize("Checksums-Sha256:\n")
assert normalize(
    f"Files:\n {'c' * 32} 10 devel optional foo_1.0.dsc\n") != \
    normalize(
        f"Files:\n {'c' * 32} 10 libs required foo_1.0.dsc\n")
assert normalize(
    f"Checksums-Sha256:\n {digest64} 10 foo_1.0.tar.xz\n") == \
    normalize(
        f"Checksums-Sha256:\n {'b' * 64} 99999 foo_1.0.tar.xz\n")
assert normalize(
    f"Format: 1.0\n{build_date}",
    "foo_1.0_amd64.buildinfo") != normalize(
        "Format: 1.0\n", "foo_1.0_amd64.buildinfo")
assert normalize(
    f"Format: 1.0\n{build_date}",
    "foo_1.0_amd64.buildinfo") == normalize(
        "Format: 1.0\n"
        "Build-Date: Fri, 25 Dec 2026 21:00:00 +0000\n",
        "foo_1.0_amd64.buildinfo")
# Retained lines keep their terminators: lines split
# only on LF, so CRLF stays CRLF (waived row and blank
# paragraph break included), a bare CR or Unicode line
# separator is content, and a missing final newline
# stays missing. A row separated by a Unicode line
# separator is not the dpkg shape and compares exact.
assert normalize(
    "Checksums-Sha256:\r\n"
    f" {digest64} 10 foo_1.0.tar.xz\r\n") == (
        "Checksums-Sha256:\r\n"
        f" {'0' * 64} 0 foo_1.0.tar.xz\r\n")
crlf_second = (
    "Format: 1.0\r\n\r\nChecksums-Sha256:\r\n"
    f" {digest64} 10 foo_1.0.dsc\r\n")
assert normalize(crlf_second) == crlf_second
for text in ("Format: 1.8\rX: y\n",
             "Format: 1.8\u2028X: y\n",
             "Format: 1.8\nX: y"):
    assert normalize(text) == text, repr(text)
assert normalize("Format: 1.8\nX: y") != \
    normalize("Format: 1.8\nX: y\n")
exotic = f"Checksums-Sha256:\n {digest64}\u202810 foo_1.0.tar.xz\n"
assert normalize(exotic) == exotic

# Source-tarball payload rows are bounded while streaming:
# truncated or corrupt streams and each exceeded bound are
# a named problem, never a crash or a whole-file read.
tmp = Path(tempfile.mkdtemp())
try:
    good = tmp / "good.tar.xz"
    good.write_bytes(deb_tar("BUILD", "/etc/hosts"))
    rows, problem = compare_mod.source_tarball_rows(good)
    assert problem is None and rows, (rows, problem)
    # The waived prefix is one shared plain top
    # directory with payload below it: flat, traversal,
    # absolute, multi-top, empty, and top-only tarballs
    # are named problems, never clean rows.
    def tar_of(members):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:xz") as archive:
            for member_name, member_type, kwargs in members:
                info = tarfile.TarInfo(member_name)
                info.type = member_type
                for key, value in kwargs.items():
                    setattr(info, key, value)
                if member_type == tarfile.REGTYPE:
                    info.size = 2
                    archive.addfile(info, io.BytesIO(b"hi"))
                elif info.size:
                    archive.addfile(
                        info, io.BytesIO(b"x" * info.size))
                else:
                    archive.addfile(info)
        path = tmp / "shape.tar.xz"
        path.write_bytes(buf.getvalue())
        return compare_mod.source_tarball_rows(path)
    for members in (
            [("file", tarfile.REGTYPE, {})],
            [("../file", tarfile.REGTYPE, {})],
            [("/file", tarfile.REGTYPE, {})],
            [("a/file", tarfile.REGTYPE, {}),
             ("b/other", tarfile.REGTYPE, {})],
            [("top/", tarfile.DIRTYPE, {})],
            [],
            # A non-directory top member beside payload,
            # a trailing-slash regular file, a duplicate
            # or kind-conflicting path, and a
            # non-directory ancestor are extraction-
            # conflicting shapes, never clean rows.
            [("top", tarfile.REGTYPE, {}),
             ("top/a", tarfile.REGTYPE, {})],
            [("top", tarfile.SYMTYPE, {"linkname": "a"}),
             ("top/a", tarfile.REGTYPE, {})],
            [("top/a/", tarfile.REGTYPE, {})],
            [("top/a", tarfile.REGTYPE, {}),
             ("top/a", tarfile.REGTYPE, {})],
            [("top/a", tarfile.DIRTYPE, {}),
             ("top/a", tarfile.REGTYPE, {})],
            [("top/a", tarfile.REGTYPE, {}),
             ("top/a/b", tarfile.REGTYPE, {})],
            [("top/a/b", tarfile.REGTYPE, {}),
             ("top/a", tarfile.REGTYPE, {})],
    ):
        rows, problem = tar_of(members)
        assert rows is None and problem, (members, rows, problem)
    # A hardlink target is judged at the end of the
    # stream: it must resolve to a regular-file member.
    # A directory (explicit or implied), another kind,
    # itself, a cycle, a chain ending in any of those,
    # a missing member, and a trailing slash naming
    # the target as a directory are extraction-
    # conflicting shapes, never clean rows.
    for members in (
            [("top/d", tarfile.DIRTYPE, {}),
             ("top/h", tarfile.LNKTYPE,
              {"linkname": "top/d"})],
            [("top/a/b", tarfile.REGTYPE, {}),
             ("top/h", tarfile.LNKTYPE,
              {"linkname": "top/a"})],
            [("top/h", tarfile.LNKTYPE,
              {"linkname": "top/h"})],
            [("top/h", tarfile.LNKTYPE,
              {"linkname": "top/nope"})],
            [("top/h1", tarfile.LNKTYPE,
              {"linkname": "top/h2"}),
             ("top/h2", tarfile.LNKTYPE,
              {"linkname": "top/h1"})],
            [("top/h2", tarfile.LNKTYPE,
              {"linkname": "top/h1"}),
             ("top/h1", tarfile.LNKTYPE,
              {"linkname": "top/nope"})],
            [("top/h2", tarfile.LNKTYPE,
              {"linkname": "top/h1"}),
             ("top/h1", tarfile.LNKTYPE,
              {"linkname": "top/d"}),
             ("top/d", tarfile.DIRTYPE, {})],
            [("top/s", tarfile.SYMTYPE, {"linkname": "f"}),
             ("top/f", tarfile.REGTYPE, {}),
             ("top/h", tarfile.LNKTYPE,
              {"linkname": "top/s"})],
            [("top/p", tarfile.FIFOTYPE, {}),
             ("top/h", tarfile.LNKTYPE,
              {"linkname": "top/p"})],
            [("top/c", tarfile.CHRTYPE,
              {"devmajor": 1, "devminor": 3}),
             ("top/h", tarfile.LNKTYPE,
              {"linkname": "top/c"})],
            [("top/b", tarfile.BLKTYPE,
              {"devmajor": 8, "devminor": 0}),
             ("top/h", tarfile.LNKTYPE,
              {"linkname": "top/b"})],
            [("top/f", tarfile.REGTYPE, {}),
             ("top/h", tarfile.LNKTYPE,
              {"linkname": "top/f/"})],
    ):
        rows, problem = tar_of(members)
        assert rows is None and problem and (
            "does not resolve to a regular-file member"
            in problem), (members, rows, problem)
    # Forward references and hardlink chains to a
    # regular file stay clean, nested below implied
    # ancestors and in the old AREGTYPE spelling too.
    # Symlink targets are not resolved: dangling,
    # absolute, traversal, and directory-pointing
    # symlinks encode verbatim and extract as written.
    for members in (
            [("top/f", tarfile.REGTYPE, {}),
             ("top/h", tarfile.LNKTYPE,
              {"linkname": "top/f"})],
            [("top/h", tarfile.LNKTYPE,
              {"linkname": "top/f"}),
             ("top/f", tarfile.REGTYPE, {})],
            [("top/h2", tarfile.LNKTYPE,
              {"linkname": "top/h1"}),
             ("top/h1", tarfile.LNKTYPE,
              {"linkname": "top/f"}),
             ("top/f", tarfile.REGTYPE, {})],
            [("top/h", tarfile.LNKTYPE,
              {"linkname": "top/a/b"}),
             ("top/a/b", tarfile.REGTYPE, {})],
            [("top/h", tarfile.LNKTYPE,
              {"linkname": "top/f"}),
             ("top/f", tarfile.AREGTYPE, {})],
            [("top/s", tarfile.SYMTYPE,
              {"linkname": "nope"})],
            [("top/s", tarfile.SYMTYPE,
              {"linkname": "/etc/hosts"})],
            [("top/s", tarfile.SYMTYPE,
              {"linkname": "../outside"})],
            [("top/d", tarfile.DIRTYPE, {}),
             ("top/s", tarfile.SYMTYPE,
              {"linkname": "d/"})],
    ):
        rows, problem = tar_of(members)
        assert problem is None and rows, (members, rows, problem)
    # Device members encode rdev fully: differing device
    # numbers are differing rows.
    dev_rows = []
    for minor in (3, 5):
        rows, problem = tar_of([
            ("top/dev", tarfile.CHRTYPE,
             {"devmajor": 1, "devminor": minor})])
        assert problem is None, problem
        dev_rows.append(rows)
    assert dev_rows[0] != dev_rows[1], dev_rows
    # Partial-row shapes refuse fail-closed, as the
    # central tar_model validation refuses them in
    # payload evidence: unsupported types carrying
    # payload, stray link/device fields, data on a
    # non-file member, unmodelled pax keywords.
    for members in (
            [("top/vol", b"V", {"size": 4})],
            [("top/unknown", b"Z", {"size": 4})],
            [("top/file", tarfile.REGTYPE,
              {"linkname": "elsewhere"})],
            [("top/dir", tarfile.DIRTYPE, {"size": 4})],
            [("top/link", tarfile.SYMTYPE,
              {"linkname": "target", "size": 4})],
            [("top/fifo", tarfile.FIFOTYPE,
              {"linkname": "elsewhere"})],
            [("top/file", tarfile.REGTYPE,
              {"pax_headers": {"comment": "hidden"}})],
    ):
        rows, problem = tar_of(members)
        assert rows is None and problem, (members, rows, problem)
    truncated = tmp / "truncated.tar.xz"
    data = good.read_bytes()
    truncated.write_bytes(data[: len(data) // 2])
    rows, problem = compare_mod.source_tarball_rows(truncated)
    assert rows is None and "not readable" in problem, problem
    corrupt = tmp / "corrupt.tar.gz"
    corrupt.write_bytes(b"\x1f\x8b" + b"not a gzip stream" * 4)
    rows, problem = compare_mod.source_tarball_rows(corrupt)
    assert rows is None and "not readable" in problem, problem
    # Truncated gzip and bzip2 streams are the same
    # unreadable evidence (EOFError / decoder errors), and
    # expanded file bytes bound apart from member names.
    for mode, ext in (("w:gz", "tar.gz"), ("w:bz2", "tar.bz2")):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode=mode) as archive:
            info = tarfile.TarInfo("top/hello.txt")
            payload = b"hello\n" * 100
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))
        blob = buf.getvalue()
        cut = tmp / f"cut.{ext}"
        cut.write_bytes(blob[: len(blob) // 2])
        rows, problem = compare_mod.source_tarball_rows(cut)
        assert rows is None and "not readable" in problem, (
            ext, rows, problem)
    big = tmp / "big.tar.xz"
    big.write_bytes(deb_tar("B", "/h", content=b"x" * 1000))
    saved = compare_mod.MAX_SOURCE_TARBALL_EXPANDED_BYTES
    compare_mod.MAX_SOURCE_TARBALL_EXPANDED_BYTES = 500
    try:
        rows, problem = compare_mod.source_tarball_rows(big)
    finally:
        compare_mod.MAX_SOURCE_TARBALL_EXPANDED_BYTES = saved
    assert rows is None and "expands over" in problem, problem
    # Extended-header metadata counts toward the expanded
    # bound: an 8192-byte PAX comment on a one-byte file
    # expands over a 4096 bound even though names plus
    # payload are tiny; under the real bound the same
    # archive refuses on the unmodelled comment keyword.
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:xz",
                      format=tarfile.PAX_FORMAT) as archive:
        info = tarfile.TarInfo("top/hello.txt")
        info.size = 1
        info.pax_headers = {"comment": "x" * 8192}
        archive.addfile(info, io.BytesIO(b"x"))
    pax = tmp / "pax.tar.xz"
    pax.write_bytes(buf.getvalue())
    rows, problem = compare_mod.source_tarball_rows(pax)
    assert rows is None and "pax keyword" in problem, problem
    saved = compare_mod.MAX_SOURCE_TARBALL_EXPANDED_BYTES
    compare_mod.MAX_SOURCE_TARBALL_EXPANDED_BYTES = 4096
    try:
        rows, problem = compare_mod.source_tarball_rows(pax)
    finally:
        compare_mod.MAX_SOURCE_TARBALL_EXPANDED_BYTES = saved
    assert rows is None and "expands over" in problem, problem
    # The deb wanted-member reader bounds the same whole
    # decompressed stream: the 8192-byte PAX comment on a
    # one-byte wanted member expands over a 4096 bound
    # even though regular-file sizes are tiny.
    saved = compare_mod.MAX_SOURCE_TARBALL_EXPANDED_BYTES
    compare_mod.MAX_SOURCE_TARBALL_EXPANDED_BYTES = 4096
    try:
        found, problem = compare_mod._tar_wanted_members(
            pax.read_bytes(), {"top/hello.txt"})
    finally:
        compare_mod.MAX_SOURCE_TARBALL_EXPANDED_BYTES = saved
    assert found is None and "expands over" in problem, \
        (found, problem)
    # A PAX global path counts once in the stream but is
    # retained per member row: cumulative retained names
    # bound the amplification.
    members = io.BytesIO()
    with tarfile.open(fileobj=members, mode="w") as archive:
        for index in range(200):
            info = tarfile.TarInfo(f"top/file{index}")
            info.size = 1
            archive.addfile(info, io.BytesIO(b"x"))
    record = f"path={'top/' + 'a' * 100000}\n".encode()
    length = len(record) + 2
    while len(str(length)) + 1 + len(record) != length:
        length = len(str(length)) + 1 + len(record)
    record = f"{length} ".encode() + record
    global_info = tarfile.TarInfo("global")
    global_info.type = tarfile.XGLTYPE
    global_info.size = len(record)
    raw = global_info.tobuf(tarfile.USTAR_FORMAT) + record
    raw += b"\x00" * (-len(record) % 512)
    import lzma as _lzma_global
    amplified = tmp / "global-path.tar.xz"
    amplified.write_bytes(_lzma_global.compress(
        raw + members.getvalue()))
    saved = compare_mod.MAX_SOURCE_TARBALL_EXPANDED_BYTES
    compare_mod.MAX_SOURCE_TARBALL_EXPANDED_BYTES = 1000000
    try:
        rows, problem = compare_mod.source_tarball_rows(amplified)
    finally:
        compare_mod.MAX_SOURCE_TARBALL_EXPANDED_BYTES = saved
    assert rows is None and "expands over" in problem, problem
    # Format selection yields a tar block, not magic:
    # lzma-alone reads, a plain tar whose first entry
    # starts BZh reads as plain, xz stream padding is
    # accepted, and trailing garbage after a bz2/xz
    # stream is unreadable evidence.
    import lzma as _lzma
    plain = io.BytesIO()
    with tarfile.open(fileobj=plain, mode="w") as archive:
        info = tarfile.TarInfo("top/hello.txt")
        info.size = 1
        archive.addfile(info, io.BytesIO(b"x"))
    alone = tmp / "alone.tar.lzma"
    alone.write_bytes(_lzma.compress(
        plain.getvalue(), format=_lzma.FORMAT_ALONE))
    rows, problem = compare_mod.source_tarball_rows(alone)
    assert problem is None and rows, (rows, problem)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as archive:
        info = tarfile.TarInfo("BZhfoo-1.0/hello.txt")
        info.size = 1
        archive.addfile(info, io.BytesIO(b"x"))
    bzh = tmp / "bzh.tar"
    bzh.write_bytes(buf.getvalue())
    rows, problem = compare_mod.source_tarball_rows(bzh)
    assert problem is None and rows, (rows, problem)
    for mode, ext, tail, readable in (
            ("w:xz", "tar.xz", b"\x00" * 8, True),
            ("w:xz", "tar.xz", b"garbage!", False),
            ("w:bz2", "tar.bz2", b"garbage!", False),
            ("w:gz", "tar.gz", b"garbage!", False),
    ):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode=mode) as archive:
            info = tarfile.TarInfo("top/hello.txt")
            info.size = 1
            archive.addfile(info, io.BytesIO(b"x"))
        tailed = tmp / f"tailed.{ext}"
        tailed.write_bytes(buf.getvalue() + tail)
        rows, problem = compare_mod.source_tarball_rows(tailed)
        assert (problem is None) == readable, (
            mode, tail, rows, problem)
    # Both end-of-archive zero blocks are required
    # before optional record padding: truncation after
    # the first block, or inside the second, is
    # unreadable evidence, plain or compressed; the
    # second block alone, or with partial padding
    # after it, is a complete archive.
    for zeros, readable in ((0, False), (200, False),
                            (512, False), (712, False),
                            (1024, True), (1224, True)):
        raw = plain.getvalue()[:1024] + b"\x00" * zeros
        for name, data in (("plain", raw),
                           ("gzip", gzip.compress(raw))):
            ended = tmp / f"ended-{zeros}-{name}.tar"
            ended.write_bytes(data)
            rows, problem = compare_mod.source_tarball_rows(
                ended)
            assert (problem is None) == readable, (
                zeros, name, rows, problem)
            if zeros in (512, 712):
                assert "second end-of-archive" in problem, \
                    problem
    # The same end-of-archive rule in the other harness
    # tar readers: the ccache archive and the shared
    # tar_model payload reader refuse the same truncation
    # boundaries by name instead of comparing clean
    # against a complete archive.
    ccache_snap = tmp / "ccache-ended"
    (ccache_snap / "files").mkdir(parents=True)
    ccache_members = ccache_tar()[:2048]
    for zeros, readable in ((0, False), (200, False),
                            (512, False), (712, False),
                            (1024, True), (1224, True),
                            (10240, True)):
        (ccache_snap / "files" / "_ccache.tar").write_bytes(
            ccache_members + b"\x00" * zeros)
        problems = compare_mod.ccache_archive_problems(
            {"binaries": ["_ccache.tar"], "dir": ccache_snap})
        assert (problems == []) == readable, (zeros, problems)
        if zeros in (512, 712):
            assert any("second end-of-archive" in problem
                       for problem in problems), problems
    tar_model = compare_mod.tar_model
    member_body = plain.getvalue()[:1024]
    for zeros, readable in ((0, False), (200, False),
                            (512, False), (712, False),
                            (1024, True), (1224, True),
                            (10240, True)):
        for body in (member_body, b""):
            try:
                tar = tar_model.open_tar(
                    "ended.tar", body + b"\x00" * zeros)
            except tar_model.TarError as error:
                assert not readable, (zeros, body[:8], error)
                if zeros in (512, 712) or (body and zeros < 512):
                    assert "second end-of-archive" in str(error), \
                        error
            else:
                assert readable, (zeros, body[:8])
                assert [member.name
                        for member in tar.getmembers()] == \
                    (["top/hello.txt"] if body else [])
    # Concatenated archives keep reading whole when each
    # segment carries both end blocks (record padding
    # included); a segment truncated between its end
    # blocks refuses, before a following member or a pax
    # global alike, and a pax global with no zero run
    # before it is ordinary framing.
    second_body = io.BytesIO()
    with tarfile.open(fileobj=second_body, mode="w") as archive:
        info = tarfile.TarInfo("top/world.txt")
        info.size = 1
        archive.addfile(info, io.BytesIO(b"y"))
    second_body = second_body.getvalue()[:1024]
    record = b"17 mtime=1234567\n"
    global_info = tarfile.TarInfo("global")
    global_info.type = tarfile.XGLTYPE
    global_info.size = len(record)
    global_header = global_info.tobuf(tarfile.USTAR_FORMAT) \
        + record + b"\x00" * (-len(record) % 512)
    for label, data, readable in (
            ("concat", member_body + b"\x00" * 1024
             + second_body + b"\x00" * 1024, True),
            ("concat-padded", member_body + b"\x00" * 9216
             + second_body + b"\x00" * 1224, True),
            ("concat-first-truncated", member_body
             + b"\x00" * 512 + second_body + b"\x00" * 1024,
             False),
            ("concat-last-truncated", member_body
             + b"\x00" * 1024 + second_body + b"\x00" * 712,
             False),
            ("concat-global", member_body + b"\x00" * 1024
             + global_header + second_body + b"\x00" * 1024,
             True),
            ("concat-global-truncated", member_body
             + b"\x00" * 512 + global_header + second_body
             + b"\x00" * 1024, False),
            ("global-member", member_body + global_header
             + second_body + b"\x00" * 1024, True),
    ):
        try:
            tar = tar_model.open_tar("concat.tar", data)
        except tar_model.TarError as error:
            assert not readable, (label, error)
            assert "second end-of-archive" in str(error), \
                (label, error)
        else:
            assert readable, label
            assert [member.name
                    for member in tar.getmembers()] == \
                ["top/hello.txt", "top/world.txt"], label
    # An LZMA stream declaring a dictionary past the
    # evidence bound is unreadable evidence in both
    # formats, however small its output: the decoder
    # working memory is capped, not just the expanded
    # bytes. A stock dictionary still reads.
    for label, fmt, filters in (
            ("xz", _lzma.FORMAT_XZ,
             [{"id": _lzma.FILTER_LZMA2,
               "dict_size": 1 << 28}]),
            ("alone", _lzma.FORMAT_ALONE,
             [{"id": _lzma.FILTER_LZMA1,
               "dict_size": 1 << 28}])):
        big_dict = tmp / f"big-dict-{label}.tar"
        big_dict.write_bytes(_lzma.compress(
            plain.getvalue(), format=fmt, filters=filters))
        rows, problem = compare_mod.source_tarball_rows(
            big_dict)
        assert rows is None and problem, (label, rows, problem)
    # Ancestor prefixes charge cumulatively before they
    # build: one deeply nested name's prefixes are
    # quadratic storage, refused past the evidence
    # bound; a moderately deep path still reads and a
    # non-directory ancestor at depth still conflicts.
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:xz") as archive:
        info = tarfile.TarInfo("top/" + "a/" * 20000 + "f")
        info.size = 1
        archive.addfile(info, io.BytesIO(b"x"))
    deep = tmp / "deep.tar.xz"
    deep.write_bytes(buf.getvalue())
    rows, problem = compare_mod.source_tarball_rows(deep)
    assert rows is None and "ancestors expand over" in problem, \
        problem
    rows, problem = tar_of([
        ("top/" + "a/" * 100 + "f", tarfile.REGTYPE, {})])
    assert problem is None and rows, (rows, problem)
    rows, problem = tar_of([
        ("top/" + "a/" * 50 + "f", tarfile.REGTYPE, {}),
        ("top/" + "a/" * 50 + "f/g", tarfile.REGTYPE, {})])
    assert rows is None and "conflicts" in problem, problem
    # Plain-tar tails are judged like compressed ones:
    # garbage or a concatenated second archive after the
    # end blocks is unreadable evidence, zero record
    # padding is not. A single extended header over the
    # per-header cap refuses before its payload parses,
    # however small its records are.
    for tail, readable in (
            (b"\x00" * 1024, True),
            (b"garbage!", False),
            (plain.getvalue(), False),
    ):
        tailed = tmp / "tailed-plain.tar"
        tailed.write_bytes(plain.getvalue() + tail)
        rows, problem = compare_mod.source_tarball_rows(tailed)
        assert (problem is None) == readable, (
            tail[:8], rows, problem)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:xz",
                      format=tarfile.PAX_FORMAT) as archive:
        info = tarfile.TarInfo("top/hello.txt")
        info.size = 1
        info.pax_headers = {"comment": "x" * (1024 * 1024 + 1)}
        archive.addfile(info, io.BytesIO(b"x"))
    big_header = tmp / "big-header.tar.xz"
    big_header.write_bytes(buf.getvalue())
    rows, problem = compare_mod.source_tarball_rows(big_header)
    assert rows is None and "extended header" in problem, problem
    # Applied PAX metadata bounds cumulatively: a global
    # header under the per-header cap copied into every
    # member is a named problem, not retained whole.
    members = io.BytesIO()
    with tarfile.open(fileobj=members, mode="w") as archive:
        for index in range(300):
            info = tarfile.TarInfo(f"top/file{index}")
            info.size = 1
            archive.addfile(info, io.BytesIO(b"x"))
    def pax_record(text):
        record = f"{text}\n".encode()
        length = len(record) + 2
        while len(str(length)) + 1 + len(record) != length:
            length = len(str(length)) + 1 + len(record)
        return f"{length} ".encode() + record
    records = b"".join(
        pax_record(f"key{index}=value") for index in range(40000))
    global_info = tarfile.TarInfo("global")
    global_info.type = tarfile.XGLTYPE
    global_info.size = len(records)
    raw = global_info.tobuf(tarfile.USTAR_FORMAT) + records
    raw += b"\x00" * (-len(records) % 512)
    applied = tmp / "global-applied.tar"
    applied.write_bytes(raw + members.getvalue())
    rows, problem = compare_mod.source_tarball_rows(applied)
    # The unmodelled global keywords refuse on the first
    # member they fold into, before the cumulative
    # metadata bound is reached; either way a named
    # problem, never retained whole.
    assert rows is None and (
        "metadata" in problem or "pax keyword" in problem), problem
    # A bad-checksum header after a valid member is not
    # the end of archive: it hides whatever follows and
    # is unreadable evidence.
    evil = tarfile.TarInfo("top/evil.txt")
    evil.size = 1
    block = bytearray(evil.tobuf(tarfile.USTAR_FORMAT))
    block[148:156] = b"0000000\x00"
    bad = tmp / "bad-checksum.tar"
    bad.write_bytes(plain.getvalue()[:1024] + bytes(block)
                    + b"x" + b"\x00" * 1023)
    rows, problem = compare_mod.source_tarball_rows(bad)
    assert rows is None and "invalid header" in problem, problem
    # Plain GNU tar with a long first name or linkname
    # starts with @LongLink; it is plain, not the
    # lzma-alone stream its bytes happen to decode as.
    for kind in ("name", "link"):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w",
                          format=tarfile.GNU_FORMAT) as archive:
            if kind == "name":
                info = tarfile.TarInfo("hello-1.0/" + "x" * 120)
                info.size = 1
                archive.addfile(info, io.BytesIO(b"x"))
            else:
                info = tarfile.TarInfo("hello-1.0/link")
                info.type = tarfile.SYMTYPE
                info.linkname = "y" * 120
                archive.addfile(info)
        long_first = tmp / f"long-first-{kind}.tar"
        long_first.write_bytes(buf.getvalue())
        rows, problem = compare_mod.source_tarball_rows(long_first)
        assert problem is None and rows, (kind, problem)
    # Zero-size or directory last member: a partial
    # garbage block or missing terminator is not a
    # clean end, plain or compressed.
    for last in ("empty", "dir"):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as archive:
            info = tarfile.TarInfo("top")
            info.type = tarfile.DIRTYPE
            archive.addfile(info)
            if last == "empty":
                archive.addfile(tarfile.TarInfo("top/empty"))
        members = buf.getvalue()[:1024 if last == "empty" else 512]
        for tail in (b"G" * 200, b"G" * 511,
                     b"\x00" * 200 + b"G" * 100, b"\x00" * 200, b""):
            for name, data in (("plain", members + tail),
                               ("gzip", gzip.compress(members + tail))):
                partial = tmp / f"partial-{last}-{name}.tar"
                partial.write_bytes(data)
                rows, problem = compare_mod.source_tarball_rows(partial)
                assert rows is None and "invalid header" in problem, \
                    (last, name, tail[:8], problem)
    # Retained names count encoded bytes, not chars: an
    # astral global path retained per member passes a
    # char count under a 10M bound and refuses in bytes.
    members = io.BytesIO()
    with tarfile.open(fileobj=members, mode="w") as archive:
        for index in range(200):
            info = tarfile.TarInfo(f"top/file{index}")
            info.size = 1
            archive.addfile(info, io.BytesIO(b"x"))
    record = ("path=top/" + "\U0001F600" * 20000 + "\n").encode()
    length = len(record) + 2
    while len(str(length)) + 1 + len(record) != length:
        length = len(str(length)) + 1 + len(record)
    record = f"{length} ".encode() + record
    global_info = tarfile.TarInfo("global")
    global_info.type = tarfile.XGLTYPE
    global_info.size = len(record)
    raw = global_info.tobuf(tarfile.USTAR_FORMAT) + record
    raw += b"\x00" * (-len(record) % 512)
    astral = tmp / "global-astral.tar.xz"
    astral.write_bytes(_lzma.compress(raw + members.getvalue()))
    saved = compare_mod.MAX_SOURCE_TARBALL_EXPANDED_BYTES
    compare_mod.MAX_SOURCE_TARBALL_EXPANDED_BYTES = 10000000
    try:
        rows, problem = compare_mod.source_tarball_rows(astral)
    finally:
        compare_mod.MAX_SOURCE_TARBALL_EXPANDED_BYTES = saved
    assert rows is None and "expands over" in problem, problem
    # GNU sparse source entries refuse before tarfile
    # parses the sparse map: the map's integer/tuple
    # lists are bounded by neither retained names nor
    # metadata. The same records with no following
    # member or map still refuse sparse-encoded, where
    # a post-yield check alone would report an
    # unreadable tar, and a GNU type-S header refuses
    # at its header.
    def sparse_record(keyword, value):
        record = f"{keyword}={value}\n".encode()
        length = len(record) + 2
        while len(str(length)) + 1 + len(record) != length:
            length = len(str(length)) + 1 + len(record)
        return f"{length} ".encode() + record
    sparse_records = b"".join(
        sparse_record(keyword, value)
        for keyword, value in (
            ("GNU.sparse.major", "1"),
            ("GNU.sparse.minor", "0"),
            ("GNU.sparse.name", "top/sparse"),
            ("GNU.sparse.realsize", "1")))
    sparse_map = b"300000\n" + b"0\n1\n" * 300000
    pax_info = tarfile.TarInfo("pax")
    pax_info.type = tarfile.XHDTYPE
    pax_info.size = len(sparse_records)
    sparse_member = tarfile.TarInfo("top/sparse")
    sparse_member.size = len(sparse_map) + 1
    sparse_raw = pax_info.tobuf(tarfile.USTAR_FORMAT) \
        + sparse_records \
        + b"\x00" * (-len(sparse_records) % 512) \
        + sparse_member.tobuf(tarfile.USTAR_FORMAT) \
        + sparse_map + b"x" \
        + b"\x00" * (-(len(sparse_map) + 1) % 512) \
        + b"\x00" * 1024
    for name, data in (
            ("sparse-map.tar", sparse_raw),
            ("sparse-map.tar.gz", gzip.compress(sparse_raw)),
            ("sparse-records.tar",
             pax_info.tobuf(tarfile.USTAR_FORMAT)
             + sparse_records
             + b"\x00" * (-len(sparse_records) % 512)
             + b"\x00" * 1024)):
        sparse_path = tmp / name
        sparse_path.write_bytes(data)
        rows, problem = compare_mod.source_tarball_rows(
            sparse_path)
        assert rows is None and "sparse-encoded" in problem, (
            name, rows, problem)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w",
                      format=tarfile.GNU_FORMAT) as archive:
        info = tarfile.TarInfo("top/sparse")
        info.type = tarfile.GNUTYPE_SPARSE
        info.size = 1
        archive.addfile(info, io.BytesIO(b"x"))
    sparse_path = tmp / "sparse-type-s.tar"
    sparse_path.write_bytes(buf.getvalue())
    rows, problem = compare_mod.source_tarball_rows(sparse_path)
    assert rows is None and "sparse-encoded" in problem, (
        rows, problem)
    # The header walk mirrors tarfile offset logic, or
    # it desyncs past the sparse member: a supported
    # non-regular header carrying a size has no data
    # blocks, and a pax size record overrides the
    # member header size field in either direction.
    def raw_header(name, size, typeflag):
        info = tarfile.TarInfo(name)
        info.size = size
        info.type = typeflag
        return info.tobuf(tarfile.USTAR_FORMAT)
    size_records = sparse_record("size", "1024")
    size_pax = tarfile.TarInfo("pax")
    size_pax.type = tarfile.XHDTYPE
    size_pax.size = len(size_records)
    size_pax_raw = size_pax.tobuf(tarfile.USTAR_FORMAT) \
        + size_records \
        + b"\x00" * (-len(size_records) % 512)
    small_records = sparse_record("size", "512")
    small_pax = tarfile.TarInfo("pax")
    small_pax.type = tarfile.XHDTYPE
    small_pax.size = len(small_records)
    small_pax_raw = small_pax.tobuf(tarfile.USTAR_FORMAT) \
        + small_records \
        + b"\x00" * (-len(small_records) % 512)
    for name, data in (
            ("sparse-after-dir-size.tar",
             raw_header("top/", 512, tarfile.DIRTYPE)
             + sparse_raw),
            ("sparse-after-symlink-size.tar",
             raw_header("top/link", 512, tarfile.SYMTYPE)
             + sparse_raw),
            ("sparse-after-pax-size-up.tar",
             size_pax_raw
             + raw_header("top/file", 0, tarfile.REGTYPE)
             + b"x" * 1024 + sparse_raw),
            ("sparse-after-pax-size-down.tar",
             small_pax_raw
             + raw_header("top/file", 1024, tarfile.REGTYPE)
             + b"x" * 512 + sparse_raw)):
        sparse_path = tmp / name
        sparse_path.write_bytes(data)
        rows, problem = compare_mod.source_tarball_rows(
            sparse_path)
        assert rows is None and ("sparse-encoded" in problem or "carries data" in problem), (
            name, rows, problem)
    # Chained extended/longname headers under a pending
    # pax size refuse fail-closed (tarfile recalculates
    # from the inner header, landing inside declared
    # data); a top-level AREGTYPE directory carries no
    # data blocks; record-shaped text inside a comment
    # value is not a record (framed parsing, exact
    # keywords), so it neither desyncs the walk nor
    # false-refuses a clean archive as sparse.
    assert compare_mod.pax_record_list(
        sparse_record("comment", "x\n99 size=1024")) == [
            (b"comment", b"x\n99 size=1024")]
    comment_records = sparse_record(
        "comment", "x\n99 size=1024")
    comment_pax = tarfile.TarInfo("pax")
    comment_pax.type = tarfile.XHDTYPE
    comment_pax.size = len(comment_records)
    comment_raw = comment_pax.tobuf(tarfile.USTAR_FORMAT) \
        + comment_records \
        + b"\x00" * (-len(comment_records) % 512)
    fake_sparse_records = sparse_record(
        "comment", "x\n99 GNU.sparse.major=1")
    fake_pax = tarfile.TarInfo("pax")
    fake_pax.type = tarfile.XHDTYPE
    fake_pax.size = len(fake_sparse_records)
    fake_raw = fake_pax.tobuf(tarfile.USTAR_FORMAT) \
        + fake_sparse_records \
        + b"\x00" * (-len(fake_sparse_records) % 512)
    longname = tarfile.TarInfo("././@LongLink")
    longname.type = tarfile.GNUTYPE_LONGNAME
    longname.size = 10
    longname_raw = longname.tobuf(tarfile.USTAR_FORMAT) \
        + b"top/file\x00\x00" + b"\x00" * 502
    for name, data, want in (
            ("chained-pax-size.tar",
             size_pax_raw + comment_raw
             + raw_header("top/file", 0, tarfile.REGTYPE)
             + b"x" * 1024, "chained extended"),
            ("pax-size-longname.tar",
             size_pax_raw + longname_raw
             + raw_header("top/file", 0, tarfile.REGTYPE)
             + b"x" * 1024, "chained extended"),
            ("sparse-after-aregtype-dir.tar",
             raw_header("top/", 512, tarfile.AREGTYPE)
             + sparse_raw, "carries data"),
            ("sparse-after-comment-size.tar",
             comment_raw
             + raw_header("top/file", 4, tarfile.REGTYPE)
             + b"data" + b"\x00" * 508
             + sparse_raw, "pax keyword")):
        sparse_path = tmp / name
        sparse_path.write_bytes(data)
        rows, problem = compare_mod.source_tarball_rows(
            sparse_path)
        assert rows is None and want in problem, (
            name, rows, problem)
    clean_path = tmp / "comment-fake-sparse.tar"
    clean_path.write_bytes(
        fake_raw
        + raw_header("top/file", 4, tarfile.REGTYPE)
        + b"data" + b"\x00" * 508 + b"\x00" * 1024)
    rows, problem = compare_mod.source_tarball_rows(
        clean_path)
    assert rows is None and "pax keyword" in problem, (rows, problem)
    # A global size record is inherited by the next
    # extended header in tarfile and recalculates that
    # member's extent, and a non-ASCII size value parses
    # in tarfile's decoded int() where int(bytes) here
    # would read 0: both desync the walk past a sparse
    # member and past the per-header metadata cap, so
    # both refuse fail-closed at the record, in every
    # placement (global size persists across members
    # and under a pending pax size; malformed global
    # size recalculates as 0 the same way).
    def pax_raw(records, typeflag):
        info = tarfile.TarInfo("pax")
        info.type = typeflag
        info.size = len(records)
        return info.tobuf(tarfile.USTAR_FORMAT) + records \
            + b"\x00" * (-len(records) % 512)
    arabic_size = "\u0661\u0660\u0662\u0664"  # 1024
    global_size = pax_raw(
        sparse_record("size", "1024"), tarfile.XGLTYPE)
    for name, data, want in (
            ("global-size-sparse.tar",
             global_size + comment_raw
             + raw_header("top/file", 0, tarfile.REGTYPE)
             + b"x" * 1024 + sparse_raw,
             "global header carries a size"),
            ("global-size-malformed.tar",
             pax_raw(sparse_record("size", "abc"),
                     tarfile.XGLTYPE)
             + comment_raw
             + raw_header("top/file", 1024, tarfile.REGTYPE)
             + b"x" * 1024 + sparse_raw,
             "global header carries a size"),
            ("global-size-persists.tar",
             global_size
             + raw_header("top/a", 2, tarfile.REGTYPE)
             + b"a\n" + b"\x00" * 510
             + comment_raw
             + raw_header("top/file", 0, tarfile.REGTYPE)
             + b"x" * 1024 + sparse_raw,
             "global header carries a size"),
            ("global-size-under-pending.tar",
             small_pax_raw + global_size
             + raw_header("top/file", 0, tarfile.REGTYPE)
             + b"x" * 512 + sparse_raw,
             "global header carries a size"),
            ("arabic-size-sparse.tar",
             pax_raw(sparse_record("size", arabic_size),
                     tarfile.XHDTYPE)
             + raw_header("top/file", 0, tarfile.REGTYPE)
             + b"x" * 1024 + sparse_raw,
             "pax size is not ASCII"),
            ("arabic-size-solaris.tar",
             pax_raw(sparse_record("size", arabic_size),
                     tarfile.SOLARIS_XHDTYPE)
             + raw_header("top/file", 0, tarfile.REGTYPE)
             + b"x" * 1024 + sparse_raw,
             "pax size is not ASCII"),
            ("arabic-size-last.tar",
             pax_raw(sparse_record("size", "512")
                     + sparse_record("size", arabic_size),
                     tarfile.XHDTYPE)
             + raw_header("top/file", 0, tarfile.REGTYPE)
             + b"x" * 1024 + sparse_raw,
             "pax size is not ASCII"),
    ):
        sparse_path = tmp / name
        sparse_path.write_bytes(data)
        rows, problem = compare_mod.source_tarball_rows(
            sparse_path)
        assert rows is None and want in problem, (
            name, rows, problem)
    # The same desync would carry the walk past an
    # extended header over the per-header cap: the
    # record refusal lands first either way.
    huge_records = sparse_record(
        "comment", "x" * (2 * 1024 * 1024))
    for name, prefix, want in (
            ("global-size-huge-header.tar",
             global_size + comment_raw
             + raw_header("top/file", 0, tarfile.REGTYPE)
             + b"x" * 1024,
             "global header carries a size"),
            ("arabic-size-huge-header.tar",
             pax_raw(sparse_record("size", arabic_size),
                     tarfile.XHDTYPE)
             + raw_header("top/file", 0, tarfile.REGTYPE)
             + b"x" * 1024,
             "pax size is not ASCII"),
    ):
        sparse_path = tmp / name
        sparse_path.write_bytes(
            prefix
            + pax_raw(huge_records, tarfile.XHDTYPE)
            + raw_header("top/file", 4, tarfile.REGTYPE)
            + b"data" + b"\x00" * 508 + b"\x00" * 1024)
        rows, problem = compare_mod.source_tarball_rows(
            sparse_path)
        assert rows is None and want in problem, (
            name, rows, problem)
    # A global size record hidden in the header block
    # padding frames across the padded block as
    # tarfile parses it, and refuses the same way.
    comment_records = sparse_record("comment", "x")
    padded_global = comment_records \
        + sparse_record("size", "0")
    padded_global += b"\x00" * (-len(padded_global) % 512)
    global_info = tarfile.TarInfo("global")
    global_info.type = tarfile.XGLTYPE
    global_info.size = len(comment_records)
    sparse_path = tmp / "global-size-padding.tar"
    sparse_path.write_bytes(
        global_info.tobuf(tarfile.USTAR_FORMAT)
        + padded_global + comment_raw
        + raw_header("top/file", 1024, tarfile.REGTYPE)
        + sparse_raw)
    rows, problem = compare_mod.source_tarball_rows(
        sparse_path)
    assert rows is None \
        and "global header carries a size" in problem, (
            rows, problem)
    # An overridden non-ASCII size (last record wins in
    # tarfile and here) and ASCII shapes int() accepts
    # on both sides stay judged by extent: the sparse
    # member after them still refuses as sparse.
    for name, records in (
            ("arabic-size-overridden.tar",
             sparse_record("size", arabic_size)
             + sparse_record("size", "1024")),
            ("plus-size.tar", sparse_record("size", "+1024")),
            ("underscore-size.tar",
             sparse_record("size", "1_024")),
    ):
        sparse_path = tmp / name
        sparse_path.write_bytes(
            pax_raw(records, tarfile.XHDTYPE)
            + raw_header("top/file", 0, tarfile.REGTYPE)
            + b"x" * 1024 + sparse_raw)
        rows, problem = compare_mod.source_tarball_rows(
            sparse_path)
        assert rows is None and ("sparse-encoded" in problem or "malformed" in problem), (
            name, rows, problem)
    # _ccache.tar extended-header metadata is capped
    # before materialization, longlink included: a
    # 70MB GNU longlink is a named problem, not a clean
    # archive with a huge allocation behind it.
    snap_dir = tmp / "ccache-snap"
    (snap_dir / "files").mkdir(parents=True)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w",
                      format=tarfile.GNU_FORMAT) as archive:
        info = tarfile.TarInfo(".build.ccache.type")
        info.size = 8
        info.mode = 0o644
        archive.addfile(info, io.BytesIO(b"sccache\n"))
        link = tarfile.TarInfo("entry-link")
        link.type = tarfile.SYMTYPE
        link.linkname = "x" * (70 * 1024 * 1024)
        link.mode = 0o777
        archive.addfile(link)
        info = tarfile.TarInfo("entry")
        info.size = 1
        info.mode = 0o644
        archive.addfile(info, io.BytesIO(b"x"))
    (snap_dir / "files" / "_ccache.tar").write_bytes(buf.getvalue())
    problems = compare_mod.ccache_archive_problems(
        {"binaries": ["_ccache.tar"], "dir": snap_dir})
    assert any("metadata is over" in problem
               for problem in problems), problems
    # Header recognition matches tarfile acceptance: a
    # base-256 checksum field does not hide a longlink
    # header from the metadata cap, a sparse entry is
    # refused at its header, and one extended header
    # over the per-header cap (tiny-record parse
    # amplification) is refused before its payload.
    def ccache_problems(data):
        (snap_dir / "files" / "_ccache.tar").write_bytes(data)
        return compare_mod.ccache_archive_problems(
            {"binaries": ["_ccache.tar"], "dir": snap_dir})
    raw = bytearray(buf.getvalue())
    # Re-encode the longlink header checksum base-256:
    # find its header block by the GNU longlink name.
    offset = raw.find(b"././@LongLink")
    assert offset >= 0
    block = bytearray(raw[offset:offset + 512])
    block[148:156] = b" " * 8
    checksum = sum(block)
    block[148:156] = b"\x80" + checksum.to_bytes(7, "big")
    raw[offset:offset + 512] = block
    problems = ccache_problems(bytes(raw))
    assert any("metadata is over" in problem
               for problem in problems), problems
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w",
                      format=tarfile.GNU_FORMAT) as archive:
        info = tarfile.TarInfo(".build.ccache.type")
        info.size = 8
        info.mode = 0o644
        archive.addfile(info, io.BytesIO(b"sccache\n"))
        sparse = tarfile.TarInfo("sparse-entry")
        sparse.type = tarfile.GNUTYPE_SPARSE
        sparse.size = 1
        sparse.mode = 0o644
        archive.addfile(sparse, io.BytesIO(b"x"))
    # Trailing garbage or a concatenated archive after
    # the end blocks is broken evidence, as on the
    # source-tarball path.
    clean_buf = io.BytesIO()
    with tarfile.open(fileobj=clean_buf, mode="w") as archive:
        info = tarfile.TarInfo(".build.ccache.type")
        info.size = 8
        info.mode = 0o644
        archive.addfile(info, io.BytesIO(b"sccache\n"))
        info = tarfile.TarInfo("entry")
        info.size = 1
        info.mode = 0o644
        archive.addfile(info, io.BytesIO(b"x"))
    assert ccache_problems(clean_buf.getvalue()) == []
    for tail in (b"GARBAGE", clean_buf.getvalue()):
        problems = ccache_problems(clean_buf.getvalue() + tail)
        assert any("trailing garbage" in problem
                   for problem in problems), problems
    # A partial garbage block, or no terminator at all,
    # is not a clean end either.
    members = clean_buf.getvalue()[:2048]
    for tail in (b"G" * 200, b"G" * 511, b"\x00" * 200 + b"G" * 100,
                 b""):
        problems = ccache_problems(members + tail)
        assert any("invalid header" in problem
                   for problem in problems), (tail[:8], problems)
    problems = ccache_problems(buf.getvalue())
    assert any("sparse-encoded" in problem
               for problem in problems), problems
    # The ccache reader walks no offsets (tarfile seeks,
    # every header block crosses it), so a global or
    # non-ASCII size desyncing the source/snapshot
    # walks does not hide a sparse member from it.
    marker = raw_header(
        ".build.ccache.type", 8, tarfile.REGTYPE) \
        + b"sccache\n" + b"\x00" * 504
    sparse_pax_raw = pax_raw(
        sparse_records, tarfile.XHDTYPE) \
        + raw_header("top/sparse", 4, tarfile.REGTYPE) \
        + b"data" + b"\x00" * 508
    for prefix in (
            pax_raw(sparse_record("size", "0"),
                    tarfile.XGLTYPE)
            + comment_raw
            + raw_header("entry", 1024, tarfile.REGTYPE),
            pax_raw(sparse_record("size", arabic_size),
                    tarfile.XHDTYPE)
            + raw_header("entry", 0, tarfile.REGTYPE)
            + b"x" * 1024,
    ):
        problems = ccache_problems(
            marker + prefix + sparse_pax_raw + b"\x00" * 1024)
        assert any("sparse-encoded" in problem
                   for problem in problems), problems
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w",
                      format=tarfile.PAX_FORMAT) as archive:
        info = tarfile.TarInfo(".build.ccache.type")
        info.size = 8
        info.mode = 0o644
        info.pax_headers = {"comment": "x" * (2 * 1024 * 1024)}
        archive.addfile(info, io.BytesIO(b"sccache\n"))
        info = tarfile.TarInfo("entry")
        info.size = 1
        info.mode = 0o644
        archive.addfile(info, io.BytesIO(b"x"))
    problems = ccache_problems(buf.getvalue())
    assert any("metadata is over" in problem
               for problem in problems), problems
    # A negative signed checksum encoded 0xff base-256
    # (tarfile nti semantics) does not hide an extended
    # header from the cap, and GNU.sparse PAX records
    # are refused as the payload is read, before any
    # sparse map in the data area is consumed.
    raw = bytearray(buf.getvalue())
    offset = next(
        index for index in range(0, len(raw) - 512, 512)
        if raw[index + 156:index + 157] == b"x")
    block = bytearray(raw[offset:offset + 512])
    block[265:329] = bytes([128]) * 64
    block[345:500] = bytes([128]) * 155
    block[148:156] = b" " * 8
    signed = sum(
        byte if byte < 128 else byte - 256
        for byte in block[:148] + block[156:512]) + 8 * 0x20
    assert signed < 0, signed
    block[148:156] = b"\xff" + (256 ** 7 + signed).to_bytes(
        7, "big")
    raw[offset:offset + 512] = block
    problems = ccache_problems(bytes(raw))
    assert any("metadata is over" in problem
               for problem in problems), problems
    records = b""
    for keyword, value in (
            ("GNU.sparse.major", "1"), ("GNU.sparse.minor", "0"),
            ("GNU.sparse.name", "sparse-entry"),
            ("GNU.sparse.realsize", "1")):
        record = f"{keyword}={value}\n".encode()
        length = len(record) + 2
        while len(str(length)) + 1 + len(record) != length:
            length = len(str(length)) + 1 + len(record)
        records += f"{length} ".encode() + record
    sparse_map = b"300000\n" + b"0\n1\n" * 300000
    pax_info = tarfile.TarInfo("pax")
    pax_info.type = tarfile.XHDTYPE
    pax_info.size = len(records)
    member = tarfile.TarInfo("sparse-entry")
    member.size = len(sparse_map) + 1
    member.mode = 0o644
    raw = pax_info.tobuf(tarfile.USTAR_FORMAT) + records
    raw += b"\x00" * (-len(records) % 512)
    raw += member.tobuf(tarfile.USTAR_FORMAT)
    raw += sparse_map + b"x"
    raw += b"\x00" * (-(len(sparse_map) + 1) % 512)
    raw += b"\x00" * 1024
    problems = ccache_problems(raw)
    assert any("sparse-encoded" in problem
               for problem in problems), problems
    # Payload refusal pins before map consumption: the
    # same sparse records with no following member or
    # map still refuse sparse-encoded, where a post-yield
    # check alone would report an unreadable tar.
    raw = pax_info.tobuf(tarfile.USTAR_FORMAT) + records
    raw += b"\x00" * (-len(records) % 512)
    raw += b"\x00" * 1024
    problems = ccache_problems(raw)
    assert any("sparse-encoded" in problem
               for problem in problems), problems
    # Whitespace tarfile nti strips (0x1c-0x1f) does not
    # hide an extended header: checksum and size fields
    # prefixed with it still refuse over the cap.
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w",
                      format=tarfile.PAX_FORMAT) as archive:
        info = tarfile.TarInfo(".build.ccache.type")
        info.size = 8
        info.mode = 0o644
        info.pax_headers = {"comment": "x" * (2 * 1024 * 1024)}
        archive.addfile(info, io.BytesIO(b"sccache\n"))
    for field_slice in (slice(148, 156), slice(124, 136)):
        raw = bytearray(buf.getvalue())
        offset = next(
            index for index in range(0, len(raw) - 512, 512)
            if raw[index + 156:index + 157] == b"x")
        block = bytearray(raw[offset:offset + 512])
        field = bytes(block[field_slice]).lstrip(b"0")
        block[field_slice] = b"\x1c" + field.rjust(
            field_slice.stop - field_slice.start - 1, b"0")
        block[148:156] = b" " * 8
        checksum = sum(block)
        if field_slice.start != 148:
            block[148:156] = f"{checksum:06o}\x00 ".encode()
        else:
            field = f"{checksum:o}".encode()
            block[148:156] = b"\x1c" + field.rjust(7, b"0")
        raw[offset:offset + 512] = block
        problems = ccache_problems(bytes(raw))
        assert any("metadata is over" in problem
                   for problem in problems), (
            field_slice, problems)
    # Many small extended headers are legitimate cache
    # shape: 2100 long-path entries stay clean under
    # the cumulative metadata bound.
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w",
                      format=tarfile.PAX_FORMAT) as archive:
        info = tarfile.TarInfo(".build.ccache.type")
        info.size = 8
        info.mode = 0o644
        archive.addfile(info, io.BytesIO(b"sccache\n"))
        for index in range(2100):
            info = tarfile.TarInfo(
                "cache/" + "d" * 180 + f"/entry{index}")
            info.size = 1
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(b"x"))
    problems = ccache_problems(buf.getvalue())
    assert not problems, problems
    for constant, bound in (
            ("MAX_SOURCE_TARBALL_BYTES", 1),
            ("MAX_SOURCE_TARBALL_MEMBERS", 1),
            ("MAX_SOURCE_TARBALL_EXPANDED_BYTES", 1),
    ):
        saved = getattr(compare_mod, constant)
        setattr(compare_mod, constant, bound)
        try:
            rows, problem = compare_mod.source_tarball_rows(good)
        finally:
            setattr(compare_mod, constant, saved)
        assert rows is None and problem, (constant, rows, problem)
    # A truncated tarball in a snapshot is a difference
    # naming the artifact, not a comparator abort.
    stock = add_deb_artifacts(
        write_format_snapshot(tmp / "deb-trunc-stock", "deb"),
        "Thu, 24 Dec 2026 20:00:00 +0000",
        deb_tar("BUILD", "/etc/hosts"), "a" * 64)
    full = deb_tar("deb-source", "/etc/hosts")
    engine = add_deb_artifacts(
        write_format_snapshot(tmp / "deb-trunc-engine", "deb"),
        "Thu, 24 Dec 2026 21:00:00 +0000",
        full[: len(full) // 2], "b" * 64)
    _package, diffs = compare_mod.compare(stock, engine, backend="deb")
    assert any("tar.xz" in d and "not readable" in d
               for d in diffs), diffs
    # A .tar. lookalike artifact is ordinary evidence: the
    # same payload under a different top directory still
    # diffs by digest, never payload-compared clean.
    def add_lookalike(snap, tar_bytes):
        name = "buildcrab-hello_1.0.tar.evil"
        (snap / "files" / name).write_bytes(tar_bytes)
        names = (snap / "binaries.txt").read_text().splitlines()
        names.append(name)
        names.sort()
        (snap / "binaries.txt").write_text(
            "".join(f"{entry}\n" for entry in names))
        (snap / "binaries.tsv").write_text("".join(
            f"{entry}\t{len((snap / 'files' / entry).read_bytes())}"
            "\t1766000050\n" for entry in names))
        return snap
    stock = add_lookalike(add_deb_artifacts(
        write_format_snapshot(tmp / "deb-evil-stock", "deb"),
        "Thu, 24 Dec 2026 20:00:00 +0000",
        deb_tar("BUILD", "/etc/hosts"), "a" * 64),
        deb_tar("BUILD", "/etc/hosts"))
    engine = add_lookalike(add_deb_artifacts(
        write_format_snapshot(tmp / "deb-evil-engine", "deb"),
        "Thu, 24 Dec 2026 20:00:00 +0000",
        deb_tar("BUILD", "/etc/hosts"), "a" * 64),
        deb_tar("deb-source", "/etc/hosts"))
    _package, diffs = compare_mod.compare(stock, engine, backend="deb")
    assert any("tar.evil" in d for d in diffs), diffs
finally:
    shutil.rmtree(tmp)

assert "Build-Date: garbage" in \
    compare_mod.normalized_deb_bookkeeping(
        "Format: 1.0\nBuild-Date: garbage\n", "foo",
        "foo_1.0_amd64.buildinfo")
assert compare_mod.normalized_deb_bookkeeping(
    "Format: 1.0\n"
    "Build-Date: Thu, 24 Dec 2026 20:00:00 +0000\n"
    "Build-Date: Thu, 24 Dec 2026 21:00:00 +0000\n",
    "foo", "foo_1.0_amd64.buildinfo",
) == ("Format: 1.0\n"
      "Build-Date: <normalized>\n"
      "Build-Date: Thu, 24 Dec 2026 21:00:00 +0000\n")


# Deb transform evidence: the stamped changelog fake
# entry, stamped bookkeeping content, debian tarball
# shape, .diff.gz content, and .deb changelog payload
# and md5sums evidence normalize only under the
# verified stamp and exact modelled shapes.
def fake_changelog(package, base, stamp, date):
    return (
        f"{package} ({base}+{stamp}) unstable; urgency=medium\n"
        "\n"
        "  * version number update by debtransform\n"
        "\n"
        f" -- debtransform <build@opensuse.org>  {date}\n"
        "\n"
        f"{package} ({base}) unstable; urgency=medium\n"
        "\n"
        "  * Corpus package.\n"
        "\n"
        " -- Buildcrab Harness <harness@example.invalid>  "
        "Mon, 01 Jan 2024 00:00:00 +0000\n"
    )


stock_changelog = fake_changelog(
    "foo", "1.0-2", "6.2", "Sat, 26 Dec 2026 14:20:19 +0000")
engine_changelog = fake_changelog(
    "foo", "1.0-2", "7.3", "Sun, 27 Dec 2026 09:00:00 +0000")
normalized_changelog = compare_mod.normalized_changelog_bytes(
    stock_changelog.encode(), "foo", "1.0-2", "6.2")
assert normalized_changelog == \
    compare_mod.normalized_changelog_bytes(
        engine_changelog.encode(), "foo", "1.0-2", "7.3")
assert b"foo (1.0-2+incarnation)" in normalized_changelog
assert b"foo (1.0-2) unstable" in normalized_changelog
assert b"26 Dec 2026" not in normalized_changelog
for bad_changelog, bad_stamp in (
        (stock_changelog, "8.8"),
        (stock_changelog.replace(
            "Sat, 26 Dec 2026", "Sun, 26 Dec 2026"), "6.2"),
        (stock_changelog.replace(
            "version number update", "something else"), "6.2"),
        (stock_changelog.replace(
            "debtransform <build@opensuse.org>",
            "someone <someone@example.invalid>"), "6.2"),
        (stock_changelog.replace(
            "\nfoo (1.0-2)", "\nbar (1.0-2)"), "6.2"),
        (stock_changelog.rstrip("\n"), "6.2"),
):
    assert compare_mod.normalized_changelog_bytes(
        bad_changelog.encode(), "foo", "1.0-2",
        bad_stamp) is None, bad_changelog


def stamped_bookkeeping(stamp, date, digest):
    dsc = (
        "Format: 3.0 (quilt)\nSource: foo\n"
        f"Version: 1.0-2+{stamp}\n"
        "Checksums-Sha256:\n"
        f" {digest} 10 foo_1.0.orig.tar.gz\n"
        f" {digest} 20 foo_1.0-2+{stamp}.debian.tar.xz\n"
        f" {digest} 30 foo_1.0-2+{stamp}.debian.tar.gz\n"
    )
    changes = (
        "Format: 1.8\nSource: foo\nBinary: foo\n"
        f"Version: 1.0-2+{stamp}\n"
        f"Date: {date}\n"
        "Changes:\n"
        f" foo (1.0-2+{stamp}) unstable; urgency=medium\n"
        " .\n"
        "   * version number update by debtransform\n"
        " .\n"
        f"  -- debtransform <build@opensuse.org>  {date}\n"
        " .\n"
        " foo (1.0-2) unstable; urgency=medium\n"
        " .\n"
        "   * Corpus package.\n"
        "Checksums-Sha256:\n"
        f" {digest} 10 foo_1.0-2+{stamp}.dsc\n"
        f" {digest} 10 foo_1.0.orig.tar.gz\n"
        f" {digest} 10 foo_1.0-2+{stamp}.debian.tar.gz\n"
        f" {digest} 10 foo_1.0-2+{stamp}.debian.tar.xz\n"
        f" {digest} 10 foo_1.0-2+{stamp}_amd64.buildinfo\n"
        f" {digest} 10 foo_1.0-2+{stamp}_all.deb\n"
        "Files:\n"
        f" {digest[:32]} 10 devel optional "
        f"foo_1.0-2+{stamp}_all.deb\n"
    )
    buildinfo = (
        "Format: 1.0\nSource: foo\nBinary: foo\n"
        "Architecture: amd64\n"
        f"Version: 1.0-2+{stamp}\n"
        f"Build-Date: {date}\n"
        "Checksums-Sha256:\n"
        f" {digest} 10 foo_1.0-2+{stamp}.dsc\n"
        f" {digest} 10 foo_1.0-2+{stamp}_all.deb\n"
    )
    return dsc, changes, buildinfo


for stock_text, engine_text, containing_stock, containing_engine in zip(
        stamped_bookkeeping(
            "6.2", "Sat, 26 Dec 2026 14:20:19 +0000", "a" * 64),
        stamped_bookkeeping(
            "7.3", "Sun, 27 Dec 2026 09:00:00 +0000", "b" * 64),
        ("foo_1.0-2+6.2.dsc", "foo_1.0-2+6.2_amd64.changes",
         "foo_1.0-2+6.2_amd64.buildinfo"),
        ("foo_1.0-2+7.3.dsc", "foo_1.0-2+7.3_amd64.changes",
         "foo_1.0-2+7.3_amd64.buildinfo"),
):
    assert compare_mod.normalized_deb_bookkeeping(
        stock_text, "foo", containing_stock, "6.2") == \
        compare_mod.normalized_deb_bookkeeping(
            engine_text, "foo", containing_engine, "7.3"), stock_text
    # Without its verified stamp the stamped text is exact.
    assert compare_mod.normalized_deb_bookkeeping(
        stock_text, "foo", containing_stock) == stock_text
    assert compare_mod.normalized_deb_bookkeeping(
        stock_text, "foo", containing_stock, "8.8") == stock_text
# Epoch Version keeps the epoch; another Version is exact.
assert compare_mod.normalized_deb_bookkeeping(
    "Version: 2:1.0-2+6.2\n", "foo", "foo_1.0-2+6.2.dsc",
    "6.2") == "Version: 2:1.0-2+incarnation\n"
assert "9.9" in compare_mod.normalized_deb_bookkeeping(
    "Version: 9.9+6.2\n", "foo", "foo_1.0-2+6.2.dsc", "6.2")
# Checksum waiver scope: foreign, wrong-version, and
# wrong-arch rows stay exact; a second orig compression
# and a second source form stay exact.
for row in (
        "foo_9.9.orig.tar.gz", "foo_9.9.debian.tar.xz",
        "foo_9.9.diff.gz", "bar_1.0-2+6.2.dsc",
        "foo_1.0-2+6.2_arm64.deb", "foo_1.0-2+8.8.dsc",
):
    text = f"Checksums-Sha256:\n {digest64} 10 {row}\n"
    assert row in compare_mod.normalized_deb_bookkeeping(
        text, "foo", "foo_1.0-2+6.2_amd64.changes", "6.2"), row
second_orig = compare_mod.normalized_deb_bookkeeping(
    "Checksums-Sha256:\n"
    f" {digest64} 10 foo_1.0.orig.tar.gz\n"
    f" {'b' * 64} 10 foo_1.0.orig.tar.xz\n",
    "foo", "foo_1.0-2+6.2.dsc", "6.2")
assert f" {'0' * 64} 0 foo_1.0.orig.tar.gz\n" in second_orig
assert f" {'b' * 64} 10 foo_1.0.orig.tar.xz\n" in second_orig
for first, second in (
        ("foo_1.0-2+6.2.tar.xz", "foo_1.0.orig.tar.gz"),
        ("foo_1.0-2+6.2.debian.tar.xz", "foo_1.0-2+6.2.diff.gz"),
):
    mixed = compare_mod.normalized_deb_bookkeeping(
        "Checksums-Sha256:\n"
        f" {digest64} 10 {first}\n"
        f" {'b' * 64} 10 {second}\n",
        "foo", "foo_1.0-2+6.2.dsc", "6.2")
    assert f" {'b' * 64} 10 {second}\n" in mixed, mixed


def transform_tar_bytes(members, mode="w:gz"):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as archive:
        for member_name, data in members:
            info = tarfile.TarInfo(member_name)
            if data is None:
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            elif isinstance(data, tuple):
                info.type = tarfile.SYMTYPE
                info.linkname = data[1]
                archive.addfile(info)
            else:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
    return buf.getvalue()


tmp = Path(tempfile.mkdtemp())
try:
    def debian_tar(changelog):
        return transform_tar_bytes([
            ("debian/", None),
            ("debian/changelog", changelog.encode()),
            ("debian/control", b"Source: foo\n"),
            ("data.bin", b"\x00\x01binary"),
        ])

    stock_debian = tmp / "foo_1.0-2+6.2.debian.tar.gz"
    stock_debian.write_bytes(debian_tar(stock_changelog))
    engine_debian = tmp / "foo_1.0-2+7.3.debian.tar.gz"
    engine_debian.write_bytes(debian_tar(engine_changelog))
    stock_rows, problem = compare_mod.source_tarball_rows(
        stock_debian, stock_debian.name, "6.2")
    assert problem is None, problem
    engine_rows, problem = compare_mod.source_tarball_rows(
        engine_debian, engine_debian.name, "7.3")
    assert problem is None, problem
    assert stock_rows == engine_rows, (stock_rows, engine_rows)
    assert [row[0] for row in stock_rows] == [
        "data.bin", "debian/changelog", "debian/control"]
    # A wrong stamp leaves the changelog digest exact.
    wrong_rows, problem = compare_mod.source_tarball_rows(
        stock_debian, stock_debian.name, "8.8")
    assert problem is None and wrong_rows != stock_rows
    # Multi-top is the debian shape only: another tree, a
    # root directory, and a root symlink refuse there,
    # and multi-top refuses in a plain tarball.
    for members, tarball_name in (
            ([("debian/changelog", b"x\n"),
              ("other/file", b"x\n")],
             "foo_1.0-2+6.2.debian.tar.gz"),
            ([("debian/changelog", b"x\n"), ("other/", None)],
             "foo_1.0-2+6.2.debian.tar.gz"),
            ([("debian/changelog", b"x\n"),
              ("link", ("symlink", "/etc/hosts"))],
             "foo_1.0-2+6.2.debian.tar.gz"),
            ([("a/file", b"x\n"), ("b/file", b"x\n")],
             "foo_1.0-2.tar.gz"),
            ([("debian", b"x\n")],
             "foo_1.0-2+6.2.debian.tar.gz"),
    ):
        path = tmp / "shape.tar.gz"
        path.write_bytes(transform_tar_bytes(members))
        rows, problem = compare_mod.source_tarball_rows(
            path, tarball_name, "6.2")
        assert rows is None and problem, (members, rows, problem)
    # The orig tarball changelog is upstream content and
    # never stamp-normalizes; a plain native tarball
    # changelog does.
    orig_rows = []
    for changelog, stamp in (
            (stock_changelog, "6.2"), (engine_changelog, "7.3")):
        path = tmp / "foo_1.0.orig.tar.gz"
        path.write_bytes(transform_tar_bytes([
            ("foo-1.0/", None),
            ("foo-1.0/debian/changelog", changelog.encode()),
        ]))
        rows, problem = compare_mod.source_tarball_rows(
            path, path.name, stamp)
        assert problem is None, problem
        orig_rows.append(rows)
    assert orig_rows[0] != orig_rows[1]
    plain_rows = []
    for changelog, stamp in (
            (stock_changelog, "6.2"), (engine_changelog, "7.3")):
        path = tmp / f"foo_1.0-2+{stamp}.tar.gz"
        path.write_bytes(transform_tar_bytes([
            ("foo-1.0/", None),
            ("foo-1.0/debian/changelog", changelog.encode()),
        ]))
        rows, problem = compare_mod.source_tarball_rows(
            path, path.name, stamp)
        assert problem is None, problem
        plain_rows.append(rows)
    assert plain_rows[0] == plain_rows[1]

    # Stock appends stamped changelog/format after the
    # FILES-TAR entries: those exact duplicates model
    # last-wins; any other duplicate refuses.
    appended = tmp / "foo_1.0-2+6.2.debian.tar.gz"
    appended.write_bytes(transform_tar_bytes([
        ("debian/", None),
        ("debian/changelog", b"old\n"),
        ("debian/source/format", b"3.0 (quilt)\n"),
        ("debian/control", b"Source: foo\n"),
        ("debian/changelog", stock_changelog.encode()),
        ("debian/source/format", b"3.0 (quilt)\n"),
    ]))
    rows, problem = compare_mod.source_tarball_rows(
        appended, appended.name, "6.2")
    assert problem is None, problem
    assert [row[0] for row in rows] == [
        "debian/changelog", "debian/control",
        "debian/source/format"], rows
    # The waiver is the generated gzip artifact only: the
    # same appended duplicates in a rebuilt xz/bz2 debian
    # tarball refuse instead of modelling last-wins.
    for ext, mode in (("xz", "w:xz"), ("bz2", "w:bz2")):
        rebuilt = tmp / f"foo_1.0-2+6.2.debian.tar.{ext}"
        rebuilt.write_bytes(transform_tar_bytes([
            ("debian/", None),
            ("debian/changelog", b"junk\n"),
            ("debian/source/format", b"junk\n"),
            ("debian/control", b"Source: foo\n"),
            ("debian/changelog", stock_changelog.encode()),
            ("debian/source/format", b"3.0 (quilt)\n"),
        ], mode=mode))
        rows, problem = compare_mod.source_tarball_rows(
            rebuilt, rebuilt.name, "6.2")
        assert rows is None and problem, (ext, rows, problem)
    dup = tmp / "foo_1.0-2+6.2.debian.tar.gz"
    dup.write_bytes(transform_tar_bytes([
        ("debian/changelog", b"x\n"),
        ("debian/control", b"Source: foo\n"),
        ("debian/control", b"Source: bar\n"),
    ]))
    rows, problem = compare_mod.source_tarball_rows(
        dup, dup.name, "6.2")
    assert rows is None and problem, (rows, problem)
    # The waiver is only the first repeat of an earlier
    # regular file: symlink/dir first entries and a
    # third copy refuse.
    for members in (
            [("debian/changelog", ("symlink", "/etc/hosts")),
             ("debian/changelog", b"x\n")],
            [("debian/changelog/", None),
             ("debian/changelog", b"x\n")],
            [("debian/changelog", b"a\n"),
             ("debian/changelog", b"b\n"),
             ("debian/changelog", b"c\n")],
    ):
        path = tmp / "foo_1.0-2+6.2.debian.tar.gz"
        path.write_bytes(transform_tar_bytes(members))
        rows, problem = compare_mod.source_tarball_rows(
            path, path.name, "6.2")
        assert rows is None and problem, (members, rows, problem)
    # An empty .diff.gz (archive already carrying the
    # final debian/ tree) models as the empty diff.
    import gzip as _gzip
    empty_diff = tmp / "foo_1.0-1.diff.gz"
    empty_diff.write_bytes(_gzip.compress(b"", mtime=0))
    text, problem = compare_mod.normalized_diff_gz(
        empty_diff, empty_diff.name)
    assert problem is None and text == "", (text, problem)

    def diff_text(stamp, date, timestamp, body="hello"):
        changelog_lines = fake_changelog(
            "foo", "1.0-2", stamp, date).splitlines()
        added = "".join(f"+{line}\n" for line in changelog_lines)
        return (
            "diff -urN foo-1.0.orig/debian/changelog "
            "foo-1.0/debian/changelog\n"
            f"--- foo-1.0.orig/debian/changelog\t{timestamp}\n"
            f"+++ foo-1.0/debian/changelog\t{timestamp}\n"
            f"@@ -0,0 +1,{len(changelog_lines)} @@\n"
            f"{added}"
            "diff -urN foo-1.0.orig/hello.txt foo-1.0/hello.txt\n"
            f"--- foo-1.0.orig/hello.txt\t{timestamp}\n"
            f"+++ foo-1.0/hello.txt\t{timestamp}\n"
            "@@ -1 +1 @@\n"
            "-old\n"
            f"+{body}\n"
        )

    stock_diff = tmp / "foo_1.0-2+6.2.diff.gz"
    stock_diff.write_bytes(gzip.compress(diff_text(
        "6.2", "Sat, 26 Dec 2026 14:20:19 +0000",
        "2026-12-26 14:20:19.000000000 +0000").encode(),
        mtime=111))
    engine_diff = tmp / "foo_1.0-2+7.3.diff.gz"
    engine_diff.write_bytes(gzip.compress(diff_text(
        "7.3", "Sun, 27 Dec 2026 09:00:00 +0000",
        "2026-12-27 09:00:00.000000000 +0000").encode(),
        mtime=222))
    stock_text, problem = compare_mod.normalized_diff_gz(
        stock_diff, stock_diff.name, "6.2")
    assert problem is None, problem
    engine_text, problem = compare_mod.normalized_diff_gz(
        engine_diff, engine_diff.name, "7.3")
    assert problem is None, problem
    assert stock_text == engine_text, (stock_text, engine_text)
    assert "+foo (1.0-2+incarnation)" in stock_text
    assert "2026-12-26" not in stock_text
    changed_diff = tmp / "changed.diff.gz"
    changed_diff.write_bytes(gzip.compress(diff_text(
        "7.3", "Sun, 27 Dec 2026 09:00:00 +0000",
        "2026-12-27 09:00:00 +0000", body="changed").encode(),
        mtime=222))
    changed_text, problem = compare_mod.normalized_diff_gz(
        changed_diff, engine_diff.name, "7.3")
    assert problem is None and changed_text != stock_text
    for junk in (
            b"not a diff\n",
            b"--- a/file\n+++ b/file\n@@ -1 +1 @@\n+only\n",
            b"--- a/file\tgarbage\n+++ b/file\n"
            b"@@ -1 +1 @@\n-old\n+new\n",
            b"--- a/file\n+++ b/file\n@@ -1 +1 @@\n"
            b"-old\n+new\nextra\n",
            b"Binary files a and b differ\n",
    ):
        junk_path = tmp / "foo_1.0-2.diff.gz"
        junk_path.write_bytes(gzip.compress(junk, mtime=1))
        text, problem = compare_mod.normalized_diff_gz(
            junk_path, junk_path.name, None)
        assert text is None and problem, (junk, text, problem)
    trailing = tmp / "foo_1.0-2.diff.gz"
    trailing.write_bytes(
        gzip.compress(b"--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n+b\n",
                      mtime=1) + b"garbage")
    text, problem = compare_mod.normalized_diff_gz(
        trailing, trailing.name, None)
    assert text is None and problem, (text, problem)

    def ar_member(name, data):
        header = (
            f"{name:<16}{'0':<12}{'0':<6}{'0':<6}"
            f"{'100644':<8}{len(data):<10}`\n"
        ).encode("ascii")
        return header + data + (b"\n" if len(data) % 2 else b"")

    def deb_bytes(changelog_gz, md5sums):
        control_tar = transform_tar_bytes([
            ("./control", b"Package: foo\nVersion: 1.0-2\n"),
            ("./md5sums", md5sums),
        ], mode="w:xz")
        data_tar = transform_tar_bytes([
            ("./usr/share/doc/foo/changelog.Debian.gz",
             changelog_gz),
            ("./usr/share/doc/foo/hello.txt", b"hello\n"),
        ], mode="w:xz")
        return (
            b"!<arch>\n"
            + ar_member("debian-binary", b"2.0\n")
            + ar_member("control.tar.xz", control_tar)
            + ar_member("data.tar.xz", data_tar)
        )

    deb_cases = []
    for stamp, changelog, date_mtime in (
            ("6.2", stock_changelog, 111),
            ("7.3", engine_changelog, 222)):
        changelog_gz = gzip.compress(
            changelog.encode(), mtime=date_mtime)
        md5sums = (
            f"{hashlib.md5(changelog_gz).hexdigest()}  "
            "usr/share/doc/foo/changelog.Debian.gz\n"
            f"{hashlib.md5(b'hello' + bytes([10])).hexdigest()}  "
            "usr/share/doc/foo/hello.txt\n"
        ).encode()
        deb_path = tmp / f"foo_1.0-2+{stamp}_all.deb"
        deb_path.write_bytes(deb_bytes(changelog_gz, md5sums))
        payload_rows = [
            "/usr/share/doc/foo/changelog.Debian.gz f "
            f"{len(changelog_gz)} 0644 0 0 "
            f"{hashlib.sha256(changelog_gz).hexdigest()}",
            "/usr/share/doc/foo/hello.txt f 6 0644 0 0 "
            f"{hashlib.sha256(b'hello' + bytes([10])).hexdigest()}",
        ]
        meta_text = frame_deb(
            "Package: foo\n"
            f"Version: 1.0-2+{stamp}\n"
            "Architecture: all\n",
            [
                "Ar-Member: control.tar.xz 0644",
                "Ar-Member: data.tar.xz 0644",
                "Ar-Member: debian-binary 0644",
                "Control-File: md5sums 0644 0 0 "
                f"{hashlib.sha256(md5sums).hexdigest()}",
            ],
        )
        deb_cases.append(
            (stamp, deb_path, payload_rows, meta_text))
    normalized_payload = []
    normalized_meta = []
    for stamp, deb_path, payload_rows, meta_text in deb_cases:
        rows, problems = compare_mod.normalized_deb_payload_rows(
            payload_rows, deb_path, deb_path.name, stamp, "foo")
        assert not problems, problems
        normalized_payload.append(rows)
        text, problems = compare_mod.normalized_deb_meta_changelog(
            meta_text, deb_path, deb_path.name, stamp, "foo")
        assert not problems, problems
        normalized_meta.append(compare_mod.normalized_format_meta(
            "deb", text, stamp))
    assert normalized_payload[0] == normalized_payload[1]
    assert normalized_meta[0] == normalized_meta[1]
    # Forged payload/md5sums evidence and a stamped
    # changelog without the fake entry are problems; a
    # wrong stamp leaves the rows exact.
    stamp, deb_path, payload_rows, meta_text = deb_cases[0]
    forged = [
        payload_rows[0].rsplit(" ", 1)[0] + " " + "0" * 64,
        payload_rows[1],
    ]
    _rows, problems = compare_mod.normalized_deb_payload_rows(
        forged, deb_path, deb_path.name, stamp, "foo")
    assert problems, problems
    rows, problems = compare_mod.normalized_deb_payload_rows(
        payload_rows, deb_path, deb_path.name, "8.8", "foo")
    assert rows == payload_rows and not problems
    bad_gz = gzip.compress(b"foo (1.0-2) unstable\n", mtime=1)
    bad_md5sums = (
        f"{hashlib.md5(bad_gz).hexdigest()}  "
        "usr/share/doc/foo/changelog.Debian.gz\n").encode()
    bad_deb = tmp / "foo_1.0-2+6.2_all.deb"
    bad_deb.write_bytes(deb_bytes(bad_gz, bad_md5sums))
    bad_rows = [
        "/usr/share/doc/foo/changelog.Debian.gz f "
        f"{len(bad_gz)} 0644 0 0 {hashlib.sha256(bad_gz).hexdigest()}",
    ]
    _rows, problems = compare_mod.normalized_deb_payload_rows(
        bad_rows, bad_deb, bad_deb.name, "6.2", "foo")
    assert problems, problems

    def transform_snapshot(root, stamp, date, digest):
        snap = write_format_snapshot(root, "deb")
        old_deb = "buildcrab-hello_1.0_all.deb"
        new_deb = f"buildcrab-hello_1.0-2+{stamp}_all.deb"
        (snap / "files" / old_deb).rename(snap / "files" / new_deb)
        for kind in ("meta", "payload"):
            (snap / "deb" / f"{old_deb}.{kind}").rename(
                snap / "deb" / f"{new_deb}.{kind}")
        segment = FORMAT_CASES["deb"][1].format(size=9).replace(
            "Version: 1.0\n", f"Version: 1.0-2+{stamp}\n")
        (snap / "deb" / f"{new_deb}.meta").write_text(
            frame_deb(segment))
        counter, bcnt = stamp.split(".")
        buildenv = snap / "files" / "_buildenv"
        buildenv.write_text(buildenv.read_text().replace(
            "<release>1</release>",
            f"<versrel>1.0-{counter}</versrel><bcnt>{bcnt}</bcnt>"
            f"<release>{stamp}</release>"))
        changelog = fake_changelog(
            "buildcrab-hello", "1.0-2", stamp, date)
        debian_members = [
            ("debian/", None),
            ("debian/changelog", changelog.encode()),
            ("debian/control", b"Source: buildcrab-hello\n"),
            ("data.bin", b"\x00\x01binary"),
        ]
        dsc, changes, buildinfo = stamped_bookkeeping(
            stamp, date, digest)
        # stamped_bookkeeping names foo; respell the source.
        dsc = dsc.replace("foo", "buildcrab-hello")
        changes = changes.replace("foo", "buildcrab-hello")
        buildinfo = buildinfo.replace("foo", "buildcrab-hello")
        artifacts = {
            f"buildcrab-hello_1.0-2+{stamp}.dsc": dsc.encode(),
            "buildcrab-hello_1.0.orig.tar.gz":
                transform_tar_bytes([
                    ("buildcrab-hello-1.0/", None),
                    ("buildcrab-hello-1.0/hello.txt", b"hello\n"),
                ]),
            f"buildcrab-hello_1.0-2+{stamp}.debian.tar.gz":
                transform_tar_bytes(debian_members),
            f"buildcrab-hello_1.0-2+{stamp}.debian.tar.xz":
                transform_tar_bytes(debian_members, mode="w:xz"),
            f"buildcrab-hello_1.0-2+{stamp}.diff.gz":
                gzip.compress(diff_text(
                    stamp, date,
                    "2026-12-26 14:20:19 +0000").replace(
                        "foo", "buildcrab-hello").encode(),
                    mtime=111),
            f"buildcrab-hello_1.0-2+{stamp}_amd64.changes":
                changes.encode(),
            f"buildcrab-hello_1.0-2+{stamp}_amd64.buildinfo":
                buildinfo.encode(),
        }
        names = [
            name for name in
            (snap / "binaries.txt").read_text().splitlines()
            if name != old_deb
        ]
        names.append(new_deb)
        for artifact_name, data in artifacts.items():
            (snap / "files" / artifact_name).write_bytes(data)
            names.append(artifact_name)
        names.sort()
        (snap / "binaries.txt").write_text(
            "".join(f"{entry}\n" for entry in names))
        (snap / "binaries.tsv").write_text("".join(
            f"{entry}\t{(snap / 'files' / entry).stat().st_size}"
            "\t1766000050\n" for entry in names))
        return snap

    stock = transform_snapshot(
        tmp / "transform-stock", "6.2",
        "Sat, 26 Dec 2026 14:20:19 +0000", "a" * 64)
    engine = transform_snapshot(
        tmp / "transform-engine", "6.3",
        "Sun, 27 Dec 2026 09:00:00 +0000", "b" * 64)
    _package, diffs = compare_mod.compare(
        stock, engine, backend="deb")
    assert not diffs, diffs
    # A bookkeeping stamp the _buildenv does not assign
    # diffs, however the rest pairs.
    wrong_dsc = "buildcrab-hello_1.0-2+9.9.dsc"
    (engine / "files" / "buildcrab-hello_1.0-2+6.3.dsc").rename(
        engine / "files" / wrong_dsc)
    for listing in ("binaries.txt", "binaries.tsv"):
        listing_path = engine / listing
        listing_path.write_text(listing_path.read_text().replace(
            "buildcrab-hello_1.0-2+6.3.dsc", wrong_dsc))
    _package, diffs = compare_mod.compare(
        stock, engine, backend="deb")
    assert diffs and any(
        "9.9" in diff or "_buildenv release" in diff
        for diff in diffs), diffs
finally:
    shutil.rmtree(tmp)


# Matched reproducible profile: declaring the epoch
# shrinks the buildhost/buildtime and payload-mtime waivers
# away; without the declaration they stay. PAYLOAD mtime is
# epoch+1 for this epoch.
REPRO_EPOCH = 1765999999


def repro_meta(host, buildtime):
    return META.replace(
        "PAYLOADFLAGS 19T0\n",
        f"PAYLOADFLAGS 19T0\nBUILDHOST {host}\n"
        f"BUILDTIME {buildtime}\n",
    )


def repro_case(name, stock_overrides, engine_overrides,
               want_clean, want_text=None, **compare_kwargs):
    tmp = Path(tempfile.mkdtemp())
    try:
        stock = write_snapshot(tmp / "stock", **stock_overrides)
        engine = write_snapshot(tmp / "engine", **engine_overrides)
        _package, diffs = compare_mod.compare(
            stock, engine, **compare_kwargs)
        if want_clean and diffs:
            raise AssertionError(f"{name}: want clean, got {diffs}")
        if not want_clean and not diffs:
            raise AssertionError(
                f"{name}: want differences, got clean")
        if want_text and not any(want_text in diff for diff in diffs):
            raise AssertionError(
                f"{name}: no diff contains {want_text!r}: {diffs}")
    finally:
        shutil.rmtree(tmp)


# Unmatched: differing buildhost/buildtime and payload
# mtimes still waive clean.
repro_case(
    "repro-unmatched-waivers-stay",
    {"meta": repro_meta("host-a", 1766000000)},
    {
        "meta": repro_meta("host-b", 1766003600),
        "payload": PAYLOAD.replace("1766000000", "1766003600"),
    },
    True,
)
# Matched: profile values and identical mtimes clean.
matched = {"meta": repro_meta("reproducible", REPRO_EPOCH)}
repro_case(
    "repro-matched-clean",
    dict(matched), dict(matched), True,
    repro_epoch=REPRO_EPOCH,
)
# Matched: a non-profile buildhost diffs even when the
# other arm carries the profile value.
repro_case(
    "repro-matched-buildhost",
    dict(matched),
    {"meta": repro_meta("host-b", REPRO_EPOCH)},
    False, "BUILDHOST is not the matched profile",
    repro_epoch=REPRO_EPOCH,
)
# Matched: buildtime off the declared epoch diffs.
repro_case(
    "repro-matched-buildtime",
    dict(matched),
    {"meta": repro_meta("reproducible", REPRO_EPOCH + 60)},
    False, "BUILDTIME is not the declared repro epoch",
    repro_epoch=REPRO_EPOCH,
)
# Matched: snapshots without the pair cannot prove the
# profile and diff instead of waiving.
repro_case(
    "repro-matched-missing-pair",
    {}, {}, False,
    "lacks BUILDHOST/BUILDTIME under the declared",
    repro_epoch=REPRO_EPOCH,
)
# Matched: payload mtimes compare exact inside the bound.
repro_case(
    "repro-matched-mtime-exact",
    dict(matched),
    {
        "meta": repro_meta("reproducible", REPRO_EPOCH),
        "payload": PAYLOAD.replace(
            "1766000000", str(REPRO_EPOCH)),
    },
    False, "rpm payload differs",
    repro_epoch=REPRO_EPOCH,
)
# Matched: an unclamped payload mtime is a shape error in
# both arms, never clean by agreement.
unclamped = {
    "meta": repro_meta("reproducible", REPRO_EPOCH),
    "payload": PAYLOAD.replace("1766000000", "1766003600"),
}
repro_case(
    "repro-matched-mtime-unclamped",
    dict(unclamped), dict(unclamped), False, "unclamped",
    repro_epoch=REPRO_EPOCH,
)
# Unmatched, only the modelled head pair waives: a
# BUILDHOST line in the description compares verbatim.
repro_case(
    "repro-unmatched-description-buildhost",
    {"meta": repro_meta("host-a", 1766000000).replace(
        "Tiny hello package for the harness corpus.",
        "BUILDHOST description-a")},
    {"meta": repro_meta("host-b", 1766003600).replace(
        "Tiny hello package for the harness corpus.",
        "BUILDHOST description-b")},
    False, "rpm meta differs",
)
# Half a pair is unmodelled evidence even unmatched.
repro_case(
    "repro-half-pair",
    {"meta": META.replace(
        "PAYLOADFLAGS 19T0\n",
        "PAYLOADFLAGS 19T0\nBUILDTIME 1766000000\n")},
    {"meta": META.replace(
        "PAYLOADFLAGS 19T0\n",
        "PAYLOADFLAGS 19T0\nBUILDTIME 1766000000\n")},
    False, "BUILDTIME without BUILDHOST",
)
# The declaration itself refuses where no waiver is
# modelled to shrink, and on an implausible epoch.
repro_case(
    "repro-matched-deb-refuses",
    dict(matched), dict(matched), False,
    "matched repro profile is not modelled for backend 'deb'",
    backend="deb", repro_epoch=REPRO_EPOCH,
)
repro_case(
    "repro-epoch-implausible",
    dict(matched), dict(matched), False,
    "declared repro epoch is implausible",
    repro_epoch=123,
)



# Docker/productcompose unclaimed legs: descriptor rows,
# artifact name models, and incarnation normalization.
assert compare_mod.BACKEND_DESCRIPTORS["docker"]["buildtype"] == "docker"
assert compare_mod.BACKEND_DESCRIPTORS["productcompose"]["recipe"] == \
    "{package}.productcompose"
assert "docker" in compare_mod.FIXTURE_VARIANTS["factory-aarch64"]["backends"]
assert "productcompose" in \
    compare_mod.FIXTURE_VARIANTS["factory-aarch64"]["backends"]
assert compare_mod.parse_docker_artifact_name(
    "buildcrab-hello-1.0.aarch64-3.tar", "buildcrab-hello") == \
    ("buildcrab-hello", "1.0", "aarch64", "3", ".tar")
assert compare_mod.parse_docker_artifact_name(
    "buildcrab-extra-1.0.aarch64-3.tar", "buildcrab-hello") is None
assert compare_mod.parse_docker_artifact_name(
    "buildcrab-hello-1.0.aarch64-3.docker.tar.xz",
    "buildcrab-hello") is None
assert compare_mod.binary_name_ok(
    "buildcrab-hello-1.0.x86_64-1.containerinfo",
    "buildcrab-hello", "docker")
assert not compare_mod.binary_name_ok(
    "buildcrab-hello-1.0.x86_64-1.containerinfo",
    "buildcrab-hello", "kiwi")
assert compare_mod.normalized_binary_name(
    "buildcrab-hello-1.0.aarch64-3.tar",
    package="buildcrab-hello") == \
    "buildcrab-hello-1.0.aarch64-incarnation.tar"
assert compare_mod.parse_productcompose_artifact_name(
    "buildcrab-hello-1.0.report", "buildcrab-hello")
assert compare_mod.parse_productcompose_artifact_name(
    "buildcrab-hello/aarch64/repodata/primary.xml.gz",
    "buildcrab-hello")
assert compare_mod.parse_productcompose_artifact_name(
    "../escape.report", "buildcrab-hello") is None
assert compare_mod.parse_productcompose_artifact_name(
    "buildcrab-hello-1.0.banana", "buildcrab-hello") is None
assert compare_mod.binary_name_ok(
    "buildcrab-hello/aarch64/bash-1.aarch64.rpm",
    "buildcrab-hello", "productcompose")


# The stock product cpeid provides shape: URL-quoted
# percent sequences on a dependency tag are literal
# text the fixture model judges clean (rpmspec leaves
# them unexpanded, warning only); a non-hex percent, a
# quoted sequence outside a dependency tag, and a real
# macro construct in the value all still refuse.
_fm_spec = importlib.util.spec_from_file_location(
    "fixture_model", HERE / "fixture_model.py")
_fixture_model = importlib.util.module_from_spec(_fm_spec)
_fm_spec.loader.exec_module(_fixture_model)
for _name in ("buildcrab-content", "buildcrab-extra-content"):
    _text = (HERE / "corpus" / "productcompose" / "content"
             / f"{_name}.spec").read_text()
    assert _fixture_model.spec_problems(_text, _name) == [], _name
    assert _fixture_model.spec_problems(
        _text.replace("cpe%3A", "cpe%3", 1), _name), _name
    assert _fixture_model.spec_problems(
        _text.replace("Summary:", "Summary: 100%3A", 1),
        _name), _name
    assert _fixture_model.spec_problems(
        _text.replace("cpe%3A", "cpe%{evil}", 1), _name), _name

# Temp-file acquisition and write failures in the rpmspec
# parse refuse with the parse diagnostic and leak neither
# descriptor nor file: a second mkstemp raising must not
# strand the first temp file, and a spec write raising
# must not strand the rc descriptor beside it.


def _assert_temp_closed(_acquired):
    for _handle, _path in _acquired:
        assert not os.path.exists(_path), _path
        try:
            os.fstat(_handle)
        except OSError:
            pass
        else:
            raise AssertionError(f"descriptor {_handle} leaked")


_real_mkstemp = tempfile.mkstemp
_acquired = []


def _recording_mkstemp(*_args, **_kwargs):
    _pair = _real_mkstemp(*_args, **_kwargs)
    _acquired.append(_pair)
    return _pair


def _fail_second_mkstemp(*_args, **_kwargs):
    if _acquired:
        raise OSError("second mkstemp refused")
    return _recording_mkstemp(*_args, **_kwargs)


_saved_tempfile = _fixture_model.tempfile
_fixture_model.tempfile = types.SimpleNamespace(
    mkstemp=_fail_second_mkstemp)
try:
    _result = _fixture_model._rpmspec_packages(
        "Name: x\nVersion: 1\nRelease: 1\nSummary: x\n")
finally:
    _fixture_model.tempfile = _saved_tempfile
assert isinstance(_result, str) \
    and "rpmspec cannot parse spec" in _result \
    and "second mkstemp refused" in _result, _result
assert len(_acquired) == 1, _acquired
_assert_temp_closed(_acquired)


class _FailWrite:
    def __init__(self, _stream):
        self._stream = _stream

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return self._stream.__exit__(*_args)

    def write(self, _text):
        raise OSError("spec write refused")


_real_fdopen = os.fdopen
_fdopen_calls = []


def _fail_first_write(_handle, *_args, **_kwargs):
    _fdopen_calls.append(_handle)
    _stream = _real_fdopen(_handle, *_args, **_kwargs)
    if len(_fdopen_calls) == 1:
        return _FailWrite(_stream)
    return _stream


_acquired = []
_saved_os = _fixture_model.os
_fixture_model.tempfile = types.SimpleNamespace(
    mkstemp=_recording_mkstemp)
_fixture_model.os = types.SimpleNamespace(
    fdopen=_fail_first_write, close=os.close,
    unlink=os.unlink, environ=os.environ)
try:
    _result = _fixture_model._rpmspec_packages("Name: x\n")
finally:
    _fixture_model.tempfile = _saved_tempfile
    _fixture_model.os = _saved_os
assert isinstance(_result, str) \
    and "rpmspec cannot parse spec" in _result \
    and "spec write refused" in _result, _result
assert len(_acquired) == 2, _acquired
_assert_temp_closed(_acquired)

# A productcompose buildinfo carries its linked content
# package as a src bdep beside the binary one; that arch
# spelling is modelled on bdeps only, and an unmodelled
# bdep arch still refuses the document.
_obs_spec = importlib.util.spec_from_file_location(
    "obs_model", HERE / "obs_model.py")
_obs_model = importlib.util.module_from_spec(_obs_spec)
_obs_spec.loader.exec_module(_obs_model)
_bi = (
    b"<buildinfo project=\"buildcrab:stage2-productcompose\""
    b" repository=\"standard\""
    b" package=\"buildcrab-hello\">"
    b"<arch>aarch64</arch>"
    b"<bdep name=\"buildcrab-content\" noinstall=\"1\""
    b" arch=\"aarch64\" binary=\"buildcrab-content.rpm\"/>"
    b"<bdep name=\"buildcrab-content\" noinstall=\"1\""
    b" arch=\"src\" binary=\"buildcrab-content.src.rpm\"/>"
    b"</buildinfo>")
_expect = dict(
    project="buildcrab:stage2-productcompose",
    repository="standard", arch="aarch64",
    package="buildcrab-hello", backend="productcompose")
_root, _problem = _obs_model.parse_xml_document(_bi)
assert _problem is None, _problem
assert _obs_model.buildinfo_modelled(_root, _expect) is True
_root, _problem = _obs_model.parse_xml_document(
    _bi.replace(b'arch="src"', b'arch="banana"'))
assert _problem is None, _problem
assert _obs_model.buildinfo_modelled(_root, _expect) is False

# SBOM/report build-time normalization: generation
# timestamp, serial UUIDs and report buildtime normalize;
# component/binary changes still diff.
_sbom_a = (
    '{"bomFormat":"CycloneDX","serialNumber":'
    '"urn:uuid:dab2dbe8-d776-58eb-b669-f9a89dfdf12d",'
    '"metadata":{"timestamp":"2026-12-30T07:46:02Z"},'
    '"components":[{"name":"demo","hashes":'
    '[{"alg":"SHA-256","content":"abc"}]}]}')
_sbom_b = _sbom_a.replace(
    "dab2dbe8-d776-58eb-b669-f9a89dfdf12d",
    "56f723dd-637e-54ee-8066-2fb47fea8189").replace(
    "2026-12-30T07:46:02Z", "2026-12-30T07:49:20Z")
assert compare_mod.normalized_sbom(_sbom_a) == \
    compare_mod.normalized_sbom(_sbom_b)
assert compare_mod.normalized_sbom(_sbom_a) != \
    compare_mod.normalized_sbom(
        _sbom_b.replace('"abc"', '"def"'))
assert compare_mod.normalized_sbom("not json") == "not json"
_report_a = (
    '<report version="1.0" release="1.2" '
    'buildtime="1798616762" disturl="obs://x/p/s/abc-demo">'
    '<binary name="content" version="1.0" release="1.1" '
    'binaryarch="aarch64" project="p" repository="s" '
    'package="content" arch="aarch64">'
    'obs://p/s/aarch64/content-1.0-1.1.aarch64.rpm'
    '</binary></report>')
_report_b = _report_a.replace(
    'buildtime="1798616762"', 'buildtime="1798616950"')
assert compare_mod.normalized_report(_report_a) == \
    compare_mod.normalized_report(_report_b)
assert compare_mod.normalized_report(_report_a) != \
    compare_mod.normalized_report(
        _report_b.replace('version="1.0" release="1.1"',
                          'version="2.0" release="1.1"', 1))
assert compare_mod.normalized_report("not xml") == "not xml"

print("dualrun compare tests passed")
sys.exit(0)
