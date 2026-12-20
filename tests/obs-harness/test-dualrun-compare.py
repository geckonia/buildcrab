#!/usr/bin/env python3
"""Unit checks for dualrun-compare.py against fabricated snapshots.

Each case mutates one dimension of an otherwise identical pair:
the comparator must stay clean on the allowed normalizations
(exit 0 vs 2, payload mtime, statistics values) and report every
real difference (result, exit, binary list, metadata, payload,
statistics shape, log markers, failure/unresolvable shape,
malformed snapshots). Run by the obs-harness CI job before the
stack stand-up; no OBS needed.
"""

import hashlib
import importlib.util
import json
import os
import subprocess
import shutil
import sys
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
    + "a" * 64
    + " 0100644 root root 0 0 0 X\n"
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
            "<info><workerid>w1</workerid></info></buildstatistics>\n"
        ),
        "meta": "NAME buildcrab-hello\nVERSION 1.0\nRELEASE 1\nARCH noarch\n",
        "payload": PAYLOAD,
        "other": {},
    }
    snap.update(overrides)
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
    )
    def content_of(name):
        if name == "_statistics":
            return snap["statistics"]
        return snap["other"].get(name, f"content of {name}\n")

    (root / "binaries.tsv").write_text(
        "".join(
            f"{name}\t{len(content_of(name).encode())}"
            f"\t{snap.get('binary_mtime', 1766000050)}\n"
            for name in sorted(snap["binaries"])
        )
    )
    (root / "log.txt").write_text(snap["log"])
    for name in snap["binaries"]:
        (root / "files" / name).write_text(content_of(name))
        if name.endswith(".rpm"):
            meta = snap["meta"]
            if name.endswith(".src.rpm"):
                meta = meta.replace("ARCH noarch", "ARCH src")
            (root / "rpm" / f"{name}.meta").write_text(meta)
            (root / "rpm" / f"{name}.payload").write_text(snap["payload"])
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
# Allowed normalizations stay clean.
run_case(
    "unchanged-exit-2",
    {"result": result(job_code="unchanged", exit_code=2)},
    True,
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
            "<info><workerid>other</workerid></info></buildstatistics>\n"
        )
    },
    True,
)
run_case(
    "buildenv-content",
    {"other": {"_buildenv": "different host and time\n"}},
    True,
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
            "<info><workerid>w1</workerid></info></buildstatistics>\n"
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
    True,
)
run_case(
    "log-markers",
    {"log": LOG.replace("Executing(%build)", "Executing(%check)")},
    False,
    "log markers differ",
)
run_case(
    "other-content",
    {"other": {"OTHER-note.txt": "engine note\n"},
     "binaries": BINARIES + ["OTHER-note.txt"]},
    False,
    "artifact content differs",
    stock_overrides={"other": {"OTHER-note.txt": "stock note\n"},
                     "binaries": BINARIES + ["OTHER-note.txt"]},
)
# Failing shape: both failed with the same markers is clean; an
# engine that fails at init (no rpmbuild sections, no deliberate
# failure) diffs on markers and binaries.
failing_log = """\
[    0s] started "build buildcrab-failing.spec" at Thu Dec 20 00:00:00 UTC 2026
[    1s] ----- building buildcrab-failing.spec (user abuild)
[    2s] Executing(%build): /bin/sh -e /var/tmp/rpm-tmp.2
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
run_case(
    "failing-init-refusal",
    {
        **failing,
        "binaries": [],
        "log": failing_log.replace(
            "[    2s] Executing(%build): /bin/sh -e /var/tmp/rpm-tmp.2\n"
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
        "job_code is not a string",
    ),
    (
        "package-null",
        {"result": result(package=None)},
        "package is not a package name",
    ),
    ("meta-empty", {"meta": ""}, "rpm meta empty"),
    (
        "result-code-list",
        {"result": result(result_code=[])},
        "result_code is not a string",
    ),
    (
        "job-code-list",
        {"result": result(job_code=[])},
        "job_code is not a string",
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
    assert any("payload row malformed" in d for d in diffs), diffs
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


# Format dispatch: fabricated deb/arch/flatpak snapshots.
# Build-specific meta lines (deb Installed-Size, arch
# builddate/packager) may differ; identity, payload paths/
# sizes/modes/digests, and the log markers may not. Malformed
# meta/payload evidence diffs in either arm or both, never
# passes and never crashes or hangs.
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
    "flatpak": (
        "org.buildcrab.Hello.flatpak",
        "ref=app/org.buildcrab.Hello/x86_64/master\n"
        "[Application]\nname=org.buildcrab.Hello\n"
        "runtime=org.freedesktop.Platform/x86_64/24.08\n",
        "flatpak.yaml",
        "Exporting org.buildcrab.Hello",
    ),
}
FORMAT_PAYLOAD = (
    "/usr/share/buildcrab-hello d 0 0755 -\n"
    "/usr/share/buildcrab-hello/hello.txt f 24 0644 "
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
        f"Control-Meta: {len(data)} 0644 "
        f"{hashlib.sha256(data).hexdigest()}"
    )
    return header + "\n" + segment + "".join(
        line + "\n" for line in extra
    )


def frame_arch(segment, extra=()):
    """Framed arch meta as snapshot-extract.py writes it."""
    data = segment.encode()
    header = (
        f"pkginfo = {len(data)} 0644 "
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
    return segment


def write_format_snapshot(root, fmt, meta=None, payload=None, log=None):
    binary, meta_template, recipe, wrote = FORMAT_CASES[fmt]
    binaries = ["_buildenv", "_statistics", binary]
    snap = write_snapshot(
        root,
        binaries=binaries,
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
    (evidence / f"{binary}.meta").write_text(
        meta if meta is not None else format_meta(fmt, 9)
    )
    (evidence / f"{binary}.payload").write_text(
        payload if payload is not None else FORMAT_PAYLOAD
    )
    return snap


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
        _package, diffs = compare_mod.compare(stock, engine)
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
                meta_template.format(size=9).replace(
                    "org.buildcrab.Hello", "org.buildcrab.Other")
            ),
        )
        _package, diffs = compare_mod.compare(stock, engine)
        assert any(f"{fmt} meta differs" in d for d in diffs), (fmt, diffs)
        # Payload digest difference diffs.
        engine = write_format_snapshot(
            tmp / f"{fmt}-payload-engine",
            fmt,
            payload=FORMAT_PAYLOAD.replace("a" * 64, "b" * 64),
        )
        _package, diffs = compare_mod.compare(stock, engine)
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
        _package, diffs = compare_mod.compare(bad_stock, bad_engine)
        assert any("payload row malformed" in d for d in diffs), (fmt, diffs)
        # Empty meta in both arms is malformed, never parity.
        empty_stock = write_format_snapshot(
            tmp / f"{fmt}-empty-stock", fmt, meta=""
        )
        empty_engine = write_format_snapshot(
            tmp / f"{fmt}-empty-engine", fmt, meta=""
        )
        _package, diffs = compare_mod.compare(empty_stock, empty_engine)
        assert any(f"{fmt} meta empty" in d for d in diffs), (fmt, diffs)
        assert any(
            "meta identity" in d or "meta ref" in d for d in diffs
        ), (fmt, diffs)
        # Missing payload evidence diffs.
        missing = write_format_snapshot(tmp / f"{fmt}-missing-engine", fmt)
        (missing / fmt / f"{binary}.payload").unlink()
        _package, diffs = compare_mod.compare(stock, missing)
        assert any(f"{fmt} payload missing" in d for d in diffs), (fmt, diffs)
        # Unlisted evidence under the format directory diffs.
        extra = write_format_snapshot(tmp / f"{fmt}-extra-engine", fmt)
        (extra / fmt / "junk").write_text("junk\n")
        _package, diffs = compare_mod.compare(stock, extra)
        assert any(f"unlisted snapshot file '{fmt}/junk'" in d for d in diffs), (
            fmt,
            diffs,
        )
        # A FIFO payload diffs instead of hanging the comparator.
        fifo = write_format_snapshot(tmp / f"{fmt}-fifo-engine", fmt)
        (fifo / fmt / f"{binary}.payload").unlink()
        os.mkfifo(fifo / fmt / f"{binary}.payload")
        _package, diffs = compare_mod.compare(stock, fifo)
        assert any(f"{fmt} payload missing" in d for d in diffs), (fmt, diffs)
finally:
    shutil.rmtree(tmp)

# Meta identity and payload shape are total: identical
# other-package, empty-value, or duplicate identity meta and
# identical malformed payload rows in BOTH arms diff, never
# pass as parity. Payload rows encode type/rdev/link kind,
# so those differences diff too.
tmp = Path(tempfile.mkdtemp())
try:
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
                "Control-File: postinst 0644 " + "a" * 64,
                "Control-File: postinst 0755 " + "b" * 64,
            ]),
            frame_deb(good_segment["deb"], ar_extra + [
                "Control-File: prerm 0644 " + "a" * 64,
                "Control-File: postinst 0644 " + "b" * 64,
            ]),
            frame_deb(good_segment["deb"], ar_extra + [
                "Control-File: post%69nst 0644 " + "a" * 64,
            ]),
            frame_deb(good_segment["deb"], ar_extra + [
                "Control-File: control 0644 " + "a" * 64,
            ]),
            frame_deb(
                good_segment["deb"]
                + "Control-File: postinst 0644 " + "a" * 64 + "\n"
            ),
            good_segment["deb"],
            good_meta["deb"].replace(
                hashlib.sha256(
                    good_segment["deb"].encode()
                ).hexdigest(),
                "0" * 64,
            ),
            frame_deb(good_segment["deb"], [
                "Ar-Member: debian-binary 0644",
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
                "install-script = 0644 " + "a" * 64,
                "install-script = 0755 " + "b" * 64,
            ]),
            frame_arch(good_segment["arch"], [
                "skipped-member = .MTREE 0644",
                "skipped-member = .MTREE 0755",
            ]),
            frame_arch(
                good_segment["arch"]
                + "install-script = 0644 " + "a" * 64 + "\n"
            ),
            good_segment["arch"],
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
            _package, diffs = compare_mod.compare(stock, engine)
            assert diffs, (fmt, meta)
            assert any(
                "meta identity" in d or "meta duplicate" in d
                or "meta ref" in d or "Control-File" in d
                or "install-script" in d or "evidence line" in d
                or "reserved" in d or "Ar-Member" in d
                or "skipped-member" in d
                for d in diffs
            ), (fmt, meta, diffs)
    bad_payloads = [
        "",                                            # empty payload
        "/../../etc/passwd f 0 0644 " + "a" * 64 + "\n",
        "//etc/shadow f 0 0000 " + "a" * 64 + "\n",
        "/./x d 0 7777777 -\n",                       # dot + huge mode
        "/x f 99999999999999999999 0644 -\n",         # 20-digit, no digest
        "/x f 3 0644 -\n",                            # file without digest
        "/x d 0 0755 " + "a" * 64 + "\n",             # dir with digest
        "/x d 5 0755 -\n",                            # dir with size
        "/x l 0 0777 -\n",                            # symlink no target
        "/x h 0 0644 -\n",                            # hardlink no target
        "/x c 0 0666 -\n",                            # device no rdev
        "/x c 0 0666 - 1\n",                          # rdev not major,minor
        "/x q 0 0644 -\n",                            # unknown type
        "/x f 03 0644 " + "a" * 64 + "\n",            # leading-zero size
        "/x f 3 644 " + "a" * 64 + "\n",              # mode not four digits
        "/a%2fb f 3 0644 " + "a" * 64 + "\n",         # lowercase escape
        "/%41 f 3 0644 " + "a" * 64 + "\n",           # unnecessary escape
        "/x f 3 0644 " + "a" * 64 + " extra\n",       # file with target
        "/b f 3 0644 " + "a" * 64 + "\n"
        "/a f 3 0644 " + "a" * 64 + "\n",             # unsorted
        "/x f 3 0644 " + "a" * 64 + "\n"
        "/x f 3 0644 " + "a" * 64 + "\n",             # duplicate path
        "/x 3 0644 " + "a" * 64 + "\n",               # old untyped shape
    ]
    for fmt in FORMAT_CASES:
        for index, payload in enumerate(bad_payloads):
            stock = write_format_snapshot(
                tmp / f"{fmt}-badpay-stock{index}", fmt, payload=payload
            )
            engine = write_format_snapshot(
                tmp / f"{fmt}-badpay-engine{index}", fmt, payload=payload
            )
            _package, diffs = compare_mod.compare(stock, engine)
            assert any(
                "payload row malformed" in d
                or "payload is empty" in d
                or "payload duplicate" in d
                or "payload rows are not sorted" in d
                for d in diffs
            ), (fmt, payload, diffs)
    # Type, rdev, and link-kind differences diff between arms.
    for index, (stock_payload, engine_payload) in enumerate((
        ("/x d 0 0755 -\n", "/x p 0 0755 -\n"),
        ("/x c 0 0666 - 1,3\n", "/x c 0 0666 - 1,5\n"),
        ("/x l 0 0777 - /target\n", "/x h 0 0777 - /target\n"),
        ("/x%20y f 3 0644 " + "a" * 64 + "\n",
         "/z%20y f 3 0644 " + "a" * 64 + "\n"),
    )):
        stock = write_format_snapshot(
            tmp / f"type-stock{index}", "deb", payload=stock_payload
        )
        engine = write_format_snapshot(
            tmp / f"type-engine{index}", "deb", payload=engine_payload
        )
        _package, diffs = compare_mod.compare(stock, engine)
        assert any("deb payload differs" in d for d in diffs), diffs
    # An empty unlisted directory inside a format dir diffs.
    stock = write_format_snapshot(tmp / "emptydir-stock", "deb")
    engine = write_format_snapshot(tmp / "emptydir-engine", "deb")
    for snap in (stock, engine):
        (snap / "deb" / "empty").mkdir()
    _package, diffs = compare_mod.compare(stock, engine)
    assert any("unlisted snapshot directory" in d for d in diffs), diffs
    # An empty top-level format directory no binary needs
    # diffs, in one arm or both: the driver creates only
    # the directories the binary list names.
    stock = write_format_snapshot(tmp / "topdir-stock", "deb")
    engine = write_format_snapshot(tmp / "topdir-engine", "deb")
    (engine / "arch").mkdir()
    _package, diffs = compare_mod.compare(stock, engine)
    assert any(
        "unneeded snapshot directory 'arch/'" in d for d in diffs
    ), diffs
    (stock / "arch").mkdir()
    (stock / "flatpak").mkdir()
    (engine / "flatpak").mkdir()
    _package, diffs = compare_mod.compare(stock, engine)
    assert any(
        "unneeded snapshot directory 'arch/'" in d for d in diffs
    ), diffs
    assert any(
        "unneeded snapshot directory 'flatpak/'" in d for d in diffs
    ), diffs
    # Framed primary mode diffs through normalization: the
    # header length/digest reduce away, the mode does not.
    stock = write_format_snapshot(tmp / "mode-stock", "deb")
    engine = write_format_snapshot(
        tmp / "mode-engine", "deb",
        meta=frame_deb(good_segment["deb"]).replace(
            " 0644 " + hashlib.sha256(
                good_segment["deb"].encode()
            ).hexdigest(),
            " 0755 " + hashlib.sha256(
                good_segment["deb"].encode()
            ).hexdigest(),
            1,
        ),
    )
    _package, diffs = compare_mod.compare(stock, engine)
    assert any("deb meta differs" in d for d in diffs), diffs
    # Oversized evidence diffs instead of reading whole.
    stock = write_format_snapshot(tmp / "big-stock", "deb")
    engine = write_format_snapshot(tmp / "big-engine", "deb")
    saved_cap = compare_mod.MAX_EVIDENCE_BYTES
    compare_mod.MAX_EVIDENCE_BYTES = 10
    try:
        _package, diffs = compare_mod.compare(stock, engine)
    finally:
        compare_mod.MAX_EVIDENCE_BYTES = saved_cap
    assert any("exceeds" in d for d in diffs), diffs
finally:
    shutil.rmtree(tmp)

# Rpm identity/payload siblings: other-package NAME, empty
# payload, and garbage payload rows in both arms diff.
for name, overrides, text in (
    (
        "rpm-meta-other",
        {"meta": "NAME other\nVERSION 9\nRELEASE 1\nARCH noarch\n"},
        "rpm meta identity NAME",
    ),
    (
        "rpm-meta-empty-values",
        {"meta": "NAME \nVERSION \nRELEASE \nARCH \n"},
        "rpm meta identity",
    ),
    ("rpm-payload-empty", {"payload": ""}, "payload is empty"),
    (
        "rpm-payload-garbage",
        {"payload": "garbage row here\n"},
        "payload row malformed",
    ),
    (
        "rpm-payload-traversal",
        {"payload": "/../../etc/passwd 0 1766000000 " + "a" * 64
         + " 0100644 root root 0 0 0 X\n"},
        "payload row malformed",
    ),
    # Type-consistent rpm rows, same standard as the common
    # shape: impossible mode, digest absent/zero on a
    # regular file, nonzero digest or size on a directory,
    # symlink size not the target length, device rdev
    # zero, rdev on a regular file, garbage owner/group,
    # non-canonical mode spelling.
    *(
        (f"rpm-payload-type-{index}", {"payload": row},
         "payload row malformed")
        for index, row in enumerate((
            "/x 0 1766000000 " + "0" * 64
            + " 0000000 root root 0 0 0 X\n",
            "/x 0 1766000000 " + "a" * 64
            + " 7777777 root root 0 0 0 X\n",
            "/x 3 1766000000 0100644 root root 0 0 0 X\n",
            "/x 3 1766000000 " + "0" * 64
            + " 0100644 root root 0 0 0 X\n",
            "/x 0 1766000000 " + "a" * 64
            + " 040755 root root 0 0 0 X\n",
            "/x 4096 1766000000 " + "0" * 64
            + " 040755 root root 0 0 0 X\n",
            "/x 0 1766000000 " + "0" * 64
            + " 0120777 root root 0 0 0 /target\n",
            "/x 0 1766000000 " + "0" * 64
            + " 020666 root root 0 0 0 X\n",
            "/x 3 1766000000 " + "a" * 64
            + " 0100644 root root 0 0 5 X\n",
            "/x 3 1766000000 " + "a" * 64
            + " 0100644 !!! ??? 0 0 0 X\n",
            "/x 0 1766000000 " + "0" * 64
            + " 0040755 root root 0 0 0 X\n",
            "/x 3 1766000000 " + "a" * 64
            + " 0100644 root root 0 0 0 /target\n",
        ))
    ),
):
    run_case(name, overrides, False, text, stock_overrides=overrides)

print("dualrun compare tests passed")
sys.exit(0)
