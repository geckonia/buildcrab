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
    "abc123 0100644 root root 0 0 0 X\n"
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
        "meta": "NAME buildcrab-hello\nVERSION 1.0\n",
        "payload": PAYLOAD,
        "other": {},
    }
    snap.update(overrides)
    root.mkdir(parents=True)
    (root / "files").mkdir()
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
            (root / "rpm" / f"{name}.meta").write_text(snap["meta"])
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
run_case("metadata", {"meta": "NAME other\n"}, False, "rpm meta differs")
run_case(
    "payload-digest",
    {"payload": PAYLOAD.replace("abc123", "def456")},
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
    assert any("rpm payload differs" in d for d in diffs), diffs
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

print("dualrun compare tests passed")
sys.exit(0)
