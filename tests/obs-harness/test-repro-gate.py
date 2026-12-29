#!/usr/bin/env python3
"""Unit tests for repro-gate.py against synthetic snapshots."""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "repro_gate", HERE / "repro-gate.py"
)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

EPOCH = 1765972800
FAILURES = []


def check(name, condition, detail=""):
    if condition:
        print(f"ok {name}")
    else:
        FAILURES.append(name)
        print(f"FAIL {name} {detail}")


def snapshot(root, arm, artifacts=None, result="succeeded", **overrides):
    """One snapshot; arm is baseline or perturbed."""
    path = Path(root) / arm
    (path / "files").mkdir(parents=True)
    if artifacts is None:
        artifacts = {
            "_buildenv": b"<buildenv/>",
            "_statistics": b"<statistics/>",
            "buildcrab-hello-1.0-1.1.noarch.rpm": b"rpm-bytes",
            "buildcrab-hello-1.0-1.1.src.rpm": b"srpm-bytes",
            "rpmlint.log": b"rpmlint timing 1.0 s",
        }
    for name, content in artifacts.items():
        target = path / "files" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        if name.endswith(".rpm"):
            meta = path / "rpm" / f"{name}.meta"
            meta.parent.mkdir(parents=True, exist_ok=True)
            meta.write_text(
                "PAYLOADFORMAT cpio\n"
                "PAYLOADCOMPRESSOR zstd\n"
                "PAYLOADFLAGS 19T0\n"
                "BUILDHOST reproducible\n"
                f"BUILDTIME {EPOCH}\n"
            )
    (path / "binaries.txt").write_text(
        "".join(f"{name}\n" for name in sorted(artifacts))
    )
    (path / "result.json").write_text(
        json.dumps(
            {"package": "buildcrab-hello", "result_code": result}
        )
        + "\n"
    )
    outer = (
        {
            "wall_time": 1767225600,
            "timezone": "UTC",
            "locale": "C.UTF-8",
            "tmpdir": "/tmp",
            "umask": "0022",
            "junk_env": "baseline",
            "home": "/root",
            "cpu_affinity": "0",
            "build_path": "/var/cache/obs/worker/root_1",
            "dir_order": "sorted",
            "hostname": "repro-baseline",
            "uid_gid": "399:399",
            "payload_dir_order": "stock",
        }
        if arm == "baseline"
        else {
            "wall_time": 1767229200,
            "timezone": "Pacific/Kiritimati",
            "locale": "C",
            "tmpdir": "/tmp/repro-perturbed",
            "umask": "0027",
            "junk_env": "perturbed",
            "home": "/tmp/repro-home",
            "cpu_affinity": "0,1",
            "build_path": "/var/cache/obs/worker-perturbed/root_1",
            "dir_order": "reverse",
            "hostname": "repro-perturbed",
            "uid_gid": "1000:1000",
            "payload_dir_order": "reverse",
        }
    )
    record = {
        "package": "buildcrab-hello",
        "backend": "rpm",
        "epoch": EPOCH,
        "profile": {"buildhost": "reproducible"},
        "outer": outer,
    }
    record.update(overrides)
    (path / "repro-env.json").write_text(json.dumps(record) + "\n")
    return path


def run_pair(mutate=None, **kwargs):
    root = tempfile.mkdtemp(prefix="repro-gate-test-")
    try:
        baseline = snapshot(root, "baseline", **kwargs)
        perturbed = snapshot(root, "perturbed", **kwargs)
        if mutate is not None:
            mutate(baseline, perturbed)
        return gate.compare(baseline, perturbed)
    finally:
        shutil.rmtree(root, ignore_errors=True)


package, problems = run_pair()
check("perturbed identical artifacts clean", problems == [], problems)
check("package named", package == "buildcrab-hello", package)

# Every backend gates under the same manifest rule; the
# rpm in-artifact epoch check is rpm-only.
for _backend, _artifact in (
    ("arch", "buildcrab-hello-1.0-1-x86_64.pkg.tar.zst"),
    ("apk", "buildcrab-hello-1.0-r0.apk"),
    ("flatpak", "buildcrab-hello.flatpak"),
    ("kiwi", "buildcrab-hello.x86_64-1.0.tar.xz"),
    ("preinstallimage", "preinstallimage.tar.zst"),
    ("docker", "buildcrab-hello-1.0.x86_64-1.tar"),
    ("productcompose", "buildcrab-hello-1.0.x86_64.tree.tar.zst"),
):
    _package, problems = run_pair(
        artifacts={"_buildenv": b"<buildenv/>", _artifact: b"bytes"},
        backend=_backend,
        profile={"source_date_epoch": str(EPOCH)},
    )
    check(f"{_backend} perturbed identical artifacts clean",
          problems == [], problems)

_package, problems = run_pair(backend="nosuchbackend")
check("unmodelled backend refuses",
      any("not modelled" in problem for problem in problems), problems)


def run_records_differ(_baseline, perturbed):
    (perturbed / "files" / "_statistics").write_bytes(b"<other/>")
    (perturbed / "files" / "rpmlint.log").write_bytes(b"timing 9.9 s")
    (perturbed / "files" / "_buildenv").write_bytes(b"<other-host/>")


_package, problems = run_pair(run_records_differ)
check("run records never hashed", problems == [], problems)


def artifact_differs(_baseline, perturbed):
    target = (
        perturbed / "files" / "buildcrab-hello-1.0-1.1.noarch.rpm"
    )
    target.write_bytes(b"rpm-bytes-with-buildtime")


_package, problems = run_pair(artifact_differs)
check(
    "differing artifact named first",
    any(
        "first differing artifact "
        "'buildcrab-hello-1.0-1.1.noarch.rpm'" in problem
        for problem in problems
    ),
    problems,
)


def stamp_differs(_baseline, perturbed):
    old = perturbed / "files" / "buildcrab-hello-1.0-1.1.noarch.rpm"
    old.rename(
        perturbed / "files" / "buildcrab-hello-1.0-1.2.noarch.rpm"
    )
    (perturbed / "rpm" / "buildcrab-hello-1.0-1.1.noarch.rpm.meta").rename(
        perturbed / "rpm" / "buildcrab-hello-1.0-1.2.noarch.rpm.meta"
    )
    listing = (perturbed / "binaries.txt").read_text().splitlines()
    listing = [
        name.replace("1.0-1.1.noarch", "1.0-1.2.noarch")
        for name in listing
    ]
    (perturbed / "binaries.txt").write_text(
        "".join(f"{name}\n" for name in sorted(listing))
    )


_package, problems = run_pair(stamp_differs)
check(
    "scheduler stamp never normalized",
    any("first differing artifact" in problem for problem in problems),
    problems,
)


def unperturbed(baseline, perturbed):
    record = json.loads((baseline / "repro-env.json").read_text())
    (perturbed / "repro-env.json").write_text(json.dumps(record) + "\n")


_package, problems = run_pair(unperturbed)
check(
    "identical outer environment refuses",
    any("not perturbed" in problem for problem in problems)
    and any("wall_time is not later" in problem for problem in problems),
    problems,
)


def one_dimension_same(baseline, perturbed):
    record = json.loads((perturbed / "repro-env.json").read_text())
    base = json.loads((baseline / "repro-env.json").read_text())
    record["outer"]["timezone"] = base["outer"]["timezone"]
    (perturbed / "repro-env.json").write_text(json.dumps(record) + "\n")


_package, problems = run_pair(one_dimension_same)
check(
    "one unperturbed dimension refuses",
    problems
    == ["outer timezone is not perturbed: 'UTC' in both arms"],
    problems,
)


def payload_dir_order_same(_baseline, perturbed):
    record = json.loads((perturbed / "repro-env.json").read_text())
    record["outer"]["payload_dir_order"] = "stock"
    (perturbed / "repro-env.json").write_text(json.dumps(record) + "\n")


_package, problems = run_pair(payload_dir_order_same)
check(
    "unperturbed payload directory order refuses",
    problems
    == [
        "outer payload_dir_order is not perturbed: "
        "'stock' in both arms"
    ],
    problems,
)


def payload_dir_order_unmodelled(_baseline, perturbed):
    record = json.loads((perturbed / "repro-env.json").read_text())
    record["outer"]["payload_dir_order"] = "shuffled"
    (perturbed / "repro-env.json").write_text(json.dumps(record) + "\n")


_package, problems = run_pair(payload_dir_order_unmodelled)
check(
    "unmodelled payload directory order refuses",
    any("payload_dir_order is not modelled" in problem for problem in problems),
    problems,
)


def cpu_count_same(_baseline, perturbed):
    record = json.loads((perturbed / "repro-env.json").read_text())
    record["outer"]["cpu_affinity"] = "1"
    (perturbed / "repro-env.json").write_text(json.dumps(record) + "\n")


_package, problems = run_pair(cpu_count_same)
check(
    "same CPU count on other CPUs refuses",
    any("cpu_affinity count is not perturbed" in p for p in problems),
    problems,
)


def cpu_alias(_baseline, perturbed):
    record = json.loads((perturbed / "repro-env.json").read_text())
    record["outer"]["cpu_affinity"] = "0,00"
    (perturbed / "repro-env.json").write_text(json.dumps(record) + "\n")


_package, problems = run_pair(cpu_alias)
check(
    "aliased CPU id 0,00 refuses instead of counting as two CPUs",
    any("cpu_affinity is not a CPU list" in p for p in problems),
    problems,
)


def cpu_duplicate(_baseline, perturbed):
    record = json.loads((perturbed / "repro-env.json").read_text())
    record["outer"]["cpu_affinity"] = "1,1"
    (perturbed / "repro-env.json").write_text(json.dumps(record) + "\n")


_package, problems = run_pair(cpu_duplicate)
check(
    "duplicated CPU id refuses",
    any("cpu_affinity is not a CPU list" in p for p in problems),
    problems,
)


def home_same(baseline, perturbed):
    record = json.loads((perturbed / "repro-env.json").read_text())
    base = json.loads((baseline / "repro-env.json").read_text())
    record["outer"]["home"] = base["outer"]["home"]
    (perturbed / "repro-env.json").write_text(json.dumps(record) + "\n")


_package, problems = run_pair(home_same)
check(
    "unperturbed HOME refuses",
    problems == ["outer home is not perturbed: '/root' in both arms"],
    problems,
)


def dir_order_unmodelled(_baseline, perturbed):
    record = json.loads((perturbed / "repro-env.json").read_text())
    record["outer"]["dir_order"] = "shuffled"
    (perturbed / "repro-env.json").write_text(json.dumps(record) + "\n")


_package, problems = run_pair(dir_order_unmodelled)
check(
    "unmodelled dir_order refuses",
    any("dir_order is not modelled" in p for p in problems),
    problems,
)


def epoch_differs(_baseline, perturbed):
    record = json.loads((perturbed / "repro-env.json").read_text())
    record["epoch"] = EPOCH + 1
    (perturbed / "repro-env.json").write_text(json.dumps(record) + "\n")
    for meta in (perturbed / "rpm").glob("*.meta"):
        meta.write_text(
            meta.read_text().replace(
                f"BUILDTIME {EPOCH}", f"BUILDTIME {EPOCH + 1}"
            )
        )


_package, problems = run_pair(epoch_differs)
check(
    "declared epoch mismatch diffs",
    any("declared epoch differs" in problem for problem in problems),
    problems,
)


def profile_differs(_baseline, perturbed):
    record = json.loads((perturbed / "repro-env.json").read_text())
    record["profile"] = {"buildhost": "somehost"}
    (perturbed / "repro-env.json").write_text(json.dumps(record) + "\n")


_package, problems = run_pair(profile_differs)
check(
    "declared profile mismatch diffs",
    any("declared profile differs" in problem for problem in problems),
    problems,
)


def missing_artifact(_baseline, perturbed):
    os.remove(
        perturbed / "files" / "buildcrab-hello-1.0-1.1.src.rpm"
    )


_package, problems = run_pair(missing_artifact)
check(
    "listed but missing artifact diffs",
    any("listed but not downloaded" in problem for problem in problems),
    problems,
)


def unlisted_file(_baseline, perturbed):
    (perturbed / "files" / "extra.rpm").write_bytes(b"extra")


_package, problems = run_pair(unlisted_file)
check(
    "unlisted file diffs",
    any("downloaded but not listed" in problem for problem in problems),
    problems,
)


def symlinked_artifact(_baseline, perturbed):
    target = (
        perturbed / "files" / "buildcrab-hello-1.0-1.1.noarch.rpm"
    )
    target.unlink()
    target.symlink_to("/etc/hostname")


_package, problems = run_pair(symlinked_artifact)
check(
    "symlinked artifact diffs",
    any("not a regular file" in problem for problem in problems),
    problems,
)


def empty_artifact(_baseline, perturbed):
    target = (
        perturbed / "files" / "buildcrab-hello-1.0-1.1.noarch.rpm"
    )
    target.write_bytes(b"")


_package, problems = run_pair(empty_artifact)
check(
    "empty artifact diffs",
    any("is empty" in problem for problem in problems),
    problems,
)


def missing_record(_baseline, perturbed):
    os.remove(perturbed / "repro-env.json")


_package, problems = run_pair(missing_record)
check(
    "missing repro record diffs",
    any("repro-env.json unreadable" in problem for problem in problems),
    problems,
)


def bad_backend(_baseline, perturbed):
    record = json.loads((perturbed / "repro-env.json").read_text())
    record["backend"] = "nosuchbackend"
    (perturbed / "repro-env.json").write_text(json.dumps(record) + "\n")


_package, problems = run_pair(bad_backend)
check(
    "unmodelled backend refuses",
    any("not modelled" in problem for problem in problems),
    problems,
)


_package, problems = run_pair(
    artifacts={"_statistics": b"<statistics/>"},
    result="unresolvable",
)
check(
    "unresolvable shape clean without artifacts",
    problems == [],
    problems,
)

def wrong_buildtime(_baseline, perturbed):
    for meta in (perturbed / "rpm").glob("*.meta"):
        meta.write_text(
            meta.read_text().replace(
                f"BUILDTIME {EPOCH}", f"BUILDTIME {EPOCH + 60}"
            )
        )


_package, problems = run_pair(wrong_buildtime)
check(
    "declared epoch verified in-artifact",
    any("BUILDTIME" in problem for problem in problems),
    problems,
)


def description_buildhost(_baseline, perturbed):
    for meta in (perturbed / "rpm").glob("*.meta"):
        meta.write_text(
            "DESCRIPTION\nBUILDHOST description-line\n"
            + meta.read_text()
        )
    for meta in (_baseline / "rpm").glob("*.meta"):
        meta.write_text(
            "DESCRIPTION\nBUILDHOST description-line\n"
            + meta.read_text()
        )


_package, problems = run_pair(description_buildhost)
check(
    "description BUILDHOST line is evidence, not profile",
    problems == [],
    problems,
)


def missing_meta(_baseline, perturbed):
    for meta in (perturbed / "rpm").glob("*.meta"):
        meta.unlink()


_package, problems = run_pair(missing_meta)
check(
    "missing rpm meta diffs",
    any("rpm meta missing" in problem for problem in problems),
    problems,
)


def old_epoch(_baseline, perturbed):
    record = json.loads((perturbed / "repro-env.json").read_text())
    record["epoch"] = 400000000
    (perturbed / "repro-env.json").write_text(json.dumps(record) + "\n")


_package, problems = run_pair(old_epoch)
check(
    "epoch outside modelled window refuses",
    any("epoch is implausible" in problem for problem in problems),
    problems,
)

_package, problems = run_pair(
    artifacts={"_statistics": b"<statistics/>"}
)
check(
    "succeeded without artifact diffs",
    any("carries no artifact" in problem for problem in problems),
    problems,
)

# Manifest bytes are canonical: same snapshot, same bytes,
# and no ambient outer value leaks into them.
root = tempfile.mkdtemp(prefix="repro-gate-test-")
try:
    baseline = snapshot(root, "baseline")
    value, _package, problems = gate.manifest(baseline)
    check("manifest builds", problems == [] and value is not None, problems)
    rendered = gate.manifest_bytes(value)
    check(
        "manifest canonical and ambient-free",
        rendered == gate.manifest_bytes(value)
        and b"Pacific" not in rendered
        and b"1767225600" not in rendered
        and rendered.endswith(b"\n"),
        rendered,
    )
    cli = subprocess.run(
        [sys.executable, str(HERE / "repro-gate.py"),
         "--manifest", str(baseline)],
        capture_output=True,
        text=True,
        check=False,
    )
    check(
        "manifest CLI prints canonical bytes",
        cli.returncode == 0 and cli.stdout.encode() == rendered,
        cli,
    )
    perturbed = snapshot(root, "perturbed")
    cli = subprocess.run(
        [sys.executable, str(HERE / "repro-gate.py"),
         str(baseline), str(perturbed)],
        capture_output=True,
        text=True,
        check=False,
    )
    check(
        "gate CLI clean verdict",
        cli.returncode == 0
        and cli.stdout.startswith(
            "repro: buildcrab-hello: clean (manifest sha256 "
        ),
        cli,
    )
    cli = subprocess.run(
        [sys.executable, str(HERE / "repro-gate.py"), str(baseline)],
        capture_output=True,
        text=True,
        check=False,
    )
    check("usage error exits 2", cli.returncode == 2, cli)
    empty_root = Path(root) / "empty"
    empty_a = snapshot(
        empty_root, "baseline",
        artifacts={"_statistics": b"<statistics/>"},
        result="unresolvable",
    )
    empty_b = snapshot(
        empty_root, "perturbed",
        artifacts={"_statistics": b"<statistics/>"},
        result="unresolvable",
    )
    cli = subprocess.run(
        [sys.executable, str(HERE / "repro-gate.py"),
         str(empty_a), str(empty_b)],
        capture_output=True,
        text=True,
        check=False,
    )
    check(
        "artifact-less verdict labelled not claimed",
        cli.returncode == 0 and "not claimed" in cli.stdout
        and "clean" not in cli.stdout,
        cli,
    )
finally:
    shutil.rmtree(root, ignore_errors=True)

def unperturbed_hostname(_baseline, perturbed):
    record = json.loads((perturbed / "repro-env.json").read_text())
    record["outer"]["hostname"] = "repro-baseline"
    (perturbed / "repro-env.json").write_text(json.dumps(record) + "\n")


_package, problems = run_pair(unperturbed_hostname)
check(
    "unperturbed hostname refuses",
    any("hostname is not perturbed" in p for p in problems),
    problems,
)


def unmodelled_hostname(_baseline, perturbed):
    record = json.loads((perturbed / "repro-env.json").read_text())
    record["outer"]["hostname"] = "Bad_Host!"
    (perturbed / "repro-env.json").write_text(json.dumps(record) + "\n")


_package, problems = run_pair(unmodelled_hostname)
check(
    "unmodelled hostname refuses",
    any("hostname is not a modelled" in p for p in problems),
    problems,
)


def unperturbed_uid_gid(_baseline, perturbed):
    record = json.loads((perturbed / "repro-env.json").read_text())
    record["outer"]["uid_gid"] = "399:399"
    (perturbed / "repro-env.json").write_text(json.dumps(record) + "\n")


_package, problems = run_pair(unperturbed_uid_gid)
check(
    "unperturbed uid_gid refuses",
    problems
    == ["outer uid_gid is not perturbed: '399:399' in both arms"],
    problems,
)


for malformed in ("0:1000", "1000:0", "1000", "01000:1000",
                  "1000:1000:1000", ""):
    def malformed_uid_gid(_baseline, perturbed, value=malformed):
        record = json.loads(
            (perturbed / "repro-env.json").read_text()
        )
        record["outer"]["uid_gid"] = value
        (perturbed / "repro-env.json").write_text(
            json.dumps(record) + "\n"
        )

    _package, problems = run_pair(malformed_uid_gid)
    check(
        f"malformed uid_gid {malformed!r} refuses",
        any("uid_gid" in p for p in problems),
        problems,
    )


if FAILURES:
    print(f"{len(FAILURES)} failures: {FAILURES}")
    sys.exit(1)

print("all repro-gate tests passed")
