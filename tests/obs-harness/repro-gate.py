#!/usr/bin/env python3
"""Perturbed-rerun reproducibility gate for corpus snapshots.

Usage:
    repro-gate.py <baseline-snapshot> <perturbed-snapshot>
    repro-gate.py --manifest <snapshot>

A snapshot is the run-harness.sh layout (result.json,
binaries.txt, files/<name>) plus repro-env.json, the
declared-input and outer-environment record run-harness
writes per arm in repro mode:

    {"package": ..., "backend": ..., "epoch": ...,
     "profile": {name: value, ...},
     "outer": {"wall_time": ..., "timezone": ...,
               "locale": ..., "tmpdir": ..., "umask": ...,
               "junk_env": ..., "home": ...,
               "cpu_affinity": ..., "build_path": ...,
               "dir_order": ..., "hostname": ...,
               "uid_gid": ..., "payload_dir_order": ...}}

The gate builds one canonical manifest per snapshot --
package, backend, epoch, profile, result, and every
artifact path with its SHA-256 and size, sorted bytewise,
no ambient values -- and requires the two manifests to be
byte-identical with zero normalization. Parity waivers
never apply here: a differing scheduler stamp, buildhost,
buildtime, or payload mtime is inside the artifact bytes
and diffs. Run records (_statistics, _buildenv,
_buildinfo, _ccache.tar, rpmlint.log) are not artifacts:
their presence is checked, their content never hashed.

Identical declared inputs are required (package, backend,
epoch, profile, result) and every modelled outer dimension
must actually differ between the arms, wall time strictly
later on the rerun: an unperturbed rerun proves nothing
and refuses instead of passing. The build uid/gid is
perturbed through the capture shim, which rewrites the
engine argv --uid (adding it and stripping
--norootforbuild when bs_worker passed only that) on
well-formed build invocations in repro mode; lifecycle
calls, every other shape, and every non-repro arm
delegate verbatim, and the capture records both argv
and argv-delegated. The driver verifies each build
capture's delegated argv carries exactly the declared
pair on every --uid token and no --norootforbuild
outside a --kiwi-parameter value before this gate
judges the snapshots, so the declared pair is observed
evidence, not assertion. HOME, CPU
affinity (the pinned CPU count must differ, not
only which CPUs), the worker build-root path, the
statedir/build symlink creation order (readdir order of
that directory), and the worker hostname (the worker id
is held stable across arms, so no stale registration
remains) are perturbed and judged like the other
dimensions. Payload directory order inside the
build root perturbs through the engine executor
(BUILDCRAB_PAYLOAD_DIR_ORDER=reverse recreates every
payload directory's entries in reverse readdir order
before the first build step, refusing when no
directory actually reorders); the driver verifies
each build capture's recorded environment carries
exactly the declared value before this gate judges
the snapshots, so that declaration is observed
evidence too. The
matched-profile comparator judges buildhost/buildtime/
payload mtimes exact instead. The declared epoch/profile
are operator assertions, so for rpm they are also verified
in-artifact: every rpm meta must carry BUILDHOST
`reproducible` and BUILDTIME at the declared epoch, or
byte-identical arms built at another epoch would gate
clean. The other backends carry no in-artifact epoch
evidence in the snapshot, so their declaration stays
asserted, bounded by the artifact-byte identity. A package with no artifacts
(failed/unresolvable corpus shapes) is labelled not
claimed, never clean evidence. Malformed evidence in
either arm is a difference, never a pass.

Exit 0 when clean, 1 with one `repro: <package>: ...`
line per difference otherwise, 2 on usage error.
"""

import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

RUN_RECORDS = {
    "_statistics",
    "_buildenv",
    "_buildinfo",
    "_ccache.tar",
    "rpmlint.log",
}
OUTER_DIMENSIONS = (
    "wall_time",
    "timezone",
    "locale",
    "tmpdir",
    "umask",
    "junk_env",
    "home",
    "cpu_affinity",
    "build_path",
    "dir_order",
    "hostname",
    "uid_gid",
    "payload_dir_order",
)
# One modelled epoch window with the comparator and
# run-harness: a declared epoch or wall time outside
# it is unmodelled evidence, never a clean gate.
EPOCH_MIN = 1_577_836_800
EPOCH_MAX = 4_102_444_800
PACKAGE_RE = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._+-]*(:[A-Za-z0-9][A-Za-z0-9._+-]*)?"
)
BACKENDS = {
    "rpm",
    "deb",
    "arch",
    "flatpak",
    "apk",
    "kiwi",
    "preinstallimage",
    "docker",
    "productcompose",
}
RESULTS = {"succeeded", "failed", "unresolvable"}


def _printable(value, limit=256):
    return (
        isinstance(value, str)
        and 0 < len(value) <= limit
        and value == value.strip()
        and all(0x20 <= ord(char) < 0x7F for char in value)
    )


def _safe_name(name):
    return (
        isinstance(name, str)
        and bool(name)
        and not name.startswith("/")
        and "\\" not in name
        and all(part not in ("", ".", "..") for part in name.split("/"))
        and all(0x20 <= ord(char) < 0x7F for char in name)
    )


def _read_json(path, label, problems):
    try:
        info = os.lstat(path)
    except OSError as error:
        problems.append(f"{label} unreadable: {error.strerror or error}")
        return None
    if not stat.S_ISREG(info.st_mode):
        problems.append(f"{label} is not a regular file")
        return None
    try:
        value = json.loads(path.read_bytes())
    except (OSError, ValueError) as error:
        problems.append(f"{label} is not valid JSON: {error!r}")
        return None
    if not isinstance(value, dict):
        problems.append(f"{label} is not a JSON object")
        return None
    return value


def _declared(snapshot, label, problems):
    """Validated declared inputs + outer record, or None."""
    record = _read_json(
        snapshot / "repro-env.json", f"{label} repro-env.json", problems
    )
    if record is None:
        return None
    if set(record) != {"package", "backend", "epoch", "profile", "outer"}:
        problems.append(
            f"{label} repro-env.json keys are not the modelled set: "
            f"{sorted(record)!r}"
        )
        return None
    package, backend = record["package"], record["backend"]
    epoch, profile, outer = record["epoch"], record["profile"], record["outer"]
    if not isinstance(package, str) or not PACKAGE_RE.fullmatch(package):
        problems.append(f"{label} repro package is implausible: {package!r}")
        return None
    if backend not in BACKENDS:
        problems.append(f"{label} repro backend is not modelled: {backend!r}")
        return None
    if (
        not isinstance(epoch, int)
        or isinstance(epoch, bool)
        or not EPOCH_MIN <= epoch <= EPOCH_MAX
    ):
        problems.append(f"{label} repro epoch is implausible: {epoch!r}")
        return None
    if (
        not isinstance(profile, dict)
        or not profile
        or not all(_printable(key, 64) for key in profile)
        or not all(_printable(value) for value in profile.values())
    ):
        problems.append(f"{label} repro profile is implausible: {profile!r}")
        return None
    if not isinstance(outer, dict) or set(outer) != set(OUTER_DIMENSIONS):
        keys = sorted(outer) if isinstance(outer, dict) else outer
        problems.append(
            f"{label} repro outer dimensions are not the modelled set: "
            f"{keys!r}"
        )
        return None
    wall = outer["wall_time"]
    if (
        not isinstance(wall, int)
        or isinstance(wall, bool)
        or not EPOCH_MIN <= wall <= EPOCH_MAX
    ):
        problems.append(f"{label} repro wall_time is implausible: {wall!r}")
        return None
    for dimension in OUTER_DIMENSIONS[1:]:
        if not _printable(outer[dimension]):
            problems.append(
                f"{label} repro outer {dimension} is implausible: "
                f"{outer[dimension]!r}"
            )
            return None
    for dimension in ("home", "build_path"):
        if not re.fullmatch(
            r"/[A-Za-z0-9._+/-]*[A-Za-z0-9._+-]", outer[dimension]
        ) or "//" in outer[dimension] or "/." in outer[dimension]:
            problems.append(
                f"{label} repro outer {dimension} is not an "
                f"absolute modelled path: {outer[dimension]!r}"
            )
            return None
    # Canonical numeric IDs only: taskset reads 0,00 as the
    # single CPU 0, so an alias must refuse here rather than
    # count as a second CPU. Deduplicate by numeric value.
    cpu_ids = outer["cpu_affinity"].split(",")
    if not re.fullmatch(
        r"(0|[1-9][0-9]*)(,(0|[1-9][0-9]*))*", outer["cpu_affinity"]
    ) or len({int(cpu) for cpu in cpu_ids}) != len(cpu_ids):
        problems.append(
            f"{label} repro outer cpu_affinity is not a CPU "
            f"list: {outer['cpu_affinity']!r}"
        )
        return None
    if not re.fullmatch(
        r"[a-z0-9]([a-z0-9-]*[a-z0-9])?", outer["hostname"]
    ):
        problems.append(
            f"{label} repro outer hostname is not a modelled "
            f"hostname: {outer['hostname']!r}"
        )
        return None
    if not re.fullmatch(
        r"[1-9][0-9]*:[1-9][0-9]*", outer["uid_gid"]
    ):
        problems.append(
            f"{label} repro outer uid_gid is not a "
            f"uid:gid pair: {outer['uid_gid']!r}"
        )
        return None
    if outer["payload_dir_order"] not in ("stock", "reverse"):
        problems.append(
            f"{label} repro outer payload_dir_order is not modelled: "
            f"{outer['payload_dir_order']!r}"
        )
        return None
    if outer["dir_order"] not in ("sorted", "reverse"):
        problems.append(
            f"{label} repro outer dir_order is not modelled: "
            f"{outer['dir_order']!r}"
        )
        return None
    if not re.fullmatch(r"0[0-7]{3}", outer["umask"]):
        problems.append(
            f"{label} repro outer umask is not an octal mask: "
            f"{outer['umask']!r}"
        )
        return None
    return record


def _listed(snapshot, label, problems):
    path = snapshot / "binaries.txt"
    try:
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode):
            raise OSError("not a regular file")
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        problems.append(f"{label} binaries.txt unreadable: {error!r}")
        return None
    names = text.splitlines()
    if text != "".join(f"{name}\n" for name in names):
        problems.append(f"{label} binaries.txt is not newline-terminated rows")
        return None
    if names != sorted(set(names)):
        problems.append(f"{label} binaries.txt is not sorted and unique")
        return None
    for name in names:
        if not _safe_name(name):
            problems.append(f"{label} binary name is unsafe: {name!r}")
            return None
    return names


def _files_on_disk(snapshot, label, problems):
    """Every regular file under files/, relative paths.

    Enumeration is owned (scandir): a symlink, non-regular
    entry, or unreadable directory is a difference, never
    silently skipped evidence.
    """
    root = snapshot / "files"
    found = {}

    def walk(directory, prefix):
        try:
            with os.scandir(directory) as entries:
                entries = sorted(entries, key=lambda entry: entry.name)
        except OSError as error:
            problems.append(
                f"{label} files{prefix} unreadable: "
                f"{error.strerror or error}"
            )
            return
        for entry in entries:
            relative = f"{prefix}/{entry.name}" if prefix else entry.name
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError as error:
                problems.append(
                    f"{label} file {relative!r} unreadable: "
                    f"{error.strerror or error}"
                )
                continue
            if stat.S_ISDIR(info.st_mode):
                walk(Path(entry.path), relative)
            elif stat.S_ISREG(info.st_mode):
                found[relative] = Path(entry.path)
            else:
                problems.append(
                    f"{label} file {relative!r} is not a regular file"
                )

    try:
        info = os.lstat(root)
    except OSError:
        # No files/ at all: only an arm listing nothing can
        # be judged, and _listed decides that below.
        return found
    if not stat.S_ISDIR(info.st_mode):
        problems.append(f"{label} files is not a directory")
        return found
    walk(root, "")
    return found


def _hash_file(path):
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def manifest(snapshot, label="snapshot"):
    """(manifest dict or None, package, problems)."""
    snapshot = Path(snapshot)
    problems = []
    declared = _declared(snapshot, label, problems)
    result = _read_json(
        snapshot / "result.json", f"{label} result.json", problems
    )
    listed = _listed(snapshot, label, problems)
    on_disk = _files_on_disk(snapshot, label, problems)
    package = None
    if declared is not None:
        package = declared["package"]
    if result is not None:
        if package is None and isinstance(result.get("package"), str):
            package = result["package"]
        if declared is not None and result.get("package") != package:
            problems.append(
                f"{label} result package does not name the declared "
                f"package {package!r}: {result.get('package')!r}"
            )
        if result.get("result_code") not in RESULTS:
            problems.append(
                f"{label} result_code is not claimable: "
                f"{result.get('result_code')!r}"
            )
    if declared is None or result is None or listed is None:
        return None, package or "?", problems
    for name in listed:
        if name not in on_disk:
            problems.append(
                f"{label} binary {name!r} listed but not downloaded"
            )
    for name in sorted(set(on_disk) - set(listed)):
        problems.append(f"{label} file {name!r} downloaded but not listed")
    artifacts = []
    for name in listed:
        if name in RUN_RECORDS or name not in on_disk:
            continue
        try:
            sha256, size = _hash_file(on_disk[name])
        except OSError as error:
            problems.append(
                f"{label} artifact {name!r} unreadable: "
                f"{error.strerror or error}"
            )
            continue
        if size == 0:
            problems.append(f"{label} artifact {name!r} is empty")
            continue
        artifacts.append({"path": name, "sha256": sha256, "size": size})
    if declared["backend"] == "rpm":
        for artifact in artifacts:
            name = artifact["path"]
            if not name.endswith(".rpm"):
                continue
            meta_path = snapshot / "rpm" / f"{name}.meta"
            try:
                info = os.lstat(meta_path)
                if not stat.S_ISREG(info.st_mode):
                    raise OSError("not a regular file")
                meta_lines = meta_path.read_text(
                    encoding="utf-8").splitlines()
            except (OSError, UnicodeDecodeError) as error:
                problems.append(
                    f"{label} rpm meta missing for {name!r}: "
                    f"{error!r}"
                )
                continue
            # Only the modelled head pair, in position
            # after PAYLOADFLAGS as the comparator parses
            # it: a BUILDHOST/BUILDTIME line elsewhere
            # (description, changelog, scriptlet) is
            # evidence inside the artifact bytes, already
            # judged by manifest identity.
            hosts = []
            times = []
            for index in range(len(meta_lines) - 4):
                if (
                    meta_lines[index].startswith("PAYLOADFORMAT ")
                    and meta_lines[index + 1].startswith(
                        "PAYLOADCOMPRESSOR ")
                    and meta_lines[index + 2].startswith(
                        "PAYLOADFLAGS ")
                    and meta_lines[index + 3].startswith(
                        "BUILDHOST ")
                    and meta_lines[index + 4].startswith(
                        "BUILDTIME ")
                ):
                    hosts = [meta_lines[index + 3][len("BUILDHOST "):]]
                    times = [meta_lines[index + 4][len("BUILDTIME "):]]
                    break
            if hosts != ["reproducible"]:
                problems.append(
                    f"{label} BUILDHOST for {name!r} is not the "
                    f"declared profile value 'reproducible': "
                    f"{hosts!r}"
                )
            if times != [str(declared["epoch"])]:
                problems.append(
                    f"{label} BUILDTIME for {name!r} is not the "
                    f"declared epoch {declared['epoch']}: "
                    f"{times!r}"
                )
    if result.get("result_code") == "succeeded" and not artifacts:
        problems.append(f"{label} succeeded but carries no artifact")
    if problems:
        return None, package, problems
    return (
        {
            "version": 1,
            "package": package,
            "backend": declared["backend"],
            "epoch": declared["epoch"],
            "profile": declared["profile"],
            "result": result["result_code"],
            "artifacts": artifacts,
        },
        package,
        problems,
    )


def manifest_bytes(value):
    """Canonical manifest bytes: the byte-identical claim."""
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def compare(baseline, perturbed):
    """(package, differences); empty differences is clean."""
    declared = {}
    for label, snapshot in (
        ("baseline", baseline),
        ("perturbed", perturbed),
    ):
        declared[label] = _declared(Path(snapshot), label, [])
    base, package, base_problems = manifest(baseline, "baseline")
    rerun, rerun_package, rerun_problems = manifest(perturbed, "perturbed")
    problems = base_problems + rerun_problems
    if package == "?" and rerun_package != "?":
        package = rerun_package
    # Perturbation is judged on the records even when an
    # artifact diff already fails the gate: identical outer
    # environments are the false-evidence shape and must be
    # named, not hidden behind the artifact difference.
    if declared["baseline"] is not None and declared["perturbed"] is not None:
        outer_a = declared["baseline"]["outer"]
        outer_b = declared["perturbed"]["outer"]
        for dimension in OUTER_DIMENSIONS:
            if outer_a[dimension] == outer_b[dimension]:
                problems.append(
                    f"outer {dimension} is not perturbed: "
                    f"{outer_a[dimension]!r} in both arms"
                )
        if len({int(cpu) for cpu in outer_a["cpu_affinity"].split(",")}) == len(
            {int(cpu) for cpu in outer_b["cpu_affinity"].split(",")}
        ):
            problems.append(
                "outer cpu_affinity count is not perturbed: "
                f"{outer_a['cpu_affinity']!r} -> "
                f"{outer_b['cpu_affinity']!r} pins the same "
                "number of CPUs"
            )
        if outer_b["wall_time"] <= outer_a["wall_time"]:
            problems.append(
                "perturbed wall_time is not later than baseline: "
                f"{outer_a['wall_time']} -> {outer_b['wall_time']}"
            )
    if base is None or rerun is None:
        return package, problems
    if manifest_bytes(base) == manifest_bytes(rerun):
        return package, problems
    for field in ("package", "backend", "epoch", "profile", "result"):
        if base[field] != rerun[field]:
            problems.append(
                f"declared {field} differs: baseline {base[field]!r} "
                f"perturbed {rerun[field]!r}"
            )
    mine = {artifact["path"]: artifact for artifact in base["artifacts"]}
    theirs = {artifact["path"]: artifact for artifact in rerun["artifacts"]}
    differing = [
        path
        for path in sorted(set(mine) | set(theirs))
        if mine.get(path) != theirs.get(path)
    ]
    if differing:
        first = differing[0]
        problems.append(
            f"manifests differ; first differing artifact {first!r}: "
            f"baseline {mine.get(first)!r} perturbed {theirs.get(first)!r}"
        )
        if len(differing) > 1:
            problems.append(
                f"{len(differing)} artifacts differ in total: {differing!r}"
            )
    elif not any("declared" in problem for problem in problems):
        problems.append("manifests differ with no differing artifact")
    return package, problems


def main(argv):
    if len(argv) == 3 and argv[1] == "--manifest":
        value, package, problems = manifest(argv[2])
        for problem in problems:
            print(f"repro: {package}: {problem}")
        if value is None:
            return 1
        sys.stdout.write(manifest_bytes(value).decode("utf-8"))
        return 0
    if len(argv) != 3:
        print(
            "usage: repro-gate.py <baseline-snapshot> "
            "<perturbed-snapshot>",
            file=sys.stderr,
        )
        return 2
    try:
        package, problems = compare(argv[1], argv[2])
    except Exception as error:  # noqa: BLE001 - verdict, never a crash
        print(f"repro: ?: gate failed on malformed evidence: {error!r}")
        return 1
    for problem in problems:
        print(f"repro: {package}: {problem}")
    if problems:
        return 1
    value, _package, _problems = manifest(argv[1], "baseline")
    if not value["artifacts"]:
        # Failed/unresolvable corpus shapes reproduce no
        # artifact: label the verdict, never count it as
        # clean reproducibility evidence.
        print(
            f"repro: {package}: no artifacts "
            f"(result {value['result']}); not claimed"
        )
        return 0
    digest = hashlib.sha256(manifest_bytes(value)).hexdigest()
    print(f"repro: {package}: clean (manifest sha256 {digest})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
