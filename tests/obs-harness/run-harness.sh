#!/usr/bin/env bash
# Drive the OBS harness dual-run and compare the arms: the CI
# entry point, usable locally with the same tiers.
#
#   bash run-harness.sh smoke        # rpm, 3 tiny packages
#   bash run-harness.sh full         # rpm whole corpus
#   bash run-harness.sh smoke deb    # deb/arch/flatpak smoke
#   bash run-harness.sh full arch    # local promotion tier
#
# The backend argument defaults to rpm. Apk is parked
# (setuid abuild-apk vs no-new-privileges) and refused by
# name. Each backend builds in its own OBS project with the
# same package names; snapshots land under dualrun/<arm>/
# <package>/ as before, so run one backend at a time and
# read its report before the next overwrites it.
#
# Smoke is the CI tier (every PR/push): three tiny packages
# covering the success, failure, and no-dispatch shapes, proving
# harness wiring and comparison in minutes. Full is the local
# promotion-evidence tier: run on demand or nightly on a local
# box (parallel cargo build, warm download-on-demand and
# container caches), never in CI. Neither tier is opt-in: a
# tier that cannot run fails, it never skips. Both write
# dualrun/dualrun-report.txt, the diff report artifact.
#
# The same corpus runs sequentially on the same instance at the
# same source revision: first the stock arm (capture shim
# delegating to /usr/lib/build/build), then the engine arm (the
# same shim delegating to the buildcrab binary built from this
# tree and copied into the harness mount). The shim records each
# invocation's argv and exit code verbatim, because the OBS API
# exposes neither. After each package reaches a terminal result
# the driver snapshots the OBS-visible evidence (result, job
# code, recorded exit, binary list with sizes/mtimes,
# downloaded binaries, per-format metadata and payload
# evidence, log) under
# dualrun/<arm>/<package>/, and dualrun-compare.py asserts the
# two arms agree. The stock arm additionally asserts the corpus
# baseline shape, so a broken baseline fails as a baseline, not
# as an engine difference. The engine arm asserts nothing about
# its own outcome: every package is attempted and snapshotted,
# and all differences are reported together at the end, so one
# engine blocker cannot hide the rest of the corpus. That
# contract covers every per-package step, not only the
# comparison: a snapshot, rebuild, wait, capture, or shape
# failure for one package is recorded (PACKAGE_FAILURES, the
# stock baseline count, or a snapshot the comparator diffs)
# and the corpus continues; only failures before any package
# evidence exists (engine binary, tooling) abort the run.
#
# No format is claimed, so the engine refuses builds at
# init. The comparison assertions are the claim gate; they are
# not weakened to pass on an unclaimed format.
#
# Every dispatched package gates on a job dispatched for that
# arm, never on a result a previous run left behind: stand-up
# recreates the worker with the arm's engine, the driver
# snapshots the latest job-history endtime and the capture set,
# requests a rebuild, and accepts the terminal result only once
# a newer job-history entry and a new capture for the package's
# recipe exist. An identical rebuild records an `unchanged`
# job-history entry and a `succeeded` result, so warm reruns
# prove dispatch the same way fresh instances do. A snapshot
# that cannot be taken (transport, HTTP or parse failure) fails
# before the rebuild is requested: only a successful empty
# history may baseline at endtime 0, never a failed lookup, or
# the previous arm's job would pass as fresh.
#
# Environment is stand-up.sh's (GEECTL_DIR, HARNESS_STATE,
# COMPOSE, FRONTEND_PORT, COMPOSE_PROJECT_NAME).
# WAIT_TIMEOUT_SECONDS bounds each wait for terminal build
# states; WAIT_POLL_SECONDS is the poll interval. BUILD_ENGINE
# and ENGINE_TARGET are set explicitly per arm and any inherited
# values are ignored, so the stock arm stays stock. The engine
# binary is built with cargo from this tree; BUILDCRAB_BIN
# overrides it with a prebuilt binary to copy instead.
set -euo pipefail

TIER="${1:-smoke}"
BACKEND="${2:-rpm}"
HARNESS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACKAGES=()
# shellcheck disable=SC1091 # corpus.sh beside this script
. "$HARNESS_DIR/corpus.sh"
case "$(backend_status "$BACKEND")" in
    ok) ;;
    parked)
        echo "run-harness: backend apk is parked (setuid abuild-apk vs no-new-privileges); refusing" >&2
        exit 1
        ;;
    *)
        echo "usage: run-harness.sh [smoke|full] [rpm|deb|arch|flatpak]" >&2
        exit 1
        ;;
esac
if ! tier_packages "$BACKEND" "$TIER"; then
    echo "usage: run-harness.sh [smoke|full] [rpm|deb|arch|flatpak]" >&2
    exit 1
fi
FRONTEND_PORT="${FRONTEND_PORT:-3000}"
BASE_URL="http://127.0.0.1:$FRONTEND_PORT"
PROJECT="$(backend_project "$BACKEND")"
REPO="standard"
ARCH="${FIXTURE_ARCH:-x86_64}"
WAIT_TIMEOUT_SECONDS="${WAIT_TIMEOUT_SECONDS:-2700}"
WAIT_POLL_SECONDS="${WAIT_POLL_SECONDS:-15}"
for timeout_name in WAIT_TIMEOUT_SECONDS WAIT_POLL_SECONDS; do
    if ! canonical_timeout "${!timeout_name}"; then
        echo "$timeout_name must be a positive integer: got '${!timeout_name}'" >&2
        exit 1
    fi
done
COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-buildcrab-stage2}"
COMPOSE="${COMPOSE:-podman compose}"
ENGINE="${ENGINE:-$(basename "${COMPOSE%% *}")}"
# OBS development bootstrap admin (published dev default, ephemeral
# loopback instance only; never a real credential).
auth=(-u "Admin:opensuse")

diagnostics() {
    echo "--- harness diagnostics ---" >&2
    curl -sS "${auth[@]}" "$BASE_URL/build/$PROJECT/_result" >&2 || true
    echo >&2
    for svc in backend worker; do
        echo "--- $svc log (tail) ---" >&2
        "$ENGINE" logs --tail 40 "$COMPOSE_PROJECT_NAME-$svc-1" >&2 2>&1 || true
    done
}

fail() {
    echo "run-harness: $*" >&2
    diagnostics
    exit 1
}

expected_result() {
    # The corpus baseline shape the stock arm must reproduce,
    # single-sourced in corpus.sh.
    corpus_expected_result "$1"
}

obs_xml() {
    # $1 = mode, $2 = package (result-code/latest-job modes)
    # or expected dependency (buildinfo-error mode);
    # XML on stdin, extracted value on stdout. Parses the
    # complete document with a real XML parser and validates
    # the root and every entry it reads: a truncated or
    # otherwise malformed HTTP-success body is a parse failure
    # (nonzero), never partial evidence. Prefix/substring
    # matching accepted "<jobhistlist>" alone as an empty
    # history, letting one arm claim the other's job.
    # Program on fd 3: stdin stays the XML document.
    python3 /dev/fd/3 "$1" "${2:-}" 3<<'PYEOF'
import re
import sys
import xml.etree.ElementTree as ET

mode, package = sys.argv[1], sys.argv[2]
data = sys.stdin.buffer.read()
if b"<!DOCTYPE" in data:
    sys.exit(1)
try:
    root = ET.fromstring(data)
except ET.ParseError:
    sys.exit(1)

if mode == "result-code":
    if root.tag != "resultlist":
        sys.exit(1)
    for status in root.iter("status"):
        if status.get("package") == package:
            code = status.get("code") or ""
            if not re.fullmatch(r"[a-z]+", code):
                sys.exit(1)
            print(code)
            break
elif mode == "latest-job":
    if root.tag != "jobhistlist":
        sys.exit(1)
    jobs = []
    for entry in root:
        # Every entry must parse; one that does not could be
        # the newest job, so the snapshot is unusable.
        if entry.tag != "jobhist" or entry.get("package") != package:
            sys.exit(1)
        endtime = entry.get("endtime") or ""
        code = entry.get("code") or ""
        if (
            not re.fullmatch(r"[0-9]+", endtime)
            or len(endtime) > 20
            or not re.fullmatch(r"[a-z]+", code)
        ):
            sys.exit(1)
        jobs.append((int(endtime), code))
    if jobs:
        endtime, code = max(jobs)
        print(f"{endtime} {code}")
elif mode == "binaries":
    if root.tag != "binarylist":
        sys.exit(1)
    rows = []
    for binary in root:
        if binary.tag != "binary":
            sys.exit(1)
        filename = binary.get("filename") or ""
        size = binary.get("size") or ""
        mtime = binary.get("mtime") or ""
        # A filename that escapes the snapshot or carries
        # tab/newline would corrupt the tsv evidence; the
        # whole list is then a failed fetch, recorded as such.
        if (
            not filename
            or filename.startswith("/")
            or any(ord(c) < 0x20 or ord(c) == 0x7F for c in filename)
            or any(part in ("", ".", "..") for part in filename.split("/"))
            or not re.fullmatch(r"[0-9]+", size)
            or not re.fullmatch(r"[0-9]+", mtime)
            or len(size) > 20
            or len(mtime) > 20
        ):
            sys.exit(1)
        rows.append(f"{filename}\t{size}\t{mtime}")
    print("\n".join(rows))
elif mode == "buildinfo-error":
    if root.tag != "buildinfo" or not package:
        sys.exit(1)
    # The expected capability must be the exact missing
    # capability in the scheduler diagnostic, not an occurrence
    # anywhere in the error: a substring match also accepts a
    # different dependency sharing the name as a prefix
    # ("nothing provides <dep>-devel") and the dependent
    # package ("nothing provides libfoo needed by <dep>").
    # Anything outside this diagnostic shape fails closed.
    diagnostic = re.compile(
        r"nothing provides " + re.escape(package)
        + r"(?: needed by \S.*)?"
    )
    errors = [
        " ".join("".join(error.itertext()).split())
        for error in root.iter("error")
    ]
    # The error set must be exactly the expected diagnostic:
    # an additional missing dependency is baseline drift, not
    # the control failure this package exists to pin.
    if len(errors) == 1 and diagnostic.fullmatch(errors[0]):
        print(package)
    else:
        sys.exit(1)
else:
    sys.exit(1)
PYEOF
}

result_code() {
    # $1 = package; prints its status code, empty when absent or
    # the lookup fails. Callers treat empty as not-ready and fail
    # on their deadline, never as success.
    curl -fsS "${auth[@]}" "$BASE_URL/build/$PROJECT/_result" 2>/dev/null \
        | obs_xml result-code "$1" 2>/dev/null || true
}

latest_job() {
    # $1 = package; prints "<endtime> <code>" of its newest
    # job-history entry, empty when it has never completed a job.
    # Returns nonzero on transport, HTTP or parse failure, so a
    # failed lookup is never mistaken for an empty history.
    # Only a complete, valid jobhistlist document may baseline
    # as empty (see obs_xml).
    curl -fsS "${auth[@]}" \
        "$BASE_URL/build/$PROJECT/$REPO/$ARCH/_jobhistory?package=$1&limit=100" \
        2>/dev/null | obs_xml latest-job "$1" 2>/dev/null
}

snapshot_job_end() {
    # $1 = package; sets SNAPSHOT_END to the newest job-history
    # endtime, empty only for a successful empty history. A
    # failed snapshot fails the run before any rebuild request:
    # baselining at 0 on failure would let the previous arm's
    # job pass as this arm's fresh job.
    local job
    if ! job="$(latest_job "$1")"; then
        echo "run-harness: $1: job-history snapshot failed before rebuild request" >&2
        return 1
    fi
    SNAPSHOT_END="${job%% *}"
}

snapshot_captures() {
    # Sets CAPTURES_BEFORE to the capture directories present
    # now. A snapshot that cannot be taken fails before the
    # rebuild request, for the same reason as the job snapshot.
    CAPTURES_BEFORE="$(find "$HARNESS_DIR/captures" -mindepth 1 -maxdepth 1 -type d | sort)" \
        || { echo "run-harness: capture snapshot failed before rebuild request" >&2; return 1; }
}

request_rebuild() {
    # $1 = package.
    curl -fsS "${auth[@]}" -X POST \
        "$BASE_URL/build/$PROJECT?cmd=rebuild&package=$1&repository=$REPO&arch=$ARCH" \
        >/dev/null || { echo "run-harness: rebuild request for $1 failed" >&2; return 1; }
}

wait_result_present() {
    # $1 = package; the scheduler must know it before a rebuild
    # request or a job-history snapshot means anything.
    local pkg="$1" deadline=$((SECONDS + WAIT_TIMEOUT_SECONDS))
    while [ -z "$(result_code "$pkg")" ]; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            echo "run-harness: $pkg has no build result after ${WAIT_TIMEOUT_SECONDS}s" >&2
            return 1
        fi
        sleep "$WAIT_POLL_SECONDS"
    done
}

wait_terminal() {
    # $1 = package, $2 = job-history endtime snapshot taken
    # before the rebuild request. Sets TERM_RESULT and TERM_JOB
    # from the first terminal result backed by a newer
    # job-history entry; a stale terminal result from a previous
    # arm never passes. Any terminal shape is accepted here --
    # judging it is the stock baseline check's and the
    # comparator's job, so an engine failure is recorded and
    # compared instead of aborting the corpus.
    local pkg="$1" before="$2"
    local job job_end job_code code mismatches=0
    local deadline=$((SECONDS + WAIT_TIMEOUT_SECONDS))
    while true; do
        # A failed poll proves nothing and accepts nothing; the
        # deadline below is what fails the wait.
        job="$(latest_job "$pkg")" || job=""
        job_end="${job%% *}"
        job_code="${job##* }"
        code="$(result_code "$pkg")"
        if [ -n "$job" ] && [ "$job_end" -gt "$before" ]; then
            case "$code" in
                succeeded|failed|broken|disabled|excluded)
                    # Job history is written just before the
                    # status: a terminal result contradicting
                    # the fresh job is the previous arm's stale
                    # status in the lag window. Retry bounded,
                    # like unresolvable; a persistent
                    # contradiction is accepted and recorded so
                    # the comparator diffs it.
                    if { [ "$code" = succeeded ] && [ "$job_code" = failed ]; } \
                        || { [ "$code" = failed ] \
                            && { [ "$job_code" = succeeded ] \
                                || [ "$job_code" = unchanged ]; }; }; then
                        mismatches=$((mismatches + 1))
                        if [ "$mismatches" -lt 3 ]; then
                            sleep "$WAIT_POLL_SECONDS"
                            continue
                        fi
                    fi
                    echo "$pkg: $code (fresh job endtime $job_end, $job_code)"
                    TERM_RESULT="$code"
                    TERM_JOB="$job_code"
                    TERM_JOB_END="$job_end"
                    return 0
                    ;;
                unresolvable)
                    # Job history is written just before the
                    # status; give the status a few polls to
                    # catch up before calling this terminal.
                    mismatches=$((mismatches + 1))
                    if [ "$mismatches" -ge 3 ]; then
                        echo "$pkg: unresolvable after a fresh job ($job_code)"
                        TERM_RESULT="$code"
                        TERM_JOB="$job_code"
                        TERM_JOB_END="$job_end"
                        return 0
                    fi
                    ;;
                *)
                    mismatches=0
                    ;;
            esac
        fi
        if [ "$SECONDS" -ge "$deadline" ]; then
            # Record what was observed; the caller snapshots it
            # and the comparator diffs the non-terminal or
            # stale shape instead of the corpus aborting here.
            TERM_RESULT="$code"
            TERM_JOB="$job_code"
            TERM_JOB_END="$job_end"
            echo "run-harness: $pkg no fresh job within ${WAIT_TIMEOUT_SECONDS}s (result '${code:-absent}', latest job '${job:-none}', snapshot endtime $before)" >&2
            return 1
        fi
        sleep "$WAIT_POLL_SECONDS"
    done
}

wait_unresolvable() {
    # No job is dispatched for an unresolvable package, so there
    # is no job-history entry to gate on. The fresh proof is the
    # scheduler recomputing buildinfo on request and still
    # reporting the missing dependency, plus the result code,
    # after a rebuild request. The buildinfo body must parse
    # as a complete document whose error field names the exact
    # missing capability (obs_xml): a truncated body, or one
    # naming a different dependency or the dependent package,
    # is not evidence the scheduler recomputed the expected
    # failure.
    local pkg="buildcrab-unresolvable" code body mismatches=0
    local deadline=$((SECONDS + WAIT_TIMEOUT_SECONDS))
    TERM_RESULT=""
    TERM_JOB=""
    TERM_JOB_END=""
    wait_result_present "$pkg" || return 1
    request_rebuild "$pkg" || return 1
    while true; do
        code="$(result_code "$pkg")"
        body="$(curl -sS "${auth[@]}" \
            "$BASE_URL/build/$PROJECT/$REPO/$ARCH/$pkg/_buildinfo" \
            2>/dev/null)" || body=""
        if [ "$code" = unresolvable ] \
            && printf '%s' "$body" \
                | obs_xml buildinfo-error \
                    "$UNRESOLVABLE_DEP" >/dev/null 2>&1; then
            echo "$pkg: unresolvable (buildinfo names the missing dependency)"
            TERM_RESULT=unresolvable
            return 0
        fi
        case "$code" in
            succeeded|failed|broken|disabled|excluded)
                mismatches=$((mismatches + 1))
                if [ "$mismatches" -ge 2 ]; then
                    TERM_RESULT="$code"
                    echo "run-harness: $pkg reached $code, expected unresolvable" >&2
                    return 1
                fi
                ;;
        esac
        if [ "$SECONDS" -ge "$deadline" ]; then
            TERM_RESULT="$code"
            echo "run-harness: $pkg still '${code:-absent}' after ${WAIT_TIMEOUT_SECONDS}s, expected unresolvable with buildinfo naming $UNRESOLVABLE_DEP" >&2
            return 1
        fi
        sleep "$WAIT_POLL_SECONDS"
    done
}

find_capture() {
    # $1 = package, $2 = expected engine target. Sets
    # CAPTURE_DIR to the newest capture recorded since
    # snapshot_captures whose recipe is the package's spec and
    # whose target is this arm's engine, and CAPTURE_COUNT to
    # how many such captures exist (a retry records more than
    # one invocation; the newest backs the terminal result).
    # Fails when none exists: without a recorded invocation
    # there is no observed exit code to compare.
    local pkg="$1" want_target="$2" d recipe target f bad want_recipe
    want_recipe="$(backend_recipe "$BACKEND" "$pkg")"
    # The capture is written before bs_worker reports the job
    # end, so it exists by the terminal result; a short grace
    # covers filesystem visibility, not a second build wait.
    local grace="$WAIT_TIMEOUT_SECONDS"
    if [ "$grace" -gt 60 ]; then
        grace=60
    fi
    local deadline=$((SECONDS + grace))
    CAPTURE_DIR=""
    CAPTURE_COUNT=0
    CAPTURE_WRONG_TARGET=0
    CAPTURE_UNREADABLE=0
    if [ ! -r "$HARNESS_DIR/captures" ] || [ ! -x "$HARNESS_DIR/captures" ]; then
        # Capture evidence that cannot be enumerated proves
        # nothing: fail this package, never skip past it.
        echo "run-harness: captures directory is unreadable; $pkg capture evidence cannot be enumerated" >&2
        CAPTURE_UNREADABLE=1
        return 1
    fi
    while true; do
        CAPTURE_DIR=""
        CAPTURE_COUNT=0
        CAPTURE_UNREADABLE=0
        for d in "$HARNESS_DIR"/captures/*/; do
            [ -d "$d" ] || continue
            case "
$CAPTURES_BEFORE
" in
                *"
${d%/}
"*) continue ;;
            esac
            if [ -L "${d%/}" ] || [ ! -r "$d" ] || [ ! -x "$d" ]; then
                # A new capture that cannot be enumerated could
                # be this arm's invocation (or a wrong-target
                # one) hiding from correlation; record it
                # instead of skipping it as never dispatched.
                CAPTURE_UNREADABLE=1
                continue
            fi
            bad=0
            for f in argv target exit-code; do
                if [ -e "$d/$f" ] && { [ ! -f "$d/$f" ] || [ ! -r "$d/$f" ] \
                    || [ -L "$d/$f" ]; }; then
                    bad=1
                fi
            done
            if [ "$bad" -ne 0 ]; then
                CAPTURE_UNREADABLE=1
                continue
            fi
            [ -f "$d/exit-code" ] && [ -f "$d/argv" ] && [ -f "$d/target" ] \
                || continue
            grep -qx -- '--root' "$d/argv" 2>/dev/null || continue
            recipe="$(tail -n 1 "$d/argv" 2>/dev/null)" || continue
            case "$recipe" in
                */"$want_recipe"|"$want_recipe") ;;
                *) continue ;;
            esac
            # Arch and flatpak recipes share one name across
            # packages, so the recorded recipe content must
            # also name this package; a capture without it is
            # another package's dispatch, not this arm's exit.
            case "$BACKEND" in
                arch|flatpak)
                    grep -q -- "$pkg" "$d/inputs/$want_recipe" 2>/dev/null \
                        || continue
                    ;;
            esac
            target="$(cat "$d/target" 2>/dev/null)" || continue
            if [ "$target" != "$want_target" ]; then
                # Wrong-engine evidence is a recorded package
                # failure; keep looking for this arm's capture
                # instead of aborting the corpus on it.
                if [ "$CAPTURE_WRONG_TARGET" -eq 0 ]; then
                    echo "run-harness: $pkg capture $d delegated to $target, expected $want_target" >&2
                fi
                CAPTURE_WRONG_TARGET=1
                continue
            fi
            CAPTURE_COUNT=$((CAPTURE_COUNT + 1))
            if [ -z "$CAPTURE_DIR" ] || [ "$d" -nt "$CAPTURE_DIR" ]; then
                CAPTURE_DIR="${d%/}"
            fi
        done
        if [ -n "$CAPTURE_DIR" ]; then
            return 0
        fi
        if [ "$SECONDS" -ge "$deadline" ]; then
            echo "run-harness: no new $want_recipe capture for $pkg recorded within ${grace}s" >&2
            return 1
        fi
        sleep "$WAIT_POLL_SECONDS"
    done
}

assert_no_capture() {
    # $1 = package. The unresolvable control must not dispatch
    # in either arm: a new capture for its recipe is a dispatch.
    local pkg="$1" d recipe want_recipe
    want_recipe="$(backend_recipe "$BACKEND" "$pkg")"
    if [ ! -r "$HARNESS_DIR/captures" ] || [ ! -x "$HARNESS_DIR/captures" ]; then
        echo "run-harness: captures directory is unreadable; $pkg dispatch cannot be disproven" >&2
        return 1
    fi
    for d in "$HARNESS_DIR"/captures/*/; do
        [ -d "$d" ] || continue
        case "
$CAPTURES_BEFORE
" in
            *"
${d%/}
"*) continue ;;
        esac
        if [ -L "${d%/}" ] || [ ! -r "$d" ] || [ ! -x "$d" ]; then
            echo "run-harness: $pkg has an unreadable new capture $d; dispatch cannot be disproven" >&2
            return 1
        fi
        if [ -e "$d/argv" ] && { [ ! -f "$d/argv" ] || [ ! -r "$d/argv" ] \
            || [ -L "$d/argv" ]; }; then
            echo "run-harness: $pkg has an unreadable new capture $d; dispatch cannot be disproven" >&2
            return 1
        fi
        [ -f "$d/argv" ] || continue
        recipe="$(tail -n 1 "$d/argv" 2>/dev/null)" || continue
        case "$recipe" in
            */"$want_recipe"|"$want_recipe")
                case "$BACKEND" in
                    arch|flatpak)
                        grep -q -- "$pkg" "$d/inputs/$want_recipe" 2>/dev/null \
                            || continue
                        ;;
                esac
                echo "run-harness: $pkg dispatched in this arm (capture $d), expected no job" >&2
                return 1
                ;;
        esac
    done
}

# rpm metadata compared between arms: every identity, dependency,
# scriptlet, and changelog field, with buildhost/buildtime (and
# the payload digest, which embeds build-time file mtimes)
# excluded by construction. Payload paths, sizes, modes, and
# per-file digests compare through --dump in the comparator.
RPM_QUERYFORMAT='NAME %{NAME}\nVERSION %{VERSION}\nRELEASE %{RELEASE}\nEPOCH %{EPOCH}\nARCH %{ARCH}\nSOURCERPM %{SOURCERPM}\nSUMMARY %{SUMMARY}\nDESCRIPTION\n%{DESCRIPTION}\nLICENSE %{LICENSE}\nGROUP %{GROUP}\nURL %{URL}\nVENDOR %{VENDOR}\nDISTRIBUTION %{DISTRIBUTION}\nPACKAGER %{PACKAGER}\nPAYLOADFORMAT %{PAYLOADFORMAT}\nPAYLOADCOMPRESSOR %{PAYLOADCOMPRESSOR}\nPAYLOADFLAGS %{PAYLOADFLAGS}\n[REQUIRES %{REQUIRENAME} %{REQUIREFLAGS} %{REQUIREVERSION}\n][PROVIDES %{PROVIDENAME} %{PROVIDEFLAGS} %{PROVIDEVERSION}\n][CONFLICTS %{CONFLICTNAME} %{CONFLICTFLAGS} %{CONFLICTVERSION}\n][OBSOLETES %{OBSOLETENAME} %{OBSOLETEFLAGS} %{OBSOLETEVERSION}\n][RECOMMENDS %{RECOMMENDNAME} %{RECOMMENDFLAGS} %{RECOMMENDVERSION}\n][SUGGESTS %{SUGGESTNAME} %{SUGGESTFLAGS} %{SUGGESTVERSION}\n][SUPPLEMENTS %{SUPPLEMENTNAME} %{SUPPLEMENTFLAGS} %{SUPPLEMENTVERSION}\n][ENHANCES %{ENHANCENAME} %{ENHANCEFLAGS} %{ENHANCEVERSION}\n][ORDER %{ORDERNAME} %{ORDERFLAGS} %{ORDERVERSION}\n][FILETRIGGER %{FILETRIGGERNAME} %{FILETRIGGERFLAGS} %{FILETRIGGERVERSION}\n][TRANSFILETRIGGER %{TRANSFILETRIGGERNAME} %{TRANSFILETRIGGERFLAGS} %{TRANSFILETRIGGERVERSION}\n][CHANGELOG %{CHANGELOGTIME} %{CHANGELOGNAME}\n%{CHANGELOGTEXT}\n]'

snapshot_package() {
    # $1 = arm, $2 = package, $3 = result code, $4 = job code
    # (empty for unresolvable), $5 = recorded exit code (empty
    # for unresolvable). Writes dualrun/<arm>/<package>/ with
    # the evidence dualrun-compare.py consumes. A failed binary
    # list or log fetch is recorded as such in result.json and
    # diffs in the comparator; it never reads as an empty list.
    local arm="$1" pkg="$2" result="$3" job="$4" exit_code="$5"
    local dir="$HARNESS_DIR/dualrun/$arm/$pkg"
    local binaries="" binaries_ok=true log_ok=true name
    rm -rf "$dir" || return 1
    # Only the snapshot directory itself up front: files/
    # and the format directory are created per listed
    # binary below, so an unresolvable package carries no
    # subdirectories and a deb snapshot no empty arch/ --
    # the comparator diffs a directory no binary needs.
    mkdir -p "$dir" || return 1
    if ! binaries="$(curl -fsS "${auth[@]}" \
        "$BASE_URL/build/$PROJECT/$REPO/$ARCH/$pkg" 2>/dev/null \
        | obs_xml binaries 2>/dev/null)"; then
        binaries=""
        binaries_ok=false
    fi
    if [ -n "$binaries" ]; then
        printf '%s\n' "$binaries" | LC_ALL=C sort > "$dir/binaries.tsv" \
            || return 1
        cut -f1 "$dir/binaries.tsv" > "$dir/binaries.txt" || return 1
    else
        : > "$dir/binaries.txt" || return 1
        : > "$dir/binaries.tsv" || return 1
    fi
    if ! curl -fsS "${auth[@]}" \
        "$BASE_URL/build/$PROJECT/$REPO/$ARCH/$pkg/_log" \
        > "$dir/log.txt" 2>/dev/null; then
        : > "$dir/log.txt"
        log_ok=false
    fi
    while IFS= read -r name; do
        [ -n "$name" ] || continue
        case "$name" in
            /*|*../*|*/..|..|./*|*/./*|*/.)
                # Listed but never downloaded: the comparator
                # diffs it; the rest of the corpus continues.
                echo "$arm/$pkg: binary name escapes the snapshot: $name" >&2
                continue
                ;;
        esac
        # Only the binary's own format directory: empty
        # directories in the other format dirs are unlisted
        # evidence the comparator diffs.
        case "$name" in
            *.rpm) fmt=rpm ;;
            *.deb) fmt=deb ;;
            *.pkg.tar.zst|*.pkg.tar.xz|*.pkg.tar.gz) fmt=arch ;;
            *.flatpak) fmt=flatpak ;;
            *) fmt="" ;;
        esac
        mkdir -p "$dir/files/$(dirname "$name")" \
            ${fmt:+"$dir/$fmt/$(dirname "$name")"} \
            || { echo "$arm/$pkg: cannot create snapshot dirs for $name" >&2; continue; }
        # A listed binary that does not download, or an rpm
        # query that fails on it, is missing evidence for this
        # package -- an engine difference (corrupt rpm, 404),
        # not a reason to abort the corpus. Record it by
        # leaving the file/meta/payload absent; the comparator
        # diffs listed-but-not-downloaded and missing
        # meta/payload, and every package is still attempted.
        if ! curl -fsS "${auth[@]}" \
            "$BASE_URL/build/$PROJECT/$REPO/$ARCH/$pkg/$name" \
            > "$dir/files/$name" 2>/dev/null; then
            rm -f "$dir/files/$name"
            echo "$arm/$pkg: binary $name listed but download failed" >&2
            continue
        fi
        case "$name" in
            *.rpm)
                if ! {
                    rpm -qp --queryformat "$RPM_QUERYFORMAT" \
                        "$dir/files/$name"
                    echo "SCRIPTS"
                    rpm -qp --scripts "$dir/files/$name"
                    echo "TRIGGERS"
                    rpm -qp --triggers "$dir/files/$name"
                    echo "FILETRIGGERS"
                    rpm -qp --filetriggers "$dir/files/$name"
                } > "$dir/rpm/$name.meta" 2>/dev/null; then
                    rm -f "$dir/rpm/$name.meta"
                    echo "$arm/$pkg: rpm metadata query failed for $name" >&2
                fi
                if ! rpm -qp --dump "$dir/files/$name" \
                    > "$dir/rpm/$name.payload" 2>/dev/null; then
                    rm -f "$dir/rpm/$name.payload"
                    echo "$arm/$pkg: rpm payload query failed for $name" >&2
                fi
                ;;
            *.deb|*.pkg.tar.zst|*.pkg.tar.xz|*.pkg.tar.gz|*.flatpak)
                # Format evidence from snapshot-extract.py; a
                # failed extraction (malformed binary, missing
                # zstd/flatpak/ostree tool) leaves meta/payload
                # absent and the comparator diffs it, exactly
                # like a failed rpm query.
                case "$name" in
                    *.deb) fmt=deb ;;
                    *.flatpak) fmt=flatpak ;;
                    *) fmt=arch ;;
                esac
                if ! python3 "$HARNESS_DIR/snapshot-extract.py" \
                    "$dir/files/$name" "$dir/$fmt/$name.meta" \
                    "$dir/$fmt/$name.payload"; then
                    rm -f "$dir/$fmt/$name.meta" "$dir/$fmt/$name.payload"
                    echo "$arm/$pkg: $fmt evidence extraction failed for $name" >&2
                fi
                ;;
        esac
    done < "$dir/binaries.txt"
    SNAP_PKG="$pkg" SNAP_RESULT="$result" SNAP_JOB="$job" \
    SNAP_EXIT="$exit_code" SNAP_BINARIES_OK="$binaries_ok" \
    SNAP_LOG_OK="$log_ok" SNAP_DIR="$dir" \
    SNAP_REQUESTED_AT="${REQUESTED_AT:-}" \
    SNAP_JOB_END="${TERM_JOB_END:-}" \
    python3 - <<'PYEOF' || return 1
import json
import os

def code(value):
    return int(value) if value != "" else None

result = {
    "package": os.environ["SNAP_PKG"],
    "result_code": os.environ["SNAP_RESULT"],
    "job_code": os.environ["SNAP_JOB"] or None,
    "exit_code": code(os.environ["SNAP_EXIT"]),
    "binaries_list_ok": os.environ["SNAP_BINARIES_OK"] == "true",
    "log_ok": os.environ["SNAP_LOG_OK"] == "true",
    "requested_at": code(os.environ["SNAP_REQUESTED_AT"]),
    "job_endtime": code(os.environ["SNAP_JOB_END"]),
}
with open(os.path.join(os.environ["SNAP_DIR"], "result.json"), "w") as handle:
    json.dump(result, handle, indent=2, sort_keys=True)
    handle.write("\n")
PYEOF
    echo "$arm/$pkg: snapshot recorded (result $result, job ${job:-none}, exit ${exit_code:-none})"
}

STOCK_SHAPE_FAILURES=0
PACKAGE_FAILURES=0
package_fail() {
    # A per-package step failed: record it and let the corpus
    # continue, so the report and comparison still cover
    # every package. The missing or partial snapshot also
    # diffs in the comparator.
    echo "run-harness: $*" >&2
    PACKAGE_FAILURES=$((PACKAGE_FAILURES + 1))
}
stock_shape_fail() {
    echo "run-harness: $*" >&2
    STOCK_SHAPE_FAILURES=$((STOCK_SHAPE_FAILURES + 1))
}

assert_stock_shape() {
    # $1 = package. The baseline must be the corpus shape the
    # comparison claims to measure. Failures are recorded and
    # reported with the comparison at the end, not raised here:
    # aborting on a baseline shape would hide the engine arm's
    # evidence for the whole corpus.
    local pkg="$1" dir="$HARNESS_DIR/dualrun/stock/$1"
    local want
    want="$(expected_result "$pkg")"
    if [ "$TERM_RESULT" != "$want" ]; then
        stock_shape_fail "stock $pkg reached $TERM_RESULT, expected $want"
    fi
    case "$want" in
        succeeded)
            grep -qx '_buildenv' "$dir/binaries.txt" \
                || stock_shape_fail "stock $pkg binaries lack _buildenv"
            grep -qx '_statistics' "$dir/binaries.txt" \
                || stock_shape_fail "stock $pkg binaries lack _statistics"
            case "$BACKEND" in
                rpm)
                    grep -q '\.src\.rpm$' "$dir/binaries.txt" \
                        || stock_shape_fail "stock $pkg binaries lack an SRPM"
                    ;;
                deb)
                    grep -q '\.deb$' "$dir/binaries.txt" \
                        || stock_shape_fail "stock $pkg binaries lack a .deb"
                    ;;
                arch)
                    grep -q '\.pkg\.tar\.' "$dir/binaries.txt" \
                        || stock_shape_fail "stock $pkg binaries lack a .pkg.tar"
                    ;;
                flatpak)
                    grep -q '\.flatpak$' "$dir/binaries.txt" \
                        || stock_shape_fail "stock $pkg binaries lack a .flatpak bundle"
                    ;;
            esac
            [ -s "$dir/log.txt" ] \
                || stock_shape_fail "stock $pkg empty build log"
            ;;
        failed)
            grep -q 'buildcrab harness deliberate failure' "$dir/log.txt" \
                || stock_shape_fail "stock $pkg log lacks the deliberate failure"
            ;;
        unresolvable)
            [ ! -s "$dir/binaries.txt" ] \
                || stock_shape_fail "stock $pkg unresolvable but binaries exist"
            ;;
        *)
            stock_shape_fail "stock $pkg is not a corpus package"
            ;;
    esac
    if [ "$pkg" = buildcrab-extra ] && [ "$BACKEND" != flatpak ]; then
        # The richer full-tier package splits in deb/arch: two
        # binary artifacts, not one.
        count="$(grep -cE '\.(deb|pkg\.tar\.)' "$dir/binaries.txt" || true)"
        if [ "$count" -lt 2 ]; then
            stock_shape_fail "stock $pkg binaries lack the split subpackage"
        fi
    fi
    if [ "$pkg" = buildcrab-c ]; then
        grep -q -- '-debuginfo-.*\.rpm$' "$dir/binaries.txt" \
            || stock_shape_fail "stock $pkg binaries lack debuginfo"
        grep -q -- '-devel-.*\.rpm$' "$dir/binaries.txt" \
            || stock_shape_fail "stock $pkg binaries lack the devel subpackage"
    fi
}

run_arm() {
    # $1 = arm name, $2 = engine target inside the worker.
    local arm="$1" target="$2" pkg exit_code before
    echo "=== $arm arm ($BACKEND $TIER tier, engine $target) ==="
    # Explicit per arm: an inherited BUILD_ENGINE/ENGINE_TARGET
    # must not turn the stock baseline into the engine arm.
    if ! BUILD_ENGINE=/harness/capture-shim.sh ENGINE_TARGET="$target" \
        FIXTURE_BACKEND="$BACKEND" FIXTURE_TIER="$TIER" \
        bash "$HARNESS_DIR/stand-up.sh"; then
        # The arm cannot run: record it and still attempt the
        # other arm and the comparison, which diffs every
        # missing snapshot in this arm.
        package_fail "$arm arm stand-up failed; its packages are not attempted"
        return 0
    fi
    for pkg in "${PACKAGES[@]}"; do
        if [ "$pkg" = buildcrab-unresolvable ]; then
            if ! snapshot_captures; then
                package_fail "$arm/$pkg: capture snapshot failed; package not attempted"
                continue
            fi
            REQUESTED_AT="$(date +%s)"
            TERM_JOB_END=""
            if ! wait_unresolvable; then
                package_fail "$arm/$pkg: unresolvable proof failed (result '${TERM_RESULT:-absent}')"
            fi
            if ! assert_no_capture "$pkg"; then
                package_fail "$arm/$pkg: dispatched, expected no job"
            fi
            if ! snapshot_package "$arm" "$pkg" "${TERM_RESULT:-}" "" ""; then
                package_fail "$arm/$pkg: snapshot failed"
            elif [ "$arm" = stock ]; then
                assert_stock_shape "$pkg"
            fi
            continue
        fi
        if ! wait_result_present "$pkg"; then
            package_fail "$arm/$pkg: no build result; package not attempted"
            continue
        fi
        if ! snapshot_job_end "$pkg"; then
            package_fail "$arm/$pkg: job-history snapshot failed; package not attempted"
            continue
        fi
        if ! snapshot_captures; then
            package_fail "$arm/$pkg: capture snapshot failed; package not attempted"
            continue
        fi
        before="${SNAPSHOT_END:-0}"
        REQUESTED_AT="$(date +%s)"
        TERM_RESULT=""
        TERM_JOB=""
        TERM_JOB_END=""
        if ! request_rebuild "$pkg"; then
            package_fail "$arm/$pkg: rebuild request failed; package not attempted"
            continue
        fi
        if ! wait_terminal "$pkg" "$before"; then
            package_fail "$arm/$pkg: no fresh terminal job (result '${TERM_RESULT:-absent}')"
        fi
        exit_code=""
        if ! find_capture "$pkg" "$target"; then
            package_fail "$arm/$pkg: no capture for this arm; exit code unobserved"
        else
            if [ "$CAPTURE_WRONG_TARGET" -ne 0 ]; then
                package_fail "$arm/$pkg: a capture delegated to the wrong engine"
            fi
            if [ "$CAPTURE_UNREADABLE" -ne 0 ]; then
                package_fail "$arm/$pkg: a new capture is unreadable or symlinked; capture evidence cannot be enumerated"
            fi
            exit_code="$(cat "$CAPTURE_DIR/exit-code" 2>/dev/null)" || exit_code=""
            case "$exit_code" in
                ''|*[!0-9]*)
                    package_fail "$arm/$pkg: capture exit code is not an integer: '$exit_code'"
                    exit_code=""
                    ;;
                *)
                    if [ "${#exit_code}" -gt 3 ]; then
                        package_fail "$arm/$pkg: capture exit code is not an exit code: '$exit_code'"
                        exit_code=""
                    fi
                    ;;
            esac
            if [ ! -s "$CAPTURE_DIR/inputs/.build.config" ] \
                || [ ! -r "$CAPTURE_DIR/inputs/.build.config" ]; then
                package_fail "$arm/$pkg: capture missing, empty, or unreadable inputs/.build.config"
            fi
            if [ ! -s "$CAPTURE_DIR/inputs/.build.rpmlist" ] \
                || [ ! -r "$CAPTURE_DIR/inputs/.build.rpmlist" ]; then
                package_fail "$arm/$pkg: capture missing, empty, or unreadable inputs/.build.rpmlist"
            fi
            echo "$arm/$pkg: capture $CAPTURE_DIR (exit ${exit_code:-unobserved}, $CAPTURE_COUNT invocation(s))"
        fi
        if ! snapshot_package "$arm" "$pkg" "${TERM_RESULT:-}" "${TERM_JOB:-}" "$exit_code"; then
            package_fail "$arm/$pkg: snapshot failed"
        elif [ "$arm" = stock ]; then
            assert_stock_shape "$pkg"
        fi
    done
}

build_engine_binary() {
    # Build the engine from this tree and copy it into the
    # harness mount, where the worker sees it as
    # /harness/buildcrab. BUILDCRAB_BIN copies a prebuilt binary
    # instead. The binary must run on this host (same arch as
    # the worker) and answer the info surface; its claimed
    # entries are recorded as dual-run evidence, not asserted,
    # so the claim decision reads them from the snapshot.
    local repo_root target_dir
    repo_root="$(cd "$HARNESS_DIR/../.." && pwd)"
    mkdir -p "$HARNESS_DIR/dualrun"
    if [ -n "${BUILDCRAB_BIN:-}" ]; then
        [ -x "$BUILDCRAB_BIN" ] \
            || fail "BUILDCRAB_BIN is not executable: $BUILDCRAB_BIN"
        cp "$BUILDCRAB_BIN" "$HARNESS_DIR/buildcrab"
    else
        command -v cargo >/dev/null \
            || fail "cargo not found; set BUILDCRAB_BIN to a prebuilt buildcrab"
        (cd "$repo_root" && cargo build --locked --release \
            -p buildcrab --bin buildcrab) \
            || fail "cargo build of the buildcrab binary failed"
        target_dir="${CARGO_TARGET_DIR:-$repo_root/target}"
        case "$target_dir" in
            /*) ;;
            *) target_dir="$repo_root/$target_dir" ;;
        esac
        cp "$target_dir/release/buildcrab" "$HARNESS_DIR/buildcrab" \
            || fail "built buildcrab binary not found under $target_dir/release"
    fi
    chmod +x "$HARNESS_DIR/buildcrab"
    "$HARNESS_DIR/buildcrab" info "$HARNESS_DIR/dualrun/buildcrab-info.json" \
        || fail "copied buildcrab binary does not answer the info surface"
    python3 - "$HARNESS_DIR/dualrun/buildcrab-info.json" <<'PYEOF' \
        || fail "buildcrab info output is not valid discovery JSON"
import json
import sys

with open(sys.argv[1]) as handle:
    info = json.load(handle)
for backend in info["backends"]:
    claimed = backend.get("claimed") or []
    print(f"buildcrab backend {backend['id']}: {len(claimed)} claimed entr"
          f"{'y' if len(claimed) == 1 else 'ies'}")
PYEOF
    echo "engine binary: $HARNESS_DIR/buildcrab"
}

command -v python3 >/dev/null || fail "python3 not found"
case "$BACKEND" in
    rpm)
        command -v rpm >/dev/null \
            || fail "rpm not found; snapshot metadata queries need it"
        ;;
    deb|arch)
        # Deb evidence shells to zstd for .tar.zst control/data
        # members (the Debian default compression) exactly as
        # arch does for .pkg.tar.zst: a missing tool is a
        # tooling abort before package evidence, never a
        # comparator diff after both arms ran.
        command -v zstd >/dev/null \
            || fail "zstd not found; zstd-compressed $BACKEND evidence extraction needs it"
        ;;
    flatpak)
        command -v flatpak >/dev/null \
            || fail "flatpak not found; bundle evidence extraction needs it"
        command -v ostree >/dev/null \
            || fail "ostree not found; bundle evidence extraction needs it"
        ;;
esac
rm -rf "$HARNESS_DIR/dualrun"
mkdir -p "$HARNESS_DIR/captures" "$HARNESS_DIR/dualrun"
build_engine_binary

run_arm stock /usr/lib/build/build
run_arm engine /harness/buildcrab

echo "=== dual-run comparison ($TIER tier) ==="
# The diff report artifact: promotion evidence for the full
# tier, CI artifact for smoke. One section per package with
# the comparator verdict verbatim.
REPORT="$HARNESS_DIR/dualrun/dualrun-report.txt"
{
    echo "dual-run report: $BACKEND $TIER tier"
    echo "packages: ${PACKAGES[*]}"
    echo "engine info: dualrun/buildcrab-info.json"
} > "$REPORT"
compare_failures=0
for pkg in "${PACKAGES[@]}"; do
    echo "--- $pkg" >> "$REPORT"
    if python3 "$HARNESS_DIR/dualrun-compare.py" \
        "$HARNESS_DIR/dualrun/stock/$pkg" \
        "$HARNESS_DIR/dualrun/engine/$pkg" >> "$REPORT" 2>&1; then
        tail -n 1 "$REPORT"
    else
        compare_failures=$((compare_failures + 1))
        grep "^dualrun: $pkg:" "$REPORT" || true
    fi
done
{
    echo "stock baseline shape failures: $STOCK_SHAPE_FAILURES"
    echo "package step failures: $PACKAGE_FAILURES"
    echo "packages with differences: $compare_failures"
} >> "$REPORT"
echo "diff report: $REPORT"
if [ "$STOCK_SHAPE_FAILURES" -ne 0 ]; then
    echo "run-harness: stock baseline shape failures: $STOCK_SHAPE_FAILURES" >&2
fi
if [ "$PACKAGE_FAILURES" -ne 0 ]; then
    echo "run-harness: package step failures: $PACKAGE_FAILURES" >&2
fi
if [ "$compare_failures" -ne 0 ] || [ "$STOCK_SHAPE_FAILURES" -ne 0 ] \
    || [ "$PACKAGE_FAILURES" -ne 0 ]; then
    echo "run-harness: dual-run differences in $compare_failures package(s); snapshots under $HARNESS_DIR/dualrun" >&2
    diagnostics
    exit 1
fi
echo "run-harness: $BACKEND $TIER tier passed (dual-run clean)"
