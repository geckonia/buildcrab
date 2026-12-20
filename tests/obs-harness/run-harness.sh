#!/usr/bin/env bash
# Drive the OBS harness end to end and assert the OBS-visible
# result: the CI entry point, usable locally with the same tiers.
#
#   bash run-harness.sh smoke   # stock + capture hello build
#   bash run-harness.sh full    # whole corpus, then capture hello
#
# Smoke is the per-PR tier; full is the scheduled tier. Neither
# tier is opt-in: a tier that cannot run fails, it never skips.
# Assertions cover OBS-visible state only (result code, binaries,
# log, recorded invocation). Equivalence assertions between arms
# belong to the verdict/engine::run surface and are not frozen
# here.
#
# Every arm gates on a job dispatched for that arm, never on a
# result a previous run left behind: stand-up recreates the
# worker with the arm's engine, the driver snapshots the latest
# job-history endtime, requests a rebuild, and accepts the
# terminal result only once a newer job-history entry exists.
# An identical rebuild records an `unchanged` job-history entry
# and a `succeeded` result, so warm reruns prove dispatch the
# same way fresh instances do. The capture arm additionally
# snapshots captures after stand-up and before the rebuild, and
# requires a new capture whose recipe is buildcrab-hello.spec.
# A snapshot that cannot be taken (transport, HTTP or parse
# failure) fails before the rebuild is requested: only a
# successful empty history may baseline at endtime 0, never a
# failed lookup, or the previous arm's job would pass as fresh.
#
# Environment is stand-up.sh's (GEECTL_DIR, HARNESS_STATE, COMPOSE,
# FRONTEND_PORT, COMPOSE_PROJECT_NAME). WAIT_TIMEOUT_SECONDS bounds
# each wait for terminal build states; WAIT_POLL_SECONDS is the
# poll interval. BUILD_ENGINE is set explicitly per arm and any
# inherited value is ignored, so the stock arm stays stock.
set -euo pipefail

TIER="${1:-smoke}"
case "$TIER" in
    smoke|full) ;;
    *)
        echo "usage: run-harness.sh [smoke|full]" >&2
        exit 1
        ;;
esac
HARNESS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FRONTEND_PORT="${FRONTEND_PORT:-3000}"
BASE_URL="http://127.0.0.1:$FRONTEND_PORT"
PROJECT="buildcrab:stage2"
REPO="standard"
ARCH="${FIXTURE_ARCH:-x86_64}"
WAIT_TIMEOUT_SECONDS="${WAIT_TIMEOUT_SECONDS:-2700}"
WAIT_POLL_SECONDS="${WAIT_POLL_SECONDS:-15}"
case "$WAIT_TIMEOUT_SECONDS" in
    ''|*[!0-9]*)
        echo "WAIT_TIMEOUT_SECONDS must be a positive integer: got '$WAIT_TIMEOUT_SECONDS'" >&2
        exit 1
        ;;
esac
case "$WAIT_POLL_SECONDS" in
    ''|*[!0-9]*|0)
        echo "WAIT_POLL_SECONDS must be a positive integer: got '$WAIT_POLL_SECONDS'" >&2
        exit 1
        ;;
esac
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

obs_xml() {
    # $1 = mode, $2 = package (result-code/latest-job modes)
    # or expected dependency (buildinfo-error mode);
    # XML on stdin, extracted value on stdout. Parses the
    # complete document with a real XML parser and validates
    # the root and every entry it reads: a truncated or
    # otherwise malformed HTTP-success body is a parse failure
    # (nonzero), never partial evidence. Prefix/substring
    # matching accepted "<jobhistlist>" alone as an empty
    # history, letting the capture arm claim the stock job.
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
        if not re.fullmatch(r"[0-9]+", endtime) or not re.fullmatch(r"[a-z]+", code):
            sys.exit(1)
        jobs.append((int(endtime), code))
    if jobs:
        endtime, code = max(jobs)
        print(f"{endtime} {code}")
elif mode == "binaries":
    if root.tag != "binarylist":
        sys.exit(1)
    names = []
    for binary in root:
        if binary.tag != "binary" or not binary.get("filename"):
            sys.exit(1)
        names.append(binary.get("filename"))
    if "_buildenv" not in names or "_statistics" not in names:
        sys.exit(1)
    if not any(name.endswith(".rpm") for name in names):
        sys.exit(1)
    print("\n".join(names))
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
    for error in root.iter("error"):
        text = " ".join("".join(error.itertext()).split())
        if diagnostic.fullmatch(text):
            print(package)
            break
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
        fail "$1: job-history snapshot failed before rebuild request"
    fi
    SNAPSHOT_END="${job%% *}"
}

request_rebuild() {
    # $1 = package.
    curl -fsS "${auth[@]}" -X POST \
        "$BASE_URL/build/$PROJECT?cmd=rebuild&package=$1&repository=$REPO&arch=$ARCH" \
        >/dev/null || fail "rebuild request for $1 failed"
}

wait_result_present() {
    # $1 = package; the scheduler must know it before a rebuild
    # request or a job-history snapshot means anything.
    local pkg="$1" deadline=$((SECONDS + WAIT_TIMEOUT_SECONDS))
    while [ -z "$(result_code "$pkg")" ]; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            fail "$pkg has no build result after ${WAIT_TIMEOUT_SECONDS}s"
        fi
        sleep "$WAIT_POLL_SECONDS"
    done
}

wait_fresh() {
    # $1 = package, $2 = expected terminal result code,
    # $3 = job-history endtime snapshot taken before the rebuild
    # request. Accepts only a terminal result backed by a newer
    # job-history entry whose code agrees with the expectation;
    # a stale terminal result from a previous run never passes.
    local pkg="$1" want="$2" before="$3"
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
            case "$want:$job_code" in
                succeeded:succeeded|succeeded:unchanged|failed:failed) ;;
                *)
                    fail "$pkg fresh job ended '$job_code', expected $want"
                    ;;
            esac
            if [ "$code" = "$want" ]; then
                echo "$pkg: $code (fresh job endtime $job_end, $job_code)"
                return 0
            fi
            case "$code" in
                succeeded|failed|unresolvable|broken|disabled|excluded)
                    # Job history is written just before the
                    # status; give the status one poll to catch
                    # up before calling this a mismatch.
                    mismatches=$((mismatches + 1))
                    if [ "$mismatches" -ge 2 ]; then
                        fail "$pkg reached $code, expected $want"
                    fi
                    ;;
                *)
                    mismatches=0
                    ;;
            esac
        fi
        if [ "$SECONDS" -ge "$deadline" ]; then
            fail "$pkg no fresh job within ${WAIT_TIMEOUT_SECONDS}s (result '${code:-absent}', latest job '${job:-none}', snapshot endtime $before), expected $want"
        fi
        sleep "$WAIT_POLL_SECONDS"
    done
}

rebuild_and_wait() {
    # $1 = package, $2 = expected terminal result code. Snapshot
    # after stand-up (the worker already runs this arm's engine),
    # then request the rebuild explicitly: re-uploading the same
    # spec is not a new revision and dispatches nothing by itself.
    local pkg="$1" want="$2"
    wait_result_present "$pkg"
    snapshot_job_end "$pkg"
    request_rebuild "$pkg"
    # SNAPSHOT_END is empty only when the history was
    # successfully read and empty, so 0 is a true baseline.
    wait_fresh "$pkg" "$want" "${SNAPSHOT_END:-0}"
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
    wait_result_present "$pkg"
    request_rebuild "$pkg"
    while true; do
        code="$(result_code "$pkg")"
        body="$(curl -sS "${auth[@]}" \
            "$BASE_URL/build/$PROJECT/$REPO/$ARCH/$pkg/_buildinfo" \
            2>/dev/null)" || body=""
        if [ "$code" = unresolvable ] \
            && printf '%s' "$body" \
                | obs_xml buildinfo-error \
                    buildcrab-nonexistent-dependency >/dev/null 2>&1; then
            echo "$pkg: unresolvable (buildinfo names the missing dependency)"
            return 0
        fi
        case "$code" in
            succeeded|failed|broken|disabled|excluded)
                mismatches=$((mismatches + 1))
                if [ "$mismatches" -ge 2 ]; then
                    fail "$pkg reached $code, expected unresolvable"
                fi
                ;;
        esac
        if [ "$SECONDS" -ge "$deadline" ]; then
            fail "$pkg still '${code:-absent}' after ${WAIT_TIMEOUT_SECONDS}s, expected unresolvable with buildinfo naming buildcrab-nonexistent-dependency"
        fi
        sleep "$WAIT_POLL_SECONDS"
    done
}

assert_binaries_and_log() {
    # $1 = package that succeeded; binaries and log must be
    # retrievable through the API, the normal-flow proof.
    local pkg="$1" binaries log
    binaries="$(curl -fsS "${auth[@]}" "$BASE_URL/build/$PROJECT/$REPO/$ARCH/$pkg")" \
        || fail "$pkg: binary list request failed"
    printf '%s' "$binaries" | obs_xml binaries >/dev/null 2>&1 \
        || fail "$pkg: binaries missing _buildenv/_statistics/.rpm or list unparsable: $binaries"
    log="$(curl -fsS "${auth[@]}" "$BASE_URL/build/$PROJECT/$REPO/$ARCH/$pkg/_log")" \
        || fail "$pkg: log request failed"
    [ -n "$log" ] || fail "$pkg: empty build log"
    echo "$pkg: binaries and log present via API"
}

echo "=== stock arm ($TIER tier) ==="
# Explicitly empty: an inherited BUILD_ENGINE must not turn the
# stock baseline into the capture arm.
BUILD_ENGINE='' FIXTURE_TIER="$TIER" bash "$HARNESS_DIR/stand-up.sh"
rebuild_and_wait buildcrab-hello succeeded
assert_binaries_and_log buildcrab-hello
if [ "$TIER" = full ]; then
    rebuild_and_wait buildcrab-c succeeded
    assert_binaries_and_log buildcrab-c
    rebuild_and_wait buildcrab-python succeeded
    assert_binaries_and_log buildcrab-python
    rebuild_and_wait buildcrab-failing failed
    wait_unresolvable
fi

echo "=== capture arm ==="
BUILD_ENGINE=/harness/capture-shim.sh FIXTURE_TIER="$TIER" \
    bash "$HARNESS_DIR/stand-up.sh"
# Snapshot after stand-up, immediately before requesting the
# rebuild: a capture from stand-up or an earlier arm proves
# nothing about this rebuild.
captures_before="$(find "$HARNESS_DIR/captures" -mindepth 1 -maxdepth 1 -type d | sort)" \
    || fail "capture snapshot failed before rebuild request"
wait_result_present buildcrab-hello
snapshot_job_end buildcrab-hello
hello_before="$SNAPSHOT_END"
request_rebuild buildcrab-hello
# Gate on the capture itself, for the expected recipe: the result
# still shows the stock arm's success until the scheduler picks
# the rebuild up, so the recorded invocation is the proof the
# capture arm ran this job.
capture_dir=""
deadline=$((SECONDS + WAIT_TIMEOUT_SECONDS))
while [ -z "$capture_dir" ]; do
    for d in "$HARNESS_DIR"/captures/*/; do
        if [ ! -f "$d/exit-code" ] || [ ! -f "$d/argv" ]; then
            continue
        fi
        case "
$captures_before
" in
            *"
${d%/}
"*) continue ;;
        esac
        grep -qx -- '--root' "$d/argv" 2>/dev/null || continue
        recipe="$(tail -n 1 "$d/argv")"
        case "$recipe" in
            */buildcrab-hello.spec|buildcrab-hello.spec)
                capture_dir="${d%/}"
                break
                ;;
        esac
    done
    if [ -z "$capture_dir" ]; then
        if [ "$SECONDS" -ge "$deadline" ]; then
            fail "no new buildcrab-hello.spec capture recorded within ${WAIT_TIMEOUT_SECONDS}s"
        fi
        sleep "$WAIT_POLL_SECONDS"
    fi
done
echo "capture recorded: $capture_dir"
# Engine exit 0 is success and 2 is unchanged (the rebuild is
# identical to the stock arm's result, which bs_worker records as
# same-result); both prove the capture arm built. Anything else
# is a failure the result code alone would mask.
case "$(cat "$capture_dir/exit-code")" in
    0|2) ;;
    *) fail "capture arm engine exit code $(cat "$capture_dir/exit-code"), expected 0 or 2" ;;
esac
[ -s "$capture_dir/inputs/.build.config" ] \
    || fail "capture missing or empty inputs/.build.config"
[ -s "$capture_dir/inputs/.build.rpmlist" ] \
    || fail "capture missing or empty inputs/.build.rpmlist"
# Correlate the final result with the captured job: a newer
# job-history entry must back the succeeded result.
wait_fresh buildcrab-hello succeeded "${hello_before:-0}"
assert_binaries_and_log buildcrab-hello

echo "run-harness: $TIER tier passed"
