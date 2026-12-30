#!/usr/bin/env bash
# Drive the OBS harness: CI runs the claimed entries
# engine-only; locally the dual-run compares the arms and
# is the proof that claims an entry. Same tiers both ways.
#
#   bash run-harness.sh smoke        # rpm, 3 tiny packages
#   bash run-harness.sh full         # rpm whole corpus
#   bash run-harness.sh smoke deb    # other-backend smoke
#   bash run-harness.sh full arch    # local promotion tier
#   bash run-harness.sh smoke rpm engine
#                                    # CI gate: engine arm only
#   FIXTURE_REPRO_EPOCH=<epoch> \
#     bash run-harness.sh smoke rpm repro
#                                    # perturbed-rerun gate
#
# Repro mode (smoke/full, every backend) runs the engine arm
# twice, the second under a perturbed outer environment
# (timezone, locale, TMPDIR, umask, junk environment, HOME,
# CPU affinity, build-root path, directory order, hostname,
# build uid/gid, payload directory order, later wall
# time), and gates each package
# on repro-gate.py:
# byte-identical artifact manifest, zero normalization, no
# parity waivers. FIXTURE_REPRO_EPOCH declares the matched
# profile epoch; without it the mode refuses instead of
# inventing one. In dual mode the same declaration (rpm
# only) shrinks the comparator buildhost/buildtime and
# payload-mtime waivers to exact. Neither mode claims
# reproducibility by itself; the build uid/gid perturbs
# through the capture shim rewriting the engine argv
# --uid (baseline 399:399, perturbed 1000:1000); every
# build capture's delegated argv is verified to carry
# exactly the declared pair on every --uid token and
# no --norootforbuild outside a --kiwi-parameter
# value, or the package fails in that arm, and
# directory
# order perturbs as the worker statedir/build listing
# order and, inside the build root, as payload
# directory order (the engine executor recreates
# payload entries in reverse readdir order before the
# first build step under BUILDCRAB_PAYLOAD_DIR_ORDER=
# reverse, refusing when nothing reorders; every build
# capture's recorded environment is verified to carry
# exactly the declared value, or the package fails in
# that arm), and the worker id is held stable across
# arms so the perturbed hostname leaves no stale worker
# registration.
#
# The mode defaults to dual: the local proof, and the only
# mode that claims an entry. Engine mode runs the buildcrab
# arm alone and gates it on the corpus shape (expected
# result and binaries per package); CI uses it for claimed
# entries, whose parity the local dual-run proves,
# so CI does not re-run the stock arm on every change.
#
# The backend argument defaults to rpm; deb, arch,
# flatpak, apk, kiwi, preinstallimage, docker, and
# productcompose are the other backends. Each
# backend builds in its own OBS project with the
# same package names; snapshots land under dualrun/<arm>/
# <package>/, so run one backend at a time and
# read its report before the next overwrites it.
#
# Smoke is the CI tier (weekly, engine mode): three
# tiny packages covering the success, failure, and
# no-dispatch shapes, proving harness wiring and the claimed
# engine in minutes. Full is the local
# promotion-evidence tier: run on demand or weekly on a local
# box (parallel cargo build, warm download-on-demand and
# container caches), never in CI. Neither tier is opt-in: a
# tier that cannot run fails, it never skips. Both write
# dualrun/dualrun-report.txt (the diff report in dual
# mode, the engine shape report in engine mode).
#
# The same corpus runs sequentially on the same instance at the
# same source revision, each arm provisioning a fresh fixture
# project so the scheduler revision counter resets: first the
# stock arm (capture shim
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
# Comparisons must stay clean on every leg: modelled
# semantics execute on every tuple, and a difference is
# a finding, never a pass. The assertions are not
# weakened to pass on any format.
#
# Every dispatched package gates on a job dispatched for that
# arm, never on a result a previous run left behind: stand-up
# recreates the worker with the arm's engine, the driver waits
# for any job provision dispatched to settle, snapshots the
# latest job-history endtime and the capture set, requests a
# rebuild, and accepts the terminal result only once a newer
# job-history entry and a new capture for the package's recipe
# exist. Binaries are wiped before the rebuild request: an
# unchanged job retains the previous build's binaries and
# log, which is not this arm's evidence, so each arm must
# produce its own. A snapshot
# that cannot be taken (transport, HTTP or parse failure) fails
# before the rebuild is requested: only a successful empty
# history may baseline at endtime 0, never a failed lookup, or
# the previous arm's job would pass as fresh.
#
# Environment is stand-up.sh's (GEECTL_DIR, HARNESS_STATE,
# COMPOSE, FRONTEND_PORT, COMPOSE_PROJECT_NAME).
# HARNESS_BUDGET_SECONDS is the aggregate wait budget for the
# whole run (smoke 900, under the 18-minute CI step; full
# 5400): every wait in the driver, stand-up, and fixture
# provision draws from the one deadline it sets, and every
# HTTP call carries a --max-time inside the remaining budget,
# so aggregate waits provably fit the tier. WAIT_TIMEOUT_SECONDS
# caps each individual wait; WAIT_POLL_SECONDS is the poll
# interval. BUILD_ENGINE
# and ENGINE_TARGET are set explicitly per arm and any inherited
# values are ignored, so the stock arm stays stock. The engine
# binary is built with cargo from this tree; BUILDCRAB_BIN
# overrides it with a prebuilt binary to copy instead.
set -euo pipefail

if [ "$#" -gt 3 ]; then
    echo "usage: run-harness.sh [smoke|full|real] [rpm|deb|arch|flatpak|apk|kiwi|preinstallimage|docker|productcompose] [dual|engine|repro]" >&2
    exit 1
fi
TIER="${1:-smoke}"
BACKEND="${2:-rpm}"
MODE="${3:-dual}"
case "$MODE" in
    dual|engine|repro) ;;
    *)
        echo "usage: run-harness.sh [smoke|full|real] [rpm|deb|arch|flatpak|apk|kiwi|preinstallimage|docker|productcompose] [dual|engine|repro]" >&2
        exit 1
        ;;
esac
HARNESS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACKAGES=()
# shellcheck disable=SC1091 # corpus.sh beside this script
. "$HARNESS_DIR/corpus.sh"
# shellcheck disable=SC1091 # budget.sh beside this script
. "$HARNESS_DIR/budget.sh"
# shellcheck disable=SC1091 # engine-grammar.sh beside this script
. "$HARNESS_DIR/engine-grammar.sh"
require_backend run-harness "$BACKEND" \
    "usage: run-harness.sh [smoke|full|real] [rpm|deb|arch|flatpak|apk|kiwi|preinstallimage|docker|productcompose] [dual|engine|repro]" \
    || exit 1
if ! tier_packages "$BACKEND" "$TIER"; then
    echo "usage: run-harness.sh [smoke|full|real] [rpm|deb|arch|flatpak|apk|kiwi|preinstallimage|docker|productcompose] [dual|engine|repro]" >&2
    exit 1
fi
FRONTEND_PORT="${FRONTEND_PORT:-3000}"
# FRONTEND_PORT rides into the base URL the admin
# requests use, so it validates through the same
# loopback judgement: a port value carrying
# userinfo or path syntax refuses instead of
# naming another host.
BASE_URL="$(require_loopback_base_url "run-harness (FRONTEND_PORT)" \
    "http://127.0.0.1:$FRONTEND_PORT")" || exit 1
FIXTURE_VARIANT="${FIXTURE_VARIANT:-tumbleweed}"
if ! ARCH="$(validate_fixture_identity "$BACKEND" "$FIXTURE_VARIANT" "${FIXTURE_ARCH:-}")"; then
    exit 1
fi
PROJECT="$(fixture_project "$BACKEND" "$FIXTURE_VARIANT")"
# A tier/variant pair with no pinned real sources (kiwi
# real on factory-aarch64) refuses by name here, before
# tool preflight or stand-up, through the shared
# corpus.sh decision.
validate_tier_variant run-harness "$BACKEND" "$TIER" \
    "$FIXTURE_VARIANT" || exit 1
require_fixture_host_arch run-harness "$ARCH" "$(uname -m)" \
    || exit 1
# The resolved identity propagates to stand-up, provision,
# and the comparator, which validate the same triple
# instead of re-defaulting variant or arch on their own.
export FIXTURE_VARIANT FIXTURE_ARCH="$ARCH"
REPO="standard"
# The matched reproducible profile declaration, judged
# before any stand-up: a canonical epoch in the modelled
# window, required in repro mode, rpm-only in dual mode
# (the comparator refuses a declaration it cannot shrink
# waivers for). An invalid declaration refuses here rather
# than comparing waived after both arms ran.
FIXTURE_REPRO_EPOCH="${FIXTURE_REPRO_EPOCH:-}"
if [ "$MODE" = repro ]; then
    case "$TIER" in
        smoke|full) ;;
        *)
            echo "run-harness: repro mode is modelled on smoke/full tiers only, not $TIER; refusing" >&2
            exit 1
            ;;
    esac
    if [ -z "$FIXTURE_REPRO_EPOCH" ]; then
        echo "run-harness: repro mode requires FIXTURE_REPRO_EPOCH (declared matched profile epoch); refusing" >&2
        exit 1
    fi
fi
if [ -n "$FIXTURE_REPRO_EPOCH" ]; then
    case "$FIXTURE_REPRO_EPOCH" in
        ''|*[!0-9]*|0*)
            echo "run-harness: FIXTURE_REPRO_EPOCH is not a modelled epoch: $FIXTURE_REPRO_EPOCH; refusing" >&2
            exit 1
            ;;
    esac
    if [ "${#FIXTURE_REPRO_EPOCH}" -gt 10 ] \
        || [ "$FIXTURE_REPRO_EPOCH" -lt 1577836800 ] \
        || [ "$FIXTURE_REPRO_EPOCH" -gt 4102444800 ]; then
        echo "run-harness: FIXTURE_REPRO_EPOCH is not a modelled epoch: $FIXTURE_REPRO_EPOCH; refusing" >&2
        exit 1
    fi
    if [ "$MODE" = dual ] && [ "$BACKEND" != rpm ]; then
        echo "run-harness: matched repro profile declaration is modelled for rpm only in dual mode, not $BACKEND; refusing" >&2
        exit 1
    fi
    if [ "$MODE" = engine ]; then
        echo "run-harness: FIXTURE_REPRO_EPOCH declaration cannot be honoured in engine mode (no comparator, no rerun gate); refusing" >&2
        exit 1
    fi
fi
export FIXTURE_REPRO_EPOCH
# Smoke is the quick CI tier: each wait is bounded in minutes,
# so a stuck scheduler proof fails fast with diagnostics
# instead of eating the job timeout. The full local tier keeps
# the long bound for cold caches. WAIT_TIMEOUT_SECONDS
# overrides either.
case "$TIER" in
    smoke) default_wait=300; default_poll=5 ;;
    *) default_wait=2700; default_poll=15 ;;
esac
default_budget="$(tier_budget_seconds "$TIER")"
WAIT_TIMEOUT_SECONDS="${WAIT_TIMEOUT_SECONDS:-$default_wait}"
WAIT_POLL_SECONDS="${WAIT_POLL_SECONDS:-$default_poll}"
budget_positive_int WAIT_TIMEOUT_SECONDS "$WAIT_TIMEOUT_SECONDS" 86400 || exit 1
budget_positive_int WAIT_POLL_SECONDS "$WAIT_POLL_SECONDS" 86400 || exit 1
# The aggregate deadline every wait draws from; exported so
# stand-up.sh and provision-fixture.sh share the same budget.
unset HARNESS_DEADLINE_EPOCH
budget_init "$default_budget" || exit 1
# The shared fixture validator and the fixture arch are
# probed before any evidence is judged, standalone too,
# under the same aggregate budget: a stub
# validated_arches widening the domain (src, banana), a
# FIXTURE_ARCH outside the modelled binary arches, or a
# model_problems falling through (None) instead of
# returning the empty list fails here naming the model,
# never widens a check downstream or stalls unbounded.
preflight_code=0
budget_run_bounded 30 python3 /dev/fd/3 \
    "$HARNESS_DIR" "$ARCH" 3<<'PYEOF' || preflight_code=$?
import sys

sys.path.insert(0, sys.argv[1])
try:
    import fixture_model as fm
except Exception as error:  # noqa: BLE001 - named refusal
    print(f"{sys.argv[1]}/fixture_model.py: could not "
          f"import fixture model: {error!r}",
          file=sys.stderr)
    sys.exit(1)
try:
    import obs_model
except Exception as error:  # noqa: BLE001 - named refusal
    print(f"{sys.argv[1]}/obs_model.py: could not import "
          f"harness model: {error!r}", file=sys.stderr)
    sys.exit(2)

# Judgement failure exits 3: it may be either model's
# defect (a wrong obs ARCHES or a raising obs parser
# under probe, or a fixture validator misjudging), so
# the refusal names both models, never fixture alone.
try:
    arches = fm.validated_arches(obs_model.ARCHES)
    if arches is None or sys.argv[2] not in arches \
            or sys.argv[2] in ("noarch", "src"):
        sys.exit(3)
    for bad in ("x86_64", set(fm.MODELLED_ARCHES) | {"src"},
                set(fm.MODELLED_ARCHES) | {"banana"},
                set(fm.MODELLED_ARCHES) - {"noarch"}):
        if fm.validated_arches(bad) is not None:
            sys.exit(3)
    problems = fm.model_problems(obs_model, sys.argv[2])
except SystemExit:
    raise
except Exception as error:  # noqa: BLE001 - named refusal
    print(f"{sys.argv[1]}/fixture_model.py "
          f"{sys.argv[1]}/obs_model.py: model judgement "
          f"failed: {error!r}", file=sys.stderr)
    sys.exit(3)
if type(problems) is not list or not all(
        type(problem) is str for problem in problems):
    print(f"{sys.argv[1]}/fixture_model.py: model "
          f"problems are not a list of strings: "
          f"{problems!r}", file=sys.stderr)
    sys.exit(3)
if problems:
    for problem in problems:
        print(f"{sys.argv[1]}/obs_model.py: {problem}",
              file=sys.stderr)
    sys.exit(3)
PYEOF
case "$preflight_code" in
    0) ;;
    2)
        echo "run-harness: harness model is not the" \
            "modelled domain: $HARNESS_DIR/obs_model.py" >&2
        exit 1
        ;;
    3)
        echo "run-harness: fixture model, harness model," \
            "or arch $ARCH is not the modelled domain:" \
            "$HARNESS_DIR/fixture_model.py" \
            "$HARNESS_DIR/obs_model.py" >&2
        exit 1
        ;;
    124)
        echo "run-harness: model preflight timed out" \
            "with fixture model" \
            "$HARNESS_DIR/fixture_model.py and harness" \
            "model $HARNESS_DIR/obs_model.py; refusing" >&2
        exit 1
        ;;
    *)
        echo "run-harness: fixture model or arch $ARCH is not" \
            "the modelled domain: $HARNESS_DIR/fixture_model.py" >&2
        exit 1
        ;;
esac
echo "run-harness: $TIER tier, aggregate budget ${HARNESS_BUDGET_SECONDS:-$default_budget}s, per-wait cap ${WAIT_TIMEOUT_SECONDS}s"
COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-buildcrab-stage2}"
COMPOSE="${COMPOSE:-podman compose}"
ENGINE="${ENGINE:-$(basename "${COMPOSE%% *}")}"
# OBS development bootstrap admin (published dev default, ephemeral
# loopback instance only; never a real credential).
auth=(-u "Admin:opensuse")

diagnostics() {
    # Diagnostics draw from the remaining aggregate budget,
    # recomputed per call: after the deadline they refuse
    # instead of granting themselves a fresh allowance past
    # the tier budget.
    echo "--- harness diagnostics (budget remaining $(budget_remaining)s) ---" >&2
    curl_bounded 10 -sS "${auth[@]}" "$BASE_URL/build/$PROJECT/_result" >&2 || true
    echo >&2
    for svc in backend worker; do
        echo "--- $svc log (tail) ---" >&2
        budget_run_bounded 10 "$ENGINE" logs --tail 40 \
            "$COMPOSE_PROJECT_NAME-$svc-1" >&2 2>&1 || true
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
    corpus_expected_result "$BACKEND" "$1"
}

obs_xml() {
    # $1 = mode, $2 = package (result-code/latest-job modes)
    # or expected dependency (buildinfo-error mode, with
    # $3 = the dependent package the diagnostic may name);
    # XML on stdin, extracted value on stdout. Parses the
    # complete document with a real XML parser and validates
    # it whole against the shared model in obs_model.py (the
    # same model provision-fixture.sh judges with): a
    # truncated, duplicated, nested, or otherwise unmodelled
    # HTTP-success body is a parse failure (nonzero), never
    # partial evidence. The expected project/repository/arch
    # identity ($PROJECT/$REPO/$ARCH) is threaded into every
    # mode whose document carries identity, and the document
    # must carry it exactly: a result or buildinfo for
    # another project, repository, arch, or package -- or
    # naming none of them -- is not this package's evidence.
    # The binary list carries no identity fields at all (any
    # would be unmodelled); its package-scoped endpoint is
    # the identity and the list is snapshot evidence for the
    # comparator. The parse itself draws from the aggregate
    # budget like every other evidence read.
    # Program on fd 3: stdin stays the XML document.
    budget_run_bounded 30 python3 /dev/fd/3 "$HARNESS_DIR" \
        "$1" "${2:-}" "${3:-}" "${PROJECT:-}" "${REPO:-}" \
        "${ARCH:-}" "${BACKEND:-}" 3<<'PYEOF'
import re
import sys

sys.path.insert(0, sys.argv[1])
import fixture_model
import obs_model

arches = fixture_model.validated_arches(obs_model.ARCHES)
if arches is None or sys.argv[7] not in arches \
        or sys.argv[7] in ("noarch", "src"):
    sys.exit(1)
mode, package, dependent = sys.argv[2], sys.argv[3], sys.argv[4]
expect = dict(
    project=sys.argv[5], repository=sys.argv[6],
    arch=sys.argv[7])
backend = sys.argv[8]
data = sys.stdin.buffer.read()
# The shared strict byte/construct model: UTF-8 only, no
# DOCTYPE, comment, processing instruction, CDATA, markup
# declaration or namespace construct is modelled evidence.
root, problem = obs_model.parse_xml_document(data)
if problem is not None or root is None:
    sys.exit(1)

# Exact model-result shapes, never truthiness or bare
# iteration: a malformed empty-string result iterates
# empty and would baseline/record vacuous evidence.
if mode == "result-code":
    if obs_model.package_name_ok(package) is not True:
        sys.exit(1)
    results = obs_model.result_modelled(root, expect)
    if type(results) is not list or not results or not all(
            type(entry) is tuple and len(entry) == 2
            and type(entry[1]) is dict
            and all(type(status) is tuple
                    and len(status) == 2
                    and type(status[0]) is str
                    for status in entry[1].values())
            for entry in results):
        sys.exit(1)
    for _attrs, statuses in results:
        if package in statuses:
            print(statuses[package][0])
            break
elif mode == "latest-job":
    jobs = obs_model.job_history_modelled(
        root, package, expect["arch"], backend)
    if type(jobs) is not list or not all(
            type(job) is tuple and len(job) == 2
            and type(job[0]) is int
            and type(job[1]) is str for job in jobs):
        sys.exit(1)
    if jobs:
        endtime, code = max(jobs)
        print(f"{endtime} {code}")
elif mode == "binaries":
    rows = obs_model.binary_list_modelled(root)
    if type(rows) is not list or not all(
            type(row) is tuple and len(row) == 3
            and all(type(field) is str for field in row)
            for row in rows):
        sys.exit(1)
    print("\n".join(f"{name}\t{size}\t{mtime}"
                    for name, size, mtime in rows))
elif mode == "buildinfo-error":
    if root.tag != "buildinfo" or not package or not dependent:
        sys.exit(1)
    # The root and arch element name the project,
    # repository, arch, and package whose buildinfo this
    # is; a document for another identity, or naming none,
    # is not this package's proof (obs_model judges the
    # identity with the rest of the document below).
    # The modelled scheduler diagnostic is exact:
    # "unresolvable: nothing provides <dep>", optionally
    # " needed by <dependent>" with the dependent exact and
    # nothing after it. The bare no-prefix form, a
    # comma-joined second missing dependency in the same
    # error, a wrong or garbage needed-by tail, and a
    # dependency sharing the name as a prefix are all
    # unmodelled shapes and fail closed: each is baseline
    # drift, not the control failure this package pins.
    diagnostic = re.compile(
        r"unresolvable: nothing provides " + re.escape(package)
        + r"(?: needed by " + re.escape(dependent) + r")?"
    )
    # The error must be the document's only error, a direct
    # child, in a fully modelled buildinfo (obs_model: the
    # real scheduler document also carries arch/srcmd5/rev/
    # specfile/versrel/bcnt/release/debuginfo and a schema
    # tail, each in its domain), with no dependency
    # resolution beside it: a nested error or bdeps (or
    # dep/pdep/preinstallimage) beside the error mean
    # resolution partially succeeded, which is not the
    # unresolvable shape.
    errors = [child for child in root if child.tag == "error"]
    if (
        obs_model.buildinfo_modelled(
            root, dict(expect, package=dependent,
                       backend=backend)) is not True
        or len(errors) != 1
        or any(child.tag in ("bdep", "dep", "pdep",
                             "preinstallimage")
               for child in root)
    ):
        sys.exit(1)
    text = (errors[0].text or "").strip()
    if diagnostic.fullmatch(text):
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
    curl_bounded 30 -fsS "${auth[@]}" "$BASE_URL/build/$PROJECT/_result" 2>/dev/null \
        | obs_xml result-code "$1" 2>/dev/null || true
}

latest_job() {
    # $1 = package; prints "<endtime> <code>" of its newest
    # job-history entry, empty when it has never completed a job.
    # Returns nonzero on transport, HTTP or parse failure, so a
    # failed lookup is never mistaken for an empty history.
    # Only a complete, valid jobhistlist document may baseline
    # as empty (see obs_xml).
    curl_bounded 30 -fsS "${auth[@]}" \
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
    if [ -L "$HARNESS_DIR/captures" ] || [ ! -d "$HARNESS_DIR/captures" ]; then
        echo "run-harness: captures is not a directory; capture snapshot cannot be taken" >&2
        return 1
    fi
    # Sets CAPTURES_BEFORE to the capture directories present
    # now. A snapshot that cannot be taken fails before the
    # rebuild request, for the same reason as the job snapshot.
    # %q-encoded one per line: a capture name containing a
    # newline cannot forge membership for a different name.
    local snapshot
    # shellcheck disable=SC2016 # / are the inner shell arguments
    snapshot="$(budget_run_bounded 30 bash -c 'set -o pipefail; find "$1/captures" -mindepth 1 -maxdepth 1 -print0 | sort -z |
        while IFS= read -r -d "" d; do printf "%q\n" "$d"; done' _ "$HARNESS_DIR")" \
        || { echo "run-harness: capture snapshot failed before rebuild request" >&2; return 1; }
    CAPTURES_BEFORE="$snapshot"
}

request_rebuild() {
    # $1 = package.
    curl_bounded 30 -fsS "${auth[@]}" -X POST \
        "$BASE_URL/build/$PROJECT?cmd=rebuild&package=$1&repository=$REPO&arch=$ARCH" \
        >/dev/null || { echo "run-harness: rebuild request for $1 failed" >&2; return 1; }
}

wipe_binaries() {
    # $1 = package. Without the wipe an identical rebuild
    # records `unchanged` and OBS retains the previous
    # build's binaries and log as this arm's result.
    curl_bounded 30 -fsS "${auth[@]}" -X POST \
        "$BASE_URL/build/$PROJECT?cmd=wipe&package=$1&repository=$REPO&arch=$ARCH" \
        >/dev/null || { echo "run-harness: wipe request for $1 failed" >&2; return 1; }
}

wait_result_present() {
    # $1 = package; the scheduler must know it before a rebuild
    # request or a job-history snapshot means anything.
    local pkg="$1" started=$SECONDS last_report=$SECONDS
    local deadline
    deadline="$(budget_deadline "$WAIT_TIMEOUT_SECONDS")"
    local BUDGET_WAIT_DEADLINE="$deadline"
    while [ -z "$(result_code "$pkg")" ]; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            echo "run-harness: $pkg has no build result after $((SECONDS - started))s (per-wait cap ${WAIT_TIMEOUT_SECONDS}s, budget remaining $(budget_remaining)s)" >&2
            return 1
        fi
        if [ $((SECONDS - last_report)) -ge 60 ]; then
            last_report=$SECONDS
            echo "$pkg: waiting for a build result ($((SECONDS - started))s)"
        fi
        budget_poll_sleep "$deadline" "$WAIT_POLL_SECONDS" || true
    done
}

wait_settled() {
    # $1 = package; wait until no job for it is queued or in
    # flight, so the job-history and capture baselines taken
    # next cannot straddle a dispatch provision (or an
    # earlier package's completion) started. The capture shim
    # creates the capture directory at engine entry, so
    # baselining while such a job builds puts its capture in
    # CAPTURES_BEFORE while its endtime is still newer than
    # the job snapshot; a rebuild request against a building
    # package coalesces into that job instead of dispatching
    # a second one, wait_terminal then accepts it as the
    # fresh job, and find_capture can never see its capture
    # as new. Settling first makes the rebuild below the
    # dispatch that creates both the fresh job and the new
    # capture. Blocked, unknown, and absent results are not
    # settled either: the scheduler can still dispatch them
    # on its own. A package that never settles fails here,
    # before any baseline or rebuild request.
    local pkg="$1" code
    local started=$SECONDS last_report=$SECONDS deadline
    deadline="$(budget_deadline "$WAIT_TIMEOUT_SECONDS")"
    local BUDGET_WAIT_DEADLINE="$deadline"
    while true; do
        code="$(result_code "$pkg")"
        case "$code" in
            succeeded|failed|broken|disabled|excluded|locked|unresolvable)
                return 0
                ;;
        esac
        if [ "$SECONDS" -ge "$deadline" ]; then
            echo "run-harness: $pkg did not settle within $((SECONDS - started))s (per-wait cap ${WAIT_TIMEOUT_SECONDS}s, budget remaining $(budget_remaining)s, result '${code:-absent}'); baselines not taken" >&2
            return 1
        fi
        if [ $((SECONDS - last_report)) -ge 60 ]; then
            last_report=$SECONDS
            echo "$pkg: waiting to settle before baselines ($((SECONDS - started))s, result '${code:-absent}')"
        fi
        budget_poll_sleep "$deadline" "$WAIT_POLL_SECONDS" || true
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
    local started=$SECONDS last_report=$SECONDS deadline
    deadline="$(budget_deadline "$WAIT_TIMEOUT_SECONDS")"
    local BUDGET_WAIT_DEADLINE="$deadline"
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
                            budget_poll_sleep "$deadline" "$WAIT_POLL_SECONDS" || true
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
            echo "run-harness: $pkg no fresh job within $((SECONDS - started))s (per-wait cap ${WAIT_TIMEOUT_SECONDS}s, budget remaining $(budget_remaining)s, result '${code:-absent}', latest job '${job:-none}', snapshot endtime $before)" >&2
            return 1
        fi
        if [ $((SECONDS - last_report)) -ge 60 ]; then
            last_report=$SECONDS
            echo "$pkg: waiting for a fresh terminal job ($((SECONDS - started))s, result '${code:-absent}', latest job '${job:-none}')"
        fi
        budget_poll_sleep "$deadline" "$WAIT_POLL_SECONDS" || true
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
    local deadline started last_report job_before job_after
    TERM_RESULT=""
    TERM_JOB=""
    TERM_JOB_END=""
    # No stale request time carries into this proof: an early
    # failure records no requested_at at all.
    REQUESTED_AT=""
    wait_result_present "$pkg" || return 1
    # Job-history baseline before the rebuild request: a newer
    # job after it is a dispatch, whatever the captures say.
    # The capture baseline is the arm-start one (run_arm), so a
    # dispatch earlier in the arm is caught there.
    if ! snapshot_job_end "$pkg"; then
        echo "run-harness: $pkg job-history snapshot failed before rebuild request" >&2
        return 1
    fi
    job_before="${SNAPSHOT_END:-0}"
    # The proof deadline and elapsed timer start at the
    # rebuild, still capped by the aggregate budget:
    # wait_result_present above has a full wait budget of its
    # own, and a late initial result must not leave the
    # post-rebuild proof an already-expired deadline.
    # requested_at likewise records the actual request time.
    REQUESTED_AT="$(date +%s)"
    deadline="$(budget_deadline "$WAIT_TIMEOUT_SECONDS")"
    local BUDGET_WAIT_DEADLINE="$deadline"
    started=$SECONDS
    last_report=$SECONDS
    request_rebuild "$pkg" || return 1
    while true; do
        code="$(result_code "$pkg")"
        # The scheduler recomputes buildinfo on request; the
        # call itself can take a minute, so its cap is wider
        # than a plain API read and still inside the budget.
        body="$(curl_bounded 120 -sS "${auth[@]}" \
            "$BASE_URL/build/$PROJECT/$REPO/$ARCH/$pkg/_buildinfo" \
            2>/dev/null)" || body=""
        if [ "$code" = unresolvable ] \
            && printf '%s' "$body" \
                | obs_xml buildinfo-error \
                    "$(unresolvable_dep "$BACKEND")" \
                    buildcrab-unresolvable >/dev/null 2>&1; then
            if ! snapshot_job_end "$pkg"; then
                echo "run-harness: $pkg job-history snapshot failed after unresolvable proof" >&2
                return 1
            fi
            job_after="${SNAPSHOT_END:-0}"
            if [ "$job_after" -gt "$job_before" ]; then
                TERM_RESULT="$code"
                echo "run-harness: $pkg dispatched a job (endtime $job_after after baseline $job_before), expected no job" >&2
                return 1
            fi
            echo "$pkg: unresolvable (buildinfo names the missing dependency)"
            TERM_RESULT=unresolvable
            return 0
        fi
        case "$code" in
            succeeded|failed|broken|disabled|excluded)
                mismatches=$((mismatches + 1))
                if [ "$mismatches" -ge 2 ]; then
                    TERM_RESULT="$code"
                    echo "run-harness: $pkg reached $code, expected unresolvable with buildinfo naming $(unresolvable_dep "$BACKEND")" >&2
                    return 1
                fi
                ;;
        esac
        if [ "$SECONDS" -ge "$deadline" ]; then
            TERM_RESULT="$code"
            echo "run-harness: $pkg still '${code:-absent}' after $((SECONDS - started))s (per-wait cap ${WAIT_TIMEOUT_SECONDS}s, budget remaining $(budget_remaining)s), expected unresolvable with buildinfo naming $(unresolvable_dep "$BACKEND")" >&2
            BUDGET_WAIT_DEADLINE=""
            echo "run-harness: last buildinfo body: $(printf '%s' "$body" | budget_run_bounded 10 head -c 500)" >&2
            return 1
        fi
        if [ $((SECONDS - last_report)) -ge 60 ]; then
            last_report=$SECONDS
            echo "$pkg: waiting for unresolvable proof ($((SECONDS - started))s, result '${code:-absent}')"
        fi
        budget_poll_sleep "$deadline" "$WAIT_POLL_SECONDS" || true
    done
}

# classify_argv: engine-grammar classification of a capture
# argv file, from the shared grammar table
# (engine-grammar.sh, also sourced by capture-shim.sh, so
# the two sides cannot disagree on whether a recording is
# a build). Sets CLASS to lifecycle, build, or bad, and
# RECIPE to the positional recipe for a build. A lifecycle
# verb beside a recipe or any build flag, a second verb, an
# unknown flag, or a missing value is bad: the engine
# refuses those, so the capture cannot be read as either
# shape. Inert VM plumbing stays lifecycle.
classify_argv() {
    local file="$1" token
    local -a tokens=()
    CLASS=bad
    RECIPE=""
    # Read and validate argv once, here: a missing,
    # symlinked, non-regular, or unreadable argv is a read
    # error (nonzero, fail-closed), never an empty token
    # list the caller could read as lifecycle or no
    # dispatch. The read loop alone swallows a directory
    # read error into zero tokens.
    if [ -L "$file" ] || [ ! -f "$file" ] || [ ! -r "$file" ]; then
        return 1
    fi
    while IFS= read -r token || [ -n "$token" ]; do
        tokens+=("$token")
    done < "$file" || return 1
    if [ "${#tokens[@]}" -gt 0 ]; then
        engine_grammar_parse "${tokens[@]}"
    else
        engine_grammar_parse
    fi
    RECIPE="$EG_RECIPE"
    if [ "$EG_BAD" -ne 0 ] || [ "$EG_VERBS" -gt 1 ]; then
        CLASS=bad
    elif [ "$EG_VERBS" -eq 1 ]; then
        if [ "$EG_RECIPES" -gt 0 ] || [ "$EG_BUILD_FLAG" -ne 0 ]; then
            CLASS=bad
        else
            CLASS=lifecycle
        fi
    elif [ "$EG_HAS_ROOT" -eq 1 ] && [ "$EG_RECIPES" -eq 1 ]; then
        case "$RECIPE" in
            *.spec|*.dsc|PKGBUILD|*/PKGBUILD|APKBUILD|*/APKBUILD|flatpak.yaml|*/flatpak.yaml|*.kiwi|_preinstallimage|*/_preinstallimage|Dockerfile|*/Dockerfile|*.productcompose)
                CLASS=build
                ;;
            *) CLASS=bad ;;
        esac
    else
        CLASS=bad
    fi
}

capture_exit_code_ok() {
    # $1 = recorded exit-code content. The one exit-code
    # domain both capture correlation and the caller judge
    # with: a non-empty decimal integer in 0-255 (the
    # comparator domain). Returns 0 when valid, 1 when not
    # an integer, 2 when an integer out of range, so the
    # caller can name the shape it found.
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
    esac
    if [ "${#1}" -gt 3 ] || [ "$1" -gt 255 ]; then
        return 2
    fi
    return 0
}

recorded_recipe_identity() {
    # $1 = capture dir, $2 = shared recipe name, $3 = package.
    # Arch/flatpak/apk/preinstallimage recipes share one name
    # across packages,
    # so identity is the recorded recipe content: returns 0
    # when it names this package (or, for a corpus-declared
    # nameless package, carries the complete nameless shape:
    # no name field but a dependency declaration), 3 when it
    # positively carries another package's name field, and 1
    # when identity cannot be proven (missing/symlinked/
    # non-regular/unreadable/empty recorded recipe, no name
    # field on a named package, grep error, or budget
    # refusal). Grep no-match maps to 3 in the wrapper
    # because a budget refusal also returns 1 and must not
    # read as another package.
    local d="$1" want_recipe="$2" pkg="$3" grep_rc=0
    if [ -L "$d/inputs" ] \
        || [ -L "$d/inputs/$want_recipe" ] \
        || [ ! -f "$d/inputs/$want_recipe" ] \
        || [ ! -r "$d/inputs/$want_recipe" ] \
        || [ ! -s "$d/inputs/$want_recipe" ]; then
        return 1
    fi
    # Docker recipes share the Dockerfile name and the
    # extra recipe names the hello base in FROM, so a
    # bare package grep would match another package's
    # capture; identity is the anchored BuildName
    # directive instead.
    local identity_pattern="$pkg"
    if [ "$BACKEND" = docker ]; then
        identity_pattern="^#!BuildName:[[:space:]]*${pkg}[[:space:]]*$"
    fi
    # shellcheck disable=SC2016 # $1/$2 are the inner script parameters
    budget_run_bounded 10 sh -c \
        'grep -qE -- "$1" "$2"; rc=$?; [ "$rc" -eq 1 ] && exit 3; exit "$rc"' \
        _ "$identity_pattern" "$d/inputs/$want_recipe" \
        2>/dev/null || grep_rc=$?
    case "$grep_rc" in
        0) return 0 ;;
        3) ;;
        *) return 1 ;;
    esac
    # Not naming this package is another package only when
    # the recorded recipe positively carries a name field
    # (pkgname= arch/apk, id: flatpak, Name: preinstallimage
    # anchored at the line start and read case-insensitively
    # as stock reads the tag); a partial copy with no name
    # field proves nothing.
    grep_rc=0
    # shellcheck disable=SC2016 # $1/$2 are the inner script parameters
    budget_run_bounded 10 sh -c \
        'grep -qE -- "$1" "$2"; rc=$?; [ "$rc" -eq 1 ] && exit 3; exit "$rc"' \
        _ '^[[:space:]]*(pkgname=[^[:space:]]|(app-)?id:[[:space:]]*[^[:space:]])|^[Nn][Aa][Mm][Ee][[:space:]]*:[[:space:]]*[^[:space:]]|^#!BuildName:[[:space:]]*[^[:space:]]' \
        "$d/inputs/$want_recipe" \
        2>/dev/null || grep_rc=$?
    case "$grep_rc" in
        0) return 3 ;;
        3) ;;
        *) return 1 ;;
    esac
    # No name field: only a corpus-declared nameless
    # package (Factory preinstallimage-base, whose recipe
    # is BuildRequires/#!BuildIgnore lines only) is proven
    # by the complete nameless shape. A partial copy with
    # no dependency declaration, and a nameless recipe
    # beside a named package, prove nothing.
    recipe_nameless "$BACKEND" "$pkg" || return 1
    # An empty Name: tag is a malformed named recipe, not
    # the nameless shape: unreadable, never identity.
    grep_rc=0
    # shellcheck disable=SC2016 # $1/$2 are the inner script parameters
    budget_run_bounded 10 sh -c \
        'grep -qE -- "$1" "$2"; rc=$?; [ "$rc" -eq 1 ] && exit 3; exit "$rc"' \
        _ '^[Nn][Aa][Mm][Ee][[:space:]]*:' \
        "$d/inputs/$want_recipe" \
        2>/dev/null || grep_rc=$?
    case "$grep_rc" in
        3) ;;
        *) return 1 ;;
    esac
    grep_rc=0
    # shellcheck disable=SC2016 # $1/$2 are the inner script parameters
    budget_run_bounded 10 sh -c \
        'grep -qiE -- "$1" "$2"; rc=$?; [ "$rc" -eq 1 ] && exit 3; exit "$rc"' \
        _ '^(buildrequires|buildprereq|#!buildrequires)[[:space:]]*:[[:space:]]*[^[:space:]]' \
        "$d/inputs/$want_recipe" \
        2>/dev/null || grep_rc=$?
    case "$grep_rc" in
        0) return 0 ;;
        *) return 1 ;;
    esac
}

# verify_delegated_uid_gid: $1 = a build capture's
# argv-delegated file, $2 = the arm's declared repro
# uid:gid pair. The declaration in repro-env.json is
# an assertion until the delegated argv proves it:
# at least one --uid token (every spelling) must be
# present, every --uid token must carry exactly the
# declared pair, and no --norootforbuild may survive
# outside a --kiwi-parameter value, whose token is
# verbatim kiwi-ng spelling, never an engine flag
# (the one value the grammar takes dash-prefixed, so
# no other flag value can spell either token in a
# well-formed build argv). A missing, symlinked,
# non-regular, unreadable, or empty file refuses.
verify_delegated_uid_gid() {
    local file="$1" pair="$2" token uid_seen=0
    local -a tokens=()
    if [ -L "$file" ] || [ ! -f "$file" ] \
        || [ ! -r "$file" ] || [ ! -s "$file" ]; then
        return 1
    fi
    while IFS= read -r token || [ -n "$token" ]; do
        tokens+=("$token")
    done < "$file" || return 1
    local i=0 n=${#tokens[@]}
    while [ "$i" -lt "$n" ]; do
        token="${tokens[i]}"
        i=$((i + 1))
        case "$token" in
            --kiwi-parameter|-kiwi-parameter)
                [ "$i" -lt "$n" ] || return 1
                i=$((i + 1))
                ;;
            --kiwi-parameter=*|-kiwi-parameter=*)
                [ -n "${token#*=}" ] || return 1
                ;;
            --norootforbuild|-norootforbuild|\
            --norootforbuild=*|-norootforbuild=*)
                return 1
                ;;
            --uid|-uid)
                [ "$i" -lt "$n" ] || return 1
                [ "${tokens[i]}" = "$pair" ] || return 1
                i=$((i + 1))
                uid_seen=1
                ;;
            --uid=*|-uid=*)
                [ "${token#*=}" = "$pair" ] || return 1
                uid_seen=1
                ;;
        esac
    done
    [ "$uid_seen" -eq 1 ]
}

# verify_capture_payload_dir_order: $1 = a build
# capture's env file, $2 = the arm's declared repro
# payload directory order. The declaration in
# repro-env.json is an assertion until the recorded
# engine environment proves it: exactly one
# BUILDCRAB_PAYLOAD_DIR_ORDER line carrying exactly
# the declared value, no duplicate or differing line.
# A missing, symlinked, non-regular, unreadable, or
# empty file refuses.
verify_capture_payload_dir_order() {
    local file="$1" declared="$2" line seen=0
    if [ -L "$file" ] || [ ! -f "$file" ] \
        || [ ! -r "$file" ] || [ ! -s "$file" ]; then
        return 1
    fi
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
            BUILDCRAB_PAYLOAD_DIR_ORDER=*)
                [ "$seen" -eq 0 ] || return 1
                [ "${line#BUILDCRAB_PAYLOAD_DIR_ORDER=}" \
                    = "$declared" ] || return 1
                seen=1
                ;;
        esac
    done < "$file" || return 1
    [ "$seen" -eq 1 ]
}

find_capture() {
    # $1 = package, $2 = expected engine target. Sets
    # CAPTURE_DIR to the newest complete capture recorded
    # since snapshot_captures whose recipe is the package's
    # recipe and whose target is this arm's engine, and
    # CAPTURE_COUNT to how many such complete captures exist
    # (a retry records more than one invocation; the newest
    # backs the terminal result). An incomplete new build
    # capture that could be this package's (unreadable,
    # missing or invalid exit code, missing recorded
    # inputs) sets CAPTURE_UNREADABLE instead of counting
    # or skipping clean; a capture whose recipe proves it
    # is another package's dispatch is skipped however
    # incomplete it is, since a concurrent build of another
    # package is still being recorded while this package
    # is judged. In repro mode a complete capture
    # whose delegated argv does not carry exactly the
    # declared --uid pair (verify_delegated_uid_gid) sets
    # CAPTURE_UID_GID_BAD and still counts, so the caller
    # fails the package in that arm on observed evidence
    # instead of the declaration passing as assertion.
    # The recorded environment's payload directory order
    # is judged the same way into
    # CAPTURE_PAYLOAD_DIR_ORDER_BAD.
    # Unreadable evidence beside a complete
    # capture gets the same grace to settle (a same-package
    # retry or lifecycle call still being written) before
    # the caller fails on it. Fails when no complete
    # capture exists: without a recorded invocation there
    # is no observed exit code to compare.
    local pkg="$1" want_target="$2" d recipe target f bad quoted want_recipe grep_rc recorded_exit
    local scanned=0 final=0 exact pkg_base best_dir="" best_count=0 best_wrong=0
    local wrong_version_reported=0
    pkg_base="${pkg%%:*}"
    want_recipe="$(backend_recipe "$BACKEND" "$pkg")"
    # The capture is written before bs_worker reports the job
    # end, so it exists by the terminal result; a short grace
    # covers filesystem visibility, not a second build wait.
    local grace="$WAIT_TIMEOUT_SECONDS"
    if [ "$grace" -gt 60 ]; then
        grace=60
    fi
    local deadline
    deadline="$(budget_deadline "$grace")"
    # shellcheck disable=SC2034 # read by budget.sh bounded calls
    local BUDGET_WAIT_DEADLINE="$deadline"
    local started=$SECONDS last_report=""
    CAPTURE_DIR=""
    CAPTURE_COUNT=0
    CAPTURE_WRONG_TARGET=0
    CAPTURE_UNREADABLE=0
    CAPTURE_UID_GID_BAD=0
    CAPTURE_PAYLOAD_DIR_ORDER_BAD=0
    if [ -L "$HARNESS_DIR/captures" ] || [ ! -d "$HARNESS_DIR/captures" ] \
        || [ ! -r "$HARNESS_DIR/captures" ] || [ ! -x "$HARNESS_DIR/captures" ]; then
        # Capture evidence that cannot be enumerated proves
        # nothing: fail this package, never skip past it.
        echo "run-harness: captures directory is unreadable; $pkg capture evidence cannot be enumerated" >&2
        CAPTURE_UNREADABLE=1
        return 1
    fi
    while true; do
        if [ "$scanned" -ne 0 ] && [ "$final" -eq 0 ] \
            && [ "$SECONDS" -ge "$deadline" ]; then
            # The poll sleep lands on the deadline, where
            # bounded reads refuse: one final scan with
            # the wait deadline extended past the reads
            # judges evidence that settled in the last
            # poll interval, and the previous scan's
            # result is preserved if even that scan
            # cannot read (aggregate budget exhausted).
            final=1
            # shellcheck disable=SC2034 # read by budget.sh bounded calls
            BUDGET_WAIT_DEADLINE=$((SECONDS + 10))
        fi
        CAPTURE_DIR=""
        CAPTURE_COUNT=0
        CAPTURE_UNREADABLE=0
        for d in "$HARNESS_DIR"/captures/* \
            "$HARNESS_DIR"/captures/.[!.]* \
            "$HARNESS_DIR"/captures/..?*; do
            [ -e "$d" ] || [ -L "$d" ] || continue
            printf -v quoted '%q' "$d"
            case "
$CAPTURES_BEFORE
" in
                *"
$quoted
"*) continue ;;
            esac
            if [ -L "$d" ] || [ ! -d "$d" ] || [ ! -r "$d" ] || [ ! -x "$d" ]; then
                # A new capture that cannot be enumerated could
                # be this arm's invocation (or a wrong-target
                # one) hiding from correlation; record it
                # instead of skipping it as never dispatched.
                CAPTURE_UNREADABLE=1
                continue
            fi
            # argv is the capture's identity, so its shape
            # is judged for every new capture. -L first and
            # independently: -e is false for a dangling
            # symlink, so gating on it would skip the
            # symlink check and let unreadable evidence
            # count as no dispatch.
            if [ -L "$d/argv" ] \
                || { [ -e "$d/argv" ] \
                    && { [ ! -f "$d/argv" ] || [ ! -r "$d/argv" ]; }; }; then
                CAPTURE_UNREADABLE=1
                continue
            fi
            if [ ! -f "$d/argv" ] || [ ! -s "$d/argv" ]; then
                # The shim writes argv first: a new capture
                # without it is incomplete evidence, not an
                # in-progress invocation.
                CAPTURE_UNREADABLE=1
                continue
            fi
            classify_argv "$d/argv" || {
                CAPTURE_UNREADABLE=1
                continue
            }
            case "$CLASS" in
                lifecycle) continue ;;
                build) recipe="$RECIPE" ;;
                *)
                    CAPTURE_UNREADABLE=1
                    continue
                    ;;
            esac
            # Identity before completeness: a build capture
            # whose recipe is not this package's is another
            # package's dispatch, and its exit code and
            # recorded inputs are that package's evidence
            # to judge, not this one's. Judging them here
            # fails this package on a concurrent build of
            # another package that is still being recorded
            # (no exit code until its engine returns) or
            # whose recorded inputs differ in shape.
            exact=1
            case "$recipe" in
                */"$want_recipe"|"$want_recipe") ;;
                */"$pkg_base"_*.dsc|"$pkg_base"_*.dsc)
                    # A deb recipe for this package at
                    # another version could be this arm's
                    # dispatch with the wrong recipe: judge
                    # its completeness below, but it never
                    # counts as this package's capture.
                    if [ "$BACKEND" != deb ]; then
                        continue
                    fi
                    exact=0
                    ;;
                *) continue ;;
            esac
            # Arch, flatpak, apk, and preinstallimage recipes
            # share one name across
            # packages, so the recorded recipe content must
            # also name this package, or carry the complete
            # nameless shape for a corpus-declared nameless
            # package. Only a recorded recipe
            # naming another package is another package's
            # dispatch: a missing, symlinked, non-regular,
            # unreadable, or empty recorded recipe (the
            # shim's copy failed), a grep error, or a budget
            # refusal is incomplete evidence that could be
            # this arm's invocation hiding from correlation,
            # the same fail-closed shape assert_no_capture
            # applies. Grep no-match maps to 3 because a budget
            # refusal also returns 1 and must not read as
            # another package.
            case "$BACKEND" in
                arch|flatpak|apk|preinstallimage|docker)
                    grep_rc=0
                    recorded_recipe_identity "$d" "$want_recipe" "$pkg" \
                        || grep_rc=$?
                    case "$grep_rc" in
                        0) ;;
                        3) continue ;;
                        *)
                            CAPTURE_UNREADABLE=1
                            continue
                            ;;
                    esac
                    ;;
            esac
            # From here the capture could be this package's,
            # so every completeness shape is judged: a
            # symlinked, non-regular, or unreadable target
            # or exit-code file, a missing exit code or
            # target, an empty, garbage, or out-of-range
            # exit code, and missing recorded inputs are
            # incomplete evidence beside a complete capture,
            # never a dispatch to skip past. The grace loop
            # re-scans, so a capture still being written
            # clears the flag on the scan where it
            # completes. Reads are bounded (a valid exit
            # code is at most three digits and a newline)
            # and a budget refusal reading one is
            # unreadable, like the target read below.
            bad=0
            for f in target exit-code; do
                if [ -L "$d/$f" ] \
                    || { [ -e "$d/$f" ] \
                        && { [ ! -f "$d/$f" ] || [ ! -r "$d/$f" ]; }; } \
                    || [ ! -f "$d/$f" ]; then
                    bad=1
                fi
            done
            if [ "$bad" -ne 0 ]; then
                CAPTURE_UNREADABLE=1
                continue
            fi
            recorded_exit="$(budget_run_bounded 10 head -c 16 "$d/exit-code" 2>/dev/null)" || {
                CAPTURE_UNREADABLE=1
                continue
            }
            if ! capture_exit_code_ok "$recorded_exit"; then
                CAPTURE_UNREADABLE=1
                continue
            fi
            bad=0
            if [ -L "$d/inputs" ]; then
                bad=1
            fi
            for f in .build.config .build.rpmlist; do
                if [ -L "$d/inputs/$f" ] \
                    || [ ! -f "$d/inputs/$f" ] \
                    || [ ! -s "$d/inputs/$f" ] \
                    || [ ! -r "$d/inputs/$f" ]; then
                    bad=1
                fi
            done
            if [ "$bad" -ne 0 ]; then
                CAPTURE_UNREADABLE=1
                continue
            fi
            # A target that cannot be read (or a budget
            # refusal reading it) is incomplete evidence,
            # not a capture to skip past a complete one.
            # The read is bounded; an over-long target
            # truncates and reads as the wrong engine.
            target="$(budget_run_bounded 10 head -c 4096 "$d/target" 2>/dev/null)" || {
                CAPTURE_UNREADABLE=1
                continue
            }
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
            if [ "$exact" -eq 0 ]; then
                if [ "$wrong_version_reported" -eq 0 ]; then
                    echo "run-harness: $pkg capture $d recorded recipe $recipe, expected $want_recipe" >&2
                    wrong_version_reported=1
                fi
                CAPTURE_UNREADABLE=1
                continue
            fi
            if [ "$MODE" = repro ] \
                && ! verify_delegated_uid_gid \
                    "$d/argv-delegated" "$REPRO_UID_GID"; then
                if [ "$CAPTURE_UID_GID_BAD" -eq 0 ]; then
                    echo "run-harness: $pkg capture $d delegated argv does not carry exactly the declared repro --uid $REPRO_UID_GID, or carries --norootforbuild" >&2
                fi
                CAPTURE_UID_GID_BAD=1
            fi
            if [ "$MODE" = repro ] \
                && ! verify_capture_payload_dir_order \
                    "$d/env" "$REPRO_PAYLOAD_DIR_ORDER"; then
                if [ "$CAPTURE_PAYLOAD_DIR_ORDER_BAD" -eq 0 ]; then
                    echo "run-harness: $pkg capture $d recorded environment does not carry exactly the declared repro payload directory order $REPRO_PAYLOAD_DIR_ORDER" >&2
                fi
                CAPTURE_PAYLOAD_DIR_ORDER_BAD=1
            fi
            CAPTURE_COUNT=$((CAPTURE_COUNT + 1))
            if [ -z "$CAPTURE_DIR" ] || [ "$d" -nt "$CAPTURE_DIR" ]; then
                CAPTURE_DIR="$d"
            fi
        done
        scanned=1
        if [ -n "$CAPTURE_DIR" ] && [ "$CAPTURE_COUNT" -ge "$best_count" ]; then
            best_dir="$CAPTURE_DIR"
            best_count="$CAPTURE_COUNT"
            best_wrong="$CAPTURE_WRONG_TARGET"
        fi
        if [ -n "$CAPTURE_DIR" ] && [ "$CAPTURE_UNREADABLE" -eq 0 ]; then
            return 0
        fi
        if [ "$final" -ne 0 ]; then
            if [ -n "$best_dir" ] \
                && { [ -z "$CAPTURE_DIR" ] \
                    || [ "$CAPTURE_COUNT" -lt "$best_count" ]; }; then
                CAPTURE_DIR="$best_dir"
                CAPTURE_COUNT="$best_count"
                CAPTURE_WRONG_TARGET="$best_wrong"
                CAPTURE_UNREADABLE=1
            fi
            if [ -n "$CAPTURE_DIR" ]; then
                # The unreadable evidence never settled
                # within the grace: return the complete
                # capture with the flag set so the caller
                # fails on it, exactly as a permanently
                # incomplete capture must.
                return 0
            fi
            echo "run-harness: no new $want_recipe capture for $pkg recorded within ${grace}s grace (budget remaining $(budget_remaining)s)" >&2
            return 1
        fi
        if [ -z "$last_report" ] \
            || [ $((SECONDS - last_report)) -ge 60 ]; then
            last_report=$SECONDS
            echo "$pkg: waiting for a new $want_recipe capture for $pkg to settle ($((SECONDS - started))s, grace ${grace}s, budget remaining $(budget_remaining)s)"
        fi
        budget_poll_sleep "$deadline" "$WAIT_POLL_SECONDS" || true
    done
}

assert_no_capture() {
    # $1 = package. The unresolvable control must not dispatch
    # in either arm: a new capture for its recipe is a dispatch.
    local pkg="$1" d recipe quoted want_recipe grep_rc pkg_base
    pkg_base="${pkg%%:*}"
    want_recipe="$(backend_recipe "$BACKEND" "$pkg")"
    if [ -L "$HARNESS_DIR/captures" ] || [ ! -d "$HARNESS_DIR/captures" ] \
        || [ ! -r "$HARNESS_DIR/captures" ] || [ ! -x "$HARNESS_DIR/captures" ]; then
        echo "run-harness: captures directory is unreadable; $pkg dispatch cannot be disproven" >&2
        return 1
    fi
    for d in "$HARNESS_DIR"/captures/* \
        "$HARNESS_DIR"/captures/.[!.]* \
        "$HARNESS_DIR"/captures/..?*; do
        [ -e "$d" ] || [ -L "$d" ] || continue
        printf -v quoted '%q' "$d"
        case "
$CAPTURES_BEFORE
" in
            *"
$quoted
"*) continue ;;
        esac
        if [ -L "$d" ] || [ ! -d "$d" ] || [ ! -r "$d" ] || [ ! -x "$d" ]; then
            echo "run-harness: $pkg has an unreadable new capture $d; dispatch cannot be disproven" >&2
            return 1
        fi
        # -L independently: -e is false for a dangling
        # argv symlink (see find_capture).
        if [ -L "$d/argv" ] \
            || { [ -e "$d/argv" ] \
                && { [ ! -f "$d/argv" ] || [ ! -r "$d/argv" ]; }; }; then
            echo "run-harness: $pkg has an unreadable new capture $d; dispatch cannot be disproven" >&2
            return 1
        fi
        # The shim writes argv first, before delegating: a
        # new capture without a non-empty argv is incomplete
        # evidence, and incomplete evidence cannot disprove
        # a dispatch. A build invocation (--root) whose
        # recipe line is missing is the same.
        if [ ! -s "$d/argv" ]; then
            echo "run-harness: $pkg has an incomplete new capture $d; dispatch cannot be disproven" >&2
            return 1
        fi
        # The classifier reads argv once and validates it;
        # RECIPE comes from that single read, never a
        # second tail whose result lifecycle and malformed
        # shapes would discard.
        classify_argv "$d/argv" || {
            echo "run-harness: $pkg has an unreadable new capture $d; dispatch cannot be disproven" >&2
            return 1
        }
        case "$CLASS" in
            lifecycle) continue ;;
            build) recipe="$RECIPE" ;;
            *)
                echo "run-harness: $pkg has an incomplete or contradictory new capture $d; dispatch cannot be disproven" >&2
                return 1
                ;;
        esac
        case "$recipe" in
            */"$want_recipe"|"$want_recipe")
                case "$BACKEND" in
                    arch|flatpak|apk|preinstallimage|docker)
                        grep_rc=0
                        recorded_recipe_identity "$d" "$want_recipe" "$pkg" \
                            || grep_rc=$?
                        case "$grep_rc" in
                            0) ;;
                            3) continue ;;
                            *)
                                echo "run-harness: $pkg has an incomplete new capture $d; dispatch cannot be disproven" >&2
                                return 1
                                ;;
                        esac
                        ;;
                esac
                echo "run-harness: $pkg dispatched in this arm (capture $d), expected no job" >&2
                return 1
                ;;
            */"$pkg_base"_*.dsc|"$pkg_base"_*.dsc)
                # A deb recipe for this package at another
                # version is this package's dispatch evidence
                # (find_capture judges it the same way), never
                # another package to skip past.
                if [ "$BACKEND" = deb ]; then
                    echo "run-harness: $pkg dispatched in this arm (capture $d, recipe $recipe), expected no job" >&2
                    return 1
                fi
                ;;
        esac
    done
}

# rpm metadata compared between arms: every identity, dependency,
# scriptlet, and changelog field, plus BUILDHOST/BUILDTIME
# (dropped by the comparator unmatched, judged exact under a
# declared matched repro profile; the payload digest, which
# embeds build-time file mtimes, stays excluded). Payload
# paths, sizes, modes, and per-file digests compare through
# --dump in the comparator, with the hardlink grouping
# the payload verifier appends: --dump alone cannot
# tell hardlinks from identical copies.
RPM_QUERYFORMAT='NAME %{NAME}\nVERSION %{VERSION}\nRELEASE %{RELEASE}\nEPOCH %{EPOCH}\nARCH %{ARCH}\nSOURCERPM %{SOURCERPM}\nSUMMARY %{SUMMARY}\nDESCRIPTION\n%{DESCRIPTION}\nLICENSE %{LICENSE}\nGROUP %{GROUP}\nURL %{URL}\nVENDOR %{VENDOR}\nDISTRIBUTION %{DISTRIBUTION}\nPACKAGER %{PACKAGER}\nPAYLOADFORMAT %{PAYLOADFORMAT}\nPAYLOADCOMPRESSOR %{PAYLOADCOMPRESSOR}\nPAYLOADFLAGS %{PAYLOADFLAGS}\nBUILDHOST %{BUILDHOST}\nBUILDTIME %{BUILDTIME}\n[REQUIRES %{REQUIRENAME} %{REQUIREFLAGS} %{REQUIREVERSION}\n][PROVIDES %{PROVIDENAME} %{PROVIDEFLAGS} %{PROVIDEVERSION}\n][CONFLICTS %{CONFLICTNAME} %{CONFLICTFLAGS} %{CONFLICTVERSION}\n][OBSOLETES %{OBSOLETENAME} %{OBSOLETEFLAGS} %{OBSOLETEVERSION}\n][RECOMMENDS %{RECOMMENDNAME} %{RECOMMENDFLAGS} %{RECOMMENDVERSION}\n][SUGGESTS %{SUGGESTNAME} %{SUGGESTFLAGS} %{SUGGESTVERSION}\n][SUPPLEMENTS %{SUPPLEMENTNAME} %{SUPPLEMENTFLAGS} %{SUPPLEMENTVERSION}\n][ENHANCES %{ENHANCENAME} %{ENHANCEFLAGS} %{ENHANCEVERSION}\n][ORDER %{ORDERNAME} %{ORDERFLAGS} %{ORDERVERSION}\n][FILETRIGGER %{FILETRIGGERNAME} %{FILETRIGGERFLAGS} %{FILETRIGGERVERSION}\n][TRANSFILETRIGGER %{TRANSFILETRIGGERNAME} %{TRANSFILETRIGGERFLAGS} %{TRANSFILETRIGGERVERSION}\n][FILELANG\t%{FILENAMES}\t%{FILELANGS}\n][CHANGELOG %{CHANGELOGTIME} %{CHANGELOGNAME}\n%{CHANGELOGTEXT}\n]'

snapshot_package() {
    # $1 = arm, $2 = package, $3 = result code, $4 = job code
    # (empty for unresolvable), $5 = recorded exit code (empty
    # for unresolvable). Writes dualrun/<arm>/<package>/ with
    # the evidence dualrun-compare.py consumes. A failed binary
    # list or log fetch is recorded as such in result.json and
    # diffs in the comparator; it never reads as an empty list.
    local arm="$1" pkg="$2" result="$3" job="$4" exit_code="$5"
    local dir="$HARNESS_DIR/dualrun/$arm/$pkg"
    local binaries="" binaries_ok=true log_ok=true name fmt=""
    rm -rf "$dir" || return 1
    # Only the snapshot directory itself up front: files/
    # and the format directory are created per listed
    # binary below, so an unresolvable package carries no
    # subdirectories and a deb snapshot no empty arch/ --
    # the comparator diffs a directory no binary needs.
    mkdir -p "$dir" || return 1
    if ! binaries="$(curl_bounded 30 -fsS "${auth[@]}" \
        "$BASE_URL/build/$PROJECT/$REPO/$ARCH/$pkg" 2>/dev/null \
        | obs_xml binaries 2>/dev/null)"; then
        binaries=""
        binaries_ok=false
    fi
    if [ -n "$binaries" ]; then
        printf '%s\n' "$binaries" | budget_run_bounded 30 env LC_ALL=C sort > "$dir/binaries.tsv" \
            || return 1
        budget_run_bounded 30 cut -f1 "$dir/binaries.tsv" > "$dir/binaries.txt" || return 1
    else
        : > "$dir/binaries.txt" || return 1
        : > "$dir/binaries.tsv" || return 1
    fi
    if ! curl_bounded 60 -fsS "${auth[@]}" \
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
            *.apk) fmt=apk ;;
            *) fmt="" ;;
        esac
        mkdir -p "$dir/files/$(dirname -- "$name")" \
            ${fmt:+"$dir/$fmt/$(dirname -- "$name")"} \
            || { echo "$arm/$pkg: cannot create snapshot dirs for $name" >&2; continue; }
        # A listed binary that does not download, or an rpm
        # query that fails on it, is missing evidence for this
        # package -- an engine difference (corrupt rpm, 404),
        # not a reason to abort the corpus. Record it by
        # leaving the file/meta/payload absent; the comparator
        # diffs listed-but-not-downloaded and missing
        # meta/payload, and every package is still attempted.
        if ! curl_bounded 120 -fsS "${auth[@]}" \
            "$BASE_URL/build/$PROJECT/$REPO/$ARCH/$pkg/$name" \
            > "$dir/files/$name" 2>/dev/null; then
            rm -f "$dir/files/$name"
            echo "$arm/$pkg: binary $name listed but download failed" >&2
            continue
        fi
        case "$name" in
            *.rpm)
                # Chain every query with &&: a group tests only
                # its final status, so a failed --queryformat
                # behind successful headings would record
                # metadata that was never queried, identically
                # in both arms. Every query draws from the
                # aggregate budget: a crafted downloaded rpm
                # hanging rpm -qp is missing evidence for this
                # package, never a wait past the tier budget.
                # rpm -K --nosignature verifies the header and
                # payload digests (signing is disabled in the
                # fixture, so no signature verifies); the
                # payload dump below is verified against the
                # cpio content, because dump digests are
                # header claims no query checks.
                if ! {
                    budget_run_bounded 60 rpm -K --nosignature \
                        "$dir/files/$name" >/dev/null \
                        && budget_run_bounded 60 rpm -qp \
                        --queryformat "$RPM_QUERYFORMAT" \
                        "$dir/files/$name" \
                        && echo "SCRIPTS" \
                        && budget_run_bounded 60 rpm -qp --scripts \
                            "$dir/files/$name" \
                        && echo "TRIGGERS" \
                        && budget_run_bounded 60 rpm -qp --triggers \
                            "$dir/files/$name" \
                        && echo "FILETRIGGERS" \
                        && budget_run_bounded 60 rpm -qp \
                            --filetriggers "$dir/files/$name"
                } > "$dir/rpm/$name.meta" 2>/dev/null; then
                    rm -f "$dir/rpm/$name.meta"
                    echo "$arm/$pkg: rpm metadata query failed for $name" >&2
                fi
                if ! budget_run_bounded 60 rpm -qp --dump "$dir/files/$name" \
                    > "$dir/rpm/$name.payload" 2>/dev/null \
                    || ! budget_run_bounded 60 python3 \
                        "$HARNESS_DIR/snapshot-extract.py" \
                        --verify-rpm "$dir/files/$name" \
                        "$dir/rpm/$name.payload"; then
                    rm -f "$dir/rpm/$name.payload"
                    echo "$arm/$pkg: rpm payload query or digest verification failed for $name" >&2
                fi
                ;;
            *.deb|*.pkg.tar.zst|*.pkg.tar.xz|*.pkg.tar.gz|*.flatpak|*.apk)
                # Format evidence from snapshot-extract.py; a
                # failed extraction (malformed binary, missing
                # zstd/flatpak/ostree tool) leaves meta/payload
                # absent and the comparator diffs it, exactly
                # like a failed rpm query.
                case "$name" in
                    *.deb) fmt=deb ;;
                    *.flatpak) fmt=flatpak ;;
                    *.apk) fmt=apk ;;
                    *) fmt=arch ;;
                esac
                if ! budget_run_bounded 60 python3 \
                    "$HARNESS_DIR/snapshot-extract.py" \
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
    budget_run_bounded 30 python3 - <<'PYEOF' || return 1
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
    if [ "$MODE" = repro ]; then
        # The declared-input and outer-environment record
        # repro-gate.py judges: identical declaration in
        # both arms, every modelled outer dimension
        # perturbed on the rerun. Written from the arm's
        # perturbation values, never from ambient shell
        # state the other arm could share by accident.
        SNAP_PKG="$pkg" SNAP_BACKEND="$BACKEND" \
        SNAP_EPOCH="$FIXTURE_REPRO_EPOCH" SNAP_DIR="$dir" \
        SNAP_WALL="${REQUESTED_AT:-$(date +%s)}" \
        REPRO_TZ="${REPRO_TZ:-}" REPRO_LC_ALL="${REPRO_LC_ALL:-}" \
        REPRO_TMPDIR="${REPRO_TMPDIR:-}" \
        REPRO_UMASK="${REPRO_UMASK:-}" REPRO_JUNK="${REPRO_JUNK:-}" \
        REPRO_HOME="${REPRO_HOME:-}" \
        REPRO_CPU_AFFINITY="${REPRO_CPU_AFFINITY:-}" \
        REPRO_BUILD_PATH="${REPRO_BUILD_PATH:-}" \
        REPRO_DIR_ORDER="${REPRO_DIR_ORDER:-}" \
        REPRO_HOSTNAME="${REPRO_HOSTNAME:-}" \
        REPRO_UID_GID="${REPRO_UID_GID:-}" \
        REPRO_PAYLOAD_DIR_ORDER="${REPRO_PAYLOAD_DIR_ORDER:-}" \
        budget_run_bounded 30 python3 - <<'PYEOF' || return 1
import json
import os

backend = os.environ["SNAP_BACKEND"]
epoch = os.environ["SNAP_EPOCH"]
if backend == "rpm":
    profile = {
        "buildhost": "reproducible",
        "source_date_epoch": epoch,
    }
elif backend == "deb":
    profile = {
        "deb_build_maint_options":
            "reproducible=+timeless,+fixfilepath,+fixdebugpath",
        "dpkg_deb_threads_max": "1",
        "source_date_epoch": epoch,
    }
else:
    profile = {
        "source_date_epoch": epoch,
    }
record = {
    "package": os.environ["SNAP_PKG"],
    "backend": backend,
    "epoch": int(epoch),
    "profile": profile,
    "outer": {
        "wall_time": int(os.environ["SNAP_WALL"]),
        "timezone": os.environ["REPRO_TZ"],
        "locale": os.environ["REPRO_LC_ALL"],
        "tmpdir": os.environ["REPRO_TMPDIR"],
        "umask": os.environ["REPRO_UMASK"],
        "junk_env": os.environ["REPRO_JUNK"],
        "home": os.environ["REPRO_HOME"],
        "cpu_affinity": os.environ["REPRO_CPU_AFFINITY"],
        "build_path": os.environ["REPRO_BUILD_PATH"],
        "dir_order": os.environ["REPRO_DIR_ORDER"],
        "hostname": os.environ["REPRO_HOSTNAME"],
        "uid_gid": os.environ["REPRO_UID_GID"],
        "payload_dir_order": os.environ["REPRO_PAYLOAD_DIR_ORDER"],
    },
}
with open(
    os.path.join(os.environ["SNAP_DIR"], "repro-env.json"), "w"
) as handle:
    json.dump(record, handle, indent=2, sort_keys=True)
    handle.write("\n")
PYEOF
    fi
    echo "$arm/$pkg: snapshot recorded (result $result, job ${job:-none}, exit ${exit_code:-none})"
}

STOCK_SHAPE_FAILURES=0
PACKAGE_FAILURES=0
# The stock baseline was never attempted (stand-up or its
# capture snapshot failed before any package ran). Its
# shape-failure count is then vacuous, and the report must
# say not-attempted instead of letting a zero count read
# as a clean baseline the comparison measured against.
STOCK_BASELINE_NOT_ATTEMPTED=0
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
    # $1 = package, $2 = arm (stock default), $3 = recorded
    # engine exit code, $4 = terminal job code. The arm must
    # reproduce the corpus shape: the stock baseline the
    # comparison claims to measure, or in engine mode the
    # claimed engine itself. Failures are recorded and
    # reported at the end, not raised here: aborting on a
    # shape failure would hide the rest of the corpus.
    local pkg="$1" arm="${2:-stock}"
    local exit_code="${3:-}" job_code="${4:-}"
    local dir="$HARNESS_DIR/dualrun/$arm/$1"
    # The modelled binary arches, derived once for the
    # stock-shape rpm check below from the arch set the
    # shared fixture validator accepts as exactly the
    # modelled domain, so a string ARCHES (whose
    # characters would become the alternation) or an
    # extra src/banana entry cannot widen a check: an
    # SRPM never satisfies the binary-rpm shape.
    # Derivation failure is a stock-shape failure, never
    # a guessed list. Only the rpm shape judges binary
    # arches; the other backends never derive it.
    local arch_alt='no-modelled-arch'
    if [ "$BACKEND" = rpm ]; then
        arch_alt="$(budget_run_bounded 30 python3 /dev/fd/3 \
            "$HARNESS_DIR" 3<<'PYEOF'
import sys

sys.path.insert(0, sys.argv[1])
import fixture_model
import obs_model

arches = fixture_model.validated_arches(obs_model.ARCHES)
if arches is None:
    sys.exit(1)
print("|".join(sorted(arches)))
PYEOF
        )" || arch_alt=""
        if [ -z "$arch_alt" ]; then
            stock_shape_fail "$arm $pkg modelled arches unavailable"
            arch_alt='no-modelled-arch'
        fi
    fi
    local want count count_rc split_pattern
    want="$(expected_result "$pkg")"
    if [ "$TERM_RESULT" != "$want" ]; then
        stock_shape_fail "$arm $pkg reached $TERM_RESULT, expected $want"
    fi
    # Engine mode has no comparator, so the result/job/exit
    # agreement the comparator judges inside each arm is
    # judged here: a success result backed by a failed job
    # or exit is not evidence, and a failure result backed
    # by a clean exit is not the deliberate failure. Dual
    # mode leaves this to the comparator, unchanged.
    if [ "${MODE:-dual}" = engine ]; then
        case "$TERM_RESULT" in
            succeeded)
                if [ "$job_code" != succeeded ] \
                    || [ -z "$exit_code" ] \
                    || [ "$exit_code" -ne 0 ]; then
                    stock_shape_fail "$arm $pkg succeeded but job '$job_code' exit '$exit_code' disagree"
                fi
                ;;
            failed)
                if [ "$job_code" != failed ] \
                    || [ -z "$exit_code" ] \
                    || [ "$exit_code" -eq 0 ]; then
                    stock_shape_fail "$arm $pkg failed but job '$job_code' exit '$exit_code' disagree"
                fi
                ;;
            unresolvable)
                if [ -n "$job_code" ] || [ -n "$exit_code" ]; then
                    stock_shape_fail "$arm $pkg unresolvable but a job dispatched: job '$job_code' exit '$exit_code'"
                fi
                ;;
        esac
    fi
    case "$want" in
        succeeded)
            # Stock publishes no _buildenv for a
            # productcompose build (the worker collects
            # _statistics and the composer artifacts);
            # the comparator presence-compares it, so
            # both arms absent is the modelled shape.
            if [ "$BACKEND" != productcompose ]; then
                budget_run_bounded 30 grep -qx '_buildenv' \
                    "$dir/binaries.txt" \
                    || stock_shape_fail "$arm $pkg binaries lack _buildenv"
            fi
            budget_run_bounded 30 grep -qx '_statistics' \
                "$dir/binaries.txt" \
                || stock_shape_fail "$arm $pkg binaries lack _statistics"
            case "$BACKEND" in
                rpm)
                    budget_run_bounded 30 grep -qx 'rpmlint.log' \
                        "$dir/binaries.txt" \
                        || stock_shape_fail "$arm $pkg binaries lack rpmlint.log"
                    budget_run_bounded 30 grep -q '\.src\.rpm$' \
                        "$dir/binaries.txt" \
                        || stock_shape_fail "$arm $pkg binaries lack an SRPM"
                    # A succeeded baseline that produced no
                    # binary rpm (only bookkeeping and the
                    # SRPM) is not the success shape the
                    # comparison claims to measure, however
                    # identically the engine arm matches it.
                    budget_run_bounded 30 grep -qE \
                        "\.($arch_alt)\.rpm$" \
                        "$dir/binaries.txt" \
                        || stock_shape_fail "$arm $pkg binaries lack a binary rpm"
                    ;;
                deb)
                    budget_run_bounded 30 grep -q '\.deb$' \
                        "$dir/binaries.txt" \
                        || stock_shape_fail "$arm $pkg binaries lack a .deb"
                    ;;
                arch)
                    budget_run_bounded 30 grep -q '\.pkg\.tar\.' \
                        "$dir/binaries.txt" \
                        || stock_shape_fail "$arm $pkg binaries lack a .pkg.tar"
                    ;;
                flatpak)
                    budget_run_bounded 30 grep -q '\.flatpak$' \
                        "$dir/binaries.txt" \
                        || stock_shape_fail "$arm $pkg binaries lack a .flatpak bundle"
                    ;;
                apk)
                    budget_run_bounded 30 grep -q '\.apk$' \
                        "$dir/binaries.txt" \
                        || stock_shape_fail "$arm $pkg binaries lack an .apk"
                    ;;
                kiwi)
                    # Modelled primary image suffixes
                    # (dualrun-compare.py
                    # KIWI_PRIMARY_SUFFIXES): a succeeded
                    # baseline publishes a primary, not
                    # only bundle meta or sidecars; exact
                    # names and digests compare cross-arm.
                    # The compressed container archives
                    # (.docker.tar.xz/.oci.tar.xz) and
                    # vmx-compressed vhd/vhdfixed
                    # (.xz/.bz2) are primaries too; other
                    # compression stays unmodelled. The
                    # primary carries the fixture arch
                    # (<image>.<arch>-<version>[-Build..]):
                    # a wrong-arch-only listing is not
                    # this leg's shape, and engine mode
                    # has no comparator to diff it. ARCH
                    # is the validated fixture arch token.
                    budget_run_bounded 30 grep -qE \
                        "^.+\.$ARCH-[^-]+(-Build[^-]+)?\.(install\.iso|raw(\.install\.raw)?(\.xz|\.bz2)?|iso|qcow2(\.xz)?|ovf|ova|(docker|oci)\.tar\.xz|tar|(vhdfixed|vhd)(\.(xz|bz2))?|vmdk|tbz)$" \
                        "$dir/binaries.txt" \
                        || stock_shape_fail "$arm $pkg binaries lack a kiwi image artifact"
                    ;;
                docker)
                    # The stock container shape: the
                    # saved archive beside its
                    # containerinfo and packages
                    # sidecars; exact names and
                    # content compare cross-arm.
                    budget_run_bounded 30 grep -qE \
                        "^.+\.$ARCH-[^-]+\.tar$" \
                        "$dir/binaries.txt" \
                        || stock_shape_fail "$arm $pkg binaries lack a docker archive"
                    budget_run_bounded 30 grep -q \
                        '\.containerinfo$' \
                        "$dir/binaries.txt" \
                        || stock_shape_fail "$arm $pkg binaries lack a containerinfo"
                    budget_run_bounded 30 grep -q \
                        '\.packages$' \
                        "$dir/binaries.txt" \
                        || stock_shape_fail "$arm $pkg binaries lack a packages sidecar"
                    ;;
                productcompose)
                    # The composer output shape: a
                    # product report or tree artifact
                    # beside the bookkeeping; exact
                    # names and content compare
                    # cross-arm.
                    budget_run_bounded 30 grep -qE \
                        '\.(report|iso|tar(\.(gz|xz|zst))?)$|/repodata/' \
                        "$dir/binaries.txt" \
                        || stock_shape_fail "$arm $pkg binaries lack a productcompose artifact"
                    ;;
                preinstallimage)
                    # The stock archive/info shape: the
                    # info file beside the
                    # host-compressed tar (zstd where
                    # present, else gzip). A succeeded
                    # baseline listing neither is broken,
                    # not an engine difference; exactly
                    # one archive, and the payload rows
                    # and info shape compare cross-arm.
                    budget_run_bounded 30 grep -qx \
                        'preinstallimage.info' \
                        "$dir/binaries.txt" \
                        || stock_shape_fail "$arm $pkg binaries lack preinstallimage.info"
                    budget_run_bounded 30 grep -qE \
                        '^preinstallimage\.tar\.(zst|gz)$' \
                        "$dir/binaries.txt" \
                        || stock_shape_fail "$arm $pkg binaries lack a preinstallimage tar archive"
                    ;;
            esac
            [ -s "$dir/log.txt" ] \
                || stock_shape_fail "$arm $pkg empty build log"
            ;;
        failed)
            if [ "$BACKEND" = kiwi ] \
                || [ "$BACKEND" = docker ] \
                || [ "$BACKEND" = productcompose ]; then
                # No deliberate-failure marker is
                # modelled for kiwi-ng: the baseline
                # asserts the failed result with a
                # non-empty log, and the arms compare
                # by result and log markers.
                [ -s "$dir/log.txt" ] \
                    || stock_shape_fail "$arm $pkg empty build log"
            else
                budget_run_bounded 30 grep -q \
                    'buildcrab harness deliberate failure' "$dir/log.txt" \
                    || stock_shape_fail "$arm $pkg log lacks the deliberate failure"
            fi
            ;;
        unresolvable)
            [ ! -s "$dir/binaries.txt" ] \
                || stock_shape_fail "$arm $pkg unresolvable but binaries exist"
            ;;
        *)
            stock_shape_fail "$arm $pkg is not a corpus package"
            ;;
    esac
    if [ "$pkg" = buildcrab-modulemd ]; then
        # Exact name, budget-bounded like every stock check:
        # a baseline omitting _modulemd.yaml is broken, not
        # an engine difference when the engine publishes it.
        budget_run_bounded 30 grep -qx '_modulemd.yaml' \
            "$dir/binaries.txt" \
            || stock_shape_fail "$arm $pkg binaries lack _modulemd.yaml"
    fi
    if [ "$pkg" = buildcrab-genbuildreqs ]; then
        # Exact name, budget-bounded like every stock check:
        # a baseline omitting _generated_buildreqs is broken,
        # not an engine difference when the engine publishes it.
        budget_run_bounded 30 grep -qx '_generated_buildreqs' \
            "$dir/binaries.txt" \
            || stock_shape_fail "$arm $pkg binaries lack _generated_buildreqs"
    fi
    # The richer full-tier package splits in deb/arch/apk:
    # two binary artifacts of the backend's own format, not
    # one. flatpak (two modules, one bundle), kiwi (one
    # image) and preinstallimage (one archive) do not split,
    # and rpm has no buildcrab-extra, so only the splitting
    # backends carry a pattern; a stray artifact of another
    # format never stands in for the split subpackage.
    split_pattern=''
    case "$BACKEND" in
        deb) split_pattern='\.deb$' ;;
        arch) split_pattern='\.pkg\.tar\.(zst|xz|gz)$' ;;
        apk) split_pattern='\.apk$' ;;
    esac
    if [ "$pkg" = buildcrab-extra ] && [ -n "$split_pattern" ]; then
        # grep -c prints the count even when it is zero
        # (exit 1); a budget refusal or grep error prints
        # no count. Failed counting is a failed baseline,
        # never a skipped comparison.
        # The assignment itself must not exit the driver
        # under set -e before the case below judges the
        # count: grep -c exits 1 on a zero count, a timeout
        # 124, a budget refusal 1 with no count. Capture the
        # status the find_capture way and record the
        # baseline failure; the corpus continues.
        count_rc=0
        count="$(budget_run_bounded 30 grep -cE \
            "$split_pattern" "$dir/binaries.txt")" \
            || count_rc=$?
        case "$count" in
            ''|*[!0-9]*)
                stock_shape_fail "$arm $pkg split count failed (rc $count_rc, count '$count')"
                ;;
            *)
                if [ "$count_rc" -gt 1 ]; then
                    stock_shape_fail "$arm $pkg split count failed (rc $count_rc, count '$count')"
                elif [ "$count" -lt 2 ]; then
                    stock_shape_fail "$arm $pkg binaries lack the split subpackage"
                fi
                ;;
        esac
    fi
    if [ "$pkg" = buildcrab-flavor:extra ]; then
        # The flavor spec declares BuildArch: noarch and
        # its Name carries the flavor segment, so the
        # binary is buildcrab-flavor-extra; the SRPM
        # (buildcrab-flavor-extra-1.0-1.src.rpm) must not
        # stand in for the payload beside an unrelated
        # binary rpm.
        budget_run_bounded 30 grep -q \
            '^buildcrab-flavor-extra-.*\.noarch\.rpm$' \
            "$dir/binaries.txt" \
            || stock_shape_fail "$arm $pkg binaries lack the flavor noarch rpm"
    fi
}

repro_cpu_proposal() {
    # The first two allowed CPUs as a comma list, one CPU
    # as a lone id, or nothing when the count is unknown.
    # A host without an affinity API (macOS) proposes from
    # its reported CPU count: 0,1 at two or more, the lone
    # 0 at exactly one, so a single-CPU host is reported
    # as such instead of unreadable.
    budget_run_bounded 30 python3 -c '
import os
affinity = getattr(os, "sched_getaffinity", None)
if affinity is not None:
    print(",".join(str(cpu) for cpu in sorted(affinity(0))[:2]))
else:
    count = os.cpu_count() or 0
    if count >= 2:
        print("0,1")
    elif count == 1:
        print("0")
'
}

run_arm() {
    # $1 = arm name, $2 = engine target inside the worker,
    # $3 = repro perturbation (baseline|perturbed, repro
    # mode only; empty clears any inherited perturbation so
    # a parity arm never runs perturbed by accident).
    local arm="$1" target="$2" pkg exit_code exit_code_rc before
    # CPU perturbation selects from this process's allowed
    # set (the worker container carries no cpuset of its
    # own, and worker-entry verifies the effective mask
    # before recording anything): baseline pins the first
    # allowed CPU, perturbed the first two. Fewer than two
    # allowed CPUs refuses the arm instead of assuming
    # CPUs 0 and 1 exist. A host without an affinity API
    # (macOS, where the worker is a Linux container in a
    # VM) proposes CPUs 0 and 1 when it reports at least
    # two CPUs, and the lone CPU 0 at exactly one;
    # worker-entry still verifies the effective mask
    # inside the worker and refuses a pin that does not
    # land, so the proposal is never taken on trust.
    local repro_cpus=""
    if [ -n "${3:-}" ]; then
        repro_cpus="$(repro_cpu_proposal)" || repro_cpus=""
        case "$repro_cpus" in
            *,*) ;;
            *)
                package_fail "$arm arm CPU perturbation needs two allowed CPUs, allowed set starts '${repro_cpus:-unreadable}'; refusing"
                return 0
                ;;
        esac
    fi
    case "${3:-}" in
        baseline)
            REPRO_TZ=UTC REPRO_LC_ALL=C.UTF-8 REPRO_TMPDIR=/tmp
            REPRO_UMASK=0022 REPRO_JUNK=baseline
            REPRO_HOME=/root REPRO_CPU_AFFINITY="${repro_cpus%%,*}"
            REPRO_BUILD_PATH=/var/cache/obs/worker/root_1
            REPRO_DIR_ORDER=sorted REPRO_HOSTNAME=repro-baseline
            REPRO_UID_GID=399:399 REPRO_PAYLOAD_DIR_ORDER=stock
            ;;
        perturbed)
            REPRO_TZ=Pacific/Kiritimati REPRO_LC_ALL=C
            REPRO_TMPDIR=/tmp/repro-perturbed
            REPRO_UMASK=0027 REPRO_JUNK=perturbed
            REPRO_HOME=/tmp/repro-home REPRO_CPU_AFFINITY="$repro_cpus"
            REPRO_BUILD_PATH=/var/cache/obs/worker-perturbed/root_1
            REPRO_DIR_ORDER=reverse REPRO_HOSTNAME=repro-perturbed
            REPRO_UID_GID=1000:1000 REPRO_PAYLOAD_DIR_ORDER=reverse
            ;;
        '')
            REPRO_TZ='' REPRO_LC_ALL='' REPRO_TMPDIR=''
            REPRO_UMASK='' REPRO_JUNK=''
            REPRO_HOME='' REPRO_CPU_AFFINITY=''
            REPRO_BUILD_PATH='' REPRO_DIR_ORDER='' REPRO_HOSTNAME=''
            REPRO_UID_GID='' REPRO_PAYLOAD_DIR_ORDER=''
            ;;
        *)
            package_fail "$arm arm perturbation is not modelled: ${3:-}"
            return 0
            ;;
    esac
    export REPRO_TZ REPRO_LC_ALL REPRO_TMPDIR REPRO_UMASK REPRO_JUNK
    export REPRO_HOME REPRO_CPU_AFFINITY REPRO_BUILD_PATH REPRO_DIR_ORDER
    export REPRO_HOSTNAME REPRO_UID_GID REPRO_PAYLOAD_DIR_ORDER
    local arm_captures_before
    echo "=== $arm arm ($BACKEND $TIER tier, engine $target) ==="
    # Arm-start capture baseline, before stand-up: the
    # unresolvable no-dispatch check covers the whole arm, so
    # a dispatch during stand-up or an earlier package cannot
    # hide behind a snapshot taken when its own turn comes.
    if ! snapshot_captures; then
        if [ "$arm" = stock ]; then
            STOCK_BASELINE_NOT_ATTEMPTED=1
        fi
        package_fail "$arm arm capture snapshot failed; its packages are not attempted"
        return 0
    fi
    arm_captures_before="$CAPTURES_BEFORE"
    # Explicit per arm: an inherited BUILD_ENGINE/ENGINE_TARGET
    # must not turn the stock baseline into the engine arm.
    if ! budget_run_bounded "$BUDGET_MAX_SECONDS" env \
        BUILD_ENGINE=/harness/capture-shim.sh ENGINE_TARGET="$target" \
        FIXTURE_BACKEND="$BACKEND" FIXTURE_TIER="$TIER" \
        FIXTURE_VARIANT="$FIXTURE_VARIANT" FIXTURE_ARCH="$ARCH" \
        REPRO_TZ="$REPRO_TZ" REPRO_LC_ALL="$REPRO_LC_ALL" \
        REPRO_TMPDIR="$REPRO_TMPDIR" REPRO_UMASK="$REPRO_UMASK" \
        REPRO_JUNK="$REPRO_JUNK" REPRO_HOME="$REPRO_HOME" \
        REPRO_CPU_AFFINITY="$REPRO_CPU_AFFINITY" \
        REPRO_BUILD_PATH="$REPRO_BUILD_PATH" \
        REPRO_DIR_ORDER="$REPRO_DIR_ORDER" \
        REPRO_HOSTNAME="$REPRO_HOSTNAME" \
        REPRO_UID_GID="$REPRO_UID_GID" \
        REPRO_PAYLOAD_DIR_ORDER="$REPRO_PAYLOAD_DIR_ORDER" \
        bash "$HARNESS_DIR/stand-up.sh"; then
        # The arm cannot run: record it and still attempt the
        # other arm and the comparison, which diffs every
        # missing snapshot in this arm (one absent-snapshot
        # diff per package, comparator-side).
        if [ "$arm" = stock ]; then
            STOCK_BASELINE_NOT_ATTEMPTED=1
        fi
        package_fail "$arm arm stand-up failed; its packages are not attempted"
        return 0
    fi
    if [ -L "$HARNESS_DIR/captures" ] || [ ! -d "$HARNESS_DIR/captures" ] \
        || [ ! -r "$HARNESS_DIR/captures" ] || [ ! -x "$HARNESS_DIR/captures" ]; then
        if [ "$arm" = stock ]; then
            STOCK_BASELINE_NOT_ATTEMPTED=1
        fi
        package_fail "$arm arm capture snapshot failed after stand-up (captures directory unreadable); its packages are not attempted"
        return 0
    fi
    for pkg in "${PACKAGES[@]}"; do
        if [ "$pkg" = buildcrab-unresolvable ] \
            && [ "$(expected_result "$pkg")" = unresolvable ]; then
            CAPTURES_BEFORE="$arm_captures_before"
            # wait_unresolvable records requested_at at its
            # rebuild request; clear any prior package's.
            REQUESTED_AT=""
            TERM_JOB_END=""
            if ! wait_unresolvable; then
                package_fail "$arm/$pkg: unresolvable proof failed (result '${TERM_RESULT:-absent}')"
            fi
            if ! assert_no_capture "$pkg"; then
                package_fail "$arm/$pkg: dispatched, expected no job"
            fi
            if ! snapshot_package "$arm" "$pkg" "${TERM_RESULT:-}" "" ""; then
                package_fail "$arm/$pkg: snapshot failed"
            elif [ "$arm" = stock ] || [ "$MODE" != dual ]; then
                assert_stock_shape "$pkg" "$arm" "" ""
            fi
            continue
        fi
        if ! wait_result_present "$pkg"; then
            package_fail "$arm/$pkg: no build result; package not attempted"
            continue
        fi
        if ! wait_settled "$pkg"; then
            package_fail "$arm/$pkg: did not settle before baselines; package not attempted"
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
        REQUESTED_AT=""
        TERM_RESULT=""
        TERM_JOB=""
        TERM_JOB_END=""
        if ! wipe_binaries "$pkg"; then
            package_fail "$arm/$pkg: wipe request failed; package not attempted"
            continue
        fi
        # requested_at is the actual rebuild request time,
        # recorded immediately before it (not before the
        # baselines/wipe), and stays empty if an earlier
        # step failed.
        REQUESTED_AT="$(date +%s)"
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
            # The unreadable/wrong-target evidence is why no
            # capture could be accepted; report it instead of
            # dropping the flags with the failure.
            if [ "$CAPTURE_WRONG_TARGET" -ne 0 ]; then
                package_fail "$arm/$pkg: a capture delegated to the wrong engine"
            fi
            if [ "$CAPTURE_UNREADABLE" -ne 0 ]; then
                package_fail "$arm/$pkg: a new capture is unreadable or symlinked; capture evidence cannot be enumerated"
            fi
            if [ "$CAPTURE_UID_GID_BAD" -ne 0 ]; then
                package_fail "$arm/$pkg: a build capture delegated argv does not carry exactly the declared repro --uid $REPRO_UID_GID"
            fi
            if [ "$CAPTURE_PAYLOAD_DIR_ORDER_BAD" -ne 0 ]; then
                package_fail "$arm/$pkg: a build capture recorded environment does not carry exactly the declared repro payload directory order $REPRO_PAYLOAD_DIR_ORDER"
            fi
        else
            if [ "$CAPTURE_WRONG_TARGET" -ne 0 ]; then
                package_fail "$arm/$pkg: a capture delegated to the wrong engine"
            fi
            if [ "$CAPTURE_UNREADABLE" -ne 0 ]; then
                package_fail "$arm/$pkg: a new capture is unreadable or symlinked; capture evidence cannot be enumerated"
            fi
            if [ "$CAPTURE_UID_GID_BAD" -ne 0 ]; then
                package_fail "$arm/$pkg: a build capture delegated argv does not carry exactly the declared repro --uid $REPRO_UID_GID"
            fi
            if [ "$CAPTURE_PAYLOAD_DIR_ORDER_BAD" -ne 0 ]; then
                package_fail "$arm/$pkg: a build capture recorded environment does not carry exactly the declared repro payload directory order $REPRO_PAYLOAD_DIR_ORDER"
            fi
            # find_capture already judged the exit code
            # and recorded inputs of every capture that
            # could be this package's; the
            # newest capture is re-read and re-judged here
            # with the same predicate and shape, so a
            # capture that changed between correlation and
            # snapshot is diagnosed at its source.
            exit_code="$(budget_run_bounded 10 head -c 16 "$CAPTURE_DIR/exit-code" 2>/dev/null)" || exit_code=""
            exit_code_rc=0
            capture_exit_code_ok "$exit_code" || exit_code_rc=$?
            case "$exit_code_rc" in
                0) ;;
                1)
                    package_fail "$arm/$pkg: capture exit code is not an integer: '$exit_code'"
                    exit_code=""
                    ;;
                *)
                    package_fail "$arm/$pkg: capture exit code is not an exit code: '$exit_code'"
                    exit_code=""
                    ;;
            esac
            if [ -L "$CAPTURE_DIR/inputs" ] \
                || [ -L "$CAPTURE_DIR/inputs/.build.config" ] \
                || [ ! -f "$CAPTURE_DIR/inputs/.build.config" ] \
                || [ ! -s "$CAPTURE_DIR/inputs/.build.config" ] \
                || [ ! -r "$CAPTURE_DIR/inputs/.build.config" ]; then
                package_fail "$arm/$pkg: capture missing, empty, or unreadable inputs/.build.config"
            fi
            if [ -L "$CAPTURE_DIR/inputs" ] \
                || [ -L "$CAPTURE_DIR/inputs/.build.rpmlist" ] \
                || [ ! -f "$CAPTURE_DIR/inputs/.build.rpmlist" ] \
                || [ ! -s "$CAPTURE_DIR/inputs/.build.rpmlist" ] \
                || [ ! -r "$CAPTURE_DIR/inputs/.build.rpmlist" ]; then
                package_fail "$arm/$pkg: capture missing, empty, or unreadable inputs/.build.rpmlist"
            fi
            echo "$arm/$pkg: capture $CAPTURE_DIR (exit ${exit_code:-unobserved}, $CAPTURE_COUNT invocation(s))"
        fi
        if ! snapshot_package "$arm" "$pkg" "${TERM_RESULT:-}" "${TERM_JOB:-}" "$exit_code"; then
            package_fail "$arm/$pkg: snapshot failed"
        elif [ "$arm" = stock ] || [ "$MODE" != dual ]; then
            assert_stock_shape "$pkg" "$arm" "$exit_code" "${TERM_JOB:-}"
        fi
    done
}

build_engine_binary() {
    # Build the engine from this tree and copy it into the
    # harness mount, where the worker sees it as
    # /harness/buildcrab. BUILDCRAB_BIN copies a prebuilt binary
    # instead; it must carry the obs-harness feature the
    # cargo build below enables (the payload-order
    # perturbation and corpus auxiliary macro are harness
    # seams the default binary refuses). The binary must
    # run on this host (same arch as
    # the worker) and answer the info surface; its claimed
    # entries are recorded as dual-run evidence, not asserted,
    # so the claim decision reads them from the snapshot.
    local repo_root target_dir
    repo_root="$(cd "$HARNESS_DIR/../.." && pwd)" \
        || fail "cannot resolve the repository root from $HARNESS_DIR"
    mkdir -p "$HARNESS_DIR/dualrun" \
        || fail "cannot create $HARNESS_DIR/dualrun"
    if [ -n "${BUILDCRAB_BIN:-}" ]; then
        # A directory satisfies -x alone; require a regular
        # executable file, like the capture shim target.
        { [ -f "$BUILDCRAB_BIN" ] && [ -x "$BUILDCRAB_BIN" ]; } \
            || fail "BUILDCRAB_BIN is not an executable file: $BUILDCRAB_BIN"
        cp "$BUILDCRAB_BIN" "$HARNESS_DIR/buildcrab" \
            || fail "cannot copy prebuilt buildcrab $BUILDCRAB_BIN to $HARNESS_DIR/buildcrab"
    else
        command -v cargo >/dev/null \
            || fail "cargo not found; set BUILDCRAB_BIN to a prebuilt buildcrab"
        (cd "$repo_root" && budget_run_bounded "$BUDGET_MAX_SECONDS" \
            cargo build --locked --release -p buildcrab --bin buildcrab \
                --features obs-harness) \
            || fail "cargo build of the buildcrab binary failed"
        target_dir="${CARGO_TARGET_DIR:-$repo_root/target}"
        case "$target_dir" in
            /*) ;;
            *) target_dir="$repo_root/$target_dir" ;;
        esac
        cp "$target_dir/release/buildcrab" "$HARNESS_DIR/buildcrab" \
            || fail "cannot copy built buildcrab $target_dir/release/buildcrab to $HARNESS_DIR/buildcrab"
    fi
    chmod +x "$HARNESS_DIR/buildcrab" \
        || fail "cannot make copied buildcrab executable: $HARNESS_DIR/buildcrab"
    if [ "$(uname -s)" = Darwin ]; then
        # The worker is a Linux container; a host-built
        # engine is Mach-O and cannot run there. The
        # prebuilt binary is Linux, so its info surface
        # is answered inside a Linux container too.
        budget_run_bounded 120 podman run --rm \
            -v "$HARNESS_DIR:/harness:z" \
            docker.io/library/rust:latest \
            /harness/buildcrab info \
            /harness/dualrun/buildcrab-info.json \
            || fail "copied buildcrab binary does not answer the info surface"
    else
        budget_run_bounded 60 "$HARNESS_DIR/buildcrab" info \
            "$HARNESS_DIR/dualrun/buildcrab-info.json" \
            || fail "copied buildcrab binary does not answer the info surface"
    fi
    budget_run_bounded 30 python3 - "$HARNESS_DIR/dualrun/buildcrab-info.json" <<'PYEOF' \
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
        command -v rpmspec >/dev/null \
            || fail "rpmspec not found; fixture spec validation needs it"
        # Binary rpm payloads are zstd-compressed and the
        # payload digest verification shells to zstd: a
        # missing tool aborts before the build instead of
        # discarding payload evidence afterwards.
        command -v zstd >/dev/null \
            || fail "zstd not found; zstd-compressed rpm payload verification needs it"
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
        # Flatpak provisioning validates the runtime specs
        # through fixture_model.spec_problems, which shells
        # to rpmspec: a missing prerequisite is caught
        # before stack setup, not mid-provision.
        command -v rpmspec >/dev/null \
            || fail "rpmspec not found; flatpak runtime spec validation needs it"
        command -v flatpak >/dev/null \
            || fail "flatpak not found; bundle evidence extraction needs it"
        command -v ostree >/dev/null \
            || fail "ostree not found; bundle evidence extraction needs it"
        ;;
esac
rm -rf "$HARNESS_DIR/dualrun"
mkdir -p "$HARNESS_DIR/captures" "$HARNESS_DIR/dualrun"
build_engine_binary

if [ "$MODE" = engine ]; then
    run_arm engine /harness/buildcrab
    REPORT="$HARNESS_DIR/dualrun/dualrun-report.txt"
    {
        echo "engine-only report: $BACKEND $TIER tier"
        echo "packages: ${PACKAGES[*]}"
        echo "engine info: dualrun/buildcrab-info.json"
        echo "variant: $FIXTURE_VARIANT"
        echo "arch: $ARCH"
        echo "corpus shape failures: $STOCK_SHAPE_FAILURES"
        echo "package step failures: $PACKAGE_FAILURES"
    } > "$REPORT"
    echo "engine-only report: $REPORT"
    if [ "$STOCK_SHAPE_FAILURES" -ne 0 ] \
        || [ "$PACKAGE_FAILURES" -ne 0 ]; then
        echo "run-harness: engine-only corpus shape failures: $STOCK_SHAPE_FAILURES, package step failures: $PACKAGE_FAILURES" >&2
        diagnostics
        exit 1
    fi
    echo "run-harness: $BACKEND $TIER tier passed (engine-only, corpus shape clean)"
    exit 0
fi

if [ "$MODE" = repro ]; then
    run_arm engine /harness/buildcrab baseline
    run_arm repro /harness/buildcrab perturbed
    REPORT="$HARNESS_DIR/dualrun/repro-report.txt"
    {
        echo "repro report: $BACKEND $TIER tier"
        echo "packages: ${PACKAGES[*]}"
        echo "engine info: dualrun/buildcrab-info.json"
        echo "variant: $FIXTURE_VARIANT"
        echo "arch: $ARCH"
        echo "declared repro epoch: $FIXTURE_REPRO_EPOCH"
    } > "$REPORT"
    gate_failures=0
    for pkg in "${PACKAGES[@]}"; do
        echo "--- $pkg" >> "$REPORT"
        if budget_run_bounded "$BUDGET_MAX_SECONDS" python3 \
            "$HARNESS_DIR/repro-gate.py" \
            "$HARNESS_DIR/dualrun/engine/$pkg" \
            "$HARNESS_DIR/dualrun/repro/$pkg" >> "$REPORT" 2>&1; then
            budget_run_bounded 10 tail -n 1 "$REPORT" || true
        else
            gate_failures=$((gate_failures + 1))
            budget_run_bounded 10 grep "^repro: $pkg:" "$REPORT" || true
        fi
    done
    {
        echo "corpus shape failures: $STOCK_SHAPE_FAILURES"
        echo "package step failures: $PACKAGE_FAILURES"
        echo "packages with repro differences: $gate_failures"
    } >> "$REPORT"
    echo "repro report: $REPORT"
    if [ "$gate_failures" -ne 0 ] \
        || [ "$STOCK_SHAPE_FAILURES" -ne 0 ] \
        || [ "$PACKAGE_FAILURES" -ne 0 ]; then
        echo "run-harness: repro gate differences in $gate_failures package(s); snapshots under $HARNESS_DIR/dualrun" >&2
        diagnostics
        exit 1
    fi
    echo "run-harness: $BACKEND $TIER tier passed (repro gate clean)"
    exit 0
fi

run_arm stock /usr/lib/build/build
run_arm engine /harness/buildcrab

echo "=== dual-run comparison ($BACKEND $TIER tier) ==="
# The diff report artifact. A clean run records
# nothing; a difference opens an issue with this report. One section per
# package with
# the comparator verdict verbatim.
REPORT="$HARNESS_DIR/dualrun/dualrun-report.txt"
{
    echo "dual-run report: $BACKEND $TIER tier"
    echo "packages: ${PACKAGES[*]}"
    echo "engine info: dualrun/buildcrab-info.json"
    echo "variant: $FIXTURE_VARIANT"
    echo "arch: $ARCH"
} > "$REPORT"
compare_failures=0
for pkg in "${PACKAGES[@]}"; do
    echo "--- $pkg" >> "$REPORT"
    # The comparator draws from the same aggregate budget:
    # an exhausted budget records a comparison failure for
    # the package instead of granting the final evidence
    # read a fresh allowance past the tier.
    if budget_run_bounded "$BUDGET_MAX_SECONDS" env \
        FIXTURE_BACKEND="$BACKEND" FIXTURE_VARIANT="$FIXTURE_VARIANT" \
        FIXTURE_ARCH="$ARCH" \
        FIXTURE_REPRO_EPOCH="$FIXTURE_REPRO_EPOCH" python3 \
        "$HARNESS_DIR/dualrun-compare.py" \
        "$HARNESS_DIR/dualrun/stock/$pkg" \
        "$HARNESS_DIR/dualrun/engine/$pkg" >> "$REPORT" 2>&1; then
        budget_run_bounded 10 tail -n 1 "$REPORT" || true
    else
        compare_failures=$((compare_failures + 1))
        budget_run_bounded 10 grep "^dualrun: $pkg:" "$REPORT" || true
    fi
done
{
    if [ "$STOCK_BASELINE_NOT_ATTEMPTED" -ne 0 ]; then
        echo "stock baseline: not attempted"
    else
        echo "stock baseline shape failures: $STOCK_SHAPE_FAILURES"
    fi
    echo "package step failures: $PACKAGE_FAILURES"
    echo "packages with differences: $compare_failures"
} >> "$REPORT"
echo "diff report: $REPORT"
if [ "$STOCK_BASELINE_NOT_ATTEMPTED" -ne 0 ]; then
    echo "run-harness: stock baseline not attempted; no baseline shape was measured" >&2
fi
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
