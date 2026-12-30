#!/usr/bin/env bash
# Stand up the OBS harness: provisioned OBS instance + one worker
# + download-on-demand fixture for the selected backend, stock
# engine by default.
#
# Reuses geectl's live fixture (tests/live/provision.sh and its
# compose stack) for db/cache/backend/frontend, then adds what a
# package build needs and the fixture deliberately omits:
#   - LIVE_ENABLE_DOD=1 at provision time, or the scheduler never
#     writes a doddata entry and the fixture repo never resolves.
#   - Signing disabled in the backend config: the development
#     signd key fails digest checks and leaves every successful
#     build stuck in `signing`. The appended line avoids the
#     `our $sign = ...` spelling start_development_backend
#     rewrites on every start, and the trailing `1;` keeps
#     BSConfig.pm returning a true value.
#   - bs_dodup started by hand: the development backend does not
#     start the download-on-demand daemon.
#   - The worker service (docker-compose.worker.yml), privileged,
#     one bs_worker with --nocodeupdate (see worker-entry.sh).
#
# Usage:
#   GEECTL_DIR=/path/to/geectl HARNESS_STATE=$HOME/scratch/obs-harness \
#     bash stand-up.sh
#   BUILD_ENGINE=/harness/capture-shim.sh \
#   ENGINE_TARGET=/harness/buildcrab bash stand-up.sh
#     (engine arm; ENGINE_TARGET=/usr/lib/build/build is the
#     stock arm, and no BUILD_ENGINE is stock directly)
#   COMPOSE="docker compose" bash stand-up.sh
#     (CI venue; the default is rootless podman. The worker is
#     privileged under either engine: rootless podman maps that
#     into a user namespace, docker on a CI runner does not.)
#   FIXTURE_TIER=full bash stand-up.sh
#     (whole corpus; the default smoke tier is
#     hello/failing/unresolvable)
#   FIXTURE_BACKEND=deb bash stand-up.sh
#     (deb/arch/flatpak/apk/kiwi/preinstallimage corpus project instead of rpm)
#   FIXTURE_VARIANT=<variant> FIXTURE_ARCH=<arch> bash stand-up.sh
#     (fixture identity, validated through corpus.sh; the
#     default variant is tumbleweed, its default arch
#     x86_64, and an unknown variant refuses here)
#
# State (OBS checkout, captures) lives under HARNESS_STATE.
# The instance is loopback-only on FRONTEND_PORT (default 3000)
# with the OBS development bootstrap admin; never a real
# credential. Teardown is the geectl fixture's teardown.sh with
# the same COMPOSE_PROJECT_NAME and OBS_SOURCE_DIR, plus removing
# the worker container (compose down covers it when the worker
# override file is included).
set -euo pipefail

HARNESS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Backend and tier validate before anything is provisioned,
# edited, or recreated: a direct stand-up run must not
# mutate the stack before refusing. corpus.sh is
# the single source run-harness.sh and provision-fixture.sh
# validate against too.
# shellcheck disable=SC1091 # corpus.sh beside this script
. "$HARNESS_DIR/corpus.sh"
FIXTURE_BACKEND="${FIXTURE_BACKEND:-rpm}"
FIXTURE_TIER="${FIXTURE_TIER:-smoke}"
require_backend stand-up "$FIXTURE_BACKEND" \
    "stand-up: FIXTURE_BACKEND must be rpm, deb, arch, flatpak, apk, kiwi, preinstallimage, docker, or productcompose: got '$FIXTURE_BACKEND'" \
    || exit 1
# shellcheck disable=SC2034 # tier_packages output; validation only here
PACKAGES=()
if ! tier_packages "$FIXTURE_BACKEND" "$FIXTURE_TIER"; then
    echo "stand-up: FIXTURE_TIER must be smoke, full, or real: got '$FIXTURE_TIER'" >&2
    exit 1
fi
# The fixture identity validates through corpus.sh like
# every caller, before anything is provisioned: an
# unknown FIXTURE_VARIANT refuses by name instead of
# silently provisioning the tumbleweed identity, and the
# resolved arch propagates to provision-fixture.sh.
FIXTURE_VARIANT="${FIXTURE_VARIANT:-tumbleweed}"
if ! ARCH="$(validate_fixture_identity "$FIXTURE_BACKEND" \
        "$FIXTURE_VARIANT" "${FIXTURE_ARCH:-}")"; then
    echo "stand-up: refusing the fixture identity above" >&2
    exit 1
fi
export FIXTURE_VARIANT FIXTURE_ARCH="$ARCH"
# A tier/variant pair with no pinned real sources (kiwi
# real on factory-aarch64) refuses by name here, before
# anything is provisioned, edited, or recreated,
# through the shared corpus.sh decision.
validate_tier_variant stand-up "$FIXTURE_BACKEND" \
    "$FIXTURE_TIER" "$FIXTURE_VARIANT" || exit 1
require_fixture_host_arch stand-up "$ARCH" "$(uname -m)" \
    || exit 1
PROJECT="$(fixture_project "$FIXTURE_BACKEND" "$FIXTURE_VARIANT")"
: "${GEECTL_DIR:?GEECTL_DIR must point at a geectl checkout}"
HARNESS_STATE="${HARNESS_STATE:-$HOME/scratch/buildcrab-obs-harness}"
export HARNESS_STATE
export REAL_CORPUS_CACHE="${REAL_CORPUS_CACHE:-$HARNESS_STATE/real-corpus}"
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-buildcrab-stage2}"
export FRONTEND_PORT="${FRONTEND_PORT:-3000}"
export OBS_SOURCE_DIR="${OBS_SOURCE_DIR:-$HARNESS_STATE/obs}"
export HARNESS_DIR
export CONTAINER_USERID="${CONTAINER_USERID:-$(id -u)}"
# One engine for the whole stack: provision.sh, the worker, and
# every exec below must agree, so COMPOSE is resolved once here
# and exported for provision.sh (which honours an explicit COMPOSE
# untouched). ENGINE is the container CLI behind the compose
# command, used for exec/restart/inspect.
export COMPOSE="${COMPOSE:-podman compose}"
ENGINE="${ENGINE:-$(basename "${COMPOSE%% *}")}"
case "$ENGINE" in
    podman|docker) ;;
    *)
        echo "ENGINE must be podman or docker: got '$ENGINE' (COMPOSE='$COMPOSE')" >&2
        exit 1
        ;;
esac
# shellcheck disable=SC1091 # budget.sh beside this script
. "$HARNESS_DIR/budget.sh"
# Standalone, the deadline defaults from the fixture tier
# (full exports the full budget, not smoke's 900s, so the
# provision waits it hands to can run); an inherited
# deadline from the driver is respected untouched.
if ! tier_budget="$(tier_budget_seconds "${FIXTURE_TIER:-smoke}")"; then
    echo "FIXTURE_TIER must be smoke, full, or real: got '${FIXTURE_TIER:-}'" >&2
    exit 1
fi
budget_init "$tier_budget" || exit 1
# FRONTEND_PORT rides into the base URL the admin
# requests use, so it validates through the same
# loopback judgement: a port value carrying
# userinfo or path syntax refuses instead of
# naming another host.
BASE_URL="$(require_loopback_base_url "stand-up (FRONTEND_PORT)" \
    "http://127.0.0.1:$FRONTEND_PORT")" || exit 1
BACKEND_CONTAINER="$COMPOSE_PROJECT_NAME-backend-1"
WORKER_CONTAINER="$COMPOSE_PROJECT_NAME-worker-1"

worker_binfmt_overlay() {
    # $1 = fixture arch, $2 = host arch; prints the overlay
    # path only for an emulated leg (a qemu-emulation
    # fixture arch on a foreign host), nothing for native
    # legs. A macOS arm64 host runs the worker as a native
    # aarch64 Linux container, so arm64 is the aarch64
    # native leg, not a foreign host.
    case "$1" in
        aarch64|ppc64le|s390x|riscv64|x86_64) ;;
        *) return 0 ;;
    esac
    if [ "$1" = aarch64 ] && [ "$2" = arm64 ]; then
        return 0
    fi
    if [ "$1" != "$2" ]; then
        echo "$HARNESS_DIR/docker-compose.worker-binfmt.yml"
    fi
}

compose() {
    # The podman override carries keep-id user mapping, which
    # docker rejects; it loads only under podman, matching
    # provision.sh.
    local files=(-f "$GEECTL_DIR/tests/live/docker-compose.yml")
    if [ "$ENGINE" = podman ]; then
        files+=(-f "$GEECTL_DIR/tests/live/docker-compose.podman.yml")
    fi
    files+=(-f "$HARNESS_DIR/docker-compose.worker.yml")
    local binfmt_overlay
    binfmt_overlay="$(worker_binfmt_overlay "$ARCH" "$(uname -m)")"
    if [ -n "$binfmt_overlay" ]; then
        files+=(-f "$binfmt_overlay")
    fi
    # COMPOSE is a word list (e.g. `docker compose`), split on purpose.
    # Every compose call is bounded by the remaining budget: a
    # hung pull or recreate fails inside the tier, not at the
    # step timeout.
    # shellcheck disable=SC2086
    budget_run_bounded "$BUDGET_MAX_SECONDS" $COMPOSE "${files[@]}" "$@"
}

# daemon_args_match <program> [arch]: stdin is
# `ps -eo args=` output; true when the program runs in
# program position -- argv[0], or behind a perl
# interpreter with only flags between -- and, when an
# arch is given, carries it as an exact argument token
# after the program, wherever options sit between them.
# A line merely mentioning the program (grep, a shell
# wrapper that has not execed), longer tokens that
# contain the arch, and other programs never match.
daemon_args_match() {
    local program="$1" arch="${2:-}" line index
    local -a tokens
    while IFS= read -r line; do
        read -r -a tokens <<<"$line"
        [ "${#tokens[@]}" -ge 1 ] || continue
        index=-1
        case "${tokens[0]##*/}" in
            "$program") index=0 ;;
            perl)
                local i
                for ((i = 1; i < ${#tokens[@]}; i++)); do
                    case "${tokens[i]}" in
                        # Flags taking a separate argument
                        # consume the next token too.
                        -I|-M|-m) i=$((i + 1)) ;;
                        -*) ;;
                        *)
                            [ "${tokens[i]##*/}" = "$program" ] \
                                && index=$i
                            break
                            ;;
                    esac
                done
                ;;
        esac
        [ "$index" -ge 0 ] || continue
        [ -n "$arch" ] || return 0
        local j
        for ((j = index + 1; j < ${#tokens[@]}; j++)); do
            [ "${tokens[j]}" = "$arch" ] && return 0
        done
    done
    return 1
}

daemon_running() {
    # $1 program, $2 arch (optional), $3 caller deadline
    # (SECONDS value, optional). Exit 0 running, 1 not
    # running, 2 the process-table probe itself failed
    # or could not complete inside the caller's deadline
    # (transient; callers retry bounded). The probe gets
    # the caller's remaining time, never a fresh 30s
    # past it, and a result landing at or after the
    # deadline is not accepted. The captured table goes
    # to the matcher directly, never through a pipe: an
    # early match under pipefail would SIGPIPE the
    # writer and read as absence.
    local program="$1" arch="${2:-}" deadline="${3:-}" args cap=30
    if [ -n "$deadline" ]; then
        cap=$((deadline - SECONDS))
        [ "$cap" -gt 0 ] || return 2
        [ "$cap" -lt 30 ] || cap=30
    fi
    args="$(budget_run_bounded "$cap" "$ENGINE" exec \
        "$BACKEND_CONTAINER" ps -eo args= 2>/dev/null)" \
        || return 2
    if [ -n "$deadline" ] && [ "$SECONDS" -ge "$deadline" ]; then
        return 2
    fi
    if daemon_args_match "$program" "$arch" <<<"$args"; then
        return 0
    fi
    return 1
}

wait_backend_restart() {
    # $1 = cap seconds. The backend source server must be
    # back after the signing-config restart before fixture
    # writes go through it. Progress while waiting and a
    # deadline diagnostic with the budget remaining, like
    # every other harness wait; poll sleeps and engine
    # calls draw from the same aggregate budget.
    local cap="$1" started=$SECONDS last_report=$SECONDS deadline
    deadline="$(budget_deadline "$cap")" || return 1
    local BUDGET_WAIT_DEADLINE="$deadline"
    echo "waiting for the backend to come back after restart (cap ${cap}s, budget remaining $(budget_remaining)s) ..."
    while [ "$SECONDS" -lt "$deadline" ]; do
        if curl_bounded 10 -fsS -o /dev/null "$BASE_URL/about" 2>/dev/null \
            && daemon_running bs_srcserver "" "$deadline"; then
            echo "Backend is back after $((SECONDS - started))s."
            return 0
        fi
        if [ $((SECONDS - last_report)) -ge 60 ]; then
            last_report=$SECONDS
            echo "still waiting for the backend ($((SECONDS - started))s, cap ${cap}s, budget remaining $(budget_remaining)s) ..."
        fi
        budget_poll_sleep "$deadline" 5 || true
    done
    echo "stand-up: backend did not come back after restart (no /about or no bs_srcserver within ${cap}s cap, budget remaining $(budget_remaining)s)" >&2
    BUDGET_WAIT_DEADLINE=""
    budget_run_bounded 30 "$ENGINE" logs --tail 40 \
        "$BACKEND_CONTAINER" >&2 2>&1 || true
    return 1
}

# daemon_absent <program> [arch]: the initial-start
# check. Exit 0 only on a probe that positively shows
# the daemon absent; 1 when running; 2 when the probe
# keeps failing inside the bound -- a transient probe
# failure must never read as absence and start a
# duplicate daemon.
daemon_absent() {
    local program="$1" arch="${2:-}" deadline rc
    deadline="$(budget_deadline 30)" || return 2
    local BUDGET_WAIT_DEADLINE="$deadline"
    while :; do
        daemon_running "$program" "$arch" "$deadline" && rc=0 || rc=$?
        [ "$rc" -eq 0 ] && return 1
        [ "$rc" -eq 1 ] && return 0
        [ "$SECONDS" -ge "$deadline" ] && return 2
        budget_poll_sleep "$deadline" 1 || return 2
    done
}

daemon_log_tail() {
    # $1 log path inside the backend container, empty
    # when the daemon is backend-managed and its log is
    # not ours to name. A diagnostic after a wait draws
    # from the aggregate budget, not the expired wait.
    # shellcheck disable=SC2034 # read by budget.sh bounded calls
    local BUDGET_WAIT_DEADLINE=""
    [ -n "$1" ] || return 0
    echo "stand-up: log tail ($1):" >&2
    budget_run_bounded 30 "$ENGINE" exec \
        "$BACKEND_CONTAINER" \
        sh -c "tail -40 $1" >&2 2>&1 || true
}

# wait_daemon <label> <log> <program> [arch]: bounded
# startup liveness. A detached exec succeeds even when
# the daemon exits immediately, and a backend-managed
# daemon may still be starting, so require three
# sightings inside one bounded startup deadline: first
# appearance gets the whole deadline (a slow probe
# alone must not read as an exit), a positive absence
# after a sighting is a disappearance, and probe
# failures retry inside the bound and are reported as
# probe failures, never as an exit. The deadline is
# the earlier of the 30s cap and the aggregate budget;
# the failure message names which bound, the sightings,
# and the probe errors, so an exhausted budget does
# not read as a daemon that never appeared.
wait_daemon() {
    local label="$1" log="$2" program="$3" arch="${4:-}"
    local cap=30 deadline started seen=0 absent=0
    local probe_errors=0 rc remaining budget_clamped=0
    remaining="$(budget_remaining 2>/dev/null)" || remaining=""
    if [ -n "$remaining" ] && [ "$remaining" -lt "$cap" ]; then
        budget_clamped=1
    fi
    if ! deadline="$(budget_deadline "$cap")"; then
        echo "stand-up: $label startup wait has no usable budget deadline; refusing" >&2
        return 1
    fi
    # shellcheck disable=SC2034 # read by budget.sh bounded calls
    local BUDGET_WAIT_DEADLINE="$deadline"
    started=$SECONDS
    while [ "$SECONDS" -lt "$deadline" ]; do
        daemon_running "$program" "$arch" "$deadline" && rc=0 || rc=$?
        # A probe consuming the remaining time proves
        # nothing inside this wait, whatever it saw: the
        # deadline is checked before accepting a result.
        if [ "$SECONDS" -ge "$deadline" ] && [ "$rc" -ne 2 ]; then
            rc=2
        fi
        if [ "$rc" -eq 0 ]; then
            seen=$((seen + 1))
            [ "$seen" -ge 3 ] && return 0
        elif [ "$rc" -eq 1 ]; then
            absent=$((absent + 1))
            if [ "$seen" -gt 0 ]; then
                echo "stand-up: $label exited during startup after $seen sighting(s) in $((SECONDS - started))s" >&2
                daemon_log_tail "$log"
                return 1
            fi
        else
            probe_errors=$((probe_errors + 1))
        fi
        budget_poll_sleep "$deadline" 1 || true
    done
    if [ "$budget_clamped" -eq 1 ]; then
        echo "stand-up: $label not confirmed running: aggregate harness budget exhausted (budget remaining $(budget_remaining 2>/dev/null || echo unknown)s, $seen sighting(s), $absent absent probe(s), $probe_errors probe error(s) in $((SECONDS - started))s, cap ${cap}s)" >&2
    elif [ "$seen" -eq 0 ] && [ "$absent" -eq 0 ]; then
        echo "stand-up: $label could not be probed: $probe_errors probe error(s), never sighted in $((SECONDS - started))s (cap ${cap}s)" >&2
    elif [ "$seen" -eq 0 ]; then
        echo "stand-up: $label did not appear within $((SECONDS - started))s (cap ${cap}s, $absent absent probe(s), $probe_errors probe error(s))" >&2
    else
        echo "stand-up: $label not confirmed running: $seen sighting(s), $absent absent probe(s), $probe_errors probe error(s) in $((SECONDS - started))s (cap ${cap}s)" >&2
    fi
    daemon_log_tail "$log"
    return 1
}

# ensure_bs_sched <arch>: the start mode is the
# corpus.sh scheduler_start_mode decision. A detached
# scheduler starts only on a probe that positively
# shows it absent.
ensure_bs_sched() {
    local arch="$1" sched_absent sched_log mode
    mode="$(scheduler_start_mode "$arch")" || {
        echo "stand-up: no scheduler start mode for arch $arch; refusing" >&2
        return 1
    }
    if [ "$mode" = backend-managed ]; then
        wait_daemon "bs_sched $arch (backend-managed)" \
            "" bs_sched "$arch"
        return
    fi
    daemon_absent bs_sched "$arch" \
        && sched_absent=0 || sched_absent=$?
    if [ "$sched_absent" -eq 2 ]; then
        echo "stand-up: cannot probe bs_sched $arch; refusing to start a duplicate" >&2
        return 1
    fi
    if [ "$sched_absent" -eq 1 ]; then
        # Already running is one sighting, not liveness:
        # a scheduler exiting during startup must fail
        # here, not after the repository wait.
        wait_daemon "bs_sched $arch" \
            "/srv/obs/log/bs_sched-$arch.log" \
            bs_sched "$arch"
        return
    fi
    if [ "$sched_absent" -eq 0 ]; then
        echo "Starting bs_sched $arch ..."
        # Capture the scheduler output: bs_sched has no
        # logfile option, and a detached exec succeeds
        # even when it exits immediately, so wait_daemon
        # verifies liveness bounded and tails this log
        # on failure.
        sched_log="/srv/obs/log/bs_sched-$arch.log"
        budget_run_bounded 30 "$ENGINE" exec -d \
            "$BACKEND_CONTAINER" \
            sh -c "exec /obs/src/backend/bs_sched $arch >>$sched_log 2>&1" \
            || return 1
        wait_daemon "bs_sched $arch" "$sched_log" \
            bs_sched "$arch"
    fi
}

# ensure_bs_dodup: start bs_dodup only on a probe
# that positively shows it absent, and verify bounded
# liveness either way -- an already-running daemon is
# one sighting, and a detached exec succeeds even
# when the daemon exits immediately.
ensure_bs_dodup() {
    local dodup_absent
    daemon_absent bs_dodup && dodup_absent=0 || dodup_absent=$?
    if [ "$dodup_absent" -eq 2 ]; then
        echo "stand-up: cannot probe bs_dodup; refusing to start a duplicate" >&2
        return 1
    fi
    if [ "$dodup_absent" -eq 0 ]; then
        echo "Starting bs_dodup ..."
        budget_run_bounded 30 "$ENGINE" exec -d \
            "$BACKEND_CONTAINER" \
            /obs/src/backend/bs_dodup \
            --logfile /srv/obs/log/bs_dodup.log || return 1
    fi
    wait_daemon bs_dodup /srv/obs/log/bs_dodup.log bs_dodup
}

mkdir -p "$HARNESS_STATE" "$HARNESS_DIR/captures"

echo "Provisioning OBS instance (project $COMPOSE_PROJECT_NAME, engine $ENGINE) ..."
# provision.sh refuses to run over a stack that is already up;
# a rerun of this script (new engine arm, fixture refresh) skips
# straight to the worker/fixture steps when the API answers.
if curl_bounded 10 -fsS -o /dev/null "$BASE_URL/about" 2>/dev/null \
    && budget_run_bounded 30 "$ENGINE" container inspect "$BACKEND_CONTAINER" >/dev/null 2>&1; then
    echo "Instance already up at $BASE_URL; skipping provision."
else
    export LIVE_ENABLE_DOD=1
    budget_run_bounded "$BUDGET_MAX_SECONDS" \
        bash "$GEECTL_DIR/tests/live/provision.sh"
fi

bsconfig="$OBS_SOURCE_DIR/src/backend/BSConfig.pm"
# shellcheck disable=SC2016 # literal Perl, no shell expansion
if ! budget_run_bounded 30 grep -q '^\$BSConfig::sign = undef;' "$bsconfig"; then
    # shellcheck disable=SC2016 # literal Perl, no shell expansion
    printf '%s\n' '$BSConfig::sign = undef;' '1;' >> "$bsconfig"
    echo "Signing disabled in backend config; restarting backend ..."
    budget_run_bounded 60 "$ENGINE" restart "$BACKEND_CONTAINER" >/dev/null
    # The worker wedges when the backend restarts under it; it is
    # (re)created below, after the backend is back.
    # /about needs only frontend+db; also wait for the backend
    # source server process, which fixture writes go through.
    wait_backend_restart 150 || exit 1
fi

ensure_bs_dodup || exit 1

# The fixture backend starts only i586/x86_64
# schedulers; ensure_bs_sched waits for the
# backend-managed x86_64 scheduler and starts a
# detached one only for the additional architecture,
# or its repository never resolves or dispatches.
ensure_bs_sched "$ARCH" || exit 1

# A previous arm whose engine refused every build marks
# the worker bad for its packages for 24h in the
# dispatcher; the recreated worker is a new arm, so drop
# the badhost entries or every job waits on a compliant
# worker that never comes.
budget_run_bounded 30 "$ENGINE" exec "$BACKEND_CONTAINER" \
    touch /srv/obs/run/bs_dispatch.dropbadhosts || exit 1

echo "Starting worker (engine: ${BUILD_ENGINE:-stock}, target: ${ENGINE_TARGET:-stock}) ..."
export FIXTURE_BACKEND
export FIXTURE_VARIANT
# The worker compose file interpolates the arm engine from
# the environment; export explicitly so the recreated
# worker always carries this arm's target.
export BUILD_ENGINE="${BUILD_ENGINE:-}"
export ENGINE_TARGET="${ENGINE_TARGET:-}"
export FIXTURE_ARCH="$ARCH"
# Repro perturbation for the worker outer environment
# (run-harness.sh repro mode); empty outside it, where the
# compose defaults are the canonical values.
export REPRO_TZ="${REPRO_TZ:-}"
export REPRO_LC_ALL="${REPRO_LC_ALL:-}"
export REPRO_TMPDIR="${REPRO_TMPDIR:-}"
export REPRO_UMASK="${REPRO_UMASK:-}"
export REPRO_JUNK="${REPRO_JUNK:-}"
export REPRO_HOME="${REPRO_HOME:-}"
export REPRO_CPU_AFFINITY="${REPRO_CPU_AFFINITY:-}"
export REPRO_BUILD_PATH="${REPRO_BUILD_PATH:-}"
export REPRO_DIR_ORDER="${REPRO_DIR_ORDER:-}"
export REPRO_HOSTNAME="${REPRO_HOSTNAME:-}"
export REPRO_UID_GID="${REPRO_UID_GID:-}"
export REPRO_PAYLOAD_DIR_ORDER="${REPRO_PAYLOAD_DIR_ORDER:-}"
compose up -d --force-recreate worker
if [ "$(budget_run_bounded 30 "$ENGINE" container inspect -f '{{.State.Running}}' "$WORKER_CONTAINER" 2>/dev/null)" != "true" ]; then
    echo "stand-up: worker container $WORKER_CONTAINER is not running after start" >&2
    budget_run_bounded 30 "$ENGINE" logs --tail 40 "$WORKER_CONTAINER" >&2 2>&1 || true
    exit 1
fi

echo "Creating fixture project ..."
budget_run_bounded "$BUDGET_MAX_SECONDS" env \
    ENGINE="$ENGINE" \
    FIXTURE_BACKEND="$FIXTURE_BACKEND" \
    FIXTURE_VARIANT="$FIXTURE_VARIANT" \
    FIXTURE_ARCH="$ARCH" \
    FIXTURE_TIER="$FIXTURE_TIER" \
    GEECTL_LIVE_URL="$BASE_URL" \
    BACKEND_CONTAINER="$BACKEND_CONTAINER" \
    TUMBLEWEED_CONF="${TUMBLEWEED_CONF:-$GEECTL_DIR/tests/local_build_e2e/tumbleweed.conf}" \
    bash "$HARNESS_DIR/provision-fixture.sh"

echo "Harness is up: $BASE_URL (backend $FIXTURE_BACKEND, worker $WORKER_CONTAINER)"
echo "Build result: curl -u Admin:opensuse $BASE_URL/build/$PROJECT/_result"
