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
#     (deb/arch/flatpak corpus project instead of rpm; apk has
#     no harness dimension yet (#60) and is refused here,
#     before any provisioning)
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
# edited, or recreated: apk has no harness dimension yet
# (#60) and is refused by name everywhere a backend is
# taken, and a direct stand-up run must not mutate the
# stack before refusing. corpus.sh is
# the single source run-harness.sh and provision-fixture.sh
# validate against too.
# shellcheck disable=SC1091 # corpus.sh beside this script
. "$HARNESS_DIR/corpus.sh"
FIXTURE_BACKEND="${FIXTURE_BACKEND:-rpm}"
FIXTURE_TIER="${FIXTURE_TIER:-smoke}"
case "$(backend_status "$FIXTURE_BACKEND")" in
    ok) ;;
    no-harness)
        echo "stand-up: backend apk has no harness dimension yet (dual-run corpus is #60); refusing" >&2
        exit 1
        ;;
    *)
        echo "stand-up: FIXTURE_BACKEND must be rpm, deb, arch, or flatpak: got '$FIXTURE_BACKEND'" >&2
        exit 1
        ;;
esac
# shellcheck disable=SC2034 # tier_packages output; validation only here
PACKAGES=()
if ! tier_packages "$FIXTURE_BACKEND" "$FIXTURE_TIER"; then
    echo "stand-up: FIXTURE_TIER must be smoke or full: got '$FIXTURE_TIER'" >&2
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
PROJECT="$(fixture_project "$FIXTURE_BACKEND" "$FIXTURE_VARIANT")"
: "${GEECTL_DIR:?GEECTL_DIR must point at a geectl checkout}"
HARNESS_STATE="${HARNESS_STATE:-$HOME/scratch/buildcrab-obs-harness}"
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
    echo "FIXTURE_TIER must be smoke or full: got '${FIXTURE_TIER:-}'" >&2
    exit 1
fi
budget_init "$tier_budget" || exit 1
BASE_URL="http://127.0.0.1:$FRONTEND_PORT"
BACKEND_CONTAINER="$COMPOSE_PROJECT_NAME-backend-1"
WORKER_CONTAINER="$COMPOSE_PROJECT_NAME-worker-1"

compose() {
    # The podman override carries keep-id user mapping, which
    # docker rejects; it loads only under podman, matching
    # provision.sh.
    local files=(-f "$GEECTL_DIR/tests/live/docker-compose.yml")
    if [ "$ENGINE" = podman ]; then
        files+=(-f "$GEECTL_DIR/tests/live/docker-compose.podman.yml")
    fi
    files+=(-f "$HARNESS_DIR/docker-compose.worker.yml")
    # COMPOSE is a word list (e.g. `docker compose`), split on purpose.
    # Every compose call is bounded by the remaining budget: a
    # hung pull or recreate fails inside the tier, not at the
    # step timeout.
    # shellcheck disable=SC2086
    budget_run_bounded "$BUDGET_MAX_SECONDS" $COMPOSE "${files[@]}" "$@"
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
    echo "waiting for the backend to come back after restart (cap ${cap}s, budget remaining $(budget_remaining)s) ..."
    while [ "$SECONDS" -lt "$deadline" ]; do
        if curl_bounded 10 -fsS -o /dev/null "$BASE_URL/about" 2>/dev/null \
            && budget_run_bounded 10 "$ENGINE" exec "$BACKEND_CONTAINER" \
                sh -c 'ps aux | grep -q "[b]s_srcserver"'; then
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
    budget_run_bounded 30 "$ENGINE" logs --tail 40 \
        "$BACKEND_CONTAINER" >&2 2>&1 || true
    return 1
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

if ! budget_run_bounded 30 "$ENGINE" exec "$BACKEND_CONTAINER" sh -c 'ps aux | grep -q "[b]s_dodup"'; then
    echo "Starting bs_dodup ..."
    budget_run_bounded 30 "$ENGINE" exec -d "$BACKEND_CONTAINER" \
        /obs/src/backend/bs_dodup --logfile /srv/obs/log/bs_dodup.log
fi

echo "Starting worker (engine: ${BUILD_ENGINE:-stock}, target: ${ENGINE_TARGET:-stock}) ..."
export FIXTURE_BACKEND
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
    FIXTURE_TIER="$FIXTURE_TIER" \
    FIXTURE_VARIANT="$FIXTURE_VARIANT" \
    FIXTURE_ARCH="$ARCH" \
    GEECTL_LIVE_URL="$BASE_URL" \
    BACKEND_CONTAINER="$BACKEND_CONTAINER" \
    TUMBLEWEED_CONF="${TUMBLEWEED_CONF:-$GEECTL_DIR/tests/local_build_e2e/tumbleweed.conf}" \
    bash "$HARNESS_DIR/provision-fixture.sh"

echo "Harness is up: $BASE_URL (backend $FIXTURE_BACKEND, worker $WORKER_CONTAINER)"
echo "Build result: curl -u Admin:opensuse $BASE_URL/build/$PROJECT/_result"
