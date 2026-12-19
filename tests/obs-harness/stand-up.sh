#!/usr/bin/env bash
# Stand up the OBS harness: provisioned OBS instance + one worker
# + download-on-demand Tumbleweed fixture, stock engine by default.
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
#   BUILD_ENGINE=/harness/capture-shim.sh bash stand-up.sh
#     (capture arm; default is the stock engine)
#
# State (OBS checkout, captures) lives under HARNESS_STATE.
# The instance is loopback-only on FRONTEND_PORT (default 3000)
# with the OBS development bootstrap admin; never a real
# credential. Teardown is the geectl fixture's teardown.sh with
# the same COMPOSE_PROJECT_NAME and OBS_SOURCE_DIR, plus removing
# the worker container (compose down covers it when the worker
# override file is included).
set -euo pipefail

: "${GEECTL_DIR:?GEECTL_DIR must point at a geectl checkout}"
HARNESS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HARNESS_STATE="${HARNESS_STATE:-$HOME/scratch/buildcrab-obs-harness}"
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-buildcrab-stage2}"
export FRONTEND_PORT="${FRONTEND_PORT:-3000}"
export OBS_SOURCE_DIR="${OBS_SOURCE_DIR:-$HARNESS_STATE/obs}"
export HARNESS_DIR
export CONTAINER_USERID="${CONTAINER_USERID:-$(id -u)}"
BASE_URL="http://127.0.0.1:$FRONTEND_PORT"
BACKEND_CONTAINER="$COMPOSE_PROJECT_NAME-backend-1"
WORKER_CONTAINER="$COMPOSE_PROJECT_NAME-worker-1"

compose() {
    podman compose \
        -f "$GEECTL_DIR/tests/live/docker-compose.yml" \
        -f "$GEECTL_DIR/tests/live/docker-compose.podman.yml" \
        -f "$HARNESS_DIR/docker-compose.worker.yml" "$@"
}

mkdir -p "$HARNESS_STATE" "$HARNESS_DIR/captures"

echo "Provisioning OBS instance (project $COMPOSE_PROJECT_NAME) ..."
# provision.sh refuses to run over a stack that is already up;
# a rerun of this script (new engine arm, fixture refresh) skips
# straight to the worker/fixture steps when the API answers.
if curl -fsS -o /dev/null "$BASE_URL/about" 2>/dev/null \
    && podman container exists "$BACKEND_CONTAINER"; then
    echo "Instance already up at $BASE_URL; skipping provision."
else
    LIVE_ENABLE_DOD=1 bash "$GEECTL_DIR/tests/live/provision.sh"
fi

bsconfig="$OBS_SOURCE_DIR/src/backend/BSConfig.pm"
# shellcheck disable=SC2016 # literal Perl, no shell expansion
if ! grep -q '^\$BSConfig::sign = undef;' "$bsconfig"; then
    # shellcheck disable=SC2016 # literal Perl, no shell expansion
    printf '%s\n' '$BSConfig::sign = undef;' '1;' >> "$bsconfig"
    echo "Signing disabled in backend config; restarting backend ..."
    podman restart "$BACKEND_CONTAINER" >/dev/null
    # The worker wedges when the backend restarts under it; it is
    # (re)created below, after the backend is back.
    # /about needs only frontend+db; also wait for the backend
    # source server process, which fixture writes go through.
    for _ in $(seq 1 30); do
        if curl -fsS -o /dev/null "$BASE_URL/about" 2>/dev/null \
            && podman exec "$BACKEND_CONTAINER" sh -c 'ps aux | grep -q "[b]s_srcserver"'; then
            break
        fi
        sleep 5
    done
    curl -fsS -o /dev/null "$BASE_URL/about"
    sleep 5
fi

if ! podman exec "$BACKEND_CONTAINER" sh -c 'ps aux | grep -q "[b]s_dodup"'; then
    echo "Starting bs_dodup ..."
    podman exec -d "$BACKEND_CONTAINER" \
        /obs/src/backend/bs_dodup --logfile /srv/obs/log/bs_dodup.log
fi

echo "Starting worker (engine: ${BUILD_ENGINE:-stock}) ..."
compose up -d --force-recreate worker

echo "Creating fixture project ..."
GEECTL_LIVE_URL="$BASE_URL" \
BACKEND_CONTAINER="$BACKEND_CONTAINER" \
TUMBLEWEED_CONF="${TUMBLEWEED_CONF:-$GEECTL_DIR/tests/local_build_e2e/tumbleweed.conf}" \
    bash "$HARNESS_DIR/provision-fixture.sh"

echo "Harness is up: $BASE_URL (project buildcrab:stage2, worker $WORKER_CONTAINER)"
echo "Build result: curl -u Admin:opensuse $BASE_URL/build/buildcrab:stage2/_result"
