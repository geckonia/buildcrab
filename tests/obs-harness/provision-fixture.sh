#!/usr/bin/env bash
# Create the buildcrab stage 2 fixture on the local OBS instance:
# project buildcrab:stage2 with a download-on-demand Tumbleweed
# repository, the Tumbleweed build config as _config, and the
# buildcrab-hello smoke package. Shape follows geectl's
# tests/local_build_e2e/provision-fixture.sh; the difference is
# that here the scheduler dispatches to a real worker instead of
# the package being built locally.
#
# Usage:
#   GEECTL_LIVE_URL=http://127.0.0.1:3000 \
#   BACKEND_CONTAINER=buildcrab-stage2-backend-1 \
#   TUMBLEWEED_CONF=/path/to/tumbleweed.conf \
#     bash provision-fixture.sh
# The config must match the current Tumbleweed repository: the
# copy inside the OBS checkout's obs-build submodule is stale
# (old gcc/macroserial) and does not resolve against it.
# stand-up.sh defaults to geectl's maintained fixture copy.
set -euo pipefail

: "${GEECTL_LIVE_URL:?GEECTL_LIVE_URL must be set}"
: "${BACKEND_CONTAINER:?BACKEND_CONTAINER must be set}"
: "${TUMBLEWEED_CONF:?TUMBLEWEED_CONF must be set}"
BASE_URL="$GEECTL_LIVE_URL"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT="buildcrab:stage2"
REPO="standard"
PACKAGE="buildcrab-hello"
ARCH="${FIXTURE_ARCH:-x86_64}"
case "$ARCH" in
    ''|*[!A-Za-z0-9_]*)
        echo "ARCH must match ^[A-Za-z0-9_]+$: got '$ARCH'" >&2
        exit 1
        ;;
esac
POLL_TIMEOUT_SECONDS="${FIXTURE_POLL_TIMEOUT_SECONDS:-900}"
DOD_RECHECK_TIMEOUT_SECONDS="${FIXTURE_DOD_RECHECK_TIMEOUT_SECONDS:-1200}"

# OBS development bootstrap admin (published dev default, ephemeral
# loopback instance only; never a real credential).
auth=(-u "Admin:opensuse")
dod_cookie="/srv/obs/build/$PROJECT/$REPO/$ARCH/:full/doddata.cookie"

created_at="$(podman exec "$BACKEND_CONTAINER" date +%s)"
cookie_before="$(podman exec "$BACKEND_CONTAINER" cat "$dod_cookie" 2>/dev/null | awk '{print $1}' || true)"

echo "Creating fixture project $PROJECT on $BASE_URL ..."
curl --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/xml' \
    --data-binary @- "$BASE_URL/source/$PROJECT/_meta" <<XML
<project name="$PROJECT">
  <title>buildcrab stage 2 harness fixture</title>
  <description>Download-on-demand Tumbleweed repository so the scheduler can resolve the base-system dep set and dispatch to the harness worker.</description>
  <!-- Signing/publishing are not part of the harness comparison;
       the dev signd key fails digest checks and would leave the
       package stuck in signing. Build results and binaries stay
       visible through the API with publish disabled. -->
  <publish>
    <disable/>
  </publish>
  <repository name="$REPO">
    <download arch="$ARCH" url="https://download.opensuse.org/tumbleweed/repo/oss/" repotype="rpmmd"/>
    <arch>$ARCH</arch>
  </repository>
</project>
XML

echo "Creating fixture package $PACKAGE ..."
curl --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/xml' \
    --data-binary @- "$BASE_URL/source/$PROJECT/$PACKAGE/_meta" <<XML
<package name="$PACKAGE" project="$PROJECT"><title>buildcrab harness smoke package</title><description>Smoke package for the buildcrab OBS harness.</description></package>
XML

echo "Uploading fixture project config ..."
curl --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/octet-stream' \
    --data-binary @"$TUMBLEWEED_CONF" "$BASE_URL/source/$PROJECT/_config"

echo "Uploading fixture spec ..."
curl --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/octet-stream' \
    --data-binary @"$SCRIPT_DIR/buildcrab-hello.spec" \
    "$BASE_URL/source/$PROJECT/$PACKAGE/buildcrab-hello.spec"

echo "Waiting for the download-on-demand daemon to recheck $PROJECT/$REPO ..."
deadline=$((SECONDS + DOD_RECHECK_TIMEOUT_SECONDS))
while true; do
    printf '%s\n' "$PROJECT/$REPO" | podman exec -i "$BACKEND_CONTAINER" \
        tee /srv/obs/dods/buildcrab-stage2.recheck >/dev/null 2>&1 || true
    # bs_dodup only rescans its directory on startup or when
    # .changed appears; on a fixture rerun the scheduler does not
    # rewrite the doddata entry, so touch it here.
    podman exec "$BACKEND_CONTAINER" touch /srv/obs/dods/.changed >/dev/null 2>&1 || true
    cookie_epoch="$(podman exec "$BACKEND_CONTAINER" cat "$dod_cookie" 2>/dev/null | awk '{print $1}' || true)"
    if [ -n "$cookie_epoch" ] && { [ "$cookie_epoch" -gt "$created_at" ] 2>/dev/null || [ "$cookie_epoch" != "$cookie_before" ]; }; then
        echo "Download-on-demand daemon rechecked $PROJECT/$REPO."
        break
    fi
    if [ "$SECONDS" -ge "$deadline" ]; then
        echo "download-on-demand daemon did not recheck $PROJECT/$REPO within ${DOD_RECHECK_TIMEOUT_SECONDS}s" >&2
        podman exec "$BACKEND_CONTAINER" sh -c 'ls -la /srv/obs/dods/ 2>&1; tail -40 /srv/obs/log/bs_dodup.log 2>&1' >&2 || true
        exit 1
    fi
    sleep 10
done

echo "Waiting for the buildinfo to resolve ..."
buildinfo_url="$BASE_URL/build/$PROJECT/$REPO/$ARCH/$PACKAGE/_buildinfo"
deadline=$((SECONDS + POLL_TIMEOUT_SECONDS))
body_file="$(mktemp)"
trap 'rm -f "$body_file"' EXIT
attempt=0
while true; do
    attempt=$((attempt + 1))
    http_code="$(curl -sS --connect-timeout 5 --max-time 30 -o "$body_file" -w '%{http_code}' "${auth[@]}" "$buildinfo_url")" || http_code=000
    case "$http_code" in
        200|404|000|429|5??) ;;
        *)
            echo "buildinfo request failed with HTTP $http_code:" >&2
            cat "$body_file" >&2
            exit 1
            ;;
    esac
    last_body="$(cat "$body_file")"
    if [ "$http_code" = "200" ] && [ -n "$last_body" ] \
        && ! grep -q '<error>' <<<"$last_body" \
        && grep -q '<bdep' <<<"$last_body"; then
        echo "Buildinfo resolved after $attempt poll(s): $(printf '%s' "$last_body" | grep -o '<bdep' | wc -l) deps."
        break
    fi
    if [ "$SECONDS" -ge "$deadline" ]; then
        echo "buildinfo did not resolve within ${POLL_TIMEOUT_SECONDS}s" >&2
        printf '%s\n' "$last_body" >&2
        exit 1
    fi
    if [ $((attempt % 6)) -eq 0 ]; then
        echo "still waiting for the buildinfo ($attempt polls) ..."
    fi
    sleep 10
done

echo "Fixture project $PROJECT is ready."
