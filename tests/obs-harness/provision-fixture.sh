#!/usr/bin/env bash
# Create the buildcrab stage 2 fixture on the local OBS instance:
# one project per backend (FIXTURE_BACKEND=rpm, the default, is
# buildcrab:stage2; deb/arch/flatpak are buildcrab:stage2-<backend>)
# with a download-on-demand repository for that backend, the
# backend build config as _config, and the corpus packages for
# the tier (FIXTURE_TIER=smoke, the default, is
# hello/failing/unresolvable; full adds the richer corpus
# packages). Apk is parked and refused by name. The deb/arch/
# flatpak repository and config shapes follow the OBS user
# guide and are not yet proven against a live instance; a
# wrong shape fails as a stock baseline failure, never as a
# silent pass. Shape follows geectl's
# tests/local_build_e2e/provision-fixture.sh; the difference is
# that here the scheduler dispatches to a real worker instead of
# the package being built locally.
#
# Usage:
#   GEECTL_LIVE_URL=http://127.0.0.1:3000 \
#   BACKEND_CONTAINER=buildcrab-stage2-backend-1 \
#   TUMBLEWEED_CONF=/path/to/tumbleweed.conf \
#     bash provision-fixture.sh
# ENGINE names the container CLI holding the backend (podman by
# default, docker in CI); it must match the engine stand-up.sh
# provisioned the stack under.
# The config must match the current Tumbleweed repository: the
# copy inside the OBS checkout's obs-build submodule is stale
# (old gcc/macroserial) and does not resolve against it.
# stand-up.sh defaults to geectl's maintained fixture copy.
set -euo pipefail

: "${GEECTL_LIVE_URL:?GEECTL_LIVE_URL must be set}"
: "${BACKEND_CONTAINER:?BACKEND_CONTAINER must be set}"
BASE_URL="$GEECTL_LIVE_URL"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091 # corpus.sh beside this script
. "$SCRIPT_DIR/corpus.sh"
FIXTURE_BACKEND="${FIXTURE_BACKEND:-rpm}"
case "$(backend_status "$FIXTURE_BACKEND")" in
    ok) ;;
    parked)
        echo "FIXTURE_BACKEND=apk is parked (setuid abuild-apk vs no-new-privileges); refusing" >&2
        exit 1
        ;;
    *)
        echo "FIXTURE_BACKEND must be rpm, deb, arch, or flatpak: got '$FIXTURE_BACKEND'" >&2
        exit 1
        ;;
esac
PROJECT="$(backend_project "$FIXTURE_BACKEND")"
REPO="standard"
PACKAGE="buildcrab-hello"
ENGINE="${ENGINE:-podman}"
case "$ENGINE" in
    podman|docker) ;;
    *)
        echo "ENGINE must be podman or docker: got '$ENGINE'" >&2
        exit 1
        ;;
esac
# The download-on-demand repository per backend: repotype and
# default URL. Rpm and flatpak build against Tumbleweed
# (flatpak runtime packages are rpms); deb against Debian
# trixie main in the <baseurl>/<dist>/<components> form the
# OBS guide documents for repotype deb; arch against the Arch
# core repository. The rpm/flatpak default is the public
# redirector; CI overrides it with the content CDN, which
# serves the same repository directly: from a GitHub runner
# the redirector picks a mirror whose connection times out,
# and the metadata fetch never lands. Content is
# checksum-verified by bs_dodup either way. The deb/arch
# shapes are unproven live (see README).
case "$FIXTURE_BACKEND" in
    rpm|flatpak)
        REPOTYPE="rpmmd"
        DOD_URL="${DOD_URL:-https://download.opensuse.org/tumbleweed/repo/oss/}"
        ;;
    deb)
        REPOTYPE="deb"
        DOD_URL="${DOD_URL:-https://deb.debian.org/debian/trixie/main}"
        ;;
    arch)
        REPOTYPE="arch"
        DOD_URL="${DOD_URL:-https://geo.mirror.pkgbuild.com/core/os/x86_64/}"
        ;;
esac
# The project _config: the maintained Tumbleweed config for
# rpm, the in-tree shape-only config for the other backends.
# FIXTURE_CONF overrides either; a missing config fails
# closed naming the piece instead of provisioning a project
# the scheduler cannot build.
case "$FIXTURE_BACKEND" in
    rpm)
        : "${TUMBLEWEED_CONF:?TUMBLEWEED_CONF must be set for the rpm backend}"
        FIXTURE_CONF="${FIXTURE_CONF:-$TUMBLEWEED_CONF}"
        ;;
    *)
        FIXTURE_CONF="${FIXTURE_CONF:-$SCRIPT_DIR/corpus/$FIXTURE_BACKEND.conf}"
        ;;
esac
if [ ! -f "$FIXTURE_CONF" ] || [ ! -s "$FIXTURE_CONF" ]; then
    echo "fixture config for backend $FIXTURE_BACKEND not found or empty or not a regular file: $FIXTURE_CONF" >&2
    exit 1
fi
case "$DOD_URL" in
    https://*/*) ;;
    *)
        echo "DOD_URL must be an https URL with a path: got '$DOD_URL'" >&2
        exit 1
        ;;
esac
# The URL is interpolated into the project XML attribute:
# quotes, angle brackets, ampersands, spaces, backslashes,
# and control characters (a newline above all, but every
# C0/DEL control) would break or forge the document. The
# allowlist is the URL character set a repository URL
# needs; anything outside it refuses, and the control
# check is explicit so no control spelling slips a
# character class.
case "$DOD_URL" in
    *[!A-Za-z0-9:/?#@!$*+,._~%=-]*)
        echo "DOD_URL must not contain quotes, angle brackets, ampersands, spaces, or control characters: got '$DOD_URL'" >&2
        exit 1
        ;;
esac
if LC_ALL=C grep -q '[[:cntrl:]]' < <(printf '%s' "$DOD_URL"); then
    echo "DOD_URL must not contain quotes, angle brackets, ampersands, spaces, or control characters: got '$DOD_URL'" >&2
    exit 1
fi
FIXTURE_TIER="${FIXTURE_TIER:-smoke}"
PACKAGES=()
if ! tier_packages "$FIXTURE_BACKEND" "$FIXTURE_TIER"; then
    echo "FIXTURE_TIER must be smoke or full: got '$FIXTURE_TIER'" >&2
    exit 1
fi
ARCH="${FIXTURE_ARCH:-x86_64}"
case "$ARCH" in
    ''|*[!A-Za-z0-9_]*)
        echo "ARCH must match ^[A-Za-z0-9_]+$: got '$ARCH'" >&2
        exit 1
        ;;
esac
POLL_TIMEOUT_SECONDS="${FIXTURE_POLL_TIMEOUT_SECONDS:-900}"
DOD_RECHECK_TIMEOUT_SECONDS="${FIXTURE_DOD_RECHECK_TIMEOUT_SECONDS:-1200}"
for timeout_name in FIXTURE_POLL_TIMEOUT_SECONDS \
    FIXTURE_DOD_RECHECK_TIMEOUT_SECONDS; do
    if [ -n "${!timeout_name:-}" ] \
        && ! canonical_timeout "${!timeout_name}"; then
        echo "$timeout_name must be a positive integer: got '${!timeout_name}'" >&2
        exit 1
    fi
done
# Every corpus file the upload loop would send must exist
# before the project is created: a missing file detected
# mid-upload leaves a partial fixture behind.
for pkg in "${PACKAGES[@]}"; do
    FILES=()
    package_files "$FIXTURE_BACKEND" "$pkg"
    for file in "${FILES[@]}"; do
        if [ "$FIXTURE_BACKEND" = rpm ]; then
            path="$SCRIPT_DIR/$file"
        else
            path="$SCRIPT_DIR/corpus/$FIXTURE_BACKEND/$pkg/$file"
        fi
        if [ ! -f "$path" ]; then
            echo "corpus file missing for $FIXTURE_BACKEND/$pkg: $path" >&2
            exit 1
        fi
    done
done

# OBS development bootstrap admin (published dev default, ephemeral
# loopback instance only; never a real credential).
auth=(-u "Admin:opensuse")
dod_cookie="/srv/obs/build/$PROJECT/$REPO/$ARCH/:full/doddata.cookie"

created_at="$("$ENGINE" exec "$BACKEND_CONTAINER" date +%s)"
cookie_before="$("$ENGINE" exec "$BACKEND_CONTAINER" cat "$dod_cookie" 2>/dev/null | awk '{print $1}' || true)"

echo "Creating fixture project $PROJECT on $BASE_URL ..."
curl --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/xml' \
    --data-binary @- "$BASE_URL/source/$PROJECT/_meta" <<XML
<project name="$PROJECT">
  <title>buildcrab stage 2 harness fixture</title>
  <description>Download-on-demand repository for the $FIXTURE_BACKEND backend so the scheduler can resolve the base-system dep set and dispatch to the harness worker.</description>
  <!-- Signing/publishing are not part of the harness comparison;
       the dev signd key fails digest checks and would leave the
       package stuck in signing. Build results and binaries stay
       visible through the API with publish disabled. -->
  <publish>
    <disable/>
  </publish>
  <repository name="$REPO">
    <download arch="$ARCH" url="$DOD_URL" repotype="$REPOTYPE"/>
    <arch>$ARCH</arch>
  </repository>
</project>
XML

echo "Uploading fixture project config ..."
curl --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/octet-stream' \
    --data-binary @"$FIXTURE_CONF" "$BASE_URL/source/$PROJECT/_config"

for pkg in "${PACKAGES[@]}"; do
    echo "Creating fixture package $pkg ..."
    curl --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/xml' \
        --data-binary @- "$BASE_URL/source/$PROJECT/$pkg/_meta" <<XML
<package name="$pkg" project="$PROJECT"><title>buildcrab harness corpus package</title><description>Corpus package for the buildcrab OBS harness.</description></package>
XML
    FILES=()
    package_files "$FIXTURE_BACKEND" "$pkg"
    for file in "${FILES[@]}"; do
        if [ "$FIXTURE_BACKEND" = rpm ]; then
            path="$SCRIPT_DIR/$file"
        else
            path="$SCRIPT_DIR/corpus/$FIXTURE_BACKEND/$pkg/$file"
        fi
        if [ ! -f "$path" ]; then
            echo "corpus file missing for $FIXTURE_BACKEND/$pkg: $path" >&2
            exit 1
        fi
        curl --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/octet-stream' \
            --data-binary @"$path" \
            "$BASE_URL/source/$PROJECT/$pkg/$file"
    done
done

echo "Waiting for the download-on-demand daemon to recheck $PROJECT/$REPO ..."
deadline=$((SECONDS + DOD_RECHECK_TIMEOUT_SECONDS))
while true; do
    printf '%s\n' "$PROJECT/$REPO" | "$ENGINE" exec -i "$BACKEND_CONTAINER" \
        tee "/srv/obs/dods/${PROJECT//:/-}.recheck" >/dev/null 2>&1 || true
    # bs_dodup only rescans its directory on startup or when
    # .changed appears; on a fixture rerun the scheduler does not
    # rewrite the doddata entry, so touch it here.
    "$ENGINE" exec "$BACKEND_CONTAINER" touch /srv/obs/dods/.changed >/dev/null 2>&1 || true
    cookie_epoch="$("$ENGINE" exec "$BACKEND_CONTAINER" cat "$dod_cookie" 2>/dev/null | awk '{print $1}' || true)"
    if [ -n "$cookie_epoch" ] && { [ "$cookie_epoch" -gt "$created_at" ] 2>/dev/null || [ "$cookie_epoch" != "$cookie_before" ]; }; then
        echo "Download-on-demand daemon rechecked $PROJECT/$REPO."
        break
    fi
    if [ "$SECONDS" -ge "$deadline" ]; then
        echo "download-on-demand daemon did not recheck $PROJECT/$REPO within ${DOD_RECHECK_TIMEOUT_SECONDS}s" >&2
        "$ENGINE" exec "$BACKEND_CONTAINER" sh -c 'ls -la /srv/obs/dods/ 2>&1; tail -40 /srv/obs/log/bs_dodup.log 2>&1' >&2 || true
        exit 1
    fi
    sleep 10
done

buildinfo_resolved() {
    # $1 = buildinfo body file; prints the bdep count when the
    # document is complete and resolved, nonzero otherwise.
    # Parse the complete XML: a truncated body containing a
    # bdep prefix could hide a later error element, so
    # substring presence is not resolution evidence.
    python3 /dev/fd/3 "$1" 3<<'PYEOF'
import sys
import xml.etree.ElementTree as ET

with open(sys.argv[1], "rb") as body:
    data = body.read()
if b"<!DOCTYPE" in data:
    sys.exit(1)
try:
    root = ET.fromstring(data)
except ET.ParseError:
    sys.exit(1)
if root.tag != "buildinfo":
    sys.exit(1)
if root.find(".//error") is not None:
    sys.exit(1)
deps = [child for child in root if child.tag == "bdep"]
if not deps:
    sys.exit(1)
print(len(deps))
PYEOF
}

echo "Waiting for the $PACKAGE buildinfo to resolve ..."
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
    if [ "$http_code" = "200" ] \
        && deps="$(buildinfo_resolved "$body_file")"; then
        echo "Buildinfo resolved after $attempt poll(s): $deps deps."
        break
    fi
    if [ "$SECONDS" -ge "$deadline" ]; then
        echo "buildinfo did not resolve within ${POLL_TIMEOUT_SECONDS}s" >&2
        printf '%s\n' "$last_body" >&2
        "$ENGINE" exec "$BACKEND_CONTAINER" sh -c \
            'ls -la /srv/obs/dods/.failed/ 2>&1; cat /srv/obs/dods/.failed/* 2>/dev/null; tail -40 /srv/obs/log/bs_dodup.log 2>&1' >&2 || true
        exit 1
    fi
    if [ $((attempt % 6)) -eq 0 ]; then
        echo "still waiting for the buildinfo ($attempt polls) ..."
        # bs_dodup stamps the cookie even when the fetch errors,
        # and its next scheduled check is far out; keep requesting
        # a recheck so one transient fetch failure recovers here
        # instead of leaving the repository unresolvable.
        printf '%s\n' "$PROJECT/$REPO" | "$ENGINE" exec -i "$BACKEND_CONTAINER" \
            tee "/srv/obs/dods/${PROJECT//:/-}.recheck" >/dev/null 2>&1 || true
        "$ENGINE" exec "$BACKEND_CONTAINER" touch /srv/obs/dods/.changed >/dev/null 2>&1 || true
    fi
    sleep 10
done

echo "Fixture project $PROJECT is ready."
