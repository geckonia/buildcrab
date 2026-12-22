#!/usr/bin/env bash
# Create the buildcrab stage 2 fixture on the local OBS instance:
# project buildcrab:stage2 with a download-on-demand Tumbleweed
# repository, the Tumbleweed build config as _config, and the
# corpus packages for the tier (FIXTURE_TIER=smoke, the default,
# is hello/failing/unresolvable; full adds the C and Python
# corpus packages). Shape follows geectl's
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
: "${TUMBLEWEED_CONF:?TUMBLEWEED_CONF must be set}"
BASE_URL="$GEECTL_LIVE_URL"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT="buildcrab:stage2"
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
# The download-on-demand base URL. The default is the content
# CDN serving the Tumbleweed repository directly: the public
# redirector picks mirrors whose connections time out or
# trickle (GitHub runner egress, and a local run that fetched
# 32 of 139 payload packages in five minutes), and the payload
# fetch then eats the whole tier budget. Content is
# checksum-verified by bs_dodup either way; DOD_URL overrides.
DOD_URL="${DOD_URL:-https://downloadcontentcdn.opensuse.org/tumbleweed/repo/oss/}"
case "$DOD_URL" in
    https://*/*) ;;
    *)
        echo "DOD_URL must be an https URL with a path: got '$DOD_URL'" >&2
        exit 1
        ;;
esac
case "$DOD_URL" in
    *['"<> ']*)
        echo "DOD_URL must not contain quotes, angle brackets, or spaces: got '$DOD_URL'" >&2
        exit 1
        ;;
esac
FIXTURE_TIER="${FIXTURE_TIER:-smoke}"
PACKAGES=()
# shellcheck disable=SC1091 # corpus.sh beside this script
. "$SCRIPT_DIR/corpus.sh"
# shellcheck disable=SC1091 # budget.sh beside this script
. "$SCRIPT_DIR/budget.sh"
if ! tier_packages "$FIXTURE_TIER"; then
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
# Provision waits are tier-bounded and draw from the run's
# aggregate budget (budget.sh): smoke caps each at 300s, the
# full local tier keeps the cold-cache bounds. Overrides are
# still capped by the aggregate deadline.
case "$FIXTURE_TIER" in
    smoke) default_poll=300; default_dod=300; default_payload=600 ;;
    *) default_poll=900; default_dod=1200; default_payload=1200 ;;
esac
POLL_TIMEOUT_SECONDS="${FIXTURE_POLL_TIMEOUT_SECONDS:-$default_poll}"
DOD_RECHECK_TIMEOUT_SECONDS="${FIXTURE_DOD_RECHECK_TIMEOUT_SECONDS:-$default_dod}"
budget_positive_int FIXTURE_POLL_TIMEOUT_SECONDS "$POLL_TIMEOUT_SECONDS" || exit 1
budget_positive_int FIXTURE_DOD_RECHECK_TIMEOUT_SECONDS "$DOD_RECHECK_TIMEOUT_SECONDS" || exit 1
PAYLOAD_TIMEOUT_SECONDS="${FIXTURE_PAYLOAD_TIMEOUT_SECONDS:-$default_payload}"
budget_positive_int FIXTURE_PAYLOAD_TIMEOUT_SECONDS "$PAYLOAD_TIMEOUT_SECONDS" || exit 1
budget_init "$(tier_budget_seconds "$FIXTURE_TIER")" || exit 1
# A retained project from a full-tier run still carries the
# full corpus when smoke provisions over it: those packages
# are known corpus, not non-corpus noise in the payload
# result. Name them as allowed so the payload proof scopes
# to the selected tier while completeness for the selected
# packages (and refusal of unknown packages) is retained.
selected_packages=("${PACKAGES[@]}")
tier_packages full
DOD_ALLOWED_PACKAGES=""
for pkg in "${PACKAGES[@]}"; do
    case " ${selected_packages[*]} " in
        *" $pkg "*) ;;
        *)
            DOD_ALLOWED_PACKAGES="${DOD_ALLOWED_PACKAGES:+$DOD_ALLOWED_PACKAGES }$pkg"
            ;;
    esac
done
PACKAGES=("${selected_packages[@]}")
export DOD_ALLOWED_PACKAGES

# OBS development bootstrap admin (published dev default, ephemeral
# loopback instance only; never a real credential).
auth=(-u "Admin:opensuse")
dod_cookie="/srv/obs/build/$PROJECT/$REPO/$ARCH/:full/doddata.cookie"

dod_cookie_proves_recheck() {
    # $1 = cookie epoch before provision (may be absent or
    # garbage), $2 = provision start epoch in the container,
    # $3 = cookie epoch now, $4 = recheck wait cap seconds.
    # Proof is a canonical numeric cookie stamped after
    # provision started (and after the previous stamp when
    # that was numeric), never merely a changed first field:
    # garbage, an unchanged stamp, and a far-future stamp
    # are absence of proof, not a recheck.
    local before="$1" created="$2" epoch="$3" cap="$4"
    budget_positive_int dod_cookie_created "$created" 9999999999 \
        2>/dev/null || return 1
    budget_positive_int dod_cookie_epoch "$epoch" 9999999999 \
        2>/dev/null || return 1
    budget_positive_int dod_cookie_cap "$cap" 2>/dev/null || return 1
    [ "$epoch" -gt "$created" ] || return 1
    # A stamp beyond the wait cap plus clock slack after
    # provision start is garbage, not a recheck time.
    [ "$epoch" -le $((created + cap + 300)) ] || return 1
    if budget_positive_int dod_cookie_before "$before" 9999999999 \
        2>/dev/null; then
        [ "$epoch" -gt "$before" ] || return 1
    fi
}

dod_payload_state() {
    # Corpus packages as arguments, _result XML on stdin.
    # Prints the reasons the download-on-demand payload is
    # not proven ready and returns nonzero whenever it is
    # not; prints nothing and succeeds only on positive
    # proof, judged by the shared model in obs_model.py: a
    # complete result list naming every corpus package
    # exactly once (and no package beyond the retained
    # other-tier corpus in $DOD_ALLOWED_PACKAGES), each
    # result element carrying the expected
    # project/repository/arch identity ($PROJECT/$REPO/
    # $ARCH, threaded in unconditionally -- there is no
    # expectation-free parse), at least one package in a
    # state proving resolution happened, and no corpus
    # package blocked on the download in any details
    # element, however cased. Absence is never readiness,
    # and a status-only caller must not read a blocked
    # payload as ready. The parse draws from the aggregate
    # budget.
    budget_run_bounded 30 python3 /dev/fd/3 "$SCRIPT_DIR" \
        "${PROJECT:-}" "${REPO:-}" "${ARCH:-}" \
        "${DOD_ALLOWED_PACKAGES:-}" "$@" \
        3<<'PYEOF'
import sys

sys.path.insert(0, sys.argv[1])
import obs_model

expect = dict(
    project=sys.argv[2], repository=sys.argv[3],
    arch=sys.argv[4])
allowed = sys.argv[5].split()
packages = sys.argv[6:]
data = sys.stdin.buffer.read()
# The shared strict byte/construct model: UTF-8 only, no
# DOCTYPE, comment, processing instruction, CDATA, markup
# declaration or namespace construct is modelled evidence.
root, problem = obs_model.parse_xml_document(data)
if problem:
    if "DOCTYPE" in problem:
        print("result lookup returned a DOCTYPE document")
    elif problem.startswith("is not valid XML"):
        print("result lookup returned unparsable XML")
    else:
        print("result lookup returned an unmodelled document")
    sys.exit(1)
waiting = obs_model.dod_waiting(root, packages, expect, allowed)
if waiting is None:
    print("result lookup returned an unmodelled document")
    sys.exit(1)
if waiting:
    print("; ".join(waiting))
    sys.exit(1)
PYEOF
}

created_at="$(budget_run_bounded 30 "$ENGINE" exec "$BACKEND_CONTAINER" date +%s)"
budget_positive_int container_date "$created_at" 9999999999 || exit 1
# shellcheck disable=SC2016 # awk field, no shell expansion
cookie_before="$(budget_run_bounded 30 "$ENGINE" exec "$BACKEND_CONTAINER" cat "$dod_cookie" 2>/dev/null | budget_run_bounded 10 awk '{print $1}' || true)"

echo "Creating fixture project $PROJECT on $BASE_URL ..."
curl_bounded 60 --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/xml' \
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
  <debuginfo>
    <enable repository="$REPO"/>
  </debuginfo>
  <repository name="$REPO">
    <download arch="$ARCH" url="$DOD_URL" repotype="rpmmd"/>
    <arch>$ARCH</arch>
  </repository>
</project>
XML

echo "Uploading fixture project config ..."
curl_bounded 60 --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/octet-stream' \
    --data-binary @"$TUMBLEWEED_CONF" "$BASE_URL/source/$PROJECT/_config"

for pkg in "${PACKAGES[@]}"; do
    echo "Creating fixture package $pkg ..."
    curl_bounded 60 --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/xml' \
        --data-binary @- "$BASE_URL/source/$PROJECT/$pkg/_meta" <<XML
<package name="$pkg" project="$PROJECT"><title>buildcrab harness corpus package</title><description>Corpus package for the buildcrab OBS harness.</description></package>
XML
    curl_bounded 60 --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/octet-stream' \
        --data-binary @"$SCRIPT_DIR/$pkg.spec" \
        "$BASE_URL/source/$PROJECT/$pkg/$pkg.spec"
    # The .changes entry is the corpus SOURCE_DATE_EPOCH:
    # both arms stamp the same changelog and build with the
    # same epoch, so payload digests compare exact.
    curl_bounded 60 --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/octet-stream' \
        --data-binary @"$SCRIPT_DIR/$pkg.changes" \
        "$BASE_URL/source/$PROJECT/$pkg/$pkg.changes"
done

echo "Waiting for the download-on-demand daemon to recheck $PROJECT/$REPO ..."
deadline="$(budget_deadline "$DOD_RECHECK_TIMEOUT_SECONDS")"
dod_started=$SECONDS
dod_last_report=$SECONDS
while true; do
    printf '%s\n' "$PROJECT/$REPO" | budget_run_bounded 10 "$ENGINE" exec -i "$BACKEND_CONTAINER" \
        tee /srv/obs/dods/buildcrab-stage2.recheck >/dev/null 2>&1 || true
    # bs_dodup only rescans its directory on startup or when
    # .changed appears; on a fixture rerun the scheduler does not
    # rewrite the doddata entry, so touch it here.
    budget_run_bounded 10 "$ENGINE" exec "$BACKEND_CONTAINER" touch /srv/obs/dods/.changed >/dev/null 2>&1 || true
    # shellcheck disable=SC2016 # awk field, no shell expansion
    cookie_epoch="$(budget_run_bounded 10 "$ENGINE" exec "$BACKEND_CONTAINER" cat "$dod_cookie" 2>/dev/null | budget_run_bounded 10 awk '{print $1}' || true)"
    if dod_cookie_proves_recheck "$cookie_before" "$created_at" \
        "$cookie_epoch" "$DOD_RECHECK_TIMEOUT_SECONDS"; then
        echo "Download-on-demand daemon rechecked $PROJECT/$REPO."
        break
    fi
    if [ "$SECONDS" -ge "$deadline" ]; then
        echo "download-on-demand daemon did not recheck $PROJECT/$REPO within $((SECONDS - dod_started))s (cap ${DOD_RECHECK_TIMEOUT_SECONDS}s, budget remaining $(budget_remaining)s, cookie '${cookie_epoch:-absent}')" >&2
        budget_run_bounded 30 "$ENGINE" exec "$BACKEND_CONTAINER" sh -c 'ls -la /srv/obs/dods/ 2>&1; tail -40 /srv/obs/log/bs_dodup.log 2>&1' >&2 || true
        exit 1
    fi
    if [ $((SECONDS - dod_last_report)) -ge 60 ]; then
        dod_last_report=$SECONDS
        echo "still waiting for the download-on-demand recheck ($((SECONDS - dod_started))s, cookie '${cookie_epoch:-absent}', budget remaining $(budget_remaining)s) ..."
    fi
    budget_poll_sleep "$deadline" 10 || true
done

buildinfo_resolved() {
    # $1 = buildinfo body file; prints the bdep count when the
    # document is complete and resolved, nonzero otherwise.
    # Parse the complete XML against the shared model in
    # obs_model.py (the same buildinfo schema run-harness.sh
    # judges the unresolvable diagnostic with, each field in
    # its domain): a truncated body containing a bdep prefix
    # could hide a later error element, so substring presence
    # is not resolution evidence. The expected project/
    # repository/arch/package identity ($PROJECT/$REPO/
    # $ARCH/$PACKAGE) is threaded in unconditionally and the
    # document must carry it exactly. The parse draws from
    # the aggregate budget.
    budget_run_bounded 30 python3 /dev/fd/3 "$SCRIPT_DIR" "$1" \
        "${PROJECT:-}" "${REPO:-}" "${ARCH:-}" \
        "${PACKAGE:-}" 3<<'PYEOF'
import sys

sys.path.insert(0, sys.argv[1])
import obs_model

with open(sys.argv[2], "rb") as body:
    data = body.read()
# The shared strict byte/construct model: UTF-8 only, no
# DOCTYPE, comment, processing instruction, CDATA, markup
# declaration or namespace construct is modelled evidence.
root, problem = obs_model.parse_xml_document(data)
if problem:
    sys.exit(1)
# A document for another project, repository, arch, or
# package (or naming none of them), an error anywhere in
# it, a nested or nameless bdep, an empty preinstall
# image, or any unmodelled buildinfo field (see obs_model)
# is not resolution evidence for this package.
expect = dict(
    project=sys.argv[3], repository=sys.argv[4],
    arch=sys.argv[5], package=sys.argv[6])
if not obs_model.buildinfo_modelled(root, expect):
    sys.exit(1)
if any(child.tag == "error" for child in root):
    sys.exit(1)
deps = [child for child in root if child.tag == "bdep"]
if not deps:
    sys.exit(1)
print(len(deps))
PYEOF
}

echo "Waiting for the $PACKAGE buildinfo to resolve ..."
buildinfo_url="$BASE_URL/build/$PROJECT/$REPO/$ARCH/$PACKAGE/_buildinfo"
deadline="$(budget_deadline "$POLL_TIMEOUT_SECONDS")"
buildinfo_started=$SECONDS
buildinfo_last_report=$SECONDS
body_file="$(mktemp)"
trap 'rm -f "$body_file"' EXIT
attempt=0
while true; do
    attempt=$((attempt + 1))
    http_code="$(curl_bounded 120 -sS -o "$body_file" -w '%{http_code}' "${auth[@]}" "$buildinfo_url")" || http_code=000
    case "$http_code" in
        200|404|000|429|5??) ;;
        *)
            echo "buildinfo request failed with HTTP $http_code:" >&2
            budget_run_bounded 30 cat "$body_file" >&2 || true
            exit 1
            ;;
    esac
    last_body="$(budget_run_bounded 30 cat "$body_file")" || last_body=""
    if [ "$http_code" = "200" ] \
        && deps="$(buildinfo_resolved "$body_file")"; then
        echo "Buildinfo resolved after $attempt poll(s): $deps deps."
        break
    fi
    if [ "$SECONDS" -ge "$deadline" ]; then
        echo "buildinfo did not resolve within cap ${POLL_TIMEOUT_SECONDS}s (budget remaining $(budget_remaining)s, last HTTP $http_code)" >&2
        printf '%s\n' "$last_body" >&2
        budget_run_bounded 30 "$ENGINE" exec "$BACKEND_CONTAINER" sh -c \
            'ls -la /srv/obs/dods/.failed/ 2>&1; cat /srv/obs/dods/.failed/* 2>/dev/null; tail -40 /srv/obs/log/bs_dodup.log 2>&1' >&2 || true
        exit 1
    fi
    if [ $((SECONDS - buildinfo_last_report)) -ge 60 ]; then
        buildinfo_last_report=$SECONDS
        echo "still waiting for the buildinfo ($((SECONDS - buildinfo_started))s, $attempt polls, budget remaining $(budget_remaining)s) ..."
        # bs_dodup stamps the cookie even when the fetch errors,
        # and its next scheduled check is far out; keep requesting
        # a recheck so one transient fetch failure recovers here
        # instead of leaving the repository unresolvable.
        printf '%s\n' "$PROJECT/$REPO" | budget_run_bounded 10 "$ENGINE" exec -i "$BACKEND_CONTAINER" \
            tee /srv/obs/dods/buildcrab-stage2.recheck >/dev/null 2>&1 || true
        budget_run_bounded 10 "$ENGINE" exec "$BACKEND_CONTAINER" touch /srv/obs/dods/.changed >/dev/null 2>&1 || true
    fi
    budget_poll_sleep "$deadline" 10 || true
done

# Buildinfo resolving is not payload readiness: the scheduler
# blocks every package on "downloading N dod packages" until
# the payload lands, and that download belongs to provision,
# not to a package's build wait. Wait here, inside the same
# aggregate budget, until no corpus package is blocked on it.
echo "Waiting for the download-on-demand payload ..."
payload_deadline="$(budget_deadline "$PAYLOAD_TIMEOUT_SECONDS")"
payload_started=$SECONDS
payload_last_report=$SECONDS
while true; do
    blocked="$(curl_bounded 30 -fsS "${auth[@]}" \
        "$BASE_URL/build/$PROJECT/_result" 2>/dev/null \
        | dod_payload_state "${PACKAGES[@]}")" \
        || blocked="${blocked:-result lookup failed}"
    if [ -z "$blocked" ]; then
        echo "Download-on-demand payload ready after $((SECONDS - payload_started))s."
        break
    fi
    if [ "$SECONDS" -ge "$payload_deadline" ]; then
        echo "download-on-demand payload not ready within $((SECONDS - payload_started))s (cap ${PAYLOAD_TIMEOUT_SECONDS}s, budget remaining $(budget_remaining)s): $blocked" >&2
        budget_run_bounded 30 "$ENGINE" exec "$BACKEND_CONTAINER" sh -c \
            'tail -40 /srv/obs/log/bs_dodup.log 2>&1' >&2 || true
        exit 1
    fi
    if [ $((SECONDS - payload_last_report)) -ge 60 ]; then
        payload_last_report=$SECONDS
        echo "still waiting for the download-on-demand payload ($((SECONDS - payload_started))s, budget remaining $(budget_remaining)s): $blocked"
    fi
    budget_poll_sleep "$payload_deadline" 10 || true
done

echo "Fixture project $PROJECT is ready."
