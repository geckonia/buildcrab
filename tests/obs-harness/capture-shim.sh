#!/usr/bin/env bash
# Capture shim: records exactly what bs_worker passes to the build
# engine, then delegates to the stock engine unchanged.
#
# This is the stage 2 measurement instrument, not an engine: it
# proves the OBS-side path (dispatch, statedir/build patch point,
# result collection) and records the real invocation — argv,
# environment, and the .build.* inputs bs_worker wrote — so the
# buildcrab obs-compat surface is designed against observed data.
# It asserts nothing about the shape; comparison assertions belong
# to the verdict/engine::run surface.
#
# Installed by worker-entry.sh as $statedir/build/build when
# BUILD_ENGINE=/harness/capture-shim.sh. Captures land in
# ${CAPTURE_DIR:-/harness/captures}/<utc>-<pid>/:
#   argv        one argument per line, in order
#   env         sorted environment, secret-looking values redacted
#               whole-record (multiline values cannot leak)
#   cwd         working directory
#   inputs/     copies of .build.* files from the build root and
#               the recipe file, when present at entry
#   exit-code   stock engine exit code, verbatim
#   duration-s  wall seconds the stock engine ran
# Lifecycle calls (--kill/--wipe/--sysrq) are recorded and
# delegated the same way; job cleanup must keep working.
set -u

stock=${STOCK_ENGINE:-/usr/lib/build/build}
capture_root=${CAPTURE_DIR:-/harness/captures}
stamp=$(date -u +%Y%m%dT%H%M%SZ)
dir=$capture_root/$stamp-$$
mkdir -p "$dir/inputs"

printf '%s\n' "$@" > "$dir/argv"
pwd > "$dir/cwd"
# Record the environment bs_worker gave the engine, with
# secret-looking values redacted. Redaction is per environment
# record (NUL-delimited), not per line, so a multiline value
# cannot leak its continuation lines; surviving multiline values
# are escaped onto one line. Captures are uploaded as a CI
# artifact, so the key set errs wide.
shopt -s nocasematch
while IFS= read -r -d '' record; do
    key=${record%%=*}
    case "$key" in
        *PASS*|*PWD*|*TOKEN*|*SECRET*|*CREDENTIAL*|*AUTH*|\
        *KEY*|*PRIVATE*|*SESSION*|*COOKIE*|*DSN*|*BEARER*|*URL*)
            printf '%s=<redacted>\n' "$key"
            ;;
        *)
            value=${record#*=}
            value=${value//$'\n'/\\n}
            printf '%s=%s\n' "$key" "${value//$'\r'/\\r}"
            ;;
    esac
done < <(env -0) | sort > "$dir/env"
shopt -u nocasematch

root=
prev=
for arg in "$@"; do
    if [ "$prev" = "--root" ]; then
        root=$arg
    fi
    prev=$arg
done
if [ -n "$root" ] && [ -d "$root" ]; then
    for f in "$root"/.build.*; do
        [ -f "$f" ] && cp -a "$f" "$dir/inputs/" 2>/dev/null
    done
    ls -la "$root" > "$dir/root-listing" 2>/dev/null
fi
# The recipe is the final argument on a build invocation.
for last; do :; done
if [ -n "${last:-}" ] && [ -f "$last" ]; then
    cp -a "$last" "$dir/inputs/" 2>/dev/null
fi

start=$(date +%s)
"$stock" "$@"
code=$?
echo "$code" > "$dir/exit-code"
echo "$(( $(date +%s) - start ))" > "$dir/duration-s"
exit "$code"
