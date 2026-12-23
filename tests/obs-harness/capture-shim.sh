#!/usr/bin/env bash
# Capture shim: records exactly what bs_worker passes to the build
# engine, then delegates to the arm's engine unchanged.
#
# Both dual-run arms sit behind this shim so exit codes are
# observed symmetrically (the OBS API does not expose them):
# the stock arm delegates to the stock engine
# (${ENGINE_TARGET:-/usr/lib/build/build}) and the engine arm to
# the copied buildcrab binary (ENGINE_TARGET=/harness/buildcrab).
# Delegation is verbatim -- argv, environment, and exit code --
# including lifecycle calls, so an engine that refuses --kill or
# --wipe is recorded refusing, never masked by the stock engine.
# STOCK_ENGINE remains as a fallback spelling for the target.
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
#   target      engine the invocation delegated to
#   exit-code   engine exit code, verbatim
#   duration-s  wall seconds the engine ran
# Lifecycle calls (--kill/--wipe/--sysrq) are recorded and
# delegated the same way; job cleanup must keep working.
#
# Recording is the evidence this harness exists for: a build
# invocation whose recording is incomplete fails closed (exit
# 1 after delegating) instead of passing with partial evidence.
# An engine failure keeps its own exit code verbatim. Lifecycle
# calls only warn on recording failure, so cleanup is never
# blocked by the recorder; the engine's own lifecycle verdict
# still stands. A missing or non-executable target fails closed
# with a recorded exit 1 instead of a shell 127.
set -u

target=${ENGINE_TARGET:-${STOCK_ENGINE:-/usr/lib/build/build}}
capture_root=${CAPTURE_DIR:-/harness/captures}
stamp=$(date -u +%Y%m%dT%H%M%SZ)
dir=$capture_root/$stamp-$$
rec_fail=0
mkdir -p "$dir/inputs" || rec_fail=1

printf '%s\n' "$@" > "$dir/argv" || rec_fail=1
printf '%s\n' "$target" > "$dir/target" || rec_fail=1
pwd > "$dir/cwd" || rec_fail=1
# Record the environment bs_worker gave the engine, with
# secret-looking values redacted. Redaction is per environment
# record (NUL-delimited), not per line, so a multiline value
# cannot leak its continuation lines; surviving multiline values
# are escaped onto one line. Captures are uploaded as a CI
# artifact, so the key set errs wide.
# Capture the raw environment to a private temp file first so
# the producer's exit status is checked (a process substitution
# would hide it); the raw file holds secrets and never lands
# in the uploaded capture.
env_raw=$(mktemp) || rec_fail=1
if [ -n "${env_raw:-}" ]; then
    env -0 > "$env_raw" || rec_fail=1
    shopt -s nocasematch
    while IFS= read -r -d '' record; do
        key=${record%%=*}
        case "$key" in
            *PASS*|*PWD*|*TOKEN*|*SECRET*|*CREDENTIAL*|*AUTH*|\
            *KEY*|*PRIVATE*|*SESSION*|*COOKIE*|*DSN*|*BEARER*|*URL*)
                printf '%s=<redacted>\n' "$key" || exit 1
                ;;
            *)
                value=${record#*=}
                value=${value//$'\n'/\\n}
                printf '%s=%s\n' "$key" "${value//$'\r'/\\r}" || exit 1
                ;;
        esac
    done < "$env_raw" | sort > "$dir/env"
    env_status=("${PIPESTATUS[@]}")
    shopt -u nocasematch
    for st in "${env_status[@]}"; do
        [ "$st" -eq 0 ] || rec_fail=1
    done
    rm -f "$env_raw" || rec_fail=1
fi

# Engine grammar from the shared table beside this shim
# (engine-grammar.sh, also sourced by run-harness.sh
# classify_argv): lifecycle is one verb with no recipe and
# no build flag; anything contradictory is treated as a
# build so recording failure fails closed. A grammar that
# cannot be loaded is itself recording failure and also
# fails closed as a build, never as lifecycle.
lifecycle=0
root=
recipe=
shim_path=$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null) \
    || shim_path=${BASH_SOURCE[0]}
shim_dir=$(dirname "$shim_path")
# shellcheck disable=SC1091 # engine-grammar.sh beside this shim
if [ -f "$shim_dir/engine-grammar.sh" ] \
    && . "$shim_dir/engine-grammar.sh"; then
    engine_grammar_parse "$@"
    root=$EG_ROOT
    recipe=$EG_RECIPE
    if [ "$EG_BAD" -eq 0 ] && [ "$EG_VERBS" -eq 1 ] \
        && [ "$EG_RECIPES" -eq 0 ] && [ "$EG_BUILD_FLAG" -eq 0 ]; then
        lifecycle=1
    fi
else
    echo "capture-shim: engine grammar unavailable beside $shim_path" >&2
    rec_fail=1
fi
if [ -n "$root" ]; then
    if [ -d "$root" ]; then
        for f in "$root"/.build.*; do
            if [ -f "$f" ]; then
                cp -a "$f" "$dir/inputs/" || rec_fail=1
            fi
        done
        ls -la "$root" > "$dir/root-listing" || rec_fail=1
    elif [ "$lifecycle" -eq 0 ]; then
        echo "capture-shim: build root $root missing at entry" >&2
        rec_fail=1
    fi
fi
if [ -n "$recipe" ] && [ -f "$recipe" ]; then
    cp -a "$recipe" "$dir/inputs/" || rec_fail=1
elif [ "$lifecycle" -eq 0 ]; then
    echo "capture-shim: recipe ${recipe:-<none>} missing at entry" >&2
    rec_fail=1
fi

start=$(date +%s)
# A searchable directory satisfies -x alone and would yield
# shell status 126; the documented invalid-target status is
# the recorded 1, so require a regular executable file.
if [ -f "$target" ] && [ -x "$target" ]; then
    "$target" "$@"
    code=$?
else
    echo "capture-shim: engine target $target missing or not executable" >&2
    code=1
fi
echo "$code" > "$dir/exit-code" || rec_fail=1
echo "$(( $(date +%s) - start ))" > "$dir/duration-s" || rec_fail=1
if [ "$rec_fail" -ne 0 ]; then
    echo "capture-shim: recording incomplete in $dir" >&2
    # Fail closed only where the capture is the evidence: a
    # build the engine accepted (0 success, 2 unchanged) must
    # not pass on partial recording. Engine failures and
    # lifecycle calls keep the engine exit code.
    if [ "$lifecycle" -eq 0 ] && { [ "$code" -eq 0 ] || [ "$code" -eq 2 ]; }; then
        exit 1
    fi
fi
exit "$code"
