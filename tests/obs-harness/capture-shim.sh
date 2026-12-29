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
# The one exception is the repro uid/gid dimension: with
# REPRO_UID_GID set (run-harness.sh repro mode only), a
# well-formed build invocation (no lifecycle verb,
# exactly one recipe) delegates with --uid rewritten
# to that pair -- added before the recipe when bs_worker
# passed none, with --norootforbuild stripped so the pair is
# not refused as disagreeing with the abuild identity.
# Lifecycle, malformed, and every other argv shape
# delegate verbatim, as does every invocation with
# REPRO_UID_GID unset; a malformed REPRO_UID_GID
# delegates verbatim and fails recording closed on an
# accepted well-formed build instead of perturbing by
# accident.
# STOCK_ENGINE remains as a fallback spelling for the target.
#
# Installed by worker-entry.sh as $statedir/build/build when
# BUILD_ENGINE=/harness/capture-shim.sh. Captures land in
# ${CAPTURE_DIR:-/harness/captures}/<utc>-<pid>/:
#   argv        one argument per line, in order, as received
#   argv-delegated  the argv the engine was exec'd with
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
grammar_ok=0
root=
recipe=
shim_path=$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null) \
    || shim_path=${BASH_SOURCE[0]}
shim_dir=$(dirname "$shim_path")
# shellcheck disable=SC1091 # engine-grammar.sh beside this shim
if [ -f "$shim_dir/engine-grammar.sh" ] \
    && . "$shim_dir/engine-grammar.sh"; then
    grammar_ok=1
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

# Repro uid/gid rewrite (see header): well-formed
# build argv only -- no lifecycle verb, exactly one
# recipe -- and REPRO_UID_GID modelled only. A verb
# beside a recipe, no recipe, or several recipes is
# not a build shape the rewrite may touch. The
# delegated argv is recorded beside the received argv
# either way, so the evidence shows both shapes.
delegated=("$@")
if [ -n "${REPRO_UID_GID:-}" ] && [ "$lifecycle" -eq 0 ] \
    && [ "$grammar_ok" -eq 1 ] && [ "$EG_BAD" -eq 0 ] \
    && [ "$EG_VERBS" -eq 0 ] && [ "$EG_RECIPES" -eq 1 ]; then
    if [[ $REPRO_UID_GID =~ ^[1-9][0-9]*:[1-9][0-9]*$ ]]; then
        rewritten=()
        argv_copy=("$@")
        uid_seen=0
        i=0
        while [ "$i" -lt "$#" ]; do
            token=${argv_copy[i]}
            i=$((i + 1))
            case "$token" in
                --norootforbuild|-norootforbuild)
                    ;;
                --uid|-uid)
                    # Grammar judged the value present.
                    rewritten+=("$token" "$REPRO_UID_GID")
                    uid_seen=1
                    i=$((i + 1))
                    ;;
                --uid=*|-uid=*)
                    rewritten+=("${token%%=*}=$REPRO_UID_GID")
                    uid_seen=1
                    ;;
                --kiwi-parameter|-kiwi-parameter)
                    # Its value is taken verbatim, dash
                    # spelling included: never a flag to
                    # strip or rewrite.
                    rewritten+=("$token" "${argv_copy[i]}")
                    i=$((i + 1))
                    ;;
                *)
                    rewritten+=("$token")
                    ;;
            esac
        done
        if [ "$uid_seen" -eq 0 ]; then
            # Insert before the one recipe, counting the
            # tokens the rewrite dropped before it.
            insert_at=0
            j=0
            while [ "$j" -lt "$EG_RECIPE_INDEX" ]; do
                case "${argv_copy[j]}" in
                    --norootforbuild|-norootforbuild) ;;
                    --kiwi-parameter|-kiwi-parameter)
                        # Flag plus its verbatim value.
                        insert_at=$((insert_at + 2))
                        j=$((j + 1))
                        ;;
                    *) insert_at=$((insert_at + 1)) ;;
                esac
                j=$((j + 1))
            done
            delegated=(
                "${rewritten[@]:0:insert_at}"
                --uid "$REPRO_UID_GID"
                "${rewritten[@]:insert_at}"
            )
        else
            delegated=("${rewritten[@]}")
        fi
    else
        echo "capture-shim: REPRO_UID_GID is not a uid:gid pair: $REPRO_UID_GID" >&2
        rec_fail=1
    fi
fi
if [ "${#delegated[@]}" -gt 0 ]; then
    printf '%s\n' "${delegated[@]}" > "$dir/argv-delegated" || rec_fail=1
else
    : > "$dir/argv-delegated" || rec_fail=1
fi

start=$(date +%s)
# A searchable directory satisfies -x alone and would yield
# shell status 126; the documented invalid-target status is
# the recorded 1, so require a regular executable file.
received_signal=
child_pid=
waiting=0
wait_interrupted=0
# shellcheck disable=SC2329 # invoked via trap below
forward_signal() {
    # The first signal names the termination; later ones
    # still forward while the engine runs. Once the
    # engine is collected child_pid is empty and the
    # handler only records (first signal preserved), so
    # a signal during the evidence writes below cannot
    # terminate the shim before exit-code/duration-s.
    [ -n "$received_signal" ] || received_signal=$1
    [ "$waiting" -eq 0 ] || wait_interrupted=1
    if [ -n "$child_pid" ]; then
        kill -"$1" "$child_pid" 2>/dev/null || true
    fi
}
# Traps install before delegation and stay installed
# through the evidence writes; they are never cleared.
trap 'forward_signal TERM' TERM
trap 'forward_signal INT' INT
trap 'forward_signal HUP' HUP
trap 'forward_signal QUIT' QUIT
if [ -f "$target" ] && [ -x "$target" ]; then
    # Delegate under signal forwarding: a TERM/INT/HUP/
    # QUIT addressed to the shim alone (bs_worker
    # stopping the job) must reach the engine, not
    # orphan it with no exit-code recorded. The engine
    # exit code is recorded verbatim; the shim then
    # exits 128+signal so its caller sees the
    # termination. An async child of a non-job-control
    # shell inherits SIGINT/SIGQUIT ignored, so the
    # dispositions reset in the launching subshell or a
    # forwarded INT/QUIT never reaches a
    # default-disposition engine. A signal ignored on
    # shim entry cannot be trapped by bash at all; the
    # worker execs the shim foreground, so entry
    # dispositions are the caller's, as stock.
    # Job control is off, so bash would redirect the
    # async subshell's stdin to /dev/null and the
    # engine would read EOF whatever the shim was
    # fed; <&0 hands it the shim's stdin explicitly.
    ( trap - TERM INT HUP QUIT; exec "$target" "${delegated[@]}" ) <&0 &
    child_pid=$!
    # A signal that landed between trap install and
    # launch recorded itself with no child to forward
    # to; forward it now instead of running the engine
    # to completion under a termination.
    if [ -n "$received_signal" ]; then
        kill -"$received_signal" "$child_pid" 2>/dev/null || true
    fi
    # A trapped signal interrupts wait with 128+signal,
    # which is the shim's termination, not the engine's
    # status: track the interruption and wait again to
    # collect the engine's own status (bash returns the
    # saved status even if the engine already exited and
    # was reaped). PID liveness never decides completion:
    # a fast handler can exit and be reaped between the
    # interrupted wait and any kill -0 probe.
    while :; do
        wait_interrupted=0
        waiting=1
        wait "$child_pid"
        code=$?
        waiting=0
        [ "$wait_interrupted" -eq 0 ] && break
    done
    # Stop forwarding; keep handling through recording.
    child_pid=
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
case "$received_signal" in
    TERM) exit 143 ;;
    INT) exit 130 ;;
    HUP) exit 129 ;;
    QUIT) exit 131 ;;
esac
exit "$code"
