# The harness wait budget: one aggregate deadline per run,
# shared by every wait in the driver, stand-up, and fixture
# provision, so the sum of waits can never exceed the tier
# budget however the corpus behaves. Sourced, not executed.
#
# run-harness.sh sets HARNESS_DEADLINE_EPOCH (now + tier
# budget) and exports it; stand-up.sh and provision-fixture.sh
# inherit it. A script run standalone without it gets its own
# budget from HARNESS_BUDGET_SECONDS (default 900).
#
# Every bound that reaches arithmetic is a canonical decimal
# positive integer (no leading zeros: bash arithmetic reads
# them as octal while sleep/test read decimal, and 08 is an
# arithmetic error) with a bounded magnitude, so no value can
# wrap int64 and silently unbound a wait. Durations cap at
# BUDGET_MAX_SECONDS; the deadline epoch caps at ten digits.
# Poll sleeps, curl calls, and bounded commands all clamp to
# the remaining aggregate budget, and diagnostics draw from
# the same remaining budget instead of a fixed allowance
# after it.
#
# A wait loop also sets BUDGET_WAIT_DEADLINE to its own
# deadline (a SECONDS value from budget_deadline; local in a
# function, unset after a top-level loop). Bounded calls
# inside the wait then clamp to the earlier of their per-call
# cap, the aggregate budget, and the time left to that wait
# deadline, so a probe starting near the deadline never gets
# a fresh cap past it. Diagnostics after a wait clear it and
# draw from the aggregate budget only. It is never exported:
# a child script sets its own wait deadlines.
# shellcheck shell=bash

# A week: far above every tier budget (full is 5400s), far
# below any arithmetic wrap.
BUDGET_MAX_SECONDS=604800

budget_positive_int() {
    # $1 = name, $2 = value, $3 = optional maximum (default
    # BUDGET_MAX_SECONDS). Refuses anything but a canonical
    # decimal positive integer within the maximum: zero is
    # not a bound, a leading zero is octal in arithmetic,
    # and an unbounded magnitude wraps.
    local max="${3:-$BUDGET_MAX_SECONDS}"
    case "$2" in
        ''|*[!0-9]*|0*)
            echo "$1 must be a positive integer: got '$2'" >&2
            return 1
            ;;
    esac
    if [ "${#2}" -gt 10 ] || [ "$2" -gt "$max" ]; then
        echo "$1 must be a positive integer no larger than $max: got '$2'" >&2
        return 1
    fi
}

budget_deadline_epoch_valid() {
    # The inherited deadline must be canonical and bounded
    # before any arithmetic touches it, whoever set it.
    budget_positive_int HARNESS_DEADLINE_EPOCH \
        "${HARNESS_DEADLINE_EPOCH:-}" 9999999999
}

budget_init() {
    # $1 = default budget seconds when no deadline is inherited.
    # An inherited wait deadline is not this run's wait; only
    # wait loops below set it.
    unset BUDGET_WAIT_DEADLINE
    if [ -n "${HARNESS_DEADLINE_EPOCH:-}" ]; then
        budget_deadline_epoch_valid || return 1
        # An inherited deadline further out than the maximum
        # budget is not a deadline this harness set; refuse
        # it instead of waiting inside it. A past deadline is
        # an exhausted budget and stays valid: waits then
        # fail on their deadlines with diagnostics.
        if [ "$HARNESS_DEADLINE_EPOCH" -gt \
            $(( $(date +%s) + BUDGET_MAX_SECONDS )) ]; then
            echo "HARNESS_DEADLINE_EPOCH is more than ${BUDGET_MAX_SECONDS}s in the future: got '$HARNESS_DEADLINE_EPOCH'" >&2
            return 1
        fi
    else
        local budget="${HARNESS_BUDGET_SECONDS:-$1}"
        budget_positive_int HARNESS_BUDGET_SECONDS "$budget" || return 1
        HARNESS_DEADLINE_EPOCH=$(( $(date +%s) + budget ))
        export HARNESS_DEADLINE_EPOCH
    fi
}

budget_remaining() {
    # Seconds until the aggregate deadline; may be negative.
    # Refuses (no output) on an unvalidated deadline rather
    # than computing a wrapped remainder.
    budget_deadline_epoch_valid 2>/dev/null || return 1
    echo $(( HARNESS_DEADLINE_EPOCH - $(date +%s) ))
}

budget_wait_remaining() {
    # Prints the seconds left to BUDGET_WAIT_DEADLINE, empty
    # when no wait deadline is set; may be negative. Refuses
    # (no output) on a malformed deadline rather than
    # computing a wrapped remainder.
    if [ -z "${BUDGET_WAIT_DEADLINE:-}" ]; then
        return 0
    fi
    case "$BUDGET_WAIT_DEADLINE" in
        *[!0-9]*|0?*)
            echo "BUDGET_WAIT_DEADLINE must be a non-negative integer: got '$BUDGET_WAIT_DEADLINE'" >&2
            return 1
            ;;
    esac
    if [ "${#BUDGET_WAIT_DEADLINE}" -gt 10 ]; then
        echo "BUDGET_WAIT_DEADLINE is out of range: got '$BUDGET_WAIT_DEADLINE'" >&2
        return 1
    fi
    echo $(( BUDGET_WAIT_DEADLINE - SECONDS ))
}

budget_deadline() {
    # $1 = per-wait cap seconds; prints the wait deadline as a
    # SECONDS value: the earliest of now+cap, the aggregate
    # deadline, and any enclosing wait deadline, so no wait
    # outlives the tier budget or the wait containing it. The
    # cap is validated like every other bound; an invalid cap
    # refuses instead of wrapping the deadline.
    local cap="$1" remaining wait wait_remaining
    budget_positive_int budget_deadline_cap "$cap" || return 1
    remaining="$(budget_remaining)" || return 1
    wait="$cap"
    if [ "$remaining" -lt "$wait" ]; then
        wait="$remaining"
    fi
    wait_remaining="$(budget_wait_remaining)" || return 1
    if [ -n "$wait_remaining" ] && [ "$wait_remaining" -lt "$wait" ]; then
        wait="$wait_remaining"
    fi
    if [ "$wait" -lt 0 ]; then
        wait=0
    fi
    echo $(( SECONDS + wait ))
}

budget_bound_seconds() {
    # $1 = per-call cap seconds; prints the bound a bounded
    # call actually gets: the earliest of the cap, the
    # remaining aggregate budget, and the time left to the
    # enclosing wait deadline. The cap is validated (cap 0
    # would disable `timeout` and curl's --max-time
    # entirely) and an exhausted budget or wait deadline
    # refuses instead of granting a fresh allowance. This is
    # the one calculation budget_run_bounded and curl_bounded
    # run, so tests of it test the production bound.
    local cap="$1" remaining bound wait_remaining
    budget_positive_int budget_bounded_cap "$cap" || return 1
    remaining="$(budget_remaining)" || return 1
    if [ "$remaining" -le 0 ]; then
        echo "harness budget exhausted before bounded call" >&2
        return 1
    fi
    bound="$cap"
    if [ "$remaining" -lt "$bound" ]; then
        bound="$remaining"
    fi
    wait_remaining="$(budget_wait_remaining)" || return 1
    if [ -n "$wait_remaining" ]; then
        if [ "$wait_remaining" -le 0 ]; then
            echo "wait deadline exhausted before bounded call" >&2
            return 1
        fi
        if [ "$wait_remaining" -lt "$bound" ]; then
            bound="$wait_remaining"
        fi
    fi
    echo "$bound"
}

budget_poll_sleep() {
    # $1 = wait deadline (SECONDS value from budget_deadline),
    # $2 = poll interval seconds. Sleeps the earlier of the
    # poll interval, the time left to the wait deadline, and
    # the remaining aggregate budget, so one sleep can never
    # overshoot either deadline by a whole poll interval.
    # Returns nonzero without sleeping when no time is left;
    # the caller's deadline check then fails the wait.
    local deadline="$1" poll="$2" remaining span
    case "$deadline" in
        ''|*[!0-9]*|0?*)
            echo "budget_poll_sleep deadline must be a non-negative integer: got '$deadline'" >&2
            return 1
            ;;
    esac
    if [ "${#deadline}" -gt 10 ]; then
        echo "budget_poll_sleep deadline is out of range: got '$deadline'" >&2
        return 1
    fi
    budget_positive_int budget_poll_seconds "$poll" || return 1
    remaining="$(budget_remaining)" || return 1
    span=$(( deadline - SECONDS ))
    if [ "$remaining" -lt "$span" ]; then
        span="$remaining"
    fi
    if [ "$poll" -lt "$span" ]; then
        span="$poll"
    fi
    if [ "$span" -le 0 ]; then
        return 1
    fi
    sleep "$span"
}

budget_timeout_parts() {
    # $1 = bound seconds; prints "duration grace grace-tenths".
    # The kill grace is a quarter of the bound, clamped to
    # [0.5, 5]s and reserved inside it, so duration grows
    # monotonically with the bound and TERM+KILL together
    # never pass it.
    local bound_tenths=$(($1 * 10)) grace_tenths duration_tenths
    grace_tenths=$((bound_tenths / 4))
    if [ "$grace_tenths" -lt 5 ]; then
        grace_tenths=5
    fi
    if [ "$grace_tenths" -gt 50 ]; then
        grace_tenths=50
    fi
    duration_tenths=$((bound_tenths - grace_tenths))
    echo "$((duration_tenths / 10)).$((duration_tenths % 10)) $((grace_tenths / 10)).$((grace_tenths % 10)) $grace_tenths $duration_tenths"
}

budget_now_ms() {
    # Milliseconds since the epoch for elapsed checks. A
    # date without %3N prints the literal text instead of
    # digits; fall back to SECONDS so the sample is always
    # arithmetic-safe, at start and end alike.
    local now
    now="$(date +%s%3N)"
    case "$now" in
        ""|*[!0-9]*) now=$((SECONDS * 1000)) ;;
    esac
    echo "$now"
}

budget_kill_group() {
    # $1 = process group id, $2 = grace tenths. TERM the
    # group, poll through the grace, KILL whatever remains:
    # a TERM-ignoring descendant does not outlive the call.
    local waited=0
    kill -0 -- "-$1" 2>/dev/null || return 0
    kill -TERM -- "-$1" 2>/dev/null || true
    while [ "$waited" -lt "$2" ]; do
        kill -0 -- "-$1" 2>/dev/null || break
        sleep 0.1
        waited=$((waited + 1))
    done
    kill -KILL -- "-$1" 2>/dev/null || true
}

# shellcheck disable=SC2154 # pid/watchdog/marker/grace_tenths are
# budget_run_bounded locals, visible by dynamic scoping
budget_bounded_signal() {
    # $1 = exit code. INT/TERM to the harness forward to the
    # bounded group with the same grace/KILL as a timeout
    # instead of orphaning it.
    local code="$1"
    # Ignore, do not clear: a second signal during the
    # kill grace must not kill the handler and orphan the
    # group it is cleaning up.
    trap '' INT TERM
    if [ -z "${pid:-}" ] || [ -z "${watchdog:-}" ]; then
        # Signal landed between a launch and its pid=$!:
        # the bounded command is the first job, the
        # watchdog the second.
        # shellcheck disable=SC2046 # job pids, one per line
        set -- $(jobs -p)
        if [ -z "${pid:-}" ]; then
            pid="${1:-}"
        fi
        if [ -z "${watchdog:-}" ]; then
            watchdog="${2:-}"
        fi
    fi
    if [ -n "${pid:-}" ]; then
        budget_kill_group "$pid" "$grace_tenths"
    fi
    if [ -n "${watchdog:-}" ]; then
        kill -KILL -- "-$watchdog" 2>/dev/null || true
    fi
    if [ -n "${marker:-}" ]; then
        rm -f "$marker"
    fi
    exit "$code"
}

budget_run_bounded() {
    # $1 = per-call cap seconds, rest = command. Runs the
    # command with a bound no larger than the remaining
    # aggregate budget: engine exec/logs and diagnostics
    # cannot block past the deadline the waits drew from.
    # An exhausted budget refuses the command instead of
    # granting it a fresh allowance.
    #
    # The command runs in its own process group (job
    # control) under a watchdog: at bound-grace the whole
    # group gets TERM, and after the grace the group gets
    # KILL whether or not the leader already died on TERM.
    # Plain `timeout --kill-after` only KILLs while the
    # leader lives, so a TERM-ignoring descendant of a
    # TERM-obeying leader would keep working on the shared
    # instance after the harness advances. A descendant
    # that setsid()s out of the group escapes this, as it
    # escapes timeout; nothing here claims otherwise.
    # Callers are noninteractive: the background group
    # cannot read a tty. INT/TERM to the harness forward
    # to the group instead of orphaning it; in a command
    # substitution or pipeline the signal reaches the
    # parent first and the group is still bounded by the
    # watchdog, never indefinite.
    #
    # Every wait/kill is errexit-guarded: production
    # callers run set -e with plain call sites, where a
    # failing wait would exit the shell before cleanup
    # and orphan the watchdog holding the output pipe.
    local cap="${1:-}" bound duration grace_tenths duration_tenths
    local marker pid watchdog rc watchdog_rc waited
    local start_ms elapsed_ms had_monitor saved_traps
    if [ "$#" -lt 2 ]; then
        echo "budget_run_bounded: no command" >&2
        return 125
    fi
    shift
    bound="$(budget_bound_seconds "$cap")" || return 1
    read -r duration _ grace_tenths duration_tenths \
        <<< "$(budget_timeout_parts "$bound")"
    marker="$(mktemp)" || return 1
    case "$-" in
        *m*) had_monitor=1 ;;
        *) had_monitor=0 ;;
    esac
    saved_traps="$(trap -p INT TERM)"
    pid=""
    watchdog=""
    trap 'budget_bounded_signal 130' INT
    trap 'budget_bounded_signal 143' TERM
    start_ms="$(budget_now_ms)"
    set -m
    "$@" <&0 &
    pid=$!
    (
        sleep "$duration"
        if kill -0 "$pid" 2>/dev/null; then
            kill -TERM -- "-$pid" 2>/dev/null || true
            printf x > "$marker" 2>/dev/null || true
            waited=0
            while [ "$waited" -lt "$grace_tenths" ]; do
                kill -0 -- "-$pid" 2>/dev/null || break
                sleep 0.1
                waited=$((waited + 1))
            done
            kill -KILL -- "-$pid" 2>/dev/null || true
            exit 124
        fi
        exit 0
    ) &
    watchdog=$!
    if [ "$had_monitor" -eq 0 ]; then
        set +m
    fi
    rc=0
    wait "$pid" 2>/dev/null || rc=$?
    elapsed_ms=$(($(budget_now_ms) - start_ms))
    if [ -s "$marker" ] || [ "$elapsed_ms" -ge $((duration_tenths * 100 - 100)) ]; then
        # Timed out, or the leader exited at the deadline
        # where the watchdog may be mid-TERM: let the
        # watchdog finish the grace KILL of the group
        # even though the leader is reaped. Its exit
        # code says whether it fired, so a leader that
        # exited naturally at the deadline keeps its rc.
        watchdog_rc=0
        wait "$watchdog" 2>/dev/null || watchdog_rc=$?
        if [ "$watchdog_rc" -ne 124 ]; then
            # The leader exited at the deadline leaving
            # descendants: the watchdog saw no leader to
            # TERM, so the group cleanup is still owed.
            budget_kill_group "$pid" "$grace_tenths"
        fi
        rm -f "$marker"
        trap - INT TERM
        eval "$saved_traps"
        if [ "$watchdog_rc" -eq 124 ]; then
            return 124
        fi
        return "$rc"
    fi
    kill -KILL -- "-$watchdog" 2>/dev/null || true
    wait "$watchdog" 2>/dev/null || true
    # The leader exited but may have left descendants in
    # the group: a bounded harness command does not leave
    # subprocesses working on the shared instance, whether
    # it timed out or returned.
    budget_kill_group "$pid" "$grace_tenths"
    if [ -s "$marker" ]; then
        # The watchdog fired between the leader wait and
        # its cancellation; finish the group KILL here.
        kill -KILL -- "-$pid" 2>/dev/null || true
        rm -f "$marker"
        trap - INT TERM
        eval "$saved_traps"
        return 124
    fi
    rm -f "$marker"
    trap - INT TERM
    eval "$saved_traps"
    return "$rc"
}

curl_bounded() {
    # $1 = per-call cap seconds, rest = curl arguments. Every
    # HTTP call carries --connect-timeout and a --max-time no
    # larger than the remaining aggregate budget and the time
    # left to the enclosing wait deadline, so one hung
    # request cannot block past either deadline silently.
    # --noproxy keeps the loopback instance requests off
    # any proxy the environment names: the bootstrap
    # admin credentials go to the loopback host the URL
    # judgement pinned, never to a proxy's loopback.
    local cap="${1:-}" max_time connect_time
    if [ "$#" -lt 2 ]; then
        echo "curl_bounded: no request" >&2
        return 1
    fi
    shift
    max_time="$(budget_bound_seconds "$cap")" || return 1
    connect_time=5
    if [ "$max_time" -lt "$connect_time" ]; then
        connect_time="$max_time"
    fi
    curl --noproxy '*' --connect-timeout "$connect_time" \
        --max-time "$max_time" "$@"
}
