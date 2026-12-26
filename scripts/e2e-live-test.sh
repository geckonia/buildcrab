#!/usr/bin/env bash
# Regression tests for scripts/e2e-live.sh name validation.
#
# A named case must match an ignored live e2e test exactly:
# an unknown name, a partial filter, a missing name alongside
# valid ones, a duplicate, a glob or a flag argument all fail
# before anything runs, so a renamed test cannot silently
# drop a backend from the corpus. An empty test list and
# a failing list command fail closed too, and a failing run
# keeps its exit status. Each case runs the real script
# against a stub `cargo` on PATH: the stub fakes the static
# helper/test binary builds, the fake test binary answers
# --list from E2E_STUB_TESTS and records any run invocation
# in E2E_STUB_LOG, so no container is built.
#
# Run: bash scripts/e2e-live-test.sh
# (also run in the `test` job in .github/workflows/test.yml).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

mkdir -p "${TMP}/scripts" "${TMP}/bin"
cp "${SCRIPT_DIR}/e2e-live.sh" "${TMP}/scripts/e2e-live.sh"
SCRIPT="${TMP}/scripts/e2e-live.sh"
LOG="${TMP}/run.log"

cat > "${TMP}/bin/cargo" <<'STUB_EOF'
#!/usr/bin/env bash
# Stub cargo: `build` fakes the static helper binary;
# `test --no-run --message-format=json` fakes the static
# test binary and emits its compiler-artifact record. The
# fake test binary answers --list from E2E_STUB_TESTS and
# records any run invocation in E2E_STUB_LOG.
set -euo pipefail
target_dir="${PWD}/target/x86_64-unknown-linux-gnu/release"
case "$1" in
    build)
        mkdir -p "${target_dir}"
        printf '#!/bin/sh\nexit 0\n' > "${target_dir}/buildcrab"
        chmod +x "${target_dir}/buildcrab"
        exit 0
        ;;
    test)
        mkdir -p "${target_dir}/deps"
        test_binary="${target_dir}/deps/live_e2e-stub"
        cat > "${test_binary}" <<'TEST_EOF'
#!/usr/bin/env bash
set -euo pipefail
for arg in "$@"; do
    if [ "${arg}" = "--list" ]; then
        if [ "$*" != "--ignored --list" ]; then
            echo "stub: unexpected list invocation: $*" >&2
            exit 9
        fi
        if [ "${E2E_STUB_LIST_FAIL:-0}" = "1" ]; then
            echo "stub list failure" >&2
            exit 3
        fi
        count=0
        for name in ${E2E_STUB_TESTS:-}; do
            printf '%s: test\n' "${name}"
            count=$((count + 1))
        done
        printf '\n%s tests, 0 benchmarks\n' "${count}"
        exit 0
    fi
done
printf '%s\n' "$*" >> "${E2E_STUB_LOG:?}"
echo "stub run: $*"
exit "${E2E_STUB_RUN_EXIT:-0}"
TEST_EOF
        chmod +x "${test_binary}"
        printf '{"reason":"compiler-artifact","target":{"name":"live_e2e"},"profile":{"test":true},"executable":"%s"}\n' "${test_binary}"
        exit 0
        ;;
    *)
        echo "stub: unexpected cargo invocation: $*" >&2
        exit 9
        ;;
esac
STUB_EOF
chmod +x "${TMP}/bin/cargo"

failures=0
output=""
status=0

run_script() {
    rm -f "${LOG}"
    output="$(PATH="${TMP}/bin:${PATH}" E2E_STUB_LOG="${LOG}" \
        "${SCRIPT}" "$@" 2>&1)" && status=0 || status=$?
}

check() {
    # check <description> <condition...>
    local description="$1"
    shift
    if "$@"; then
        echo "ok: ${description}"
    else
        echo "FAIL: ${description} (status=${status})" >&2
        echo "${output}" >&2
        failures=$((failures + 1))
    fi
}

status_is() { [ "${status}" -eq "$1" ]; }
status_nonzero() { [ "${status}" -ne 0 ]; }
output_contains() { case "${output}" in *"$1"*) true ;; *) false ;; esac; }
no_run() { [ ! -e "${LOG}" ]; }
run_args_are() { [ "$(cat "${LOG}")" = "$1" ]; }

export E2E_STUB_TESTS="rpm_hello_builds deb_hello_builds deb_broken_fails_closed"
export E2E_STUB_LIST_FAIL=0
export E2E_STUB_RUN_EXIT=0
run_prefix="--ignored --nocapture --test-threads=1 --exact"

run_script
check "no names runs the whole corpus" status_is 0
check "no names passes no filter" run_args_are "${run_prefix}"

run_script deb_hello_builds deb_broken_fails_closed
check "exact names run" status_is 0
check "exact names pass through in order" \
    run_args_are "${run_prefix} deb_hello_builds deb_broken_fails_closed"

run_script rp_hello
check "empty match fails" status_nonzero
check "empty match names the unknown test" \
    output_contains "unknown live e2e test: rp_hello"
check "empty match runs nothing" no_run

run_script deb_hello_builds deb_broken_fails_closed missing_hello_builds
check "missing name alongside valid ones fails" status_nonzero
check "missing name is named" \
    output_contains "unknown live e2e test: missing_hello_builds"
check "missing name runs nothing" no_run

run_script deb_hello
check "partial filter fails" status_nonzero
check "partial filter runs nothing" no_run

run_script deb_hello_builds deb_hello_builds
check "duplicate name fails" status_nonzero
check "duplicate is named" \
    output_contains "duplicate live e2e test: deb_hello_builds"
check "duplicate runs nothing" no_run

run_script '*'
check "glob name fails" status_nonzero
check "glob runs nothing" no_run

run_script --skip
check "flag argument fails" status_nonzero
check "flag argument runs nothing" no_run

run_script ""
check "empty name fails" status_nonzero
check "empty name runs nothing" no_run

run_script $'deb_hello_builds\nmissing_hello_builds'
check "newline-joined names fail" status_nonzero
check "newline-joined names run nothing" no_run

run_script $'deb_hello_builds\n'
check "trailing-newline name fails" status_nonzero
check "trailing-newline name runs nothing" no_run

E2E_STUB_TESTS=""
run_script
check "empty test list fails" status_nonzero
check "empty test list is named" \
    output_contains "no ignored live e2e tests listed"
check "empty test list runs nothing" no_run

E2E_STUB_TESTS="deb_hello_builds"
E2E_STUB_LIST_FAIL=1
run_script deb_hello_builds
check "failing list command fails" status_nonzero
check "failing list runs nothing" no_run
E2E_STUB_LIST_FAIL=0

E2E_STUB_RUN_EXIT=7
run_script deb_hello_builds
check "failing run keeps its exit status" status_is 7

if [ "${failures}" -ne 0 ]; then
    echo "${failures} e2e-live test(s) failed" >&2
    exit 1
fi
echo "all e2e-live tests passed"
