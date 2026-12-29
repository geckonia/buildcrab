#!/bin/sh
# Live e2e suite: real recipes, official builders, podman.
# CI runs this weekly and on demand. See docs/e2e.md.
# Usage: scripts/e2e-live.sh [exact-test-name...]
#
# Each corpus case runs the engine with RootExecutor as
# root inside a per-backend container, so the test binary
# and the buildcrab helper binary execute inside backend
# images (Alpine, Debian, Arch, openSUSE, Ubuntu) whose
# libc differs from the host's. Both are built as static-pie
# release binaries for x86_64-unknown-linux-gnu and handed
# to the harness through BUILDCRAB_E2E_TEST_BINARY and
# BUILDCRAB_E2E_HELPER_BINARY.
#
# Named cases are validated against the ignored test list
# before anything runs: an unknown, partial or duplicated
# name fails closed instead of silently dropping a backend
# from the gate. Libtest filters match substrings, and a
# filter matching nothing still exits 0, so the names are
# checked exactly here and passed with --exact.
set -eu
cd "$(dirname "$0")/.."

if [ "$(uname -s)" != "Linux" ] || [ "$(uname -m)" != "x86_64" ]; then
    echo "e2e-live: requires an x86_64 Linux host (static test/helper binaries run in x86_64 backend containers)" >&2
    exit 1
fi

target=x86_64-unknown-linux-gnu
static_config='target.x86_64-unknown-linux-gnu.rustflags=["-C","target-feature=+crt-static"]'

# Both binaries are taken from cargo's JSON messages, never
# from a hardcoded $PWD/target path: cargo honours
# CARGO_TARGET_DIR and config target-dir, and a hardcoded
# path would miss the fresh helper or silently run a stale
# one from an earlier build beside the fresh test binary.
messages=$(mktemp)
trap 'rm -f "$messages"' EXIT

# extract_executable <target-name> <test-profile:true|false>
extract_executable() {
    python3 - "$messages" "$1" "$2" <<'PY'
import json
import sys

messages_path, name, test_profile = sys.argv[1], sys.argv[2], sys.argv[3] == "true"
executable = None
with open(messages_path, encoding="utf-8") as messages:
    for line in messages:
        line = line.strip()
        if not line.startswith("{"):
            continue
        record = json.loads(line)
        if record.get("reason") != "compiler-artifact":
            continue
        if record.get("target", {}).get("name") != name:
            continue
        if bool(record.get("profile", {}).get("test")) != test_profile:
            continue
        if record.get("executable"):
            executable = record["executable"]
if executable is None:
    sys.exit(f"e2e-live: no {name} executable in cargo output")
print(executable)
PY
}

cargo build --locked --release -p buildcrab --bin buildcrab \
    --target "$target" --config "$static_config" \
    --message-format=json >"$messages"
helper_binary=$(extract_executable buildcrab false)
if [ ! -x "$helper_binary" ]; then
    echo "e2e-live: helper binary missing after build: $helper_binary" >&2
    exit 1
fi

cargo test --locked --release -p buildcrab --test live_e2e --no-run \
    --target "$target" --config "$static_config" \
    --message-format=json >"$messages"
test_binary=$(extract_executable live_e2e true)
if [ ! -x "$test_binary" ]; then
    echo "e2e-live: test binary missing after build: $test_binary" >&2
    exit 1
fi
BUILDCRAB_E2E_TEST_BINARY="$test_binary"
BUILDCRAB_E2E_HELPER_BINARY="$helper_binary"
export BUILDCRAB_E2E_TEST_BINARY BUILDCRAB_E2E_HELPER_BINARY

listed=$("$test_binary" --ignored --list)
tests=$(printf '%s\n' "$listed" | sed -n 's/: test$//p')
if [ -z "$tests" ]; then
    echo "e2e-live: no ignored live e2e tests listed" >&2
    exit 1
fi

seen=""
for name in "$@"; do
    # Test names are Rust paths; anything else (a newline
    # would split into several grep patterns) is unknown.
    case "$name" in
        *[!A-Za-z0-9_:]* | '')
            echo "e2e-live: unknown live e2e test: $name" >&2
            exit 1
            ;;
    esac
    if ! printf '%s\n' "$tests" | grep -Fxq -- "$name"; then
        echo "e2e-live: unknown live e2e test: $name" >&2
        echo "e2e-live: known tests:" >&2
        printf '%s\n' "$tests" >&2
        exit 1
    fi
    if printf '%s\n' "$seen" | grep -Fxq -- "$name"; then
        echo "e2e-live: duplicate live e2e test: $name" >&2
        exit 1
    fi
    seen="${seen}${name}
"
done

if [ "$#" -eq 0 ] && [ -n "${BUILDCRAB_E2E_EXCLUDE:-}" ]; then
    # Excluded cases run in a separate venue step; every
    # other listed case still runs by exact name.
    set --
    for name in $tests; do
        case ",$BUILDCRAB_E2E_EXCLUDE," in
            *",$name,"*) ;;
            *) set -- "$@" "$name" ;;
        esac
    done
fi

"$test_binary" --ignored --nocapture --test-threads=1 --exact "$@"
