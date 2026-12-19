#!/bin/sh
# Live e2e suite: real recipes, official builders, podman.
# CI runs this on every pull request (smoke tier) and on a
# schedule (full corpus). See docs/e2e.md.
# Usage: scripts/e2e-live.sh [exact-test-name...]
#
# Named cases are validated against the ignored test list
# before anything runs: an unknown, partial or duplicated
# name fails closed instead of silently dropping a backend
# from the gate. Libtest filters match substrings, and a
# filter matching nothing still exits 0, so the names are
# checked exactly here and passed with --exact.
set -eu
cd "$(dirname "$0")/.."

listed=$(cargo test --locked -p buildcrab --test live_e2e -- \
    --ignored --list)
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

cargo test --locked -p buildcrab --test live_e2e -- \
    --ignored --nocapture --test-threads=1 --exact "$@"
