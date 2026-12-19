#!/bin/sh
# Opt-in live e2e suite: real recipes, official builders, podman.
# Not part of the default gate. See docs/e2e.md.
# Usage: scripts/e2e-live.sh [test-name-filter]
set -eu
cd "$(dirname "$0")/.."
BUILDCRAB_E2E_LIVE=1 cargo test --locked -p buildcrab --test live_e2e -- \
    --ignored --nocapture --test-threads=1 "$@"
