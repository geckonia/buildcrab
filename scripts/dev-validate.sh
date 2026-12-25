#!/usr/bin/env bash
# Dev validation loop, hard bound 5 minutes (Tom, 2026-12-25).
# Fixture/mock validation only: no OBS stack, no dual-run
# corpus, no distro matrix. Full corpus, stock reference,
# and the full test-shims suite (>5 min) run scheduled,
# in CI, or on-demand, never in this loop.
set -euo pipefail
[ "$#" -eq 0 ] || { echo "dev-validate: no arguments" >&2; exit 2; }
cd "$(dirname "$0")/.."
run() { echo "dev-validate: $*"; timeout 300 "$@"; }
run python3 tests/obs-harness/test-dualrun-compare.py &
a=$!
run python3 tests/obs-harness/test-snapshot-extract.py &
b=$!
run bash -c 'set -e; . tests/obs-harness/corpus.sh; for b in rpm deb arch flatpak; do tier_packages "$b" smoke; [ "${#PACKAGES[@]}" -eq 3 ]; validate_fixture_identity "$b" tumbleweed >/dev/null; done; tier_packages rpm full; [ "${#PACKAGES[@]}" -eq 9 ]' &
c=$!
rc=0
for pid in $a $b $c; do wait "$pid" || rc=1; done
[ "$SECONDS" -le 300 ] || { echo "dev-validate: over 300s bound" >&2; exit 1; }
[ "$rc" -eq 0 ] || { echo "dev-validate: FAILED" >&2; exit 1; }
echo "dev-validate: ok in ${SECONDS}s (bound 300s)"
