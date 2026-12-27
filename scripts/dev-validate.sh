#!/usr/bin/env bash
# Dev validation loop, hard bound 5 minutes.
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
# Corpus tier shape is derived from corpus.sh, never a
# hardcoded count: a tier addition must not break this
# loop the way baselibs broke the rpm-full count. Full
# strictly extends smoke, every tier is unique and
# non-empty, and each backend identity validates.
run bash -c '
set -e
. tests/obs-harness/corpus.sh
for b in rpm deb arch flatpak apk; do
  validate_fixture_identity "$b" tumbleweed >/dev/null
  tier_packages "$b" smoke; smoke=("${PACKAGES[@]}")
  tier_packages "$b" full; full=("${PACKAGES[@]}")
  tier_packages "$b" real; real=("${PACKAGES[@]}")
  [ "${#smoke[@]}" -gt 0 ] && [ "${#real[@]}" -gt 0 ]
  [ "${#full[@]}" -gt "${#smoke[@]}" ]
  # Uniqueness via "$@", never declare -n namerefs:
  # macOS ships bash 3.2, which has no namerefs, and
  # this loop must run there as well as in CI.
  unique() { [ "$(printf "%s\n" "$@" | sort -u | wc -l)" -eq "$#" ]; }
  unique "${smoke[@]}"
  unique "${full[@]}"
  unique "${real[@]}"
  for pkg in "${smoke[@]}"; do
    printf "%s\n" "${full[@]}" | grep -qx "$pkg"
  done
done
# Kiwi is unclaimed prep evidence: identity, smoke and
# full tiers validate; the real tier refuses (no pinned
# real recipe) instead of being invented for the loop.
validate_fixture_identity kiwi tumbleweed >/dev/null
validate_fixture_identity kiwi factory-aarch64 >/dev/null
tier_packages kiwi smoke; [ "${#PACKAGES[@]}" -gt 0 ]
tier_packages kiwi full; [ "${#PACKAGES[@]}" -gt 3 ]
if tier_packages kiwi real; then exit 1; fi
# Preinstallimage is unclaimed prep evidence with no
# failing package: identity, smoke and full tiers
# validate (full strictly extends smoke); the real tier
# refuses (no pinned real recipe).
validate_fixture_identity preinstallimage tumbleweed >/dev/null
tier_packages preinstallimage smoke; smoke=("${PACKAGES[@]}")
tier_packages preinstallimage full; full=("${PACKAGES[@]}")
[ "${#smoke[@]}" -gt 0 ]
[ "${#full[@]}" -gt "${#smoke[@]}" ]
for pkg in "${smoke[@]}"; do
  printf "%s\n" "${full[@]}" | grep -qx "$pkg"
done
if tier_packages preinstallimage real; then exit 1; fi
' &
c=$!
rc=0
for pid in $a $b $c; do wait "$pid" || rc=1; done
[ "$SECONDS" -le 300 ] || { echo "dev-validate: over 300s bound" >&2; exit 1; }
[ "$rc" -eq 0 ] || { echo "dev-validate: FAILED" >&2; exit 1; }
echo "dev-validate: ok in ${SECONDS}s (bound 300s)"
