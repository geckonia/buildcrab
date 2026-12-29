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
run python3 tests/obs-harness/test-repro-gate.py &
d=$!
# Corpus tier shape is derived from corpus.sh, never a
# hardcoded count: a tier addition must not break this
# loop the way baselibs broke the rpm-full count. Full
# strictly extends smoke, every tier is unique and
# non-empty, and each backend identity validates.
run bash -c '
set -e
. tests/obs-harness/corpus.sh
for b in rpm deb arch flatpak apk kiwi; do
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
# Kiwi: the loop above validates smoke/full/real (real
# pins the upstream Tumbleweed container description);
# the aarch64 identity validates here too.
validate_fixture_identity kiwi factory-aarch64 >/dev/null
tier_packages kiwi full; [ "${#PACKAGES[@]}" -gt 3 ]
# Docker and productcompose identities and tiers
# validate on both legs the same way.
for b in docker productcompose; do
  validate_fixture_identity "$b" tumbleweed >/dev/null
  validate_fixture_identity "$b" factory-aarch64 >/dev/null
  tier_packages "$b" smoke; smoke=("${PACKAGES[@]}")
  tier_packages "$b" full; full=("${PACKAGES[@]}")
  [ "${#smoke[@]}" -gt 0 ]
  [ "${#full[@]}" -gt "${#smoke[@]}" ]
  unique "${smoke[@]}"
  unique "${full[@]}"
  for pkg in "${smoke[@]}"; do
    printf "%s\n" "${full[@]}" | grep -qx "$pkg"
  done
done
# Rpm variant identities validate: leap, leap-aarch64,
# the qemu cross legs, and the i586 baselibs leg. The
# deb release legs validate the same way.
for v in leap leap-aarch64 factory-aarch64 factory-i586 factory-ppc64le factory-s390x factory-riscv64; do
  validate_fixture_identity rpm "$v" >/dev/null
done
for v in debian12 debian-unstable; do
  validate_fixture_identity deb "$v" >/dev/null
  validate_fixture_identity deb "$v" x86_64 >/dev/null
done
# Preinstallimage has no failing package: identity,
# smoke, full, and real tiers validate (full strictly
# extends smoke; the real tier pins the Factory
# preinstallimage-base recipe).
validate_fixture_identity preinstallimage tumbleweed >/dev/null
validate_fixture_identity preinstallimage factory-aarch64 >/dev/null
tier_packages preinstallimage smoke; smoke=("${PACKAGES[@]}")
tier_packages preinstallimage full; full=("${PACKAGES[@]}")
tier_packages preinstallimage real; real=("${PACKAGES[@]}")
[ "${#smoke[@]}" -gt 0 ]
[ "${#full[@]}" -gt "${#smoke[@]}" ]
[ "${#real[@]}" -gt 0 ]
unique "${real[@]}"
for pkg in "${smoke[@]}"; do
  printf "%s\n" "${full[@]}" | grep -qx "$pkg"
done
' &
c=$!
rc=0
for pid in $a $b $c $d; do wait "$pid" || rc=1; done
[ "$SECONDS" -le 300 ] || { echo "dev-validate: over 300s bound" >&2; exit 1; }
[ "$rc" -eq 0 ] || { echo "dev-validate: FAILED" >&2; exit 1; }
echo "dev-validate: ok in ${SECONDS}s (bound 300s)"
