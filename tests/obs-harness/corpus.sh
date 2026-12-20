# The dual-run corpus tiers, single-sourced: run-harness.sh
# (which packages to attempt and compare) and
# provision-fixture.sh (which packages to create) must agree,
# or an arm provisions one corpus and compares another.
# Sourced, not executed: tier_packages <smoke|full> sets
# PACKAGES, or returns nonzero for an unknown tier.
#
# Smoke is the CI tier: three tiny packages covering the
# success, failure, and no-dispatch shapes. Full adds the C
# and Python corpus packages for local promotion evidence.
# shellcheck shell=bash
# PACKAGES is the output, read by the sourcing script.
# shellcheck disable=SC2034
tier_packages() {
    case "$1" in
        smoke)
            PACKAGES=(
                buildcrab-hello
                buildcrab-failing
                buildcrab-unresolvable
            )
            ;;
        full)
            PACKAGES=(
                buildcrab-hello
                buildcrab-c
                buildcrab-python
                buildcrab-failing
                buildcrab-unresolvable
            )
            ;;
        *)
            return 1
            ;;
    esac
}
