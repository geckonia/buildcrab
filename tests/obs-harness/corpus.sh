# The dual-run corpus tiers, single-sourced: run-harness.sh
# (which packages to attempt and compare) and
# provision-fixture.sh (which packages to create) must agree,
# or an arm provisions one corpus and compares another.
# Sourced, not executed: tier_packages <smoke|full> sets
# PACKAGES, or returns nonzero for an unknown tier.
#
# Smoke is the CI tier: three tiny packages covering the
# success, failure, and no-dispatch shapes. Full adds the C,
# Python, multibuild-flavor, sccache, baselibs, and
# genbuildreqs corpus packages for local promotion
# evidence. A flavor entry names the OBS build identity
# (package:flavor); its source package is the part before
# the colon. Baselibs generation itself needs a baselibs
# architecture, so on x86_64 the package is
# spec-build/no-op parity evidence.
# shellcheck shell=bash
# PACKAGES is the output, read by the sourcing script.
# shellcheck disable=SC2034
# The aggregate wait budget default per tier, single-sourced
# like the packages: the driver, stand-up, and fixture
# provision must agree, or a standalone full-tier stand-up
# exports the smoke deadline and the full-tier provision
# waits can never run for their advertised duration.
# Prints the seconds, or returns nonzero for an unknown tier.
tier_budget_seconds() {
    case "$1" in
        smoke) echo 900 ;;
        full) echo 5400 ;;
        *) return 1 ;;
    esac
}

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
                buildcrab-flavor:extra
                buildcrab-sccache
                buildcrab-baselibs
                buildcrab-failing
                buildcrab-unresolvable
                buildcrab-genbuildreqs
            )
            ;;
        *)
            return 1
            ;;
    esac
}
