# The dual-run corpus, single-sourced by backend and tier:
# run-harness.sh (which packages to attempt and compare),
# provision-fixture.sh (which packages and files to create),
# and stand-up.sh (which backend to provision) must agree, or
# an arm provisions one corpus and compares another.
# Sourced, not executed.
#
# Backends: rpm (the original corpus, unchanged), deb, arch,
# and flatpak. Apk is parked -- setuid abuild-apk against
# no-new-privileges -- and is refused by name everywhere a
# backend is taken, never silently mapped to another backend.
#
# Smoke is the CI tier: three tiny packages per backend
# covering the success, failure, and no-dispatch shapes.
# Full is local promotion evidence only: rpm adds the C and
# Python corpus packages, the other backends add one richer
# package (split/scriptlet/multi-module shape) each.
# Package names repeat across backends; each backend builds
# in its own OBS project, so the names never collide.
# shellcheck shell=bash

# backend_status <backend>: echoes ok, parked, or unknown.
backend_status() {
    case "$1" in
        rpm|deb|arch|flatpak) echo ok ;;
        apk) echo parked ;;
        *) echo unknown ;;
    esac
}

# tier_packages <backend> <smoke|full>: sets PACKAGES, or
# returns nonzero for an unknown or parked backend or tier.
# PACKAGES is the output, read by the sourcing script.
# shellcheck disable=SC2034
tier_packages() {
    case "$1:$2" in
        rpm:smoke|deb:smoke|arch:smoke|flatpak:smoke)
            PACKAGES=(
                buildcrab-hello
                buildcrab-failing
                buildcrab-unresolvable
            )
            ;;
        rpm:full)
            PACKAGES=(
                buildcrab-hello
                buildcrab-c
                buildcrab-python
                buildcrab-failing
                buildcrab-unresolvable
            )
            ;;
        deb:full|arch:full|flatpak:full)
            PACKAGES=(
                buildcrab-hello
                buildcrab-extra
                buildcrab-failing
                buildcrab-unresolvable
            )
            ;;
        *)
            return 1
            ;;
    esac
}

# backend_project <backend>: the OBS project the backend's
# corpus builds in. Rpm keeps the original project name.
backend_project() {
    case "$1" in
        rpm) echo "buildcrab:stage2" ;;
        deb|arch|flatpak) echo "buildcrab:stage2-$1" ;;
        *) return 1 ;;
    esac
}

# backend_recipe <backend> <package>: the recipe file name
# bs_worker passes as the final engine argument. Arch and
# flatpak recipes share one name across packages, so capture
# correlation also checks the recorded recipe content names
# the package (see run-harness.sh find_capture).
backend_recipe() {
    case "$1" in
        rpm) echo "$2.spec" ;;
        deb) echo "${2}_1.0.dsc" ;;
        arch) echo "PKGBUILD" ;;
        flatpak) echo "flatpak.yaml" ;;
        *) return 1 ;;
    esac
}

# package_files <backend> <package>: sets FILES to the source
# files provision-fixture.sh uploads for the package, relative
# to tests/obs-harness/ for rpm (the flat .spec corpus) and
# to tests/obs-harness/corpus/<backend>/<package>/ for the
# other backends. The deb form is the .dsc plus its single
# native tarball: the form both stock OBS (dsc build type)
# and the buildcrab deb backend model. Orig/debian/component
# tarballs and debian.tar.* overlays are not modelled and
# are not in the corpus.
# FILES is the output, read by the sourcing script.
# shellcheck disable=SC2034
package_files() {
    case "$1" in
        rpm)
            FILES=("$2.spec")
            ;;
        deb)
            FILES=("${2}_1.0.dsc" "${2}_1.0.tar.xz")
            ;;
        arch)
            case "$2" in
                buildcrab-extra)
                    FILES=(PKGBUILD .SRCINFO hello.txt \
                        buildcrab-extra.install)
                    ;;
                *)
                    FILES=(PKGBUILD .SRCINFO hello.txt)
                    ;;
            esac
            ;;
        flatpak)
            case "$2" in
                buildcrab-extra)
                    FILES=(flatpak.yaml hello.sh data.txt)
                    ;;
                *)
                    FILES=(flatpak.yaml hello.sh)
                    ;;
            esac
            ;;
        *)
            return 1
            ;;
    esac
}

# corpus_expected_result <package>: the stock baseline shape
# every backend's corpus must reproduce.
corpus_expected_result() {
    case "$1" in
        buildcrab-hello|buildcrab-c|buildcrab-python|buildcrab-extra)
            echo succeeded
            ;;
        buildcrab-failing) echo failed ;;
        buildcrab-unresolvable) echo unresolvable ;;
        *) echo unknown ;;
    esac
}

# canonical_timeout <value>: a positive integer in
# canonical spelling, bounded to a day. Leading-zero
# spellings (00, 08) are octal or arithmetic errors in
# deadline computation, and an unbounded digit run wraps
# SECONDS arithmetic; both refuse at preflight instead of
# collapsing or wrapping the deadline mid-run.
canonical_timeout() {
    case "$1" in
        ''|*[!0-9]*|0*) return 1 ;;
    esac
    [ "${#1}" -le 5 ] && [ "$1" -le 86400 ]
}

# The dependency no repository provides, named identically in
# every backend's unresolvable recipe so the scheduler-side
# control asserts the same diagnostic in each format. For
# flatpak it is the runtime name instead: the scheduler
# resolves the manifest runtime, not a package dependency.
# Read by the sourcing script.
# shellcheck disable=SC2034
UNRESOLVABLE_DEP="buildcrab-nonexistent-dependency"
