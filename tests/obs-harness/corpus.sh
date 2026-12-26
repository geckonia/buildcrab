# The dual-run corpus, single-sourced by backend and tier:
# run-harness.sh (which packages to attempt and compare),
# provision-fixture.sh (which packages and files to create),
# and stand-up.sh (which backend to provision) must agree, or
# an arm provisions one corpus and compares another.
# Sourced, not executed.
#
# Backends: rpm (the original corpus, unchanged), deb, arch,
# flatpak, and apk.
#
# Smoke: success, failure, no-dispatch per backend.
# Full adds one richer package per backend (rpm:
# multibuild flavor and genbuildreqs).
# Real (rpm only) dual-runs pinned real Factory source
# packages: the synthetic corpus cannot cover real spec
# shapes (large dependency closures, scriptlets, %check,
# debuginfo, subpackages), so a drop-in claim for the rpm
# entry needs this tier clean beside the synthetic one.
# The slice stays trimmed: one noarch package with a patch and %check
# (cowsay), one daemon with service scriptlets and
# library/devel subpackages (haveged), and one library
# package with %check (jq). Sources are not checked in;
# fetch-real-corpus.sh downloads the pinned source RPM
# from the Tumbleweed source repository, verifies its
# sha256, and extracts exactly the manifest file list.
# A flavor entry names the OBS build identity
# (package:flavor); its source package is the part before
# the colon. Package names repeat
# across backends; each backend builds in its own OBS
# project, so the names never collide.
# shellcheck shell=bash

# backend_status <backend>: echoes ok or unknown.
backend_status() {
    case "$1" in
        rpm|deb|arch|flatpak|apk) echo ok ;;
        *) echo unknown ;;
    esac
}

# require_backend <caller> <backend>: the one backend
# refusal every entry point shares (driver, stand-up,
# provision, worker), so enabling another backend
# updates the decision and its diagnostic in one
# place instead of leaving conflicting copies.
# Returns nonzero with the refusal named; callers
# exit. The unknown-backend usage text stays the
# caller's, passed as $3 where it has one.
require_backend() {
    case "$(backend_status "$2")" in
        ok) ;;
        *)
            if [ -n "${3:-}" ]; then
                echo "$3" >&2
            else
                echo "$1: unknown backend $2" >&2
            fi
            return 1
            ;;
    esac
}

# The aggregate wait budget default per tier, single-sourced
# like the packages: the driver, stand-up, and fixture
# provision must agree, or a standalone full-tier stand-up
# exports the smoke deadline and the full-tier provision
# waits can never run for their advertised duration.
# Prints the seconds, or returns nonzero for an unknown tier.
tier_budget_seconds() {
    case "$1" in
        smoke) echo 900 ;;
        full|real) echo 5400 ;;
        *) return 1 ;;
    esac
}

# tier_packages <backend> <smoke|full|real>: sets PACKAGES, or
# returns nonzero for an unknown backend
# or an unknown tier.
# PACKAGES is the output, read by the sourcing script.
# shellcheck disable=SC2034
tier_packages() {
    case "$1:$2" in
        rpm:smoke|deb:smoke|arch:smoke|flatpak:smoke|apk:smoke)
            PACKAGES=(
                buildcrab-hello
                buildcrab-failing
                buildcrab-unresolvable
            )
            ;;
        rpm:full)
            PACKAGES=(
                buildcrab-hello
                buildcrab-flavor:extra
                buildcrab-failing
                buildcrab-unresolvable
                buildcrab-genbuildreqs
            )
            ;;
        rpm:real)
            PACKAGES=(
                cowsay
                haveged
                jq
            )
            ;;
        deb:full|arch:full|flatpak:full|apk:full)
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
        deb|arch|flatpak|apk) echo "buildcrab:stage2-$1" ;;
        *) return 1 ;;
    esac
}

# backend_aux_project <backend>: the auxiliary project the
# main repository paths to where the backend closure spans
# two sources, or empty where it is single-source. This is
# the single source for the aux names: provision-fixture.sh
# creates the project it names, and the comparator's
# BACKEND_AUX_PROJECTS copy is drift-checked against it in
# test-shims.sh (like BACKEND_PROJECTS/backend_project).
backend_aux_project() {
    case "$1" in
        rpm|deb|apk) echo "" ;;
        arch) echo "buildcrab:stage2-arch-extra" ;;
        flatpak) echo "buildcrab:stage2-flatpak-runtime" ;;
        *) return 1 ;;
    esac
}

# backend_recipe <backend> <package>: the recipe file name
# bs_worker passes as the final engine argument. Arch and
# flatpak recipes share one name across packages, so capture
# correlation also checks the recorded recipe content names
# the package (see run-harness.sh find_capture).
backend_recipe() {
    # A flavor identity builds from the source package's
    # spec (package:flavor -> package.spec). Arch, flatpak,
    # and apk recipes share one name across packages.
    local base="${2%%:*}"
    case "$1" in
        rpm) echo "$base.spec" ;;
        deb) echo "${base}_1.0.dsc" ;;
        arch) echo "PKGBUILD" ;;
        flatpak) echo "flatpak.yaml" ;;
        apk) echo "APKBUILD" ;;
        *) return 1 ;;
    esac
}

# package_files <backend> <package>: sets FILES to the source
# files provision-fixture.sh uploads for the package, relative
# to the fixture package directory for rpm (flat .spec
# corpus) and
# to tests/obs-harness/corpus/<backend>/<package>/ for the
# other backends. The deb form is the .dsc plus its single
# native tarball: the form both stock OBS (dsc build type)
# and the buildcrab deb backend model. Orig/debian/component
# tarballs and debian.tar.* overlays are not modelled and
# are not in the corpus.
# FILES is the output, read by the sourcing script.
# shellcheck disable=SC2034
package_files() {
    # A flavor identity (package:flavor) provisions its
    # source package's files.
    local base="${2%%:*}"
    case "$1" in
        rpm)
            case "$base" in
                cowsay)
                    FILES=(cowsay.spec cowsay-3.8.4.tar.gz \
                        chami.patch)
                    ;;
                haveged)
                    FILES=(haveged.spec haveged-1.9.21.tar.gz \
                        haveged.service 90-haveged.rules \
                        haveged-dracut.module ppc64le.patch \
                        haveged-no-syslog.patch \
                        harden_haveged.service.patch)
                    ;;
                jq)
                    FILES=(jq.spec jq-1.8.2.tar.gz)
                    ;;
                *)
                    FILES=("$base.spec")
                    ;;
            esac
            ;;
        deb)
            FILES=("${base}_1.0.dsc" "${base}_1.0.tar.xz")
            ;;
        arch)
            # .SRCINFO is corpus-only: OBS rejects dotfile
            # source names (invalid_file_name_error).
            case "$base" in
                buildcrab-extra)
                    FILES=(PKGBUILD hello.txt \
                        buildcrab-extra.install)
                    ;;
                *)
                    FILES=(PKGBUILD hello.txt)
                    ;;
            esac
            ;;
        flatpak)
            case "$base" in
                buildcrab-extra)
                    FILES=(flatpak.yaml hello.sh data.txt)
                    ;;
                *)
                    FILES=(flatpak.yaml hello.sh)
                    ;;
            esac
            ;;
        apk)
            case "$base" in
                buildcrab-extra)
                    FILES=(APKBUILD hello.txt \
                        buildcrab-extra.post-install)
                    ;;
                *)
                    FILES=(APKBUILD hello.txt)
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
        buildcrab-hello|buildcrab-extra|buildcrab-flavor:extra|buildcrab-genbuildreqs|cowsay|haveged|jq)
            echo succeeded
            ;;
        buildcrab-failing) echo failed ;;
        buildcrab-unresolvable) echo unresolvable ;;
        *) echo unknown ;;
    esac
}

# real_package <package>: whether the package is a pinned
# real Factory source package (the rpm real tier), whose
# identity is the pinned source RPM digest instead of the
# synthetic fixture spec model.
real_package() {
    case "$1" in
        cowsay|haveged|jq) return 0 ;;
        *) return 1 ;;
    esac
}

# real_package_srpm <package>: prints "<file> <sha256>" for
# the pinned source RPM in the Tumbleweed source
# repository, or returns nonzero for a non-real package.
# The pin is the identity: a moved or rebuilt source RPM
# refuses at fetch instead of silently changing the corpus.
real_package_srpm() {
    case "$1" in
        cowsay)
            echo "cowsay-3.8.4-1.6.src.rpm fe9ee23bf0110aea06feb14ad168657bdafc93d7f390c63db9c74ed39a3ce57a"
            ;;
        haveged)
            echo "haveged-1.9.21-1.4.src.rpm d107db35aa618daa7588a133283f5541b3156fce3fc118a0f847bfc5da149796"
            ;;
        jq)
            echo "jq-1.8.2-3.2.src.rpm dff1fde1a1b44caa046cf98be523fe05320db63f15ec017df8f0c48178c3e5fc"
            ;;
        *) return 1 ;;
    esac
}

# The dependency no repository provides, named in every
# backend's unresolvable recipe so the scheduler-side
# control asserts the missing-dependency diagnostic in
# each format. For flatpak the scheduler resolves the
# manifest runtime as <runtime>-v<runtime-version>, and
# the runtime is a valid reverse-DNS id no source
# provides, so the control tests the missing dependency,
# not an invalid manifest.
unresolvable_dep() {
    case "$1" in
        flatpak) echo "org.buildcrab.NonexistentRuntime-v24.08" ;;
        *) echo "buildcrab-nonexistent-dependency" ;;
    esac
}

# Fixture variants: a backend's corpus may dual-run on
# more than one distro identity (the variant selects the
# OBS project, download repository, and project config as
# one identity; packages, recipes, and assertions are the
# backend corpus unchanged). The default variant is
# tumbleweed for every backend. The fixture arch is the
# orthogonal FIXTURE_ARCH knob it was before variants:
# a variant names a default arch and the arches it
# allows (tumbleweed allows every modelled binary arch,
# so FIXTURE_ARCH=aarch64 keeps working), and a variant
# claiming a fixed arch narrows its allowed set here
# (rpm leap x86_64, rpm factory-aarch64 aarch64).
# Every caller (run-harness.sh, stand-up.sh,
# provision-fixture.sh, dualrun-compare.py's mirrored
# table, drift-checked in test-shims.sh) validates
# through validate_fixture_identity or its mirror
# instead of growing its own backend/variant/arch
# decision, and the resolved arch propagates to
# provision and the comparator as FIXTURE_ARCH.
# fixture_variant_status <backend> <variant>: echoes ok or
# unknown.
fixture_variant_status() {
    case "$1:$2" in
        rpm:tumbleweed|rpm:leap|rpm:factory-aarch64) echo ok ;;
        deb:tumbleweed|arch:tumbleweed|flatpak:tumbleweed|apk:tumbleweed) echo ok ;;
        *) echo unknown ;;
    esac
}

# fixture_project <backend> <variant>: the OBS project the
# corpus builds in. The default variant keeps the backend
# project; rpm variants get their own project so a Leap or
# aarch64 run never reuses the Tumbleweed x86_64 evidence.
fixture_project() {
    [ "$(fixture_variant_status "$1" "$2")" = ok ] || return 1
    case "$1:$2" in
        rpm:leap) echo "buildcrab:stage2-rpm-leap" ;;
        rpm:factory-aarch64) echo "buildcrab:stage2-rpm-aarch64" ;;
        *:tumbleweed) backend_project "$1" ;;
        *) return 1 ;;
    esac
}

# variant_arch <variant>: the variant's default fixture
# arch, used when FIXTURE_ARCH is unset.
variant_arch() {
    case "$1" in
        tumbleweed|leap) echo "x86_64" ;;
        factory-aarch64) echo "aarch64" ;;
        *) return 1 ;;
    esac
}

# modelled_binary_arch <arch>: the modelled binary arch
# domain (fixture_model.MODELLED_ARCHES minus noarch;
# drift-checked in test-shims.sh). src is not a fixture
# arch.
modelled_binary_arch() {
    case "$1" in
        x86_64|aarch64|i386|i486|i586|i686|armv6l|armv7l|ppc64|ppc64le|s390|s390x|riscv64|loongarch64)
            return 0 ;;
        *) return 1 ;;
    esac
}

# variant_arch_allowed <variant> <arch>: whether the
# variant builds that arch. Tumbleweed is
# arch-orthogonal; the rpm Leap 16.0 variant is
# x86_64-only and the rpm Factory aarch64 variant is
# aarch64-only (#62).
variant_arch_allowed() {
    case "$1:$2" in
        leap:x86_64|factory-aarch64:aarch64) return 0 ;;
        tumbleweed:*) modelled_binary_arch "$2" ;;
        *) return 1 ;;
    esac
}

# scheduler_start_mode <arch>: how stand-up ensures the
# bs_sched for the arch. The fixture backend starts its
# own i586/x86_64 schedulers (backend-managed: waited
# for, never started detached beside the backend while
# it is still starting); aarch64 gets a detached
# scheduler. Every other modelled arch has no start
# mode and stand-up refuses it by name. This table is
# the one decision; stand-up consumes it and test-shims
# pins it over the modelled arches.
scheduler_start_mode() {
    case "$1" in
        x86_64|i586) echo backend-managed ;;
        aarch64) echo detached ;;
        *) return 1 ;;
    esac
}

# validate_fixture_identity <backend> <variant> [arch]:
# the one backend/variant/arch decision every caller
# (run-harness, stand-up, provision-fixture, worker-entry)
# validates against, so they reject the same inputs with
# the same refusal. An empty arch resolves to the variant
# default; a given arch must be spelled as an arch token,
# be a modelled binary arch, and be allowed by the
# variant, in that order. Prints the resolved arch, or
# the refusal to stderr and returns nonzero.
validate_fixture_identity() {
    local backend="$1" variant="$2" arch="${3:-}"
    # BASH_SOURCE[1] is the calling entry point;
    # BASH_SOURCE[0] would name this file. An
    # unsupported backend refuses as a backend, never
    # as a variant.
    local caller="${BASH_SOURCE[1]:-validate_fixture_identity}"
    require_backend "${caller##*/}" "$backend" \
        "unsupported FIXTURE_BACKEND '$backend'; refusing" \
        || return 1
    if [ "$(fixture_variant_status "$backend" "$variant")" != ok ]; then
        echo "FIXTURE_VARIANT $variant is not a modelled variant for backend $backend; refusing" >&2
        return 1
    fi
    [ -n "$arch" ] || arch="$(variant_arch "$variant")"
    case "$arch" in
        ''|*[!A-Za-z0-9_]*)
            echo "FIXTURE_ARCH must match ^[A-Za-z0-9_]+$: got '$arch'; refusing" >&2
            return 1
            ;;
    esac
    if ! modelled_binary_arch "$arch"; then
        echo "unmodelled FIXTURE_ARCH $arch ($caller); refusing" >&2
        return 1
    fi
    if ! variant_arch_allowed "$variant" "$arch"; then
        echo "FIXTURE_ARCH $arch is not an arch of FIXTURE_VARIANT $variant ($caller); refusing" >&2
        return 1
    fi
    printf '%s\n' "$arch"
}

# variant_dod_url <variant>: the download-on-demand
# repository the rpm variant builds against, served
# directly from the content CDN like the Tumbleweed
# default. DOD_URL overrides in provision-fixture.sh.
variant_dod_url() {
    case "$1" in
        tumbleweed)
            echo "https://downloadcontentcdn.opensuse.org/tumbleweed/repo/oss/"
            ;;
        leap)
            echo "https://downloadcontentcdn.opensuse.org/distribution/leap/16.0/repo/oss/"
            ;;
        factory-aarch64)
            echo "https://downloadcontentcdn.opensuse.org/ports/aarch64/tumbleweed/repo/oss/"
            ;;
        *) return 1 ;;
    esac
}
