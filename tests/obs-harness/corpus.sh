# The dual-run corpus, single-sourced by backend and tier:
# run-harness.sh (which packages to attempt and compare),
# provision-fixture.sh (which packages and files to create),
# and stand-up.sh (which backend to provision) must agree, or
# an arm provisions one corpus and compares another.
# Sourced, not executed.
#
# Backends: rpm, deb, arch, flatpak, apk, kiwi,
# preinstallimage, docker, and productcompose. Every
# leg dual-runs against stock and reports differences;
# modelled semantics execute on every tuple. Kiwi's
# real tier pins one small
# upstream description (the x86_64 Tumbleweed container
# description, so the kiwi real tier is tumbleweed-only
# and factory-aarch64 refuses by name before stand-up;
# validate_tier_variant below) and preinstallimage's
# pins the
# Factory preinstallimage-base recipe.
# Preinstallimage has no failing package: the stock
# build only tars the installed root, so its smoke tier
# is the success and no-dispatch shapes and full adds
# the richer extra package.
#
# Cost shape: the dev loop is fixture validation only
# (cargo xtask dev-validate, 5-minute bound); smoke is CI;
# full corpus and stock reference run scheduled or
# on-demand. Distro variants share this one
# package/recipe/assertion set parameterised by variant
# identity: adding a distro version adds one scheduled
# cell, never a per-change multiplier.
#
# Smoke: success, failure, no-dispatch per backend.
# Full adds one richer package per backend (rpm:
# multibuild flavor, genbuildreqs, and modulemd; deb:
# debtransform
# diff/quilt/archive/zst shapes).
# Real dual-runs pinned real source packages per entry:
# the synthetic corpus cannot cover real recipe shapes
# (large dependency closures, scriptlets, %check,
# debuginfo, subpackages), so a drop-in claim needs this
# tier clean beside the synthetic one. The slice stays
# trimmed per entry: rpm cowsay/haveged/jq (Factory pins,
# Leap 16.0 pins under the leap variant, Factory pins on
# the factory cross variants), deb netbase/hostname (Debian 13 native), arch
# cowsay, apk tree (Alpine 3.20), flatpak ConverterNOW
# (Freedesktop 24.08), kiwi tumbleweed-container (the
# upstream kiwi-descriptions Tumbleweed container
# description), preinstallimage
# preinstallimage-base (the openSUSE:Factory recipe at a
# pinned revision; its closure
# is the maintained Tumbleweed config's preinstall set
# the fixture project carries). Sources are not checked
# in; fetch-real-corpus.sh downloads every pinned file,
# verifies its sha256, and materialises exactly the
# manifest file list. Arch and flatpak recipes carry a
# network source upstream; the fetch rewrites exactly
# that source to the uploaded pinned file and refuses
# any other shape, so the build itself fetches nothing.
# The kiwi description carries a network repository
# upstream; the fetch drops exactly that repository
# element (the OBS project path supplies the fixture
# repository, as in the synthetic kiwi corpus) and
# refuses any other repository shape. The Factory
# preinstallimage recipe carries no Name: line (the OBS
# package name supplies the identity upstream) and
# materialises byte-identical; capture correlation
# judges the nameless shape and the modelled core reads
# the identity from the request package.
# A flavor entry names the OBS build identity
# (package:flavor); its source package is the part before
# the colon. Package names repeat
# across backends; each backend builds in its own OBS
# project, so the names never collide.
# shellcheck shell=bash

# backend_status <backend>: echoes ok or unknown.
backend_status() {
    case "$1" in
        rpm|deb|arch|flatpak|apk|kiwi|preinstallimage|docker|productcompose) echo ok ;;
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

# require_loopback_base_url <caller> <url>: prints the
# normalized base URL, or returns nonzero with the
# refusal named. The harness drives the local OBS
# instance with its development bootstrap admin, so the
# base URL every caller builds requests on must name
# that loopback instance and nothing else: an http(s)
# URL whose host is localhost, a 127.0.0.0/8 address,
# or ::1, with no userinfo, path, query, or fragment a
# request path could be appended behind. Anything else
# -- a remote host, credentials in the URL, an integer
# or hex spelling of a loopback address, a non-http(s)
# scheme -- refuses before any request is made. The
# refused value is never echoed: it may carry
# credentials.
require_loopback_base_url() {
    local caller="$1" url="$2" scheme rest authority tail
    local host port octet has_port=0 python_status=0
    local refuse="$caller: base URL is not a loopback"
    refuse="$refuse http(s) URL; refusing"
    case "$url" in
        ''|*[[:space:]]*|*[[:cntrl:]]*|*\\*)
            echo "$refuse" >&2
            return 1
            ;;
    esac
    case "$url" in
        *://*) ;;
        *)
            echo "$refuse" >&2
            return 1
            ;;
    esac
    scheme="$(printf '%s' "${url%%://*}" | tr '[:upper:]' '[:lower:]')"
    case "$scheme" in
        http|https) ;;
        *)
            echo "$refuse" >&2
            return 1
            ;;
    esac
    rest="${url#*://}"
    authority="${rest%%[/?#]*}"
    tail="${rest#"$authority"}"
    case "$tail" in
        ''|/) ;;
        *)
            echo "$refuse" >&2
            return 1
            ;;
    esac
    case "$authority" in
        ''|*@*|*%*)
            echo "$refuse" >&2
            return 1
            ;;
    esac
    host="$authority"
    port=""
    case "$authority" in
        \[*\]*)
            host="${authority%%]*}"
            host="${host#\[}"
            case "${authority#*\]}" in
                '') ;;
                :*[!0-9:]*|*:*:*)
                    echo "$refuse" >&2
                    return 1
                    ;;
                :*) port="${authority##*:}"; has_port=1 ;;
                *)
                    echo "$refuse" >&2
                    return 1
                    ;;
            esac
            # Any spelling of ::1 is loopback (0::1,
            # 0000::0001, the expanded form): canonicalize
            # rather than enumerate spellings. Without
            # python3 the address cannot be judged, so a
            # missing or failing interpreter refuses by
            # name instead of reporting a valid ::1 as
            # non-loopback; the refused value stays out
            # of every diagnostic. The snippet exits 0
            # for ::1 and 3 only for an invalid or
            # non-loopback address; any other status
            # (1/2/126/... from a python3 that fails to
            # start or import) is an interpreter
            # failure, never aliased to invalid-address.
            # Both streams are discarded: callers capture
            # this function's stdout as BASE_URL, and the
            # check is judged by exit status only, so a
            # wrapper or startup hook that prints must not
            # prefix the captured URL.
            if ! command -v python3 >/dev/null 2>&1; then
                echo "$caller: python3 is required to validate an IPv6 loopback base URL; refusing" >&2
                return 1
            fi
            python3 -c '
import sys
try:
    import ipaddress
except Exception:
    sys.exit(2)
try:
    address = ipaddress.IPv6Address(sys.argv[1])
except ValueError:
    sys.exit(3)
sys.exit(0 if address == ipaddress.IPv6Address("::1") else 3)
' "$host" >/dev/null 2>&1 || python_status=$?
            case "$python_status" in
                0) ;;
                3)
                    echo "$refuse" >&2
                    return 1
                    ;;
                *)
                    echo "$caller: python3 failed to validate an IPv6 loopback base URL; refusing" >&2
                    return 1
                    ;;
            esac
            ;;
        *\[*|*\]*)
            echo "$refuse" >&2
            return 1
            ;;
        *:*)
            host="${authority%:*}"
            port="${authority##*:}"
            has_port=1
            case "$host" in
                *:*)
                    echo "$refuse" >&2
                    return 1
                    ;;
            esac
            ;;
    esac
    if [ "$has_port" -eq 1 ]; then
        case "$port" in
            ''|*[!0-9]*|??????*)
                echo "$refuse" >&2
                return 1
                ;;
        esac
        if [ "$((10#$port))" -lt 1 ] || [ "$((10#$port))" -gt 65535 ]; then
            echo "$refuse" >&2
            return 1
        fi
    fi
    case "$authority" in
        \[*) ;;
        *)
            case "$(printf '%s' "$host" | tr '[:upper:]' '[:lower:]')" in
                localhost|localhost.) ;;
                127.*.*.*)
                    local rest_octets="${host#127.}"
                    case "$rest_octets" in
                        *.*.*.*|*[!0-9.]*)
                            echo "$refuse" >&2
                            return 1
                            ;;
                    esac
                    local IFS=.
                    # shellcheck disable=SC2086 # octets split on dots, validated above
                    set -- $rest_octets
                    if [ "$#" -ne 3 ]; then
                        echo "$refuse" >&2
                        return 1
                    fi
                    for octet in "$@"; do
                        case "$octet" in
                            ''|0?*|????*)
                                echo "$refuse" >&2
                                return 1
                                ;;
                        esac
                        if [ "$octet" -gt 255 ]; then
                            echo "$refuse" >&2
                            return 1
                        fi
                    done
                    ;;
                *)
                    echo "$refuse" >&2
                    return 1
                    ;;
            esac
            ;;
    esac
    printf '%s://%s\n' "$scheme" "$authority"
}

# fixture_base_is_local <url>: succeeds when a fixture
# download base names this machine -- a file:// URL or a
# loopback http(s) authority, fixture path allowed -- so
# the fetch goes direct instead of through the ambient
# proxy. The authority judgement is
# require_loopback_base_url's, shared: invalid octets,
# empty/out-of-range ports, userinfo and lookalike hosts
# are not local. Anything else keeps the proxy; this
# never refuses the fetch itself.
fixture_base_is_local() {
    local url="$1" scheme rest authority
    case "$url" in
        ''|*[[:space:]]*|*[[:cntrl:]]*|*\\*)
            return 1
            ;;
    esac
    case "$url" in
        *://*) ;;
        *) return 1 ;;
    esac
    scheme="$(printf '%s' "${url%%://*}" | tr '[:upper:]' '[:lower:]')"
    if [ "$scheme" = file ]; then
        return 0
    fi
    rest="${url#*://}"
    authority="${rest%%[/?#]*}"
    require_loopback_base_url fixture-base \
        "$scheme://$authority" >/dev/null 2>&1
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
        rpm:smoke|deb:smoke|arch:smoke|flatpak:smoke|apk:smoke|kiwi:smoke|docker:smoke|productcompose:smoke)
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
                buildcrab-baselibs
                buildcrab-failing
                buildcrab-unresolvable
                buildcrab-genbuildreqs
                buildcrab-modulemd
            )
            ;;
        rpm:real)
            PACKAGES=(
                cowsay
                haveged
                jq
            )
            ;;
        deb:real)
            PACKAGES=(
                netbase
                hostname
            )
            ;;
        arch:real)
            PACKAGES=(
                cowsay
            )
            ;;
        flatpak:real)
            PACKAGES=(
                converternow
            )
            ;;
        apk:real)
            PACKAGES=(
                tree
            )
            ;;
        kiwi:real)
            PACKAGES=(
                tumbleweed-container
            )
            ;;
        deb:full)
            PACKAGES=(
                buildcrab-hello
                buildcrab-extra
                buildcrab-quilt
                buildcrab-component
                buildcrab-diff
                buildcrab-clearsigned
                buildcrab-buildscript
                buildcrab-baselibs
                buildcrab-transform-diff
                buildcrab-transform-quilt
                buildcrab-transform-archive
                buildcrab-transform-zst
                buildcrab-failing
                buildcrab-unresolvable
            )
            ;;
        arch:full|flatpak:full|apk:full|kiwi:full|docker:full|productcompose:full)
            PACKAGES=(
                buildcrab-hello
                buildcrab-extra
                buildcrab-failing
                buildcrab-unresolvable
            )
            ;;
        preinstallimage:smoke)
            PACKAGES=(
                buildcrab-hello
                buildcrab-unresolvable
            )
            ;;
        preinstallimage:full)
            PACKAGES=(
                buildcrab-hello
                buildcrab-extra
                buildcrab-unresolvable
            )
            ;;
        preinstallimage:real)
            PACKAGES=(
                preinstallimage-base
            )
            ;;
        *)
            return 1
            ;;
    esac
}

# backend_project <backend>: the OBS project the backend's
# corpus builds in.
backend_project() {
    case "$1" in
        rpm) echo "buildcrab:stage2" ;;
        deb|arch|flatpak|apk|kiwi|preinstallimage|docker|productcompose) echo "buildcrab:stage2-$1" ;;
        *) return 1 ;;
    esac
}

# backend_aux_project <backend>: the auxiliary project the
# main repository paths to where the backend closure spans
# two sources, or empty where it is single-source. This is
# the single source for the aux names: provision-fixture.sh
# creates the project it names through
# fixture_aux_project below, and the comparator's
# BACKEND_AUX_PROJECTS/FIXTURE_AUX_PROJECTS copies are
# drift-checked against them in test-shims.sh (like
# BACKEND_PROJECTS/backend_project).
backend_aux_project() {
    case "$1" in
        rpm|deb|apk|preinstallimage) echo "" ;;
        arch) echo "buildcrab:stage2-arch-extra" ;;
        flatpak) echo "buildcrab:stage2-flatpak-runtime" ;;
        kiwi) echo "buildcrab:stage2-kiwi-tw" ;;
        docker) echo "buildcrab:stage2-docker-tw" ;;
        productcompose) echo "buildcrab:stage2-productcompose-tw" ;;
        *) return 1 ;;
    esac
}

# fixture_aux_project <backend> <variant>: the auxiliary
# project for one fixture identity. The kiwi
# factory-aarch64 leg paths to its own auxiliary
# Tumbleweed project, whose download element carries the
# aarch64 ports repository: sharing the x86_64 auxiliary
# project would reuse its repository identity and
# evidence for the other arch. The rpm factory-i586 leg
# paths to its own auxiliary x86_64 Tumbleweed project:
# the maintained config carries
# "VMinstall: kernel-obs-build" with the x86_64 kernel
# exported to i586, and the ports/i586 repository alone
# provides no kernel-obs-build, so every package stands
# up unresolvable on the vminstalls. Stock Factory
# builds both arches in one project and the export
# crosses there; the auxiliary project is that shape
# split so the corpus builds i586 only, its repository
# carrying the x86_64 download element plus the i586
# export target arch, and a stub kernel-obs-build
# building there so a built binary exports across
# (download-on-demand binaries do not cross the
# ExportFilter; fixture_aux_arch/
# fixture_aux_export_arches below).
# Every other identity keeps the backend auxiliary
# project.
fixture_aux_project() {
    [ "$(fixture_variant_status "$1" "$2")" = ok ] || return 1
    case "$1:$2" in
        kiwi:factory-aarch64)
            echo "buildcrab:stage2-kiwi-tw-aarch64" ;;
        docker:factory-aarch64)
            echo "buildcrab:stage2-docker-tw-aarch64" ;;
        productcompose:factory-aarch64)
            echo "buildcrab:stage2-productcompose-tw-aarch64" ;;
        rpm:factory-i586)
            echo "buildcrab:stage2-rpm-i586-kernel" ;;
        *) backend_aux_project "$1" ;;
    esac
}

# fixture_aux_arch <backend> <variant> <fixture-arch>:
# the arch the auxiliary repository downloads and builds
# under. Every auxiliary identity shares the fixture
# arch except rpm factory-i586, whose kernel auxiliary
# downloads x86_64 (the kernel the config exports to
# i586) while the corpus builds i586.
fixture_aux_arch() {
    [ "$(fixture_variant_status "$1" "$2")" = ok ] || return 1
    case "$1:$2" in
        rpm:factory-i586) echo "x86_64" ;;
        *) echo "$3" ;;
    esac
}

# fixture_aux_export_arches <backend> <variant>: extra
# arch elements the auxiliary repository carries as
# ExportFilter targets, space-separated, empty where
# the auxiliary exports nothing across arches. The
# scheduler only exports a binary to an arch the
# providing repository names, so the rpm factory-i586
# kernel auxiliary names i586 beside its x86_64
# download arch; no package builds there.
fixture_aux_export_arches() {
    [ "$(fixture_variant_status "$1" "$2")" = ok ] || return 1
    case "$1:$2" in
        rpm:factory-i586) echo "i586" ;;
        *) echo "" ;;
    esac
}

# backend_recipe <backend> <package>: the recipe file name
# bs_worker passes as the final engine argument. Arch,
# flatpak, apk, and preinstallimage recipes share one name
# across packages, so capture correlation also checks the
# recorded recipe content names the package, or carries
# the complete nameless shape for a recipe_nameless
# package (see run-harness.sh find_capture).
backend_recipe() {
    # A flavor identity builds from the source package's
    # spec (package:flavor -> package.spec). Arch, flatpak,
    # apk, and preinstallimage recipes share one name
    # across packages.
    local base="${2%%:*}"
    case "$1" in
        rpm) echo "$base.spec" ;;
        deb)
            case "$base" in
                netbase) echo "netbase_6.5.dsc" ;;
                hostname) echo "hostname_3.25.dsc" ;;
                *) echo "${base}_1.0.dsc" ;;
            esac
            ;;
        arch) echo "PKGBUILD" ;;
        flatpak) echo "flatpak.yaml" ;;
        apk) echo "APKBUILD" ;;
        kiwi) echo "$base.kiwi" ;;
        preinstallimage) echo "_preinstallimage" ;;
        docker) echo "Dockerfile" ;;
        productcompose) echo "$base.productcompose" ;;
        *) return 1 ;;
    esac
}

# recipe_nameless <backend> <package>: the recipe carries
# no name field upstream, the OBS package name supplying
# the identity (the Factory preinstallimage-base shape:
# BuildRequires and #!BuildIgnore lines only). Capture
# correlation judges such a package by the complete
# nameless shape instead of a name grep; every other
# package's recorded recipe must name it.
recipe_nameless() {
    case "$1:$2" in
        preinstallimage:preinstallimage-base) return 0 ;;
        *) return 1 ;;
    esac
}

# package_files <backend> <package>: sets FILES to the source
# files provision-fixture.sh uploads for the package, relative
# to the fixture package directory for rpm (flat .spec
# corpus) and
# to tests/obs-harness/corpus/<backend>/<package>/ for the
# other backends. The deb corpus forms are the .dsc plus
# its single native tarball, the stock quilt orig/debian
# and 1.0 orig/diff sets, a clearsigned .dsc, the
# build.script and baselibs-deb.conf siblings beside a
# native pair, the quilt component orig tarball set, and
# the debtransform template .dsc plus its
# upstream tarball and sibling overlays. The control-form
# debian.control overlay and build.origtar export are
# modelled in the backend and fixture-tested; the corpus
# upload shape is flat files, so no control-form package
# dual-runs there (both are claimed shapes compared
# by the local dual-run scripts instead).
# FILES is the output, read by the sourcing script.
# shellcheck disable=SC2034
package_files() {
    # A flavor identity (package:flavor) provisions its
    # source package's files.
    local base="${2%%:*}"
    local variant="${FIXTURE_VARIANT:-tumbleweed}"
    case "$1" in
        rpm)
            if [ "$variant" = leap ] \
                || [ "$variant" = leap-aarch64 ]; then
                case "$base" in
                    cowsay)
                        FILES=(cowsay.spec cowsay-3.7.0.tar.gz \
                            chami.patch)
                        ;;
                    haveged)
                        FILES=(haveged.spec haveged-1.9.18.tar.gz \
                            haveged.service 90-haveged.rules \
                            haveged-dracut.module ppc64le.patch \
                            haveged-no-syslog.patch \
                            harden_haveged.service.patch)
                        ;;
                    jq)
                        FILES=(jq.spec jq-1.7.1.tar.gz \
                            CVE-2024-23337.patch \
                            CVE-2024-53427.patch)
                        ;;
                    buildcrab-modulemd)
                        FILES=(buildcrab-modulemd.spec \
                            _modulemd.yml)
                        ;;
                    *)
                        FILES=("$base.spec")
                        ;;
                esac
            else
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
                    buildcrab-modulemd)
                        FILES=(buildcrab-modulemd.spec \
                            _modulemd.yml)
                        ;;
                    *)
                        FILES=("$base.spec")
                        ;;
                esac
            fi
            ;;
        deb)
            case "$base" in
                netbase)
                    FILES=(netbase_6.5.dsc netbase_6.5.tar.xz)
                    ;;
                hostname)
                    FILES=(hostname_3.25.dsc hostname_3.25.tar.xz)
                    ;;
                buildcrab-transform-diff)
                    FILES=(buildcrab-transform-diff_1.0.dsc \
                        buildcrab-transform-diff-1.0.tar.gz \
                        debian.control debian.rules \
                        debian.buildcrab-transform-diff.install \
                        buildcrab-transform-diff.changes)
                    ;;
                buildcrab-transform-quilt)
                    FILES=(buildcrab-transform-quilt_1.0.dsc \
                        buildcrab-transform-quilt-1.0.tar.gz \
                        debian.tar.gz patches.series fix.patch \
                        data.bin)
                    ;;
                buildcrab-transform-archive)
                    FILES=(buildcrab-transform-archive_1.0.dsc \
                        buildcrab-transform-archive-1.0.tar.gz \
                        debian.control)
                    ;;
                buildcrab-transform-zst)
                    FILES=(buildcrab-transform-zst_1.0.dsc \
                        buildcrab-transform-zst-1.0.tar.gz \
                        debian.tar.zst)
                    ;;
                buildcrab-quilt)
                    FILES=(buildcrab-quilt_1.0.dsc \
                        buildcrab-quilt_1.0.orig.tar.gz \
                        buildcrab-quilt_1.0-1.debian.tar.gz)
                    ;;
                buildcrab-component)
                    FILES=(buildcrab-component_1.0.dsc \
                        buildcrab-component_1.0.orig.tar.gz \
                        buildcrab-component_1.0.orig-data.tar.gz \
                        buildcrab-component_1.0-1.debian.tar.gz)
                    ;;
                buildcrab-diff)
                    FILES=(buildcrab-diff_1.0.dsc \
                        buildcrab-diff_1.0.orig.tar.gz \
                        buildcrab-diff_1.0-1.diff.gz)
                    ;;
                buildcrab-buildscript)
                    FILES=(buildcrab-buildscript_1.0.dsc \
                        buildcrab-buildscript_1.0.tar.xz \
                        build.script)
                    ;;
                buildcrab-baselibs)
                    FILES=(buildcrab-baselibs_1.0.dsc \
                        buildcrab-baselibs_1.0.tar.xz \
                        baselibs-deb.conf)
                    ;;
                *)
                    FILES=("${base}_1.0.dsc" "${base}_1.0.tar.xz")
                    ;;
            esac
            ;;
        arch)
            # .SRCINFO is corpus-only: OBS rejects dotfile
            # source names (invalid_file_name_error).
            case "$base" in
                buildcrab-extra)
                    FILES=(PKGBUILD hello.txt \
                        buildcrab-extra.install)
                    ;;
                cowsay)
                    FILES=(PKGBUILD cowsay-3.8.4.tar.gz)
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
                converternow)
                    FILES=(flatpak.yaml \
                        converternow-linux-x86_64.tar.gz \
                        io.github.ferraridamiano.ConverterNOW.desktop \
                        io.github.ferraridamiano.ConverterNOW.appdata.xml \
                        logo.svg)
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
                tree)
                    FILES=(APKBUILD unix-tree-2.1.1.tar.gz)
                    ;;
                *)
                    FILES=(APKBUILD hello.txt)
                    ;;
            esac
            ;;
        kiwi)
            FILES=("$base.kiwi")
            ;;
        preinstallimage)
            # Stock finds the recipe only as the package's
            # single file, so the upload is exactly it.
            FILES=(_preinstallimage)
            ;;
        docker)
            case "$base" in
                buildcrab-failing)
                    FILES=(Dockerfile)
                    ;;
                *)
                    FILES=(Dockerfile hello.txt)
                    ;;
            esac
            ;;
        productcompose)
            FILES=("$base.productcompose")
            ;;
        *)
            return 1
            ;;
    esac
}

# corpus_expected_result <backend> <package>: the stock
# baseline shape every backend's corpus must reproduce.
# Productcompose product deps dispatch as noinstall and a
# missing one aborts in the composer, so its
# buildcrab-unresolvable shape is a dispatched failure,
# never a scheduler-unresolvable result.
corpus_expected_result() {
    if [ "$1" = productcompose ] \
        && [ "$2" = buildcrab-unresolvable ]; then
        echo failed
        return
    fi
    case "$2" in
        buildcrab-hello|buildcrab-extra|buildcrab-quilt|buildcrab-component|buildcrab-diff|buildcrab-clearsigned|buildcrab-buildscript|buildcrab-baselibs|buildcrab-transform-diff|buildcrab-transform-quilt|buildcrab-transform-archive|buildcrab-transform-zst|buildcrab-flavor:extra|buildcrab-genbuildreqs|buildcrab-modulemd|cowsay|haveged|jq|netbase|hostname|tree|converternow|tumbleweed-container|preinstallimage-base)
            echo succeeded
            ;;
        buildcrab-failing) echo failed ;;
        buildcrab-unresolvable) echo unresolvable ;;
        *) echo unknown ;;
    esac
}

# real_package <backend> <package>: whether the package
# is a pinned real source package in that backend's real
# tier, whose identity is the pinned file digests instead
# of the synthetic fixture model.
real_package() {
    case "$1:$2" in
        rpm:cowsay|rpm:haveged|rpm:jq) return 0 ;;
        deb:netbase|deb:hostname) return 0 ;;
        arch:cowsay|apk:tree|flatpak:converternow) return 0 ;;
        kiwi:tumbleweed-container) return 0 ;;
        preinstallimage:preinstallimage-base) return 0 ;;
        *) return 1 ;;
    esac
}

# real_pins <backend> <variant> <package>: prints one
# "<url> <sha256> <file>" line per pinned download, or
# returns nonzero for a non-real package. The pins are
# the identity: a moved or rebuilt file refuses at fetch
# instead of silently changing the corpus. Rpm leap pins
# are the Leap 16.0 source packages; the factory-*
# cross variants reuse the Factory source pins
# (source is arch-free).
real_pins() {
    case "$1:$2:$3" in
        rpm:leap:cowsay)
            echo "https://download.opensuse.org/source/distribution/leap/16.0/repo/oss/src/cowsay-3.7.0-bp160.1.11.src.rpm 78f8e7a61b28ffdebc6c6d31dece0fb0842d70c92c13a8ef247850af2a1cd009 cowsay-3.7.0-bp160.1.11.src.rpm"
            ;;
        rpm:leap:haveged)
            echo "https://download.opensuse.org/source/distribution/leap/16.0/repo/oss/src/haveged-1.9.18-bp160.1.12.src.rpm 03f006101795475dde1c6fa00f44627ec3a594b7036a6f5b779cace34d1ee3f0 haveged-1.9.18-bp160.1.12.src.rpm"
            ;;
        rpm:leap:jq)
            echo "https://download.opensuse.org/source/distribution/leap/16.0/repo/oss/src/jq-1.7.1-160000.2.2.src.rpm 7a539f5dcc8f4f5a72dfbd7497322e232c00e628051996a2eb151be76102e648 jq-1.7.1-160000.2.2.src.rpm"
            ;;
        rpm:tumbleweed:cowsay|rpm:factory-aarch64:cowsay|rpm:factory-ppc64le:cowsay|rpm:factory-s390x:cowsay|rpm:factory-riscv64:cowsay)
            echo "https://download.opensuse.org/source/tumbleweed/repo/oss/src/cowsay-3.8.4-1.6.src.rpm fe9ee23bf0110aea06feb14ad168657bdafc93d7f390c63db9c74ed39a3ce57a cowsay-3.8.4-1.6.src.rpm"
            ;;
        rpm:tumbleweed:haveged|rpm:factory-aarch64:haveged|rpm:factory-ppc64le:haveged|rpm:factory-s390x:haveged|rpm:factory-riscv64:haveged)
            echo "https://download.opensuse.org/source/tumbleweed/repo/oss/src/haveged-1.9.21-1.4.src.rpm d107db35aa618daa7588a133283f5541b3156fce3fc118a0f847bfc5da149796 haveged-1.9.21-1.4.src.rpm"
            ;;
        rpm:tumbleweed:jq|rpm:factory-aarch64:jq|rpm:factory-ppc64le:jq|rpm:factory-s390x:jq|rpm:factory-riscv64:jq)
            echo "https://download.opensuse.org/source/tumbleweed/repo/oss/src/jq-1.8.2-3.2.src.rpm dff1fde1a1b44caa046cf98be523fe05320db63f15ec017df8f0c48178c3e5fc jq-1.8.2-3.2.src.rpm"
            ;;
        deb:tumbleweed:netbase)
            echo "https://deb.debian.org/debian/pool/main/n/netbase/netbase_6.5.dsc e8691899f57c06fcc383b0f2214b662137df539227d9d7811dc8223f32ebe4c7 netbase_6.5.dsc"
            echo "https://deb.debian.org/debian/pool/main/n/netbase/netbase_6.5.tar.xz 9116047aebbaa1698934052d01c6e09b4c3aed643e93df63d2ddcbec243c26d1 netbase_6.5.tar.xz"
            ;;
        deb:tumbleweed:hostname)
            echo "https://deb.debian.org/debian/pool/main/h/hostname/hostname_3.25.dsc 80aadf116c3423044be69a4cef8ba2766f412bd4d46a500aacb61f303c19c4ef hostname_3.25.dsc"
            echo "https://deb.debian.org/debian/pool/main/h/hostname/hostname_3.25.tar.xz 5bb5d1be011158090157c9e7587ae5606c262a5020ecdc5caac6686b9910592e hostname_3.25.tar.xz"
            ;;
        arch:tumbleweed:cowsay)
            echo "https://gitlab.archlinux.org/archlinux/packaging/packages/cowsay/-/raw/3473a7e266c93b57aca9919bdfe61588610009fe/PKGBUILD 1c1372f329ecb7c6e446c630f567a9eee28e2c9364af9a7d618745abe3915b1f PKGBUILD"
            echo "https://github.com/cowsay-org/cowsay/archive/refs/tags/v3.8.4.tar.gz c15bc10712835d3a9bcda780dc9453362567bf48d1185905dc7ef2334d79aadd cowsay-3.8.4.tar.gz"
            ;;
        apk:tumbleweed:tree)
            echo "https://gitlab.alpinelinux.org/alpine/aports/-/raw/63f2a2a01afa2051484efb3d4f1c044a6bcb1edc/main/tree/APKBUILD cb52ac00c40000ebc14046a970df4c5746ddd863aa17d798aefe199a7745070f APKBUILD"
            echo "https://distfiles.alpinelinux.org/distfiles/v3.20/unix-tree-2.1.1.tar.gz bcd2a0327ad40592a9c43e09a4d2ef834e6f17aa9a59012a5fb1007950b5eced unix-tree-2.1.1.tar.gz"
            ;;
        flatpak:tumbleweed:converternow)
            echo "https://raw.githubusercontent.com/flathub/io.github.ferraridamiano.ConverterNOW/a2b49fc26e5725ecc4918c2279d81cf722116bea/io.github.ferraridamiano.ConverterNOW.yaml 5d3e5f82596cb9a2a1f7efa138d27270aad9741fdefb2d00be764542e7b3549b flatpak.yaml"
            echo "https://github.com/ferraridamiano/ConverterNOW/releases/download/v4.4.0/converternow-linux-x86_64.tar.gz b7e0d7dc194182a36362f08a6771465c50c07195d0696e0c6ec11adf5a69054f converternow-linux-x86_64.tar.gz"
            echo "https://raw.githubusercontent.com/ferraridamiano/ConverterNOW/0d469f288cb3a85bda5c02172a249ac1ba736464/linux/io.github.ferraridamiano.ConverterNOW.desktop 225477c8e79ca5a0e943fa79cf2c8e8315daa59504bdac48c288f7ee60433f63 io.github.ferraridamiano.ConverterNOW.desktop"
            echo "https://raw.githubusercontent.com/ferraridamiano/ConverterNOW/0d469f288cb3a85bda5c02172a249ac1ba736464/linux/io.github.ferraridamiano.ConverterNOW.appdata.xml f055f0b7a6d21ef5bb14b1d725b0e8a8762fd3b26b2654cbee51ce6859aa675b io.github.ferraridamiano.ConverterNOW.appdata.xml"
            echo "https://raw.githubusercontent.com/ferraridamiano/ConverterNOW/0d469f288cb3a85bda5c02172a249ac1ba736464/assets/app_icons/logo.svg ac810a8e92ad1babd6fdb6a4c999d5a41b3cd9af3de9e557f22106c96759a129 logo.svg"
            ;;
        kiwi:tumbleweed:tumbleweed-container)
            echo "https://raw.githubusercontent.com/OSInside/kiwi-descriptions/dcd200e9af3d30de4686ca77579babb5adb384b0/suse/x86_64/suse-tumbleweed-docker/appliance.kiwi 476c00f769fec36b636f794f77a476734612f83ca9ccdc29a553e6f7874ccd3c tumbleweed-container.kiwi"
            ;;
        preinstallimage:tumbleweed:preinstallimage-base|preinstallimage:factory-aarch64:preinstallimage-base)
            echo "https://api.opensuse.org/public/source/openSUSE:Factory/preinstallimage-base/_preinstallimage?rev=7 694dbe11bdd643003f030b26b30b0cd2c247bcdb1f5cbba7b9557392bb3aecd3 _preinstallimage"
            ;;
        *) return 1 ;;
    esac
}

# real_transformed <backend> <package>: prints
# "<sha256> <file>" for the recipe the fetch rewrites
# (arch/flatpak network source, kiwi network
# repository), or returns
# nonzero where the fetch rewrites nothing. The
# transformed digest is pinned here, not only recorded
# in the cache marker: a cache whose marker asserts any
# other transformed digest, or none, does not verify
# and refetches.
real_transformed() {
    case "$1:$2" in
        arch:cowsay)
            echo "d00b120a7ae347a790e474ccd567fc0b92d3a2a38d9b74e097b1dfe055fe2b5f PKGBUILD"
            ;;
        flatpak:converternow)
            echo "5f35499ea71cc5094e4b96958734b0b2c71d1f5970c4eae6d9bbd775ecfc2bc4 flatpak.yaml"
            ;;
        kiwi:tumbleweed-container)
            echo "d373e9880019286377fc30c9e06c97b4b8db30c41cc7dfe11e05c816f637d488 tumbleweed-container.kiwi"
            ;;
        *) return 1 ;;
    esac
}

# validate_tier_variant <caller> <backend> <tier>
# <variant>: the one tier/variant decision every entry
# point (run-harness, stand-up, provision-fixture,
# fetch-real-corpus) validates against before stand-up,
# provisioning, or cache creation. The synthetic tiers
# run on every modelled variant; the real tier runs
# only where every real package carries pins for the
# variant (real_pins is the single source: pinning a
# variant's real sources models its real tier). Kiwi
# pins only the x86_64 Tumbleweed container
# description, so its factory-aarch64 real tier
# refuses by name here instead of standing the stack
# up and failing unnamed at fetch; the rpm
# factory-i586 leg has no real pins either. Returns
# nonzero with the refusal named; callers exit. The
# caller's PACKAGES is left untouched.
validate_tier_variant() {
    local caller="$1" backend="$2" tier="$3" variant="$4"
    [ "$tier" = real ] || return 0
    local real_packages pkg seen=0
    if ! real_packages="$(tier_packages "$backend" real \
            && printf '%s\n' "${PACKAGES[@]}")"; then
        echo "$caller: real tier is not modelled for $backend on FIXTURE_VARIANT $variant; refusing" >&2
        return 1
    fi
    while IFS= read -r pkg; do
        [ -n "$pkg" ] || continue
        seen=1
        if ! real_pins "$backend" "$variant" "$pkg" \
                >/dev/null; then
            echo "$caller: real tier is not modelled for $backend on FIXTURE_VARIANT $variant (no pinned real sources for $pkg on that variant); refusing" >&2
            return 1
        fi
    done <<<"$real_packages"
    # An empty real tier models nothing: never accept it
    # vacuously.
    if [ "$seen" != 1 ]; then
        echo "$caller: real tier is not modelled for $backend on FIXTURE_VARIANT $variant; refusing" >&2
        return 1
    fi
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
# backend corpus). The default variant is tumbleweed for
# every backend. The fixture arch is the orthogonal
# FIXTURE_ARCH knob: a variant names a default arch and the
# arches it allows (tumbleweed allows every modelled binary
# arch, so FIXTURE_ARCH=aarch64 is accepted), and a variant
# with a fixed arch narrows its allowed set here
# (rpm leap x86_64, rpm leap-aarch64 aarch64, rpm, kiwi
# and preinstallimage factory-aarch64 aarch64, rpm
# factory-i586 i586: the baselibs leg; rpm
# factory-ppc64le/factory-s390x/factory-riscv64: the
# qemu cross legs). The deb debian12 and
# debian-unstable variants default to aarch64 and allow
# x86_64 beside it. The kiwi factory-aarch64 leg has
# its own project, auxiliary project, and ports
# repository identity; a foreign arch on the kiwi
# tumbleweed leg still refuses in provision-fixture.sh.
# The preinstallimage factory-aarch64 leg has its own
# project and ports repository identity; a foreign arch
# on the tumbleweed leg still refuses in
# provision-fixture.sh.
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
        rpm:tumbleweed|rpm:leap|rpm:leap-aarch64|rpm:factory-aarch64|rpm:factory-i586|rpm:factory-ppc64le|rpm:factory-s390x|rpm:factory-riscv64) echo ok ;;
        deb:tumbleweed|deb:debian12|deb:debian-unstable|arch:tumbleweed|flatpak:tumbleweed|apk:tumbleweed|kiwi:tumbleweed|kiwi:factory-aarch64|preinstallimage:tumbleweed|preinstallimage:factory-aarch64|docker:tumbleweed|docker:factory-aarch64|productcompose:tumbleweed|productcompose:factory-aarch64) echo ok ;;
        *) echo unknown ;;
    esac
}

# fixture_project <backend> <variant>: the OBS project the
# corpus builds in. The default variant keeps the backend
# project; non-default variants get their own project so
# a Leap or aarch64 run never reuses the Tumbleweed x86_64
# evidence.
fixture_project() {
    [ "$(fixture_variant_status "$1" "$2")" = ok ] || return 1
    case "$1:$2" in
        rpm:leap) echo "buildcrab:stage2-rpm-leap" ;;
        rpm:leap-aarch64) echo "buildcrab:stage2-rpm-leap-aarch64" ;;
        deb:debian12) echo "buildcrab:stage2-deb-debian12" ;;
        deb:debian-unstable)
            echo "buildcrab:stage2-deb-debian-unstable" ;;
        rpm:factory-aarch64) echo "buildcrab:stage2-rpm-aarch64" ;;
        rpm:factory-i586) echo "buildcrab:stage2-rpm-i586" ;;
        rpm:factory-ppc64le) echo "buildcrab:stage2-rpm-ppc64le" ;;
        rpm:factory-s390x) echo "buildcrab:stage2-rpm-s390x" ;;
        rpm:factory-riscv64) echo "buildcrab:stage2-rpm-riscv64" ;;
        kiwi:factory-aarch64) echo "buildcrab:stage2-kiwi-aarch64" ;;
        preinstallimage:factory-aarch64)
            echo "buildcrab:stage2-preinstallimage-aarch64" ;;
        docker:factory-aarch64)
            echo "buildcrab:stage2-docker-aarch64" ;;
        productcompose:factory-aarch64)
            echo "buildcrab:stage2-productcompose-aarch64" ;;
        *:tumbleweed) backend_project "$1" ;;
        *) return 1 ;;
    esac
}

# variant_arch <variant>: the variant's default fixture
# arch, used when FIXTURE_ARCH is unset.
variant_arch() {
    case "$1" in
        tumbleweed|leap) echo "x86_64" ;;
        leap-aarch64|factory-aarch64|debian12|debian-unstable)
            echo "aarch64" ;;
        factory-i586) echo "i586" ;;
        factory-ppc64le) echo "ppc64le" ;;
        factory-s390x) echo "s390x" ;;
        factory-riscv64) echo "riscv64" ;;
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
# x86_64-only and its leap-aarch64 leg aarch64-only,
# the Factory aarch64 variant (rpm and kiwi and
# preinstallimage) is aarch64-only, the deb
# debian12/debian-unstable variants build aarch64 and
# x86_64, and the qemu cross variants are fixed to
# their arch.
variant_arch_allowed() {
    case "$1:$2" in
        leap:x86_64|leap-aarch64:aarch64|factory-aarch64:aarch64|factory-i586:i586|factory-ppc64le:ppc64le|factory-s390x:s390x|factory-riscv64:riscv64) return 0 ;;
        debian12:aarch64|debian12:x86_64|debian-unstable:aarch64|debian-unstable:x86_64) return 0 ;;
        tumbleweed:*) modelled_binary_arch "$2" ;;
        *) return 1 ;;
    esac
}

# scheduler_start_mode <arch>: how stand-up ensures the
# bs_sched for the arch. The fixture backend starts its
# own i586/x86_64 schedulers (backend-managed: waited
# for, never started detached beside the backend while
# it is still starting); the qemu-emulation arches get
# a detached scheduler. Every other modelled arch has no start
# mode and stand-up refuses it by name. This table is
# the one decision; stand-up consumes it and test-shims
# pins it over the modelled arches.
scheduler_start_mode() {
    case "$1" in
        x86_64|i586) echo backend-managed ;;
        aarch64|ppc64le|s390x|riscv64) echo detached ;;
        *) return 1 ;;
    esac
}

# require_fixture_host_arch <caller> <fixture-arch>
# <host-arch>: i586 is native compat on x86_64 only.
# It has no qemu-emulation shape in the harness (no
# binfmt overlay, worker hostarch registration, or
# detached scheduler), so a foreign host refuses by
# name instead of standing up a leg that cannot
# dispatch. The emulation arches are judged by the
# overlay/worker binfmt guard; other modelled arches
# have no scheduler start mode and refuse there.
require_fixture_host_arch() {
    local caller="$1" fixture_arch="$2" host_arch="$3"
    if [ "$fixture_arch" = i586 ] \
        && [ "$host_arch" != x86_64 ]; then
        echo "$caller: i586 fixture requires an x86_64 host (host is $host_arch); refusing" >&2
        return 1
    fi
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
# repository the variant leg builds against. The
# openSUSE rows serve directly from the content CDN
# like the Tumbleweed default; the deb rows are the
# Debian archive in the <baseurl>/<dist>/<component>
# form. The deb default variant (tumbleweed) serves
# the trixie repository in provision-fixture.sh, where
# DOD_URL overrides.
variant_dod_url() {
    case "$1" in
        tumbleweed)
            echo "https://downloadcontentcdn.opensuse.org/tumbleweed/repo/oss/"
            ;;
        leap)
            echo "https://downloadcontentcdn.opensuse.org/distribution/leap/16.0/repo/oss/"
            ;;
        leap-aarch64)
            # The per-arch repository: the pool index at
            # repo/oss/ resolves x86_64 dependencies for
            # an aarch64 leg, so the aarch64 leg builds
            # against its own arch repository.
            echo "https://downloadcontentcdn.opensuse.org/distribution/leap/16.0/repo/oss/aarch64/"
            ;;
        debian12)
            echo "https://deb.debian.org/debian/bookworm/main"
            ;;
        debian-unstable)
            echo "https://deb.debian.org/debian/sid/main"
            ;;
        factory-aarch64)
            echo "https://downloadcontentcdn.opensuse.org/ports/aarch64/tumbleweed/repo/oss/"
            ;;
        factory-i586)
            echo "https://downloadcontentcdn.opensuse.org/ports/i586/tumbleweed/repo/oss/"
            ;;
        factory-ppc64le)
            echo "https://downloadcontentcdn.opensuse.org/ports/ppc/tumbleweed/repo/oss/"
            ;;
        factory-s390x)
            echo "https://downloadcontentcdn.opensuse.org/ports/zsystems/tumbleweed/repo/oss/"
            ;;
        factory-riscv64)
            echo "https://downloadcontentcdn.opensuse.org/ports/riscv/tumbleweed/repo/oss/"
            ;;
        *) return 1 ;;
    esac
}
