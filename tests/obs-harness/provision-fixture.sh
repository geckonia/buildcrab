#!/usr/bin/env bash
# Create the buildcrab stage 2 fixture on the local OBS instance:
# one project per backend leg (FIXTURE_BACKEND=rpm, the
# default, is buildcrab:stage2; deb/arch/flatpak/apk/kiwi/
# preinstallimage are buildcrab:stage2-<backend>, and a
# non-default variant leg carries its own project)
# with a download-on-demand repository for that backend, the
# backend build config as _config, and the corpus packages for
# the tier (FIXTURE_TIER=smoke, the default, is
# hello/failing/unresolvable; full adds the richer corpus
# packages -- rpm C, Python, multibuild-flavor, sccache,
# baselibs, and genbuildreqs; real is the pinned real
# source packages of the backend fetch-real-corpus.sh
# downloads and digest-verifies into REAL_CORPUS_CACHE).
# The deb/arch/flatpak/apk/kiwi repository and config shapes
# follow the OBS user guide. Preinstallimage is rpm-shaped:
# stock finds a single-file _preinstallimage package in a
# Tumbleweed project and derives the build type from the
# recipe name, so its project carries the Tumbleweed
# config and download element directly, with no auxiliary
# project and no corpus/<backend>.conf of its own.
# Smoke legs compare clean in CI; the full-tier corpus
# is local only. A wrong
# shape fails as a stock baseline failure, never as a
# silent pass. Shape follows
# geectl's tests/local_build_e2e/provision-fixture.sh; the
# difference is that here the scheduler dispatches to a real
# worker instead of the package being built locally.
#
# Usage:
#   GEECTL_LIVE_URL=http://127.0.0.1:3000 \
#   BACKEND_CONTAINER=buildcrab-stage2-backend-1 \
#   TUMBLEWEED_CONF=/path/to/tumbleweed.conf \
#     bash provision-fixture.sh
# ENGINE names the container CLI holding the backend (podman by
# default, docker in CI); it must match the engine stand-up.sh
# provisioned the stack under.
# The config must match the current Tumbleweed repository: the
# copy inside the OBS checkout's obs-build submodule is stale
# (old gcc/macroserial) and does not resolve against it.
# stand-up.sh defaults to geectl's maintained fixture copy.
set -euo pipefail

: "${GEECTL_LIVE_URL:?GEECTL_LIVE_URL must be set}"
: "${BACKEND_CONTAINER:?BACKEND_CONTAINER must be set}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091 # corpus.sh beside this script
. "$SCRIPT_DIR/corpus.sh"
# The fixture drives the instance with the development
# bootstrap admin (project delete, meta/config writes),
# so the instance URL must name the loopback instance:
# a non-loopback GEECTL_LIVE_URL refuses before any
# request, never provisions a remote instance.
BASE_URL="$(require_loopback_base_url "provision-fixture (GEECTL_LIVE_URL)" \
    "$GEECTL_LIVE_URL")" || exit 1
FIXTURE_BACKEND="${FIXTURE_BACKEND:-rpm}"
require_backend provision-fixture "$FIXTURE_BACKEND" \
    "FIXTURE_BACKEND must be rpm, deb, arch, flatpak, apk, kiwi, preinstallimage, docker, or productcompose: got '$FIXTURE_BACKEND'" \
    || exit 1
# The fixture identity validates through corpus.sh like
# every caller: an unknown FIXTURE_VARIANT or an arch the
# variant does not allow refuses before anything is
# provisioned, never silently the tumbleweed identity.
FIXTURE_VARIANT="${FIXTURE_VARIANT:-tumbleweed}"
if ! ARCH="$(validate_fixture_identity "$FIXTURE_BACKEND" \
        "$FIXTURE_VARIANT" "${FIXTURE_ARCH:-}")"; then
    exit 1
fi
export FIXTURE_VARIANT FIXTURE_ARCH="$ARCH"
# A tier/variant pair with no pinned real sources (kiwi
# real on factory-aarch64) refuses by name here, before
# anything is provisioned, through the shared corpus.sh
# decision; the tier is read here so the refusal does
# not wait for the package selection below.
FIXTURE_TIER="${FIXTURE_TIER:-smoke}"
validate_tier_variant provision-fixture "$FIXTURE_BACKEND" \
    "$FIXTURE_TIER" "$FIXTURE_VARIANT" || exit 1
require_fixture_host_arch provision-fixture "$ARCH" \
    "$(uname -m)" || exit 1
PROJECT="$(fixture_project "$FIXTURE_BACKEND" "$FIXTURE_VARIANT")"
REPO="standard"
ENGINE="${ENGINE:-podman}"
case "$ENGINE" in
    podman|docker) ;;
    *)
        echo "ENGINE must be podman or docker: got '$ENGINE'" >&2
        exit 1
        ;;
esac
# The download-on-demand repository per backend: repotype and
# default URL. Rpm and flatpak build against Tumbleweed; deb
# against the variant's Debian release main (trixie on
# the default variant, bookworm on debian12, sid on
# debian-unstable) in the <baseurl>/<dist>/<components>
# form the OBS guide documents for repotype deb; arch
# against the Arch core repository; apk against
# Alpine v3.20 main. The rpm/
# flatpak default is the content CDN serving the Tumbleweed
# repository directly: the public redirector picks mirrors
# whose connections time out or trickle (GitHub runner
# egress, and a local run that fetched 32 of 139 payload
# packages in five minutes), and the payload fetch then
# eats the whole tier budget. Content is checksum-verified
# by bs_dodup either way; DOD_URL overrides.
#
# A repository carries one download element, so a backend
# whose closure spans two sources gets an auxiliary project
# the main repository paths to, the shape upstream uses
# (path to OBS:Flatpak for flatpak, core+extra projects for
# arch): arch paths to an extra-repository download project
# (the core closure alone misses lmdb for krb5), flatpak
# paths to a runtime project building the corpus runtime
# packages (corpus/flatpak/runtime) against Tumbleweed,
# because no Tumbleweed repository carries
# org.freedesktop.Sdk-v24.08, and the rpm factory-i586 leg
# paths to an x86_64 Tumbleweed kernel project where a
# stub kernel-obs-build builds so the built binary
# exports to i586 under the stock ExportFilter, the
# vminstall the ports/i586 repository alone cannot
# provide (download-on-demand binaries do not cross
# the filter; stock Factory exports its built kernel
# across arches inside one project).
# The aux project name is single-sourced in corpus.sh
# (fixture_aux_project, per backend/variant identity);
# only the per-backend download and package shapes live
# here.
AUX_PROJECT="$(fixture_aux_project "$FIXTURE_BACKEND" "$FIXTURE_VARIANT")"
# The auxiliary download arch and export-target arches
# are corpus.sh decisions like the aux name: the rpm
# factory-i586 kernel auxiliary downloads x86_64 and
# names i586 as its export target, every other
# auxiliary shares the fixture arch and exports
# nothing.
AUX_ARCH="$(fixture_aux_arch "$FIXTURE_BACKEND" \
    "$FIXTURE_VARIANT" "$ARCH")"
AUX_EXPORT_ARCHES="$(fixture_aux_export_arches \
    "$FIXTURE_BACKEND" "$FIXTURE_VARIANT")"
# AUX_DOD_URL overrides only the arch auxiliary
# repository; other backends have no aux download of
# their own to override (the rpm factory-i586 kernel
# auxiliary serves the exact Tumbleweed repository)
# and ignore it rather than validating a stray value.
aux_dod_override="${AUX_DOD_URL:-}"
AUX_DOD_URL=""
AUX_PACKAGES=()
case "$FIXTURE_BACKEND" in
    arch)
        AUX_DOD_URL="${aux_dod_override:-https://geo.mirror.pkgbuild.com/extra/os/$ARCH/}"
        ;;
    rpm)
        if [ "$FIXTURE_VARIANT" = factory-i586 ]; then
            # The stub kernel builds in the auxiliary so a
            # built x86_64 binary exports to i586; the
            # download-on-demand kernel does not cross the
            # ExportFilter into the i586 pool.
            AUX_PACKAGES=(
                kernel-obs-build
            )
            # Exact by construction: the kernel auxiliary
            # is the x86_64 Tumbleweed repository, never
            # the AUX_DOD_URL override (arch only, above),
            # so no spelling is left to validate later.
            AUX_DOD_URL="$(variant_dod_url tumbleweed)"
        fi
        ;;
    flatpak)
        AUX_PACKAGES=(
            org.freedesktop.Sdk-v24.08
            org.freedesktop.Platform-v24.08
        )
        ;;
    productcompose)
        # The composer links built binaries from the
        # repository path projects; download-on-demand
        # metadata alone stages no content rpms. The
        # corpus content packages build in the
        # auxiliary project the main repository paths
        # to, as stock product content does.
        AUX_PACKAGES=(
            buildcrab-content
            buildcrab-extra-content
        )
        ;;
esac
aux_spec_path() {
    # $1 = auxiliary package; prints its corpus spec.
    case "$FIXTURE_BACKEND" in
        flatpak)
            printf '%s\n' "$SCRIPT_DIR/corpus/flatpak/runtime/$1.spec"
            ;;
        productcompose)
            printf '%s\n' "$SCRIPT_DIR/corpus/productcompose/content/$1.spec"
            ;;
        rpm)
            printf '%s\n' "$SCRIPT_DIR/corpus/kernel/$1.spec"
            ;;
        *)
            echo "auxiliary packages are not modelled for $FIXTURE_BACKEND; refusing" >&2
            return 1
            ;;
    esac
}
case "$FIXTURE_BACKEND" in
    rpm)
        REPOTYPE="rpmmd"
        DOD_URL="${DOD_URL:-$(variant_dod_url "$FIXTURE_VARIANT")}"
        ;;
    flatpak)
        REPOTYPE="rpmmd"
        DOD_URL="${DOD_URL:-$(variant_dod_url tumbleweed)}"
        ;;
    kiwi|docker|productcompose)
        # The variant is the repository identity: the
        # tumbleweed leg serves the x86_64 Tumbleweed
        # repository, the factory-aarch64 leg the
        # aarch64 ports repository, in the auxiliary
        # project the main repository paths to.
        REPOTYPE="rpmmd"
        DOD_URL="${DOD_URL:-$(variant_dod_url "$FIXTURE_VARIANT")}"
        ;;
    preinstallimage)
        # The variant is the repository identity: the
        # tumbleweed leg serves the x86_64 Tumbleweed
        # repository, the factory-aarch64 leg the
        # aarch64 ports repository, in the single
        # rpm-shaped project (no auxiliary project).
        REPOTYPE="rpmmd"
        DOD_URL="${DOD_URL:-$(variant_dod_url "$FIXTURE_VARIANT")}"
        ;;
    deb)
        REPOTYPE="deb"
        if [ "$FIXTURE_VARIANT" = tumbleweed ]; then
            DOD_URL="${DOD_URL:-https://deb.debian.org/debian/trixie/main}"
        else
            DOD_URL="${DOD_URL:-$(variant_dod_url "$FIXTURE_VARIANT")}"
        fi
        ;;
    arch)
        REPOTYPE="arch"
        DOD_URL="${DOD_URL:-https://geo.mirror.pkgbuild.com/core/os/$ARCH/}"
        ;;
    apk)
        REPOTYPE="apk"
        ;;
esac
# The project _config: the maintained Tumbleweed config for
# rpm, the in-tree config for the other backends. Flatpak's
# is only the Type/BinaryType/Support lines: the Tumbleweed
# closure (flatpak-builder and the base system) is
# inherited through the repository path from the auxiliary
# runtime project's config, the shape upstream uses with
# OBS:Flatpak. Carrying the Tumbleweed config in both
# projects duplicates its singleton directives in the
# expanded buildconfig. FIXTURE_CONF overrides; a missing
# config fails closed naming the piece instead of
# provisioning a project the scheduler cannot build.
FIXTURE_CONF_ADDITIONS=""
case "$FIXTURE_BACKEND" in
    rpm)
        if [ "$FIXTURE_VARIANT" = leap ] \
            || [ "$FIXTURE_VARIANT" = leap-aarch64 ]; then
            # The Leap 16.0 project config, carried in-tree
            # (corpus/leap.conf): Leap has no maintained
            # fixture copy beside the Tumbleweed one. The
            # local additions ride in corpus/leap-local.conf,
            # appended at upload, so project-authored
            # commentary stays scanned while the upstream
            # copy is excluded; an explicit FIXTURE_CONF
            # override is the whole config, no additions.
            if [ -z "${FIXTURE_CONF:-}" ]; then
                FIXTURE_CONF="$SCRIPT_DIR/corpus/leap.conf"
                FIXTURE_CONF_ADDITIONS="$SCRIPT_DIR/corpus/leap-local.conf"
            fi
        else
            : "${TUMBLEWEED_CONF:?TUMBLEWEED_CONF must be set for the rpm backend}"
            FIXTURE_CONF="${FIXTURE_CONF:-$TUMBLEWEED_CONF}"
        fi
        ;;
    flatpak|kiwi|docker|productcompose)
        : "${TUMBLEWEED_CONF:?TUMBLEWEED_CONF must be set for the $FIXTURE_BACKEND backend}"
        FIXTURE_CONF="${FIXTURE_CONF:-$SCRIPT_DIR/corpus/$FIXTURE_BACKEND.conf}"
        ;;
    preinstallimage)
        : "${TUMBLEWEED_CONF:?TUMBLEWEED_CONF must be set for the preinstallimage backend}"
        FIXTURE_CONF="${FIXTURE_CONF:-$TUMBLEWEED_CONF}"
        ;;
    deb)
        # The config identity is the variant's release:
        # each deb leg carries its own config copy whose
        # release macros name that release, beside the
        # shared preinstall/support shape.
        case "$FIXTURE_VARIANT" in
            debian12) deb_conf=deb12.conf ;;
            debian-unstable) deb_conf=deb-unstable.conf ;;
            *) deb_conf=deb.conf ;;
        esac
        FIXTURE_CONF="${FIXTURE_CONF:-$SCRIPT_DIR/corpus/$deb_conf}"
        ;;
    *)
        FIXTURE_CONF="${FIXTURE_CONF:-$SCRIPT_DIR/corpus/$FIXTURE_BACKEND.conf}"
        ;;
esac
if [ ! -f "$FIXTURE_CONF" ] || [ ! -s "$FIXTURE_CONF" ]; then
    echo "fixture config for backend $FIXTURE_BACKEND not found or empty or not a regular file: $FIXTURE_CONF" >&2
    exit 1
fi
if [ -n "$FIXTURE_CONF_ADDITIONS" ] \
    && { [ ! -f "$FIXTURE_CONF_ADDITIONS" ] \
        || [ ! -s "$FIXTURE_CONF_ADDITIONS" ]; }; then
    echo "fixture config additions not found or empty or not a regular file: $FIXTURE_CONF_ADDITIONS" >&2
    exit 1
fi
if [ "$FIXTURE_BACKEND" = apk ]; then
    # Single source for the Alpine pin: the RepoURL in
    # the effective config (FIXTURE_CONF, resolved
    # above). An override diverging from it would
    # provision a download element at one Alpine
    # release and a _config naming another.
    APK_REPO_URL="$(sed -n 's/^RepoURL: //p' \
        "$FIXTURE_CONF")"
    case "$APK_REPO_URL" in
        "")
            echo "$FIXTURE_CONF carries no RepoURL" >&2
            exit 1
            ;;
        *"
"*)
            echo "$FIXTURE_CONF carries multiple RepoURL lines; DOD provisioning is single-repo" >&2
            exit 1
            ;;
    esac
    if [ -n "${DOD_URL:-}" ] && [ "$DOD_URL" != "$APK_REPO_URL" ]; then
        echo "DOD_URL diverges from $FIXTURE_CONF RepoURL: $DOD_URL" >&2
        exit 1
    fi
    DOD_URL="$APK_REPO_URL"
fi
# validate_repository_url <label> <url>: every operator
# repository URL interpolated into project XML (DOD_URL
# and the arch AUX_DOD_URL alike) passes the same guard:
# https with a path, and no quotes, angle brackets,
# ampersands, spaces, backslashes, or control
# characters, which would break or forge the document.
# Query and fragment carry no path: strip both before
# requiring one, or https://host?x=/trixie/ passes on
# the query's slash with an empty actual path. The
# allowlist is the URL character set a repository URL
# needs; the control check is explicit so no control
# spelling slips a character class.
validate_repository_url() {
    local label="$1" url="$2" url_path
    url_path="${url%%\?*}"
    url_path="${url_path%%#*}"
    case "$url_path" in
        https://*/*) ;;
        *)
            echo "$label must be an https URL with a path: got '$url'" >&2
            exit 1
            ;;
    esac
    case "$url" in
        *[!A-Za-z0-9:/?#@!\$\*+,._~%=-]*)
            echo "$label must not contain quotes, angle brackets, ampersands, spaces, or control characters: got '$url'" >&2
            exit 1
            ;;
    esac
    if LC_ALL=C grep -q '[[:cntrl:]]' < <(printf '%s' "$url"); then
        echo "$label must not contain quotes, angle brackets, ampersands, spaces, or control characters: got '$url'" >&2
        exit 1
    fi
}
validate_repository_url DOD_URL "$DOD_URL"
if [ -n "$AUX_DOD_URL" ]; then
    validate_repository_url AUX_DOD_URL "$AUX_DOD_URL"
fi
# The effective config and download repository must
# name the selected backend/variant identity: an
# override FIXTURE_CONF for another backend, or a
# DOD_URL for another distro/arch, would provision a
# fixture whose evidence is not the claimed entry's.
# config_identity_values <directive> <conf>: the
# lowercased values of directive lines, one per line.
# Leading whitespace trims before matching, as
# fixture_model strips it: an indented conflicting
# Type beside the expected one is still a second
# identity, not a conditional line to skip.
config_identity_values() {
    # shellcheck disable=SC2016 # awk program, not shell
    budget_run_bounded 30 awk -v directive="$1" '
        {
            trimmed = $0
            sub(/^[[:space:]]+/, "", trimmed)
            line = tolower(trimmed)
            if (index(line, directive ":") == 1) {
                value = substr(trimmed, length(directive) + 2)
                sub(/^[[:space:]]+/, "", value)
                sub(/[[:space:]]+$/, "", value)
                print tolower(value)
            }
        }' "$2"
}
# validate_config_identity <backend> <conf>: deb, arch,
# flatpak, kiwi, and apk configs carry exactly their
# backend's Type/BinaryType and no other; a second
# backend's lines beside the wanted ones are another
# identity, not a superset. The rpm and preinstallimage
# config is the maintained distro config (its Type lines
# are conditional or productcompose), so those backends
# refuse another backend's Type/BinaryType instead of
# requiring their own. The flatpak auxiliary runtime
# builds against the rpm config, so it validates under
# the same rpm rule.
validate_config_identity() {
    local want_type="" want_binary="" types binaries value
    if [ ! -f "$2" ] || [ ! -s "$2" ]; then
        echo "fixture config for backend $1 not found or empty or not a regular file: $2; refusing" >&2
        exit 1
    fi
    case "$1" in
        deb) want_type=dsc; want_binary=deb ;;
        arch) want_type=arch; want_binary=arch ;;
        flatpak) want_type=flatpak; want_binary=rpm ;;
        kiwi) want_type=kiwi; want_binary=rpm ;;
        docker) want_type=docker; want_binary=rpm ;;
        productcompose) want_type=productcompose; want_binary=rpm ;;
        apk) want_type=apk; want_binary=apk ;;
        rpm|preinstallimage) ;;
        *)
            echo "fixture config identity for unknown backend $1: $2; refusing" >&2
            exit 1
            ;;
    esac
    # Capture bounded-read failures explicitly: under
    # set -e a bare assignment exits on a read timeout
    # with no diagnostic, indistinguishable from a bad
    # identity. Name the path, directive, and status.
    local read_status=0
    types="$(config_identity_values type "$2")" \
        || read_status=$?
    if [ "$read_status" -ne 0 ]; then
        echo "fixture config identity read failed for directive 'Type' in $2 (status $read_status); refusing" >&2
        exit 1
    fi
    read_status=0
    binaries="$(config_identity_values binarytype "$2")" \
        || read_status=$?
    if [ "$read_status" -ne 0 ]; then
        echo "fixture config identity read failed for directive 'BinaryType' in $2 (status $read_status); refusing" >&2
        exit 1
    fi
    if [ -n "$want_type" ]; then
        if [ "$types" != "$want_type" ]; then
            echo "fixture config for backend $1 does not carry 'Type: $want_type' exactly: $2; refusing" >&2
            exit 1
        fi
        if [ "$binaries" != "$want_binary" ]; then
            echo "fixture config for backend $1 does not carry 'BinaryType: $want_binary' exactly: $2; refusing" >&2
            exit 1
        fi
        return 0
    fi
    while IFS= read -r value; do
        case "$value" in
            dsc|arch|flatpak|apk|deb)
                echo "fixture config for backend $1 carries another backend's 'Type: $value': $2; refusing" >&2
                exit 1
                ;;
        esac
    done <<< "$types"
    while IFS= read -r value; do
        case "$value" in
            deb|arch|apk|flatpak)
                echo "fixture config for backend $1 carries another backend's 'BinaryType: $value': $2; refusing" >&2
                exit 1
                ;;
        esac
    done <<< "$binaries"
}
# validate_dod_identity <backend> <url> <path-segment>
# [label] [forbidden-segments] [exact-tail]: the repository
# identity is a path segment, never a query/fragment
# substring, and dot segments (plain or encoded) must
# not walk the path to another distro under the
# wanted segment. A forbidden segment beside the
# wanted one is another identity in the same path and
# refuses the same way. The host is a mirror choice
# and carries no identity.
validate_dod_identity() {
    local label="${4:-DOD_URL}" url="$2" path segment
    # Strip query and fragment before splitting
    # authority from path: a slash inside either is
    # not a path separator, and a URL whose only
    # slash lives there has no path at all.
    url="${url%%\?*}"
    url="${url%%#*}"
    path="${url#https://}"
    case "$path" in
        */*) path="/${path#*/}" ;;
        *)
            echo "$label must be an https URL with a path: $2; refusing" >&2
            exit 1
            ;;
    esac
    case "/$path/" in
        */../*|*/./*)
            echo "$label path must not contain dot segments: $2; refusing" >&2
            exit 1
            ;;
    esac
    # Encoded dots and separators (%2e, %2f, %5c, any
    # case) resolve on a decoding server to segments
    # this check never saw: trixie/..%2fbookworm is
    # another release wearing the wanted segment.
    case "$path" in
        *%2[eEfF]*|*%5[cC]*)
            echo "$label path must not contain encoded dots or separators: $2; refusing" >&2
            exit 1
            ;;
    esac
    # Normalize the trailing path boundary: the wanted
    # segment ends in a slash, so .../core/os/x86_64
    # and .../core/os/x86_64/ name the same repository,
    # while x86_64-suffix still refuses (the appended
    # slash lands after the suffix, never after x86_64).
    case "$path" in
        */) ;;
        *) path="$path/" ;;
    esac
    if [ "${6:-}" = exact-tail ]; then
        # The wanted tail ends the path: a dist or
        # component segment after it, or another
        # release before it, is another repository
        # wearing the wanted tail.
        case "$path" in
            *"$3") ;;
            *)
                echo "$label does not name the $1 fixture repository ($3): $2; refusing" >&2
                exit 1
                ;;
        esac
    else
        case "$path" in
            *"$3"*) ;;
            *)
                echo "$label does not name the $1 fixture repository ($3): $2; refusing" >&2
                exit 1
                ;;
        esac
    fi
    # shellcheck disable=SC2086 # space-separated segment list
    for segment in ${5:-}; do
        case "$path" in
            *"/$segment/"*)
                echo "$label does not name the $1 fixture repository ($3): $2 carries the $segment segment; refusing" >&2
                exit 1
                ;;
        esac
    done
}
validate_fixture_config_identity() {
    local want_url="" forbidden_segments="" exact_tail=""
    case "$FIXTURE_BACKEND" in
        deb)
            # The repository tail is the variant's own
            # release main, exact at the path end:
            # trixie on the default variant, bookworm
            # on debian12, sid on debian-unstable. A
            # suffixed suite, another component, or a
            # second release segment is another
            # repository identity and refuses.
            local deb_segment
            case "$FIXTURE_VARIANT" in
                tumbleweed) deb_segment=trixie ;;
                debian12) deb_segment=bookworm ;;
                debian-unstable) deb_segment=sid ;;
                *)
                    echo "FIXTURE_VARIANT $FIXTURE_VARIANT is not a modelled variant for backend deb; refusing" >&2
                    exit 1
                    ;;
            esac
            want_url="/$deb_segment/main/"
            exact_tail=exact-tail
            # Exact tail alone lets a second release
            # ride before it (trixie/bookworm/main):
            # every other release/suite segment, and
            # every suffixed suite, beside the tail
            # refuses the same way.
            local other_segment suffix
            for other_segment in stretch buster bullseye bookworm \
                    trixie forky sid testing unstable \
                    stable oldstable oldoldstable experimental; do
                for suffix in "" -backports -updates -proposed-updates \
                        -security; do
                    if [ "$other_segment$suffix" \
                            != "$deb_segment" ]; then
                        forbidden_segments="${forbidden_segments:+$forbidden_segments }$other_segment$suffix"
                    fi
                done
            done
            ;;
        arch) want_url=/core/os/"$ARCH"/ ;;
        flatpak) want_url=/tumbleweed/repo/oss/ ;;
        apk) want_url=/v3.20/main/"$ARCH"/ ;;
    esac
    validate_config_identity "$FIXTURE_BACKEND" "$FIXTURE_CONF"
    if [ "$FIXTURE_BACKEND" = rpm ] \
        || [ "$FIXTURE_BACKEND" = preinstallimage ]; then
        # The rpm-shaped variant is one identity: a DOD_URL
        # override naming another variant's repository,
        # or a FIXTURE_CONF override whose suse_version
        # names another variant, would provision a
        # project advertising one distro backed by
        # another distro's index and config. The variant
        # repository is exact (variant_dod_url is the
        # one decision), unlike the segment identity
        # above: the factory-aarch64 repository contains
        # the tumbleweed segment, so a segment check
        # cannot tell the rpm variants apart.
        if [ "$DOD_URL" != "$(variant_dod_url "$FIXTURE_VARIANT")" ]; then
            echo "DOD_URL $DOD_URL diverges from FIXTURE_VARIANT $FIXTURE_VARIANT repository; refusing" >&2
            exit 1
        fi
        local variant_suse_version
        case "$FIXTURE_VARIANT" in
            leap|leap-aarch64) variant_suse_version=1600 ;;
            *) variant_suse_version=1699 ;;
        esac
        # Every suse_version definition, in either
        # spelling, must name the variant: a second
        # differing definition beside the wanted one is
        # another identity, and the effective value is
        # the last one. Bounded like the config-identity
        # reads above: a read failure is its own refusal,
        # never conflated with a wrong suse_version.
        local suse_values suse_status=0 suse_value
        # shellcheck disable=SC2016 # awk program, not shell
        suse_values="$(budget_run_bounded 30 awk '
            $1 == "%suse_version" {
                print (NF == 2 && $2 ~ /^[0-9]+$/) ? $2 : "invalid"
            }
            ($1 == "%define" || $1 == "%global") \
                && $2 == "suse_version" {
                print (NF == 3 && $3 ~ /^[0-9]+$/) ? $3 : "invalid"
            }
            ($1 == "%define" || $1 == "%global" \
                || $1 == "%undefine") \
                && $2 ~ /^suse_version\(/ { print "invalid" }
            $1 == "%undefine" && $2 == "suse_version" {
                print "invalid"
            }
            $1 ~ /^%suse_version\(/ { print "invalid" }
        ' "$FIXTURE_CONF")" || suse_status=$?
        if [ "$suse_status" -ne 0 ]; then
            echo "fixture config identity read failed for directive 'suse_version' in $FIXTURE_CONF (status $suse_status); refusing" >&2
            exit 1
        fi
        if [ -z "$suse_values" ]; then
            echo "FIXTURE_CONF $FIXTURE_CONF carries no suse_version $variant_suse_version for FIXTURE_VARIANT $FIXTURE_VARIANT; refusing" >&2
            exit 1
        fi
        while IFS= read -r suse_value; do
            if [ "$suse_value" != "$variant_suse_version" ]; then
                echo "FIXTURE_CONF $FIXTURE_CONF carries suse_version $suse_value beside $variant_suse_version for FIXTURE_VARIANT $FIXTURE_VARIANT; refusing" >&2
                exit 1
            fi
        done <<< "$suse_values"
    elif [ "$FIXTURE_BACKEND" = kiwi ] \
        || [ "$FIXTURE_BACKEND" = docker ] \
        || [ "$FIXTURE_BACKEND" = productcompose ]; then
        # Exact like rpm: the factory-aarch64 ports
        # repository contains the tumbleweed segment, so
        # a segment check cannot tell the kiwi variants
        # apart; a DOD_URL override naming the other
        # variant's repository refuses.
        if [ "$DOD_URL" != "$(variant_dod_url "$FIXTURE_VARIANT")" ]; then
            echo "DOD_URL $DOD_URL diverges from FIXTURE_VARIANT $FIXTURE_VARIANT repository; refusing" >&2
            exit 1
        fi
    else
        validate_dod_identity "$FIXTURE_BACKEND" "$DOD_URL" \
            "$want_url" DOD_URL "$forbidden_segments" \
            "$exact_tail"
    fi
    if [ "$FIXTURE_BACKEND" = flatpak ] \
        || [ "$FIXTURE_BACKEND" = kiwi ] \
        || [ "$FIXTURE_BACKEND" = docker ] \
        || [ "$FIXTURE_BACKEND" = productcompose ]; then
        validate_config_identity rpm "$TUMBLEWEED_CONF"
    fi
    if [ -n "$AUX_DOD_URL" ] \
        && [ "$FIXTURE_BACKEND" = arch ]; then
        validate_dod_identity "$FIXTURE_BACKEND" \
            "$AUX_DOD_URL" "/extra/os/$ARCH/" AUX_DOD_URL
    fi
}
PACKAGES=()
# shellcheck disable=SC1091 # budget.sh beside this script
. "$SCRIPT_DIR/budget.sh"
if ! tier_packages "$FIXTURE_BACKEND" "$FIXTURE_TIER"; then
    echo "FIXTURE_TIER must be smoke, full, or real: got '$FIXTURE_TIER'" >&2
    exit 1
fi
# The payload proof waits on the first selected package's
# buildinfo: buildcrab-hello for the synthetic tiers, the
# first pinned package for the real tier.
PACKAGE="${PACKAGES[0]%%:*}"
require_fixture_file() {
    # $1 = path, $2 = owner label. Content is required,
    # not just presence: an empty or whitespace-only
    # file uploads and fails only downstream, after
    # partial provisioning.
    if [ ! -f "$1" ] || [ ! -r "$1" ] || [ ! -s "$1" ] \
        || ! budget_run_bounded 30 grep -qa '[^[:space:]]' "$1"; then
        echo "required fixture file for $2 is not a" \
            "readable regular file with content: $1" >&2
        exit 1
    fi
}
# ARCH already resolved and validated through
# validate_fixture_identity above; the arch guard below
# narrows the claimed arch entry to x86_64 on top of it.
# The claimed arch entry is x86_64 only, and its effective
# config must name that same identity: a foreign
# FIXTURE_ARCH or a FIXTURE_CONF override carrying another
# backend's Type/Binarytype would provision a project
# advertising one arch backed by another arch's index and
# config. The download URL identity is
# validate_fixture_config_identity's exact repository
# segment, not a second suffix check here.
if [ "$FIXTURE_BACKEND" = arch ]; then
    if [ "$ARCH" != x86_64 ]; then
        echo "FIXTURE_ARCH $ARCH is not the claimed arch entry arch x86_64; refusing" >&2
        exit 1
    fi
    # The identity rules live in the config validator
    # (fixture_model.arch_identity_problems), read once:
    # an unreadable config is its own refusal, distinct
    # from a config the validator judges and refuses, as
    # in validate_config_file. The bounded read needs a
    # deadline before budget_init below runs. This guard
    # runs before the fixture-model self-check below, so
    # the model is required and its arch-identity helper
    # probed both ways before first use: a missing or
    # stub model refuses naming the model, never as an
    # import traceback or a FIXTURE_CONF failure.
    if [ -z "${HARNESS_DEADLINE_EPOCH:-}" ]; then
        budget_init "$(tier_budget_seconds "$FIXTURE_TIER")" \
            || exit 1
    fi
    if ! budget_bound_seconds 30 > /dev/null; then
        echo "arch identity validation could not run" \
            "within the harness budget; refusing" >&2
        exit 1
    fi
    require_fixture_file "$SCRIPT_DIR/fixture_model.py" \
        "the fixture model"
    # The model preflight is bounded separately from the
    # config read: a stall importing or probing the model
    # refuses naming fixture_model.py, never as a config
    # that was never opened. The valid probe must return
    # the empty list exactly; a helper falling through
    # (None) on success is a malformed model, not a pass,
    # and the actual result is validated the same way
    # before it is iterated.
    if ! budget_run_bounded 30 python3 /dev/fd/3 \
        "$SCRIPT_DIR" 3<<'PYEOF'
import sys

sys.path.insert(0, sys.argv[1])
try:
    import fixture_model
except Exception as error:  # noqa: BLE001 - named refusal
    print(f"{sys.argv[1]}/fixture_model.py: could not "
          f"import fixture model: {error!r}",
          file=sys.stderr)
    sys.exit(4)


def problems_list(result):
    return type(result) is list and all(
        type(problem) is str for problem in result)


try:
    valid = fixture_model.arch_identity_problems(
        "Type: arch\n")
    conditional = fixture_model.arch_identity_problems(
        "%ifarch x86_64\nType: arch\n%endif\n")
    missing = fixture_model.arch_identity_problems(
        "Prefer: pkg\n")
    modelled = (
        problems_list(valid) and not valid
        and problems_list(conditional) and conditional
        and any("not unconditional" in problem
                for problem in conditional)
        and not any("carries no" in problem
                    for problem in conditional)
        and problems_list(missing) and missing
        and any("carries no" in problem
                for problem in missing))
except Exception:  # noqa: BLE001 - a raising model refuses
    modelled = False
if not modelled:
    sys.exit(4)
PYEOF
    then
        echo "fixture model does not model arch identity" \
            "whole: $SCRIPT_DIR/fixture_model.py; refusing" >&2
        exit 1
    fi
    arch_code=0
    budget_run_bounded 30 python3 /dev/fd/3 \
        "$SCRIPT_DIR" "$FIXTURE_CONF" 3<<'PYEOF' || arch_code=$?
import sys

try:
    with open(sys.argv[2], encoding="utf-8") as handle:
        text = handle.read()
except (OSError, UnicodeDecodeError) as error:
    print(f"{sys.argv[2]}: could not read config: "
          f"{error!r}", file=sys.stderr)
    sys.exit(2)
sys.path.insert(0, sys.argv[1])
try:
    import fixture_model
    problems = fixture_model.arch_identity_problems(text)
except Exception as error:  # noqa: BLE001 - named refusal
    print(f"{sys.argv[1]}/fixture_model.py: arch identity "
          f"judgement failed: {error!r}", file=sys.stderr)
    sys.exit(4)
if type(problems) is not list or not all(
        type(problem) is str for problem in problems):
    print(f"{sys.argv[1]}/fixture_model.py: arch identity "
          f"problems are not a list of strings: "
          f"{problems!r}", file=sys.stderr)
    sys.exit(4)
for problem in problems:
    print(f"{sys.argv[2]}: {problem}", file=sys.stderr)
sys.exit(3 if problems else 0)
PYEOF
    case "$arch_code" in
        0) ;;
        2)
            echo "FIXTURE_CONF could not be read:" \
                "$FIXTURE_CONF; refusing" >&2
            exit 1
            ;;
        3)
            echo "FIXTURE_CONF $FIXTURE_CONF is not a clean Type/Binarytype: arch proof; refusing" >&2
            exit 1
            ;;
        4)
            echo "fixture model does not model arch identity" \
                "whole: $SCRIPT_DIR/fixture_model.py; refusing" >&2
            exit 1
            ;;
        *)
            echo "arch identity validation failed" \
                "(exit $arch_code) for $FIXTURE_CONF with" \
                "fixture model" \
                "$SCRIPT_DIR/fixture_model.py; refusing" >&2
            exit 1
            ;;
    esac
fi
# The claimed flatpak entry is x86_64 only over the
# Tumbleweed base: a foreign FIXTURE_ARCH would provision
# a project advertising one base backed by another base's
# index. The download URL and config identities are
# validate_fixture_config_identity's exact repository
# segment and validate_config_identity's judgement, not
# second checks here.
if [ "$FIXTURE_BACKEND" = flatpak ]; then
    if [ "$ARCH" != x86_64 ]; then
        echo "FIXTURE_ARCH $ARCH is not the claimed flatpak entry arch x86_64; refusing" >&2
        exit 1
    fi
    # No raw Type grep here: validate_config_identity
    # already required exactly one trimmed Type: flatpak
    # and BinaryType: rpm, and a grep for the untrimmed
    # spelling would reject valid indented or
    # trailing-space overrides that validator accepts.
fi
# The kiwi and preinstallimage legs are unclaimed prep
# evidence modelled on one arch each: x86_64 on
# tumbleweed, aarch64 on factory-aarch64 (the
# arch-filtered EFI fixture shape the stock probe covers
# for both kiwi legs; the preinstallimage recipe shape
# is arch-neutral). A foreign FIXTURE_ARCH would
# provision a leg shape no fixture or stock probe
# covers, so it refuses by name instead of dual-running
# unjudged; validate_fixture_identity already narrows
# factory-aarch64 to aarch64, and these guards narrow
# the arch-orthogonal tumbleweed legs.
if [ "$FIXTURE_BACKEND" = kiwi ]; then
    case "$FIXTURE_VARIANT:$ARCH" in
        tumbleweed:x86_64|factory-aarch64:aarch64) ;;
        *)
            echo "FIXTURE_ARCH $ARCH is not the modelled kiwi $FIXTURE_VARIANT leg arch; refusing" >&2
            exit 1
            ;;
    esac
fi
if [ "$FIXTURE_BACKEND" = preinstallimage ]; then
    case "$FIXTURE_VARIANT:$ARCH" in
        tumbleweed:x86_64|factory-aarch64:aarch64) ;;
        *)
            echo "FIXTURE_ARCH $ARCH is not the modelled preinstallimage $FIXTURE_VARIANT leg arch; refusing" >&2
            exit 1
            ;;
    esac
fi
if [ "$FIXTURE_BACKEND" = docker ] \
    || [ "$FIXTURE_BACKEND" = productcompose ]; then
    case "$FIXTURE_VARIANT:$ARCH" in
        tumbleweed:x86_64|factory-aarch64:aarch64) ;;
        *)
            echo "FIXTURE_ARCH $ARCH is not the modelled $FIXTURE_BACKEND $FIXTURE_VARIANT leg arch; refusing" >&2
            exit 1
            ;;
    esac
fi
# Provision waits are tier-bounded and draw from the run's
# aggregate budget (budget.sh): smoke caps each at 300s, the
# full local tier keeps the cold-cache bounds. Overrides are
# still capped by the aggregate deadline.
case "$FIXTURE_TIER" in
    smoke) default_poll=300; default_dod=300; default_payload=600 ;;
    *) default_poll=900; default_dod=1200; default_payload=1200 ;;
esac
POLL_TIMEOUT_SECONDS="${FIXTURE_POLL_TIMEOUT_SECONDS:-$default_poll}"
DOD_RECHECK_TIMEOUT_SECONDS="${FIXTURE_DOD_RECHECK_TIMEOUT_SECONDS:-$default_dod}"
budget_positive_int FIXTURE_POLL_TIMEOUT_SECONDS "$POLL_TIMEOUT_SECONDS" 86400 || exit 1
budget_positive_int FIXTURE_DOD_RECHECK_TIMEOUT_SECONDS "$DOD_RECHECK_TIMEOUT_SECONDS" 86400 || exit 1
PAYLOAD_TIMEOUT_SECONDS="${FIXTURE_PAYLOAD_TIMEOUT_SECONDS:-$default_payload}"
budget_positive_int FIXTURE_PAYLOAD_TIMEOUT_SECONDS "$PAYLOAD_TIMEOUT_SECONDS" 86400 || exit 1
budget_init "$(tier_budget_seconds "$FIXTURE_TIER")" || exit 1
# A retained project from another tier's run still carries
# that tier's corpus when this tier provisions over it:
# those packages are known corpus, not non-corpus noise in
# the payload result. Name them as allowed so the payload
# proof scopes to the selected tier while completeness for
# the selected packages (and refusal of unknown packages)
# is retained.
selected_packages=("${PACKAGES[@]}")
retained_packages=()
for retained_tier in smoke full real; do
    if tier_packages "$FIXTURE_BACKEND" "$retained_tier"; then
        retained_packages+=("${PACKAGES[@]}")
    fi
done
DOD_ALLOWED_PACKAGES=""
for pkg in "${retained_packages[@]}"; do
    case " ${selected_packages[*]} $DOD_ALLOWED_PACKAGES " in
        *" $pkg "*) ;;
        *)
            DOD_ALLOWED_PACKAGES="${DOD_ALLOWED_PACKAGES:+$DOD_ALLOWED_PACKAGES }$pkg"
            ;;
    esac
done
# A multibuild flavor identity (package:flavor) also lists
# its source package in the result list; the base package
# is known corpus beside the flavor, selected or retained.
for pkg in "${selected_packages[@]}" $DOD_ALLOWED_PACKAGES; do
    case "$pkg" in
        *:*)
            base="${pkg%%:*}"
            case " ${selected_packages[*]} $DOD_ALLOWED_PACKAGES " in
                *" $base "*) ;;
                *) DOD_ALLOWED_PACKAGES="${DOD_ALLOWED_PACKAGES:+$DOD_ALLOWED_PACKAGES }$base" ;;
            esac
            ;;
    esac
done
PACKAGES=("${selected_packages[@]}")
# Runtime aggregate packages live in the main project
# beside the corpus; they are known fixture packages, not
# non-corpus noise in the payload result.
for pkg in ${AUX_PACKAGES[@]+"${AUX_PACKAGES[@]}"}; do
    if [ "$FIXTURE_BACKEND" = flatpak ]; then
        DOD_ALLOWED_PACKAGES="${DOD_ALLOWED_PACKAGES:+$DOD_ALLOWED_PACKAGES }$pkg"
    fi
done
export DOD_ALLOWED_PACKAGES
REAL_CORPUS_CACHE="${REAL_CORPUS_CACHE:-${HARNESS_STATE:-$HOME/scratch/buildcrab-obs-harness}/real-corpus}"
fixture_package_dir() {
    # $1 = base package; prints its corpus directory: a
    # package with sources beyond spec+changes keeps them
    # together under corpus/<short name>/, the rest sit
    # beside this script, a non-rpm synthetic package sits
    # under corpus/<backend>/<package>/, and a pinned real
    # package sits in the fetch cache under its backend
    # and variant. Preflight and upload share the lookup,
    # so they judge and send the same files.
    if real_package "$FIXTURE_BACKEND" "$1"; then
        printf '%s\n' "$REAL_CORPUS_CACHE/$FIXTURE_BACKEND-$FIXTURE_VARIANT/$1"
    elif [ "$FIXTURE_BACKEND" != rpm ]; then
        printf '%s\n' "$SCRIPT_DIR/corpus/$FIXTURE_BACKEND/$1"
    elif [ -d "$SCRIPT_DIR/corpus/${1#buildcrab-}" ]; then
        printf '%s\n' "$SCRIPT_DIR/corpus/${1#buildcrab-}"
    else
        printf '%s\n' "$SCRIPT_DIR"
    fi
}
# Every fixture file provision uploads is required,
# with its exact identity, before any PUT, modelled
# whole by the shared fixture_model validator: the
# project config follows the directive grammar; each
# selected package's spec parses under rpmspec as that
# package with no conditional or parse-time executable
# construct, and its changes carries a valid dated
# entry with a body; a _multibuild declaration exists
# exactly when flavor identities are selected and
# declares exactly those flavors. The shared XML model
# the evidence parsers judge with is required too, on
# every tier, probed in both directions and naming
# exactly the modelled arches the fixture arch must
# belong to.
# A missing, empty, or wrong declaration fails here
# with its path; it never uploads the base package and
# continues toward a build identity it never declared,
# and never partially provisions first.
# Every corpus file the upload loop would send is a
# required fixture file before the project is created,
# on every backend: a missing, empty, or unreadable
# source detected mid-upload (or only by the build)
# leaves a partial fixture behind. The non-rpm corpus
# files carry no spec identity check below, so this
# readable-with-content check is their preflight.
# The real tier's sources are fetched and digest-verified
# before any fixture file is judged or uploaded: a moved
# pin refuses here, never as a partial provision.
if [ "$FIXTURE_TIER" = real ]; then
    bash "$SCRIPT_DIR/fetch-real-corpus.sh" \
        "$REAL_CORPUS_CACHE/$FIXTURE_BACKEND-$FIXTURE_VARIANT" \
        "$FIXTURE_BACKEND" "$FIXTURE_VARIANT" \
        "${PACKAGES[@]}" || exit 1
fi
for pkg in "${PACKAGES[@]}"; do
    FILES=()
    package_files "$FIXTURE_BACKEND" "$pkg"
    for file in "${FILES[@]}"; do
        path="$(fixture_package_dir "${pkg%%:*}")/$file"
        require_fixture_file "$path" "$FIXTURE_BACKEND/$pkg"
    done
    if [ "$FIXTURE_BACKEND" = rpm ]; then
        require_fixture_file \
            "$(fixture_package_dir "${pkg%%:*}")/${pkg%%:*}.changes" \
            "$FIXTURE_BACKEND/$pkg"
    fi
done
# The one baselibs fixture selector: validation and upload
# share it, and the expected baselibs.conf line derives
# from the checked base, so the three cannot drift apart.
# The rpm fixture only: the deb corpus carries a package of
# the same name whose sibling is baselibs-deb.conf, already
# in its corpus.sh upload list, so a name-only selector
# refuses the whole deb full tier for a missing rpm config.
is_baselibs_package() {
    [ "$FIXTURE_BACKEND" = rpm ] && [ "$1" = buildcrab-baselibs ]
}
check_baselibs_conf() {
    # $1 = base package, $2 = its corpus directory. A
    # baselibs.conf is uploaded exactly for the baselibs
    # fixture, whose generation it drives, and its content
    # names the expected target and fixture whole, in the
    # prefixed package form stock mkbaselibs collects: the
    # prefixed bare form is silently dropped by stock, so
    # both arms could do nothing and agree. Missing or
    # wrong content there,
    # or a stray config beside any other package, refuses
    # before any PUT instead of silently skipping the
    # upload or sending it. The read draws from the
    # provisioning budget like every other fixture read,
    # and a read failure (unreadable, budget exhausted,
    # timed out) refuses naming the read, never as wrong
    # content. Preflight and upload share this check, so
    # they judge the same file.
    if is_baselibs_package "$1"; then
        if [ ! -e "$2/baselibs.conf" ] \
            && [ ! -L "$2/baselibs.conf" ]; then
            echo "missing baselibs.conf for $1 in $2; refusing to provision without it" >&2
            return 1
        fi
        if [ ! -f "$2/baselibs.conf" ]; then
            echo "baselibs.conf for $1 is not a regular file: $2/baselibs.conf" >&2
            return 1
        fi
        local conf conf_rc=0
        conf="$(budget_run_bounded 30 cat "$2/baselibs.conf")" \
            || conf_rc=$?
        if [ "$conf_rc" -ne 0 ]; then
            echo "could not read baselibs.conf for $1 (exit $conf_rc): $2/baselibs.conf" >&2
            return 1
        fi
        local expected="targettype 32bit package $1"
        if [ "$conf" != "$expected" ]; then
            echo "baselibs.conf for $1 does not name the expected target and fixture ($expected): $2/baselibs.conf" >&2
            return 1
        fi
    elif [ -e "$2/baselibs.conf" ] || [ -L "$2/baselibs.conf" ]; then
        echo "baselibs.conf beside $1 is not the baselibs fixture: $2/baselibs.conf" >&2
        return 1
    fi
}
require_fixture_file "$SCRIPT_DIR/fixture_model.py" \
    "the fixture model"
# The shared fixture-content validator is itself probed
# in both directions before it judges anything: a stub
# that accepts every spec, config, changes, arch set, or
# evidence model (or refuses the valid forms) fails here
# naming its path, never after partial provisioning.
if ! budget_run_bounded 30 python3 /dev/fd/3 \
    "$SCRIPT_DIR" "$FIXTURE_BACKEND" 3<<'PYEOF'
import sys
import types

sys.path.insert(0, sys.argv[1])
import fixture_model as fm


# The problems contract is a list of strings, empty for
# valid and non-empty for invalid, exactly: truthiness
# would accept a helper falling through (None) on
# success, which then raises TypeError where the actual
# result is iterated. Every probe below judges the
# exact shape, never truthiness.
def modelled_valid(result):
    return type(result) is list and not result


def modelled_invalid(result):
    return (type(result) is list and bool(result)
            and all(type(problem) is str
                    for problem in result))


# Spec identity is judged by rpmspec, which only the
# rpm and flatpak (auxiliary specs) backends upload
# specs for; deb/arch/apk provision no spec and need no
# rpm installation to judge their fixture.
if sys.argv[2] in ("rpm", "flatpak"):
    valid_spec = (
        "Name: pkg\nVersion: 1.0\nRelease: 1\nSummary: x\n"
        "License: MIT\n"
        "\n%description\nx\n")
    if not modelled_valid(
            fm.spec_problems(valid_spec, "pkg")):
        sys.exit(1)
    for good_spec in (
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec,
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec.replace(
                "Name: pkg", "Name: pkg%{?flavor:-%{flavor}}"),
            valid_spec.replace(
                "Summary:", "Epoch: 1\nSummary:"),
            valid_spec.replace(
                "Summary:",
                "ExcludeArch: s390x\nExclusiveArch: x86_64\n"
                "ExcludeOS: darwin\nExclusiveOS: linux\n"
                "BuildArch: noarch\nBuildRequires: python3-base\n"
                "Requires(pre): bash\nSummary:"),
            valid_spec.replace(
                "Summary: x", "Summary: 100%%"),
            valid_spec.replace(
                "%description\nx\n",
                "%description\nBuild fails in %build "
                "by design\nx\n"),
            valid_spec + "%package sub\nSummary: y\n"
            "%description sub\ny\n%files sub\n",
            valid_spec + "%package sub\nSummary: y\n"
            "Requires: %{name} = %{version}-%{release}\n"
            "%description sub\ny\n%files sub\n",
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%build\necho %{flavor}\n",
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%post\necho %{flavor}\n"
            "%triggerin -- pkg\necho %{flavor}\n",
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "%description\nx\n",
                "%description\nthe %{flavor} flavor\n"),
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%files\n/usr/share/%{flavor}\n",
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%changelog\n"
            "* Wed Dec 17 2025 Harness - 1.0-1\n"
            "- flavor %{flavor} here\n"):
        if not modelled_valid(
                fm.spec_problems(good_spec, "pkg")):
            sys.exit(1)
    for bad_spec in (
            "%if 0\nName: pkg\n%endif\nName: other\n"
            "Version: 1.0\nRelease: 1\nSummary: x\n"
            "\n%description\nx\n",
            valid_spec.replace(
                "Name: pkg\n", "Name: pkg\nName: other\n"),
            valid_spec.replace(
                "%description\nx\n",
                "%description\nName: other\n"),
            valid_spec.replace(
                "Version:", "name: other\nVersion:"),
            valid_spec.replace(
                "Version:", " Name: other\nVersion:"),
            valid_spec.replace(
                "Version:", "Name : other\nVersion:"),
            valid_spec.replace(
                "Summary:", "Epoch: banana\nSummary:"),
            valid_spec.replace(
                "Name: pkg",
                "Name: %{!?obs:pkg}%{?obs:other}"),
            valid_spec.replace(
                "Release: 1", "Release: 1%{?dist}"),
            valid_spec.replace(
                "Summary: x",
                "Summary: %{lua:print(\"x\")}"),
            valid_spec.replace(
                "Summary: x", "Summary: %(echo x)"),
            "%include /dev/null\n" + valid_spec,
            valid_spec.replace(
                "Name: pkg",
                "Name: pkg%{expand:%%{?obs:-other}}"),
            "%global cond %%{?obs:-other}\n"
            + valid_spec.replace(
                "Name: pkg", "Name: pkg%{cond}"),
            valid_spec.replace(
                "Release: 1", "Release: 1%?dist"),
            valid_spec.replace(
                "Release: 1",
                "Release: 1%{defined:dist}"),
            valid_spec.replace(
                "Summary: x",
                "Summary: %{expand:%%(echo x)}"),
            valid_spec.replace(
                "Summary: x",
                "Summary: %{nil}%include /dev/null"),
            valid_spec.replace(
                "Summary: x",
                'Summary: %{lua print("x")}'),
            valid_spec.replace(
                "Summary: x", 'Summary: %lua print("x")'),
            valid_spec.replace(
                "Name: pkg",
                'Name: pkg%{expr:1?"-other":""}'),
            "%{global:cond %%{?obs:-other}}\n"
            + valid_spec.replace(
                "Name: pkg", "Name: pkg%{cond}"),
            "%{load:/dev/null}\n" + valid_spec,
            valid_spec + "%package -n totally-other\n"
            "Summary: y\n%description -n totally-other\ny\n"
            "%files -n totally-other\n",
            valid_spec.replace(
                "Summary: x",
                "Summary: x %define flavor evil"),
            valid_spec.replace(
                "%description\nx\n",
                "%description\nx %define name other\n"),
            "%define flavor @BUILD_FLAVOR@\n"
            "%define flavor evil\n" + valid_spec,
            "%define flavor pkg\n" + valid_spec.replace(
                "Name: pkg", "Name: %{flavor}"),
            valid_spec.replace(
                "Name: pkg", "Name: pkg%{?flavor:-%{flavor}}"),
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec.replace(
                "Name: pkg", "Name: other%{?flavor:-%{flavor}}"),
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec.replace(
                "Name: pkg", "Name: pkg-%{flavor}"),
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec.replace(
                "Name: pkg", "Name: pkg%{?flavor}"),
            "%define flavor 9\n" + valid_spec.replace(
                "Version: 1.0", "Version: 1%{flavor}"),
            "%define flavor 9\n" + valid_spec.replace(
                "Version: 1.0", " version : 1%{flavor}"),
            "%define flavor 9\n" + valid_spec.replace(
                "Release: 1", "Release: %{flavor}"),
            "%define flavor 2\n" + valid_spec.replace(
                "Summary:", " epoch : %{flavor}\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:",
                "ExcludeArch: %{flavor}\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:",
                " excludearch : %{flavor}\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:",
                "ExclusiveArch: %{flavor}\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:", "ExcludeOS: %{flavor}\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:",
                "ExclusiveOS: %{flavor}\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:",
                "BuildArch: x86_64 %{flavor}\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:",
                "BuildArchitectures: x86_64 %{flavor}\n"
                "Summary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:",
                "BuildRequires: pkg-%{flavor}\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:",
                "Requires: pkg-%{flavor}\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:",
                " requires(pre) : pkg-%{flavor}\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:", "PreReq: pkg-%{flavor}\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:",
                "Provides: pkg-%{flavor}\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:",
                "Obsoletes: pkg-%{flavor} = 1.0\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:",
                "Conflicts: pkg-%{flavor}\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:",
                "Recommends: pkg-%{flavor}\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:",
                "Suggests: pkg-%{flavor}\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:",
                "Supplements: pkg-%{flavor}\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:",
                "Enhances: pkg-%{flavor}\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:",
                "BuildConflicts: pkg-%{flavor}\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:",
                "OrderWithRequires: pkg-%{flavor}\n"
                "Summary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:",
                "Source0: pkg-%{flavor}.tar.gz\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:", "Patch0: %{flavor}.patch\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary: x", "Summary: x %{flavor}"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "License: MIT", "License: %{flavor}"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:",
                "URL: https://example.invalid/%{flavor}\n"
                "Summary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:", "Group: %{flavor}\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:", "BuildRoot: %{flavor}\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:",
                " source0 : %{flavor}.tar.gz\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary: x",
                "Summary(fr): x %{flavor}\nSummary: x"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:",
                "Source0: %%%{flavor}.tar.gz\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "Summary:",
                "Source0: %flavor.tar.gz\nSummary:"),
            "%define flavor @BUILD_FLAVOR@\n# %{flavor}\n"
            + valid_spec,
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%package sub\nSummary: %{flavor}\n"
            "%description sub\ny\n%files sub\n",
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%package sub\nSummary: y\n"
            "Source0: %{flavor}\n"
            "%description sub\ny\n%files sub\n",
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "%description\nx\n",
                "%description\nSummary: %{flavor}\nx\n"),
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%changelog\n"
            "* Wed Dec 17 2025 Harness - 1.0-1\n- x\n"
            "Summary: %{flavor}\n",
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%triggerin -- pkg-%{flavor}\necho hi\n",
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%triggerun -- pkg-%{flavor}\necho hi\n",
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%filetriggerin -- /%{flavor}\necho hi\n",
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%transfiletriggerin -- /%{flavor}\necho hi\n",
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%post -p /bin/%{flavor}\necho hi\n",
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%post -p /bin/%flavor\necho hi\n",
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%verifyscript -p /bin/%{flavor}\necho hi\n",
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%files -f %{flavor}\n",
            "%define flavor extra\n" + valid_spec
            + "%package -n pkg-%{flavor}\nSummary: y\n"
            "%description -n pkg-extra\ny\n"
            "%files -n pkg-extra\n",
            "%define flavor sub\n" + valid_spec
            + "%package sub\nSummary: y\n"
            "%description %{flavor}\ny\n%files sub\n",
            "%define flavor sub\n" + valid_spec
            + "%package sub\nSummary: y\n"
            "%description sub\ny\n%files %{flavor}\n",
            "%define flavor extra\n" + valid_spec
            + "%package -n pkg-extra\nSummary: y\n"
            "%description -n pkg-extra\ny\n"
            "%files -n pkg-%{flavor}\n",
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%prep %{flavor}\necho hi\n",
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%build %{flavor}\necho hi\n",
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%changelog %{flavor}\n"
            "* Wed Dec 17 2025 Harness - 1.0-1\n- x\n",
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%files\n%doc %{flavor}\n",
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%files\n%license %{flavor}\n",
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%files\n%config /etc/%{flavor}\n",
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%files\n%dir /%{flavor}\n",
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%files\n%attr(0644,root,root) /%{flavor}\n",
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%files\n%attr(-,-,%{flavor}) /x\n",
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%files\n%defattr(-,root,%{flavor})\n",
            "%define flavor @BUILD_FLAVOR@\n" + valid_spec
            + "%build\n%doc %{flavor}\n",
            "%define flavor @BUILD_FLAVOR@\n"
            + valid_spec.replace(
                "%description\nx\n",
                "%description\n%doc %{flavor}\nx\n"),
            valid_spec + "%package sub\nSummary: y\n"
            "Version: %{version}\n"
            "%description sub\ny\n%files sub\n",
            "%define flavor 9\n" + valid_spec.replace(
                "%description\nx\n",
                "%description\nVersion: %{flavor}\nx\n"),
            valid_spec.replace(
                "Version: 1.0", "Version: 1%%0"),
            valid_spec.replace(
                "Summary: x",
                "Summary: x %package -n totally-other"),
            valid_spec.replace(
                "Summary: x", "Summary: x %description"),
            "Name: pkg\n"):
        if not modelled_invalid(
                fm.spec_problems(bad_spec, "pkg")):
            sys.exit(1)
    # Literal substitution tokens refuse in the same
    # metadata positions as the flavor macro, for both
    # tokens recipe substitution replaces; the exact
    # %define flavor @BUILD_FLAVOR@ line beside them
    # stays exempt, and plain body and free-text lines
    # keep the literal token as content.
    for token in ("@BUILD_FLAVOR@", "@OBS_PACKAGE@"):
        for good_spec in (
                "%define flavor @BUILD_FLAVOR@\n" + valid_spec
                + "%build\necho " + token + "\n",
                "%define flavor @BUILD_FLAVOR@\n" + valid_spec
                + "%post\necho " + token + "\n",
                "%define flavor @BUILD_FLAVOR@\n"
                + valid_spec.replace(
                    "%description\nx\n",
                    "%description\nthe " + token + " token\n"),
                "%define flavor @BUILD_FLAVOR@\n" + valid_spec
                + "%files\n/usr/share/" + token + "\n",
                "%define flavor @BUILD_FLAVOR@\n" + valid_spec
                + "%changelog\n"
                "* Wed Dec 17 2025 Harness - 1.0-1\n"
                "- token " + token + " here\n"):
            if not modelled_valid(
                fm.spec_problems(good_spec, "pkg")):
                sys.exit(1)
        for bad_spec in (
                "%define flavor @BUILD_FLAVOR@\n"
                + valid_spec.replace(
                    "Summary: x", "Summary: x " + token),
                "%define flavor @BUILD_FLAVOR@\n"
                + valid_spec.replace(
                    "Name: pkg", "Name: pkg-" + token),
                "%define flavor @BUILD_FLAVOR@\n"
                + valid_spec.replace(
                    "Summary:",
                    "Source0: pkg-" + token + ".tar.gz\nSummary:"),
                "%define flavor @BUILD_FLAVOR@\n"
                + valid_spec.replace(
                    "Summary:",
                    "Requires: pkg-" + token + "\nSummary:"),
                "%define flavor @BUILD_FLAVOR@\n"
                + valid_spec.replace(
                    "Summary:",
                    "ExclusiveArch: " + token + "\nSummary:"),
                "%define flavor @BUILD_FLAVOR@\n# " + token + "\n"
                + valid_spec,
                "%define flavor @BUILD_FLAVOR@\n" + valid_spec
                + "%triggerin -- pkg-" + token + "\necho hi\n",
                "%define flavor @BUILD_FLAVOR@\n" + valid_spec
                + "%post -p /bin/" + token + "\necho hi\n",
                "%define flavor @BUILD_FLAVOR@\n" + valid_spec
                + "%files -f " + token + "\n",
                "%define flavor @BUILD_FLAVOR@\n" + valid_spec
                + "%package -n pkg-" + token + "\nSummary: y\n"
                "%description -n pkg-extra\ny\n"
                "%files -n pkg-extra\n",
                "%define flavor @BUILD_FLAVOR@\n" + valid_spec
                + "%package sub\nSummary: " + token + "\n"
                "%description sub\ny\n%files sub\n",
                "%define flavor @BUILD_FLAVOR@\n" + valid_spec
                + "%package sub\nSummary: y\n"
                "Source0: " + token + "\n"
                "%description sub\ny\n%files sub\n",
                "%define flavor @BUILD_FLAVOR@\n" + valid_spec
                + "%package sub\nSummary: y\n" + token + "\n"
                "%description sub\ny\n%files sub\n",
                "%define flavor @BUILD_FLAVOR@\n"
                + valid_spec.replace(
                    "%description\nx\n",
                    "%description\nSummary: " + token + "\nx\n"),
                "%define flavor @BUILD_FLAVOR@\n" + valid_spec
                + "%files\n%doc " + token + "\n",
                "%define flavor @BUILD_FLAVOR@\n" + valid_spec
                + "%build " + token + "\necho hi\n"):
            if not modelled_invalid(
                fm.spec_problems(bad_spec, "pkg")):
                sys.exit(1)
    for bad_spec in (
            "%define flavor @OBS_PACKAGE@\n" + valid_spec,
            "%define flavor x@BUILD_FLAVOR@\n" + valid_spec,
            "%define flavor @BUILD_FLAVOR@-extra\n" + valid_spec,
            "%define flavor @OBS_PACKAGE@-extra\n" + valid_spec):
        if not modelled_invalid(
                fm.spec_problems(bad_spec, "pkg")):
            sys.exit(1)
valid_changes = (
    "---\nWed Dec 17 12:00:00 UTC 2025 - Harness\n"
    "\n- corpus package\n")
if not modelled_valid(fm.changes_problems(valid_changes)):
    sys.exit(1)
if not modelled_invalid(fm.changes_problems(
        "---\nWed Feb 99 99:99:99 UTC 2025 - Nobody\n")):
    sys.exit(1)
if not modelled_invalid(fm.changes_problems(
        "---\nWed Dec 17 12:00:00 BANANA 2025 - Harness\n"
        "\n- corpus package\n")):
    sys.exit(1)
if not modelled_valid(fm.config_problems(
        "Macros:\n%define _x 1\n:Macros\n")):
    sys.exit(1)
if not modelled_valid(
        fm.config_problems("Prefer: pkg\n")):
    sys.exit(1)
for bad_config in ("garbage!!! not a directive\n",
                   "# only a comment\n",
                   "Arch: banana\n",
                   "Prefer: !!! ###\n",
                   "Macros:\n%define _x 1\n",
                   "%if\nPrefer: pkg\n%endif\n",
                   "%if 1\nPrefer: a\n%else\nPrefer: b\n"
                   "%else\nPrefer: c\n%endif\n"):
    if not modelled_invalid(fm.config_problems(bad_config)):
        sys.exit(1)
if fm.validated_arches(fm.MODELLED_ARCHES) is None:
    sys.exit(1)
if fm.validated_arches(sorted(fm.MODELLED_ARCHES)) is None:
    sys.exit(1)
for bad_arches in ("x86_64",
                   set(fm.MODELLED_ARCHES) | {"banana"},
                   set(fm.MODELLED_ARCHES) | {"src"},
                   set(fm.MODELLED_ARCHES) - {"noarch"}):
    if fm.validated_arches(bad_arches) is not None:
        sys.exit(1)
accept_all = types.SimpleNamespace(
    ARCHES=set(fm.MODELLED_ARCHES),
    parse_xml_document=lambda data: (object(), None),
    dod_waiting=lambda root, packages, expect,
    allowed=(): [],
    buildinfo_modelled=lambda root, expect: True)
if not modelled_invalid(
        fm.model_problems(accept_all, "x86_64")):
    sys.exit(1)
inverse = types.SimpleNamespace(
    ARCHES=set(fm.MODELLED_ARCHES),
    parse_xml_document=lambda data: (
        (None, "malformed") if data == b"<resultlist>"
        else (object(), None)),
    dod_waiting=lambda root, packages, expect,
    allowed=(): ["always waiting"],
    buildinfo_modelled=lambda root, expect: False)
if not modelled_invalid(
        fm.model_problems(inverse, "x86_64")):
    sys.exit(1)
PYEOF
then
    echo "fixture model does not model fixture content" \
        "whole: $SCRIPT_DIR/fixture_model.py" >&2
    exit 1
fi
# validate_config_file <path> <label>: the config at
# <path> is a modelled project config whole
# (fixture_model.config_problems), or provision fails
# naming it before any PUT. The main config, the
# Tumbleweed source the auxiliary config reduces, and
# the reduced auxiliary config itself all judge here:
# an unmatched Macros: in the source drops the rest of
# the reduction, and the size cap alone never notices.
# The validator's problems print with the config path:
# a config carrying a modelled directive beside an
# unclosed Macros section is that problem, never a
# config with no directive. A read failure (invalid
# UTF-8, a vanished file) is its own refusal, distinct
# from a config the model judges and refuses.
validate_config_file() {
    require_fixture_file "$1" "$2"
    local config_code=0
    budget_run_bounded 30 python3 /dev/fd/3 \
        "$SCRIPT_DIR" "$1" 3<<'PYEOF' || config_code=$?
import sys

try:
    with open(sys.argv[2], encoding="utf-8") as handle:
        text = handle.read()
except (OSError, UnicodeDecodeError) as error:
    print(f"{sys.argv[2]}: could not read config: "
          f"{error!r}", file=sys.stderr)
    sys.exit(2)
sys.path.insert(0, sys.argv[1])
try:
    import fixture_model
    problems = fixture_model.config_problems(text)
except Exception as error:  # noqa: BLE001 - named refusal
    print(f"{sys.argv[1]}/fixture_model.py: config "
          f"judgement failed: {error!r}", file=sys.stderr)
    sys.exit(4)
if type(problems) is not list or not all(
        type(problem) is str for problem in problems):
    print(f"{sys.argv[1]}/fixture_model.py: config "
          f"problems are not a list of strings: "
          f"{problems!r}", file=sys.stderr)
    sys.exit(4)
for problem in problems:
    print(f"{sys.argv[2]}: {problem}", file=sys.stderr)
sys.exit(1 if problems else 0)
PYEOF
    case "$config_code" in
        0) ;;
        2)
            echo "$2 could not be read: $1" >&2
            exit 1
            ;;
        1)
            echo "$2 is not a modelled project config: $1" >&2
            exit 1
            ;;
        4)
            echo "fixture model does not model config" \
                "problems whole:" \
                "$SCRIPT_DIR/fixture_model.py; refusing" >&2
            exit 1
            ;;
        *)
            echo "$2 validation failed (exit $config_code)" \
                "for $1 with fixture model" \
                "$SCRIPT_DIR/fixture_model.py; refusing" >&2
            exit 1
            ;;
    esac
}
validate_config_file "$FIXTURE_CONF" "the project config"
if [ -n "$FIXTURE_CONF_ADDITIONS" ]; then
    validate_config_file "$FIXTURE_CONF_ADDITIONS" \
        "the project config additions"
fi
# Config/repository identity validates after the model
# self-check and config judgement above, so a broken
# fixture model refuses as itself and is never masked
# by an identity refusal on the config it would judge;
# still before any container or PUT work, with the
# budget bounding its config reads. The arch in the
# repository segment is the resolved identity arch:
# the arch defaults derive from it, and an override
# naming another arch's repository refuses, never
# provisions one identity under another.
validate_fixture_config_identity
# The deb leg's release is the variant's own: the
# effective config must carry that release's tuple
# whole, on
# unconditional logical lines. The identity rules live
# in the config validator
# (fixture_model.debian_identity_problems), as the
# arch proof does: Type/Binarytype/Repotype and the
# release macros inside a conditional (or a directive
# inside a Macros section) are not the config
# identity, and a conditional, parametric, differing,
# or undefine definition beside the proof refuses.
# The model helper is probed both ways before first
# use, so a missing or stub model refuses naming the
# model, never as a FIXTURE_CONF failure; an
# unreadable config is its own refusal, distinct from
# a config the validator judges and refuses.
if [ "$FIXTURE_BACKEND" = deb ]; then
    case "$FIXTURE_VARIANT" in
        debian12) deb_release=12 deb_release_version=1200 ;;
        debian-unstable) deb_release=14 deb_release_version=1400 ;;
        *) deb_release=13 deb_release_version=1300 ;;
    esac
    if ! budget_run_bounded 30 python3 /dev/fd/3 \
        "$SCRIPT_DIR" "$deb_release" \
        "$deb_release_version" 3<<'PYEOF'
import sys

sys.path.insert(0, sys.argv[1])
try:
    import fixture_model
except Exception as error:  # noqa: BLE001 - named refusal
    print(f"{sys.argv[1]}/fixture_model.py: could not "
          f"import fixture model: {error!r}",
          file=sys.stderr)
    sys.exit(4)


def problems_list(result):
    return type(result) is list and all(
        type(problem) is str for problem in result)


valid_text = (
    "Type: dsc\nBinarytype: deb\nRepotype: debian\n"
    f"%define debian {sys.argv[2]}\n"
    f"%define debian_version {sys.argv[3]}\n")
try:
    valid = fixture_model.debian_identity_problems(
        valid_text, sys.argv[2], sys.argv[3])
    conditional = fixture_model.debian_identity_problems(
        "%if 0\n" + valid_text + "%endif\n",
        sys.argv[2], sys.argv[3])
    missing = fixture_model.debian_identity_problems(
        "Prefer: pkg\n", sys.argv[2], sys.argv[3])
    modelled = (
        problems_list(valid) and not valid
        and problems_list(conditional) and conditional
        and any("not unconditional" in problem
                for problem in conditional)
        and not any("carries no" in problem
                    for problem in conditional)
        and problems_list(missing) and missing
        and any("carries no" in problem
                for problem in missing))
except Exception:  # noqa: BLE001 - a raising model refuses
    modelled = False
if not modelled:
    sys.exit(4)
PYEOF
    then
        echo "fixture model does not model debian identity whole: $SCRIPT_DIR/fixture_model.py; refusing" >&2
        exit 1
    fi
    deb_code=0
    budget_run_bounded 30 python3 /dev/fd/3 \
        "$SCRIPT_DIR" "$FIXTURE_CONF" "$deb_release" \
        "$deb_release_version" 3<<'PYEOF' || deb_code=$?
import sys

try:
    with open(sys.argv[2], encoding="utf-8") as handle:
        text = handle.read()
except (OSError, UnicodeDecodeError) as error:
    print(f"{sys.argv[2]}: could not read config: "
          f"{error!r}", file=sys.stderr)
    sys.exit(2)
sys.path.insert(0, sys.argv[1])
try:
    import fixture_model
    problems = fixture_model.debian_identity_problems(
        text, sys.argv[3], sys.argv[4])
except Exception as error:  # noqa: BLE001 - named refusal
    print(f"{sys.argv[1]}/fixture_model.py: debian identity "
          f"judgement failed: {error!r}", file=sys.stderr)
    sys.exit(4)
if type(problems) is not list or not all(
        type(problem) is str for problem in problems):
    print(f"{sys.argv[1]}/fixture_model.py: debian identity "
          f"problems are not a list of strings: "
          f"{problems!r}", file=sys.stderr)
    sys.exit(4)
for problem in problems:
    print(f"{sys.argv[2]}: {problem}", file=sys.stderr)
sys.exit(3 if problems else 0)
PYEOF
    case "$deb_code" in
        0) ;;
        2)
            echo "FIXTURE_CONF could not be read: $FIXTURE_CONF; refusing" >&2
            exit 1
            ;;
        3)
            echo "FIXTURE_CONF $FIXTURE_CONF is not a clean Debian $deb_release dsc tuple proof; refusing" >&2
            exit 1
            ;;
        4)
            echo "fixture model does not model debian identity whole: $SCRIPT_DIR/fixture_model.py; refusing" >&2
            exit 1
            ;;
        *)
            echo "debian identity validation failed (exit $deb_code) for $FIXTURE_CONF with fixture model $SCRIPT_DIR/fixture_model.py; refusing" >&2
            exit 1
            ;;
    esac
fi
if [ "${#AUX_PACKAGES[@]}" -gt 0 ]; then
    # The auxiliary package specs and the Tumbleweed
    # config they build against are fixture files like
    # the corpus: required, with exact identity, before
    # any PUT -- a missing auxiliary spec discovered after
    # the auxiliary project and config are written
    # leaves a partial fixture behind.
    validate_config_file "$TUMBLEWEED_CONF" \
        "the Tumbleweed config"
    for pkg in "${AUX_PACKAGES[@]}"; do
        runtime_spec="$(aux_spec_path "$pkg")" || exit 1
        require_fixture_file "$runtime_spec" "$pkg"
        runtime_code=0
        budget_run_bounded 30 python3 /dev/fd/3 \
            "$SCRIPT_DIR" "$pkg" "$runtime_spec" \
            3<<'PYEOF' || runtime_code=$?
import sys

try:
    with open(sys.argv[3], encoding="utf-8") as handle:
        text = handle.read()
except (OSError, UnicodeDecodeError) as error:
    print(f"{sys.argv[3]}: could not read spec: "
          f"{error!r}", file=sys.stderr)
    sys.exit(2)
sys.path.insert(0, sys.argv[1])
try:
    import fixture_model
    problems = fixture_model.spec_problems(text, sys.argv[2])
except Exception as error:  # noqa: BLE001 - named refusal
    print(f"{sys.argv[1]}/fixture_model.py: spec "
          f"judgement failed: {error!r}", file=sys.stderr)
    sys.exit(4)
if type(problems) is not list or not all(
        type(problem) is str for problem in problems):
    print(f"{sys.argv[1]}/fixture_model.py: spec "
          f"problems are not a list of strings: "
          f"{problems!r}", file=sys.stderr)
    sys.exit(4)
for problem in problems:
    print(f"{sys.argv[3]}: {problem}", file=sys.stderr)
sys.exit(1 if problems else 0)
PYEOF
        case "$runtime_code" in
            0) ;;
            2)
                echo "auxiliary spec could not be read: $runtime_spec" >&2
                exit 1
                ;;
            1)
                echo "auxiliary spec does not name package $pkg" \
                    "whole-document: $runtime_spec" >&2
                exit 1
                ;;
            4)
                echo "fixture model does not model spec" \
                    "problems whole:" \
                    "$SCRIPT_DIR/fixture_model.py; refusing" >&2
                exit 1
                ;;
            *)
                echo "auxiliary spec validation failed" \
                    "(exit $runtime_code) for $runtime_spec" \
                    "with fixture model" \
                    "$SCRIPT_DIR/fixture_model.py; refusing" >&2
                exit 1
                ;;
        esac
    done
fi
require_fixture_file "$SCRIPT_DIR/obs_model.py" "the harness model"
# Importable is not sufficient: the model must provide
# the evidence parsers provision judges with, name
# exactly the modelled arches the fixture arch belongs
# to, and answer both ways -- a modelled document
# accepted and ready, an unmodelled or waiting one
# refused -- or a wrong-content model (accept-all or
# inverse) fails only after every PUT.
obs_model_code=0
budget_run_bounded 30 python3 /dev/fd/3 \
    "$SCRIPT_DIR" "$ARCH" "$SCRIPT_DIR/obs_model.py" \
    3<<'PYEOF' || obs_model_code=$?
import sys

sys.path.insert(0, sys.argv[1])
try:
    import fixture_model
except Exception as error:  # noqa: BLE001 - named refusal
    print(f"{sys.argv[1]}/fixture_model.py: could not "
          f"import fixture model: {error!r}",
          file=sys.stderr)
    sys.exit(2)
try:
    import obs_model
except Exception as error:  # noqa: BLE001 - named refusal
    print(f"{sys.argv[3]}: could not import harness "
          f"model: {error!r}", file=sys.stderr)
    sys.exit(1)
try:
    problems = fixture_model.model_problems(
        obs_model, sys.argv[2])
except Exception as error:  # noqa: BLE001 - named refusal
    print(f"{sys.argv[1]}/fixture_model.py: model "
          f"judgement failed: {error!r}", file=sys.stderr)
    sys.exit(2)
if type(problems) is not list or not all(
        type(problem) is str for problem in problems):
    print(f"{sys.argv[1]}/fixture_model.py: model "
          f"problems are not a list of strings: "
          f"{problems!r}", file=sys.stderr)
    sys.exit(2)
for problem in problems:
    print(f"{sys.argv[3]}: {problem}", file=sys.stderr)
sys.exit(1 if problems else 0)
PYEOF
case "$obs_model_code" in
    0) ;;
    2)
        echo "fixture model does not model evidence-model" \
            "problems whole:" \
            "$SCRIPT_DIR/fixture_model.py; refusing" >&2
        exit 1
        ;;
    124)
        echo "harness model validation timed out for" \
            "arch $ARCH with fixture model" \
            "$SCRIPT_DIR/fixture_model.py and harness" \
            "model $SCRIPT_DIR/obs_model.py; refusing" >&2
        exit 1
        ;;
    *)
        echo "harness model does not provide the modelled" \
            "evidence parsers for arch $ARCH:" \
            "$SCRIPT_DIR/obs_model.py" >&2
        exit 1
        ;;
esac
# Spec/changes/_multibuild identity is the rpm corpus
# shape; the other backends' corpus files are
# readable-with-content checked whole above and
# content-checked by their own drift gates (make-dsc,
# check-srcinfo) and the comparator.
if [ "$FIXTURE_BACKEND" = rpm ]; then
    declare -A selected_flavors=()
    bases=()
    for pkg in "${PACKAGES[@]}"; do
        base="${pkg%%:*}"
        case " ${bases[*]} " in
            *" $base "*) ;;
            *) bases+=("$base") ;;
        esac
        if [ "$pkg" != "$base" ]; then
            selected_flavors["$base"]="${selected_flavors[$base]:-} ${pkg#*:}"
        fi
    done
    for base in "${bases[@]}"; do
        pkg_dir="$(fixture_package_dir "$base")"
        require_fixture_file "$pkg_dir/$base.spec" "$base"
        require_fixture_file "$pkg_dir/$base.changes" "$base"
        check_baselibs_conf "$base" "$pkg_dir" || exit 1
        # A real package's identity is its pinned source RPM
        # digest, verified at fetch; the cache marker must
        # still name that digest here, and the synthetic
        # spec model (no conditional constructs) does not
        # judge a real spec. The fixed .changes entry is
        # judged like every corpus package's.
        real_flag=0
        if real_package "$FIXTURE_BACKEND" "$base"; then
            real_flag=1
            if ! pins="$(real_pins "$FIXTURE_BACKEND" \
                    "$FIXTURE_VARIANT" "$base")"; then
                echo "real package $base has no pinned real sources on FIXTURE_VARIANT $FIXTURE_VARIANT; refusing" >&2
                exit 1
            fi
            pins_count="$(printf '%s\n' "$pins" | wc -l)"
            pinned_head=""
            if [ -f "$pkg_dir/.pinned" ]; then
                pinned_head="$(budget_run_bounded 30 head \
                    -n "$pins_count" "$pkg_dir/.pinned")" || {
                    echo "real package $base cache marker could not be read: $pkg_dir/.pinned; refusing" >&2
                    exit 1
                }
            fi
            if [ ! -f "$pkg_dir/.pinned" ] \
                || [ "$pinned_head" != "$pins" ]; then
                echo "real package $base cache does not name the pins: $pkg_dir/.pinned; refusing" >&2
                exit 1
            fi
        fi
        identity_code=0
        budget_run_bounded 30 python3 /dev/fd/3 \
            "$SCRIPT_DIR" "$base" "$pkg_dir/$base.spec" \
            "$pkg_dir/$base.changes" "$real_flag" 3<<'PYEOF' || identity_code=$?
import sys

base, spec_path, changes_path = sys.argv[2:5]
real_package = len(sys.argv) > 5 and sys.argv[5] == "1"
try:
    with open(spec_path, encoding="utf-8") as handle:
        spec = handle.read()
except (OSError, UnicodeDecodeError) as error:
    print(f"{spec_path}: could not read spec: "
          f"{error!r}", file=sys.stderr)
    sys.exit(4)
sys.path.insert(0, sys.argv[1])
try:
    import fixture_model
    problems = [] if real_package else \
        fixture_model.spec_problems(spec, base)
except Exception as error:  # noqa: BLE001 - named refusal
    print(f"{sys.argv[1]}/fixture_model.py: spec "
          f"judgement failed: {error!r}", file=sys.stderr)
    sys.exit(6)
if type(problems) is not list or not all(
        type(problem) is str for problem in problems):
    print(f"{sys.argv[1]}/fixture_model.py: spec "
          f"problems are not a list of strings: "
          f"{problems!r}", file=sys.stderr)
    sys.exit(6)
if problems:
    for problem in problems:
        print(f"{spec_path}: {problem}", file=sys.stderr)
    sys.exit(2)
try:
    with open(changes_path, encoding="utf-8") as handle:
        changes = handle.read()
except (OSError, UnicodeDecodeError) as error:
    print(f"{changes_path}: could not read changes: "
          f"{error!r}", file=sys.stderr)
    sys.exit(5)
try:
    problems = fixture_model.changes_problems(changes)
except Exception as error:  # noqa: BLE001 - named refusal
    print(f"{sys.argv[1]}/fixture_model.py: changes "
          f"judgement failed: {error!r}", file=sys.stderr)
    sys.exit(6)
if type(problems) is not list or not all(
        type(problem) is str for problem in problems):
    print(f"{sys.argv[1]}/fixture_model.py: changes "
          f"problems are not a list of strings: "
          f"{problems!r}", file=sys.stderr)
    sys.exit(6)
if problems:
    for problem in problems:
        print(f"{changes_path}: {problem}", file=sys.stderr)
    sys.exit(3)
PYEOF
        case "$identity_code" in
            0) ;;
            2)
                echo "spec does not name package $base" \
                    "whole-document:" \
                    "$pkg_dir/$base.spec" >&2
                exit 1
                ;;
            3)
                echo "changes carries no valid changelog" \
                    "entry for $base:" \
                    "$pkg_dir/$base.changes" >&2
                exit 1
                ;;
            4)
                echo "spec could not be read:" \
                    "$pkg_dir/$base.spec" >&2
                exit 1
                ;;
            5)
                echo "changes could not be read:" \
                    "$pkg_dir/$base.changes" >&2
                exit 1
                ;;
            6)
                echo "fixture model does not model fixture" \
                    "identity problems whole:" \
                    "$SCRIPT_DIR/fixture_model.py; refusing" >&2
                exit 1
                ;;
            *)
                echo "fixture identity check failed for $base" \
                    "(exit $identity_code) with fixture model" \
                    "$SCRIPT_DIR/fixture_model.py; refusing" >&2
                exit 1
                ;;
        esac
        multibuild_file="$pkg_dir/$base.multibuild"
        flavors="${selected_flavors[$base]:-}"
        if [ -z "$flavors" ]; then
            if [ -e "$multibuild_file" ] || [ -L "$multibuild_file" ]; then
                echo "_multibuild declares flavors no selected" \
                    "identity names for $base: $multibuild_file" >&2
                exit 1
            fi
            continue
        fi
        require_fixture_file "$multibuild_file" "$base"
        # Presence is not declaration: the _multibuild
        # document, modelled whole, declares exactly the
        # selected flavors -- no extra, duplicate, or
        # unmodelled construct beside them. The
        # validator's problems print with the path, and
        # a read failure is its own refusal.
        multibuild_code=0
        budget_run_bounded 30 python3 /dev/fd/3 \
            "$SCRIPT_DIR" "$multibuild_file" "$flavors" \
            3<<'PYEOF' || multibuild_code=$?
import sys

try:
    with open(sys.argv[2], "rb") as handle:
        data = handle.read()
except OSError as error:
    print(f"{sys.argv[2]}: could not read _multibuild: "
          f"{error!r}", file=sys.stderr)
    sys.exit(2)
sys.path.insert(0, sys.argv[1])
try:
    import fixture_model
except Exception as error:  # noqa: BLE001 - named refusal
    print(f"{sys.argv[1]}/fixture_model.py: could not "
          f"import fixture model: {error!r}",
          file=sys.stderr)
    sys.exit(4)
try:
    import obs_model
except Exception as error:  # noqa: BLE001 - named refusal
    print(f"{sys.argv[1]}/obs_model.py: could not import "
          f"harness model: {error!r}", file=sys.stderr)
    sys.exit(5)
try:
    problems = fixture_model.multibuild_problems(
        data, sys.argv[3].split(),
        obs_model.parse_xml_document)
except Exception as error:  # noqa: BLE001 - named refusal
    print(f"{sys.argv[1]}/fixture_model.py: _multibuild "
          f"judgement failed: {error!r}", file=sys.stderr)
    sys.exit(4)
if type(problems) is not list or not all(
        type(problem) is str for problem in problems):
    print(f"{sys.argv[1]}/fixture_model.py: _multibuild "
          f"problems are not a list of strings: "
          f"{problems!r}", file=sys.stderr)
    sys.exit(4)
for problem in problems:
    print(f"{sys.argv[2]}: {problem}", file=sys.stderr)
sys.exit(1 if problems else 0)
PYEOF
        case "$multibuild_code" in
            0) ;;
            2)
                echo "_multibuild could not be read:" \
                    "$multibuild_file" >&2
                exit 1
                ;;
            1)
                echo "_multibuild does not declare exactly the" \
                    "selected flavors$flavors for $base:" \
                    "$multibuild_file" >&2
                exit 1
                ;;
            4)
                echo "fixture model does not model _multibuild" \
                    "problems whole:" \
                    "$SCRIPT_DIR/fixture_model.py; refusing" >&2
                exit 1
                ;;
            5)
                echo "harness model could not be imported:" \
                    "$SCRIPT_DIR/obs_model.py; refusing" >&2
                exit 1
                ;;
            *)
                echo "_multibuild validation failed" \
                    "(exit $multibuild_code) for" \
                    "$multibuild_file with fixture model" \
                    "$SCRIPT_DIR/fixture_model.py; refusing" >&2
                exit 1
                ;;
        esac
    done
fi

# OBS development bootstrap admin (published dev default, ephemeral
# loopback instance only; never a real credential).
auth=(-u "Admin:opensuse")
dod_cookie="/srv/obs/build/$PROJECT/$REPO/$ARCH/:full/doddata.cookie"

reset_fixture_project() {
    # Delete a retained main fixture project before it is
    # recreated. Re-uploading the same sources into a
    # retained project advances every package revision, so
    # the sequential dual-run arms build at different
    # scheduler release incarnations; that incarnation is
    # embedded beyond names and metadata (the DWZ altlink
    # file name in debuginfo, whose CRC then changes the
    # main ELF debuglink), where no comparator
    # normalization can drop it without waiving payload
    # digests. A fresh project resets the revision counter
    # in each arm. The auxiliary project is retained: it
    # carries only the shared download/runtime closure the
    # main repository paths to, not corpus packages.
    local code
    code="$(curl_bounded 60 -sS "${auth[@]}" -o /dev/null \
        -w "%{http_code}" "$BASE_URL/source/$PROJECT")" || {
        echo "fixture project lookup failed for $PROJECT" >&2
        return 1
    }
    case "$code" in
        404) return 0 ;;
        200) ;;
        *)
            echo "fixture project lookup for $PROJECT returned HTTP $code" >&2
            return 1
            ;;
    esac
    echo "Deleting retained fixture project $PROJECT ..."
    curl_bounded 60 --fail-with-body -sS "${auth[@]}" \
        -X DELETE "$BASE_URL/source/$PROJECT?force=1" \
        >/dev/null || {
        echo "deleting retained fixture project $PROJECT failed" >&2
        return 1
    }
    code="$(curl_bounded 60 -sS "${auth[@]}" -o /dev/null \
        -w "%{http_code}" "$BASE_URL/source/$PROJECT")" || {
        echo "fixture project lookup after delete failed for $PROJECT" >&2
        return 1
    }
    if [ "$code" != 404 ]; then
        echo "fixture project $PROJECT still present after delete (HTTP $code)" >&2
        return 1
    fi
}

dod_cookie_proves_recheck() {
    # $1 = cookie epoch before provision (may be absent or
    # garbage), $2 = provision start epoch in the container,
    # $3 = cookie epoch now, $4 = recheck wait cap seconds.
    # Proof is a canonical numeric cookie stamped after
    # provision started (and after the previous stamp when
    # that was numeric), never merely a changed first field:
    # garbage, an unchanged stamp, and a far-future stamp
    # are absence of proof, not a recheck.
    local before="$1" created="$2" epoch="$3" cap="$4"
    budget_positive_int dod_cookie_created "$created" 9999999999 \
        2>/dev/null || return 1
    budget_positive_int dod_cookie_epoch "$epoch" 9999999999 \
        2>/dev/null || return 1
    budget_positive_int dod_cookie_cap "$cap" 2>/dev/null || return 1
    [ "$epoch" -gt "$created" ] || return 1
    # A stamp beyond the wait cap plus clock slack after
    # provision start is garbage, not a recheck time.
    [ "$epoch" -le $((created + cap + 300)) ] || return 1
    if budget_positive_int dod_cookie_before "$before" 9999999999 \
        2>/dev/null; then
        [ "$epoch" -gt "$before" ] || return 1
    fi
}

request_dod_recheck() {
    # $1 = project whose download-on-demand repository
    # bs_dodup must recheck. On a fixture rerun the
    # scheduler does not rewrite the doddata entry, and
    # bs_dodup only rescans its directory on startup or
    # when .changed appears, so a transient fetch
    # failure on a retained project recovers only when
    # a recheck is requested here. Both writes are
    # budget-bounded and best-effort: the wait that
    # calls this judges readiness, never the request.
    printf '%s\n' "$1/$REPO" | budget_run_bounded 10 \
        "$ENGINE" exec -i "$BACKEND_CONTAINER" \
        tee "/srv/obs/dods/${1//:/-}.recheck" \
        >/dev/null 2>&1 || true
    budget_run_bounded 10 "$ENGINE" exec \
        "$BACKEND_CONTAINER" touch /srv/obs/dods/.changed \
        >/dev/null 2>&1 || true
}

request_dod_rechecks() {
    # Every download-on-demand project this provision
    # depends on: the main project and, where the
    # closure spans two sources, the auxiliary project
    # (arch extra, flatpak runtime). A recheck naming
    # only the main project leaves a failed auxiliary
    # download unrecovered; for flatpak the main
    # repository is path-only and the auxiliary
    # download is the only one there is.
    request_dod_recheck "$PROJECT"
    if [ -n "$AUX_PROJECT" ]; then
        request_dod_recheck "$AUX_PROJECT"
    fi
}

dod_payload_state() {
    # Corpus packages as arguments, _result XML on stdin.
    # Prints the reasons the download-on-demand payload is
    # not ready and returns nonzero whenever it is not;
    # prints nothing and succeeds only on positive proof,
    # judged by the shared model in obs_model.py: a
    # complete result list naming every corpus package
    # exactly once (and no package beyond the retained
    # other-tier corpus in $DOD_ALLOWED_PACKAGES), each
    # result element carrying the expected
    # project/repository/arch identity ($PROJECT/$REPO/
    # $ARCH, threaded in unconditionally -- there is no
    # expectation-free parse), at least one package in a
    # state proving resolution happened, and no corpus
    # package blocked on the download in any details
    # element, however cased. Absence is never readiness,
    # and a status-only caller must not read a blocked
    # payload as ready. The parse draws from the aggregate
    # budget.
    budget_run_bounded 30 python3 /dev/fd/3 "$SCRIPT_DIR" \
        "${PROJECT:-}" "${REPO:-}" "${ARCH:-}" \
        "${DOD_ALLOWED_PACKAGES:-}" "$@" \
        3<<'PYEOF'
import sys

sys.path.insert(0, sys.argv[1])
import obs_model

expect = dict(
    project=sys.argv[2], repository=sys.argv[3],
    arch=sys.argv[4])
allowed = sys.argv[5].split()
packages = sys.argv[6:]
data = sys.stdin.buffer.read()
# The shared strict byte/construct model: UTF-8 only, no
# DOCTYPE, comment, processing instruction, CDATA, markup
# declaration or namespace construct is modelled evidence.
root, problem = obs_model.parse_xml_document(data)
if problem is not None:
    if type(problem) is str and "DOCTYPE" in problem:
        print("result lookup returned a DOCTYPE document")
    elif type(problem) is str and problem.startswith(
            "is not valid XML"):
        print("result lookup returned unparsable XML")
    else:
        print("result lookup returned an unmodelled document")
    sys.exit(1)
if root is None:
    print("result lookup returned an unmodelled document")
    sys.exit(1)
waiting = obs_model.dod_waiting(root, packages, expect, allowed)
# Exact shape, never truthiness: a malformed falsy
# non-None result is not payload-ready proof.
if type(waiting) is not list or not all(
        type(reason) is str for reason in waiting):
    print("result lookup returned an unmodelled document")
    sys.exit(1)
if waiting:
    print("; ".join(waiting))
    sys.exit(1)
PYEOF
}

aux_packages_state() {
    # Auxiliary packages as arguments, _result XML on
    # stdin. Prints why the auxiliary packages are not
    # built and returns nonzero whenever they are not;
    # prints nothing and succeeds only when every
    # expected package succeeded in the intended
    # project/repository/arch ($AUX_PROJECT/$REPO/
    # $AUX_ARCH -- the arch the auxiliary builds under,
    # x86_64 for the factory-i586 kernel auxiliary whose
    # corpus builds i586),
    # judged by the shared result model: compact XML
    # counts packages, not lines, and an unrelated
    # success never stands in for a missing package.
    # Returns 2 when an expected package failed (a
    # dispatched build failure is terminal), 1 while
    # waiting or on an unmodelled document.
    budget_run_bounded 30 python3 /dev/fd/3 "$SCRIPT_DIR" \
        "${AUX_PROJECT:-}" "${REPO:-}" "${AUX_ARCH:-$ARCH}" "$@" \
        3<<'PYEOF'
import sys

sys.path.insert(0, sys.argv[1])
import obs_model

expect = dict(
    project=sys.argv[2], repository=sys.argv[3],
    arch=sys.argv[4])
packages = sys.argv[5:]
data = sys.stdin.buffer.read()
root, problem = obs_model.parse_xml_document(data)
if problem is not None or root is None:
    print("result lookup returned an unmodelled document")
    sys.exit(1)
results = obs_model.result_modelled(root, expect)
if type(results) is not list or not results or not all(
        type(entry) is tuple and len(entry) == 2
        and type(entry[1]) is dict
        and all(type(status) is tuple and len(status) == 2
                and type(status[0]) is str
                for status in entry[1].values())
        for entry in results) or not packages \
        or len(set(packages)) != len(packages):
    print("result lookup returned an unmodelled document")
    sys.exit(1)
statuses = {}
for _attrs, result_statuses in results:
    statuses.update(result_statuses)
waiting = []
failed = False
for package in packages:
    entry = statuses.get(package)
    if entry is None:
        waiting.append(f"{package}: no status in result list")
    elif entry[0] == "failed":
        failed = True
        waiting.append(f"{package}: failed")
    elif entry[0] != "succeeded":
        waiting.append(f"{package}: {entry[0]}")
for package in statuses:
    if package not in packages:
        waiting.append(
            f"{package}: status for a non-auxiliary package")
if waiting:
    print("; ".join(waiting))
    sys.exit(2 if failed else 1)
PYEOF
}

# Temporary files (aux config, sccache config, buildinfo
# body) are removed on every exit path, failure
# included: a mktemp whose only removal is the
# success-path rm leaks on each failed provision. One
# EXIT trap covers all three, set before any is created
# and never replaced or cleared; the later assignments
# reuse it.
aux_conf=""
body_file=""
reason_file=""
config_tmp=""
cleanup_temp_files() {
    rm -f "$aux_conf" "$body_file" "$reason_file" "$config_tmp"
    if [ -n "$aux_conf" ]; then
        rm -f "$aux_conf.qemu" "$aux_conf.stripped"
    fi
}
trap cleanup_temp_files EXIT

created_at="$(budget_run_bounded 30 "$ENGINE" exec "$BACKEND_CONTAINER" date +%s)"
budget_positive_int container_date "$created_at" 9999999999 || exit 1
# shellcheck disable=SC2016 # awk field, no shell expansion
cookie_before="$(budget_run_bounded 30 "$ENGINE" exec "$BACKEND_CONTAINER" cat "$dod_cookie" 2>/dev/null | budget_run_bounded 10 awk '{print $1}' || true)"

# The auxiliary project first: the main repository paths to
# it, so it must exist (and, for flatpak, its runtime
# packages must have built) before the main buildinfo can
# resolve.
if [ -n "$AUX_PROJECT" ]; then
    # The auxiliary config is generated and validated
    # before any mutation: a reduction the model
    # refuses never reaches a created project.
    if [ "${#AUX_PACKAGES[@]}" -gt 0 ] \
        || [ "$FIXTURE_BACKEND" = kiwi ] \
        || [ "$FIXTURE_BACKEND" = docker ] \
        || [ "$FIXTURE_BACKEND" = productcompose ]; then
        # The auxiliary config is the Tumbleweed config
        # reduced to its top-level directives plus the
        # base closure: the main project inherits it
        # through the repository path, and the full
        # config's %if/Macros structure does not survive
        # that concatenation (duplicate singleton
        # directives, unclosed Macros block). The choice
        # resolution (Prefer/Conflict/Ignore) is the
        # maintained Tumbleweed set, not a local copy.
        # The distro identity macros are the exception:
        # they live in the source Macros sections, and
        # the auxiliary specs build with the engine, which
        # refuses a partial identity (the top-level
        # %define suse_version/is_opensuse without the
        # Macros %_vendor/%leap_version). Unconditional
        # identity assignments travel verbatim, in
        # section order, so a contradictory source
        # identity refuses in the engine instead of the
        # reduction laundering it into the modelled
        # shape; identity under a conditional, inside
        # the section or around it, does not travel.
        aux_conf="$(mktemp)"
        # The factory-i586 kernel auxiliary config is this
        # reduction plus the stock export line appended
        # below. RegistryURL is the one singleton the
        # reduction carries that the main config also
        # carries; concatenated through the repository
        # path it would duplicate, and the engine refuses
        # a duplicate RegistryURL instead of dropping a
        # URL. The buildconfig parser reads directive
        # names case-insensitively with leading whitespace
        # trimmed, so every spelling of the singleton
        # goes, not only the exact RegistryURL: form. The
        # drop is a whole logical directive here in the
        # reduction, where continuation bodies are already
        # judged: a continued RegistryURL drops its body
        # with it, and a body line spelling RegistryURL:
        # under another directive is that directive's
        # body, never a singleton to strip.
        strip_registryurl=0
        if [ "$FIXTURE_BACKEND" = rpm ] \
            && [ "$FIXTURE_VARIANT" = factory-i586 ]; then
            strip_registryurl=1
        fi
        # Output is byte-bounded inside awk: the config is
        # a maintained text file far under the cap, and an
        # unbounded reduction would fill the temp file (and
        # then the project _config) with whatever a wrong
        # or crafted TUMBLEWEED_CONF carries. Past the cap
        # awk refuses by name and the EXIT trap removes
        # the partial file; truncation is never uploaded.
        # shellcheck disable=SC2016 # awk field, no shell expansion
        budget_run_bounded 30 awk \
            -v strip_registryurl="$strip_registryurl" '
            function continues(line,   trimmed) {
                # The fixture model reading: trailing
                # whitespace after the backslash still
                # continues the line, so a body spelling
                # identity after "\   " defines nothing.
                trimmed = line
                sub(/[[:space:]]+$/, "", trimmed)
                return trimmed ~ /\\$/
            }
            function emit(line) {
                bytes += length(line) + 1
                if (bytes > 16777216) {
                    print "auxiliary config exceeds 16777216 bytes" > "/dev/stderr"
                    failed = 1
                    exit 1
                }
                print line
            }
            function is_registryurl(line,   trimmed) {
                trimmed = line
                sub(/^[[:space:]]+/, "", trimmed)
                return index(tolower(trimmed), \
                    "registryurl:") == 1
            }
            function collect(line) {
                bytes += length(line) + 1
                if (bytes > 16777216) {
                    print "auxiliary config exceeds 16777216 bytes" > "/dev/stderr"
                    failed = 1
                    exit 1
                }
                identity[++count] = line
            }
            # A trailing-backslash line carries its
            # continuation body with it (the fixture
            # model reading): body lines are never
            # re-read as identity, conditionals or section
            # markers, whatever they spell. Collected
            # identity keeps its body verbatim; a dropped
            # line drops its body; a top-level line emits
            # its body verbatim. Blank and # lines do not
            # continue.
            body {
                if (dropping) {
                    # Body of a dropped logical directive:
                    # it goes with its head, whatever it
                    # spells.
                } else if (inmacro && collecting)
                    collect($0)
                else if (!inmacro && depth == 0)
                    emit($0)
                body = (continues($0))
                if (!body) {
                    collecting = 0
                    dropping = 0
                }
                next
            }
            /^[[:space:]]*Macros:/ {
                inmacro = 1
                macro_outer = depth
                macro_depth = 0
                count = 0
                collecting = 0
                body = (continues($0))
                next
            }
            inmacro && /^[[:space:]]*:Macros/ {
                inmacro = 0
                if (count > 0) {
                    emit("Macros:")
                    for (i = 1; i <= count; i++)
                        print identity[i]
                    emit(":Macros")
                    count = 0
                }
                body = (continues($0))
                next
            }
            inmacro {
                body = (continues($0) && \
                    $0 !~ /^[[:space:]]*(#|$)/)
                if ($0 ~ /^[[:space:]]*%(if|ifarch|ifnarch)([[:space:]]|\()/) {
                    macro_depth++
                    next
                }
                if ($0 ~ /^[[:space:]]*%endif([[:space:]]|$)/) {
                    if (macro_depth > 0) macro_depth--
                    next
                }
                if (macro_outer == 0 && macro_depth == 0 && \
                    $0 ~ /^[[:space:]]*%((define|global|undefine|undef)[[:space:]]+)?(arch_linux|suse_version|is_opensuse|leap_version|_vendor|sle_version|fedora|rhel|distribution)([[:space:](]|$)/) {
                    collect($0)
                    collecting = body
                }
                next
            }
            /^[[:space:]]*%(if|ifarch|ifnarch)([[:space:]]|\()/ {
                depth++
                body = (continues($0))
                next
            }
            /^[[:space:]]*%endif/ {
                if (depth > 0) depth--
                body = (continues($0))
                next
            }
            depth > 0 {
                body = (continues($0) && \
                    $0 !~ /^[[:space:]]*(#|$)/)
                next
            }
            strip_registryurl && is_registryurl($0) {
                body = (continues($0) && \
                    $0 !~ /^[[:space:]]*(#|$)/)
                dropping = body
                next
            }
            {
                emit($0)
                body = (continues($0) && \
                    $0 !~ /^[[:space:]]*(#|$)/)
            }
            END { if (failed) exit 1 }
        ' "$TUMBLEWEED_CONF" > "$aux_conf"
        # The maintained config defines %qemu_tools under
        # an %ifarch the reduction drops, while its
        # top-level kiwi-image:iso Substitute references
        # the macro: carried verbatim, the scheduler
        # resolves a literal %qemu_tools dependency and
        # every iso-type kiwi package is unresolvable.
        # Define it for the fixture arch as the source
        # conditional does, only when the reduced config
        # still references it.
        if budget_run_bounded 30 grep -q '%qemu_tools' "$aux_conf"; then
            case "$ARCH" in
                x86_64|aarch64|ppc64le|s390x|riscv64)
                    qemu_tools='qemu-tools'
                    ;;
                *)
                    qemu_tools='%nil'
                    ;;
            esac
            # Top-level, before the Substitute referencing
            # it, as in the source config: inside the
            # Macros section the line lands in .rpmmacros,
            # where %global is a built-in and the build
            # fails on it, and the scheduler never expands
            # the Substitute from there.
            printf '%s\n' "%global qemu_tools $qemu_tools" \
                > "$aux_conf.qemu"
            budget_run_bounded 30 cat "$aux_conf" >> "$aux_conf.qemu"
            mv "$aux_conf.qemu" "$aux_conf"
        fi
        printf '%s\n' \
            'Preinstall: rpm' \
            'ExpandFlags: preinstallexpand' \
            'VMinstall: perl-base util-linux grep' \
            'Preinstall: shadow' \
            'Required: rpm-build' \
            'Support: aaa_base bash coreutils perl shadow util-linux' \
            'Support: brp-check-suse build-compare' \
            'Macros:' \
            '%_buildcrab_corpus 1' \
            ':Macros' >> "$aux_conf"
        validate_config_file "$aux_conf" \
            "the auxiliary config"
        # The reduced config must still name the modelled
        # identity whole: a source whose identity moved
        # under a conditional (or vanished) reduces to a
        # partial identity the engine refuses at build
        # time, after the project is written. Refuse
        # here, naming the source, before any PUT. Names
        # only: the engine judges the values.
        for identity_macro in suse_version is_opensuse _vendor; do
            # Continuation bodies do not count: an identity
            # spelling inside another macro's body defines
            # nothing, in the reduced config as in the
            # source.
            if ! awk -v name="$identity_macro" '
                function continues(line,   trimmed) {
                    trimmed = line
                    sub(/[[:space:]]+$/, "", trimmed)
                    return trimmed ~ /\\$/
                }
                body { body = continues($0); next }
                /^[[:space:]]*(#|$)/ { next }
                { body = continues($0) }
                $0 ~ "^[[:space:]]*%((define|global)[[:space:]]+)?" name "([[:space:]]|$)" {
                    found = 1
                }
                END { exit !found }
            ' "$aux_conf"; then
                echo "auxiliary config carries no $identity_macro identity from $TUMBLEWEED_CONF; refusing" >&2
                exit 1
            fi
        done
    fi
    if [ "$FIXTURE_BACKEND" = rpm ] \
        && [ "$FIXTURE_VARIANT" = factory-i586 ]; then
        # The kernel auxiliary config is the reduced
        # Tumbleweed config above (choice resolution and
        # closure that build the stub kernel in the
        # auxiliary, RegistryURL singleton already dropped
        # as a logical directive in the reduction) plus
        # the stock export line: a built x86_64 binary
        # crosses to the i586 export target the repository
        # names, download-on-demand binaries do not cross,
        # and nothing else crosses.
        printf '%s\n' \
            'ExportFilter: ^kernel-obs-build.*\.x86_64.rpm$ . i586' \
            >> "$aux_conf"
        validate_config_file "$aux_conf" \
            "the auxiliary config"
    fi
    echo "Creating auxiliary fixture project $AUX_PROJECT ..."
    aux_download=""
    if [ -n "$AUX_DOD_URL" ]; then
        aux_download="<download arch=\"$AUX_ARCH\" url=\"$AUX_DOD_URL\" repotype=\"$REPOTYPE\"/>"
    else
        aux_download="<download arch=\"$AUX_ARCH\" url=\"$DOD_URL\" repotype=\"$REPOTYPE\"/>"
    fi
    aux_arches="<arch>$AUX_ARCH</arch>"
    for export_arch in $AUX_EXPORT_ARCHES; do
        aux_arches="$aux_arches
    <arch>$export_arch</arch>"
    done
    curl_bounded 60 --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/xml' \
        --data-binary @- "$BASE_URL/source/$AUX_PROJECT/_meta" <<XML
<project name="$AUX_PROJECT">
  <title>buildcrab stage 2 harness auxiliary fixture</title>
  <description>Auxiliary source for the $FIXTURE_BACKEND fixture repository path.</description>
  <!-- Publishing stays enabled: the main repository path
       resolves against the auxiliary repository metadata
       the publisher generates. -->
  <repository name="$REPO">
    $aux_download
    $aux_arches
  </repository>
</project>
XML
    if [ -n "$aux_conf" ]; then
        curl_bounded 60 --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/octet-stream' \
            --data-binary @"$aux_conf" \
            "$BASE_URL/source/$AUX_PROJECT/_config"
        rm -f "$aux_conf"
        aux_conf=""
    fi
    if [ "${#AUX_PACKAGES[@]}" -gt 0 ]; then
        for pkg in "${AUX_PACKAGES[@]}"; do
            echo "Creating auxiliary fixture package $pkg ..."
            curl_bounded 60 --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/xml' \
                --data-binary @- "$BASE_URL/source/$AUX_PROJECT/$pkg/_meta" <<XML
<package name="$pkg" project="$AUX_PROJECT"><title>buildcrab harness corpus auxiliary</title><description>Corpus auxiliary package for the buildcrab OBS harness.</description></package>
XML
            curl_bounded 60 --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/octet-stream' \
                --data-binary @"$(aux_spec_path "$pkg")" \
                "$BASE_URL/source/$AUX_PROJECT/$pkg/$pkg.spec"
        done
        echo "Waiting for the auxiliary packages to build ..."
        aux_deadline="$(budget_deadline "$PAYLOAD_TIMEOUT_SECONDS")"
        BUDGET_WAIT_DEADLINE="$aux_deadline"
        aux_started=$SECONDS
        while true; do
            # The auxiliary download is this wait's
            # dependency: request its recheck inside
            # the bounded wait, so a transient fetch
            # failure on a retained auxiliary project
            # recovers here instead of polling to the
            # deadline. The main-project recheck below
            # is skipped for flatpak (path-only main
            # repository) and never names this project.
            request_dod_recheck "$AUX_PROJECT"
            # Arch-filtered: the kernel auxiliary also
            # names i586 as export target, and its result
            # list carries that arch beside the x86_64
            # build arch the packages succeed under.
            aux_state="$(curl_bounded 30 -fsS "${auth[@]}" \
                "$BASE_URL/build/$AUX_PROJECT/_result?repository=$REPO&arch=$AUX_ARCH" \
                2>/dev/null \
                | aux_packages_state "${AUX_PACKAGES[@]}")" \
                && aux_code=0 || aux_code=$?
            if [ "$aux_code" -eq 0 ]; then
                echo "Auxiliary packages built after $((SECONDS - aux_started))s."
                break
            fi
            # Broken/unresolvable is transient while the
            # auxiliary download-on-demand metadata lands;
            # only a dispatched build failure of an
            # expected package is terminal.
            if [ "$aux_code" -eq 2 ]; then
                echo "auxiliary package build failed: $aux_state" >&2
                exit 1
            fi
            if [ "$SECONDS" -ge "$aux_deadline" ]; then
                echo "auxiliary packages did not build within cap ${PAYLOAD_TIMEOUT_SECONDS}s: ${aux_state:-result lookup failed}" >&2
                exit 1
            fi
            budget_poll_sleep "$aux_deadline" 10 || true
        done
        unset BUDGET_WAIT_DEADLINE
    fi
fi

reset_fixture_project || exit 1
echo "Creating fixture project $PROJECT on $BASE_URL ..."
aux_path=""
main_download="<download arch=\"$ARCH\" url=\"$DOD_URL\" repotype=\"$REPOTYPE\"/>"
if [ -n "$AUX_PROJECT" ]; then
    aux_path="<path project=\"$AUX_PROJECT\" repository=\"$REPO\"/>"
fi
if [ "$FIXTURE_BACKEND" = flatpak ] \
    || [ "$FIXTURE_BACKEND" = kiwi ] \
    || [ "$FIXTURE_BACKEND" = docker ] \
    || [ "$FIXTURE_BACKEND" = productcompose ]; then
    # A repository carrying a download element resolves
    # against download-on-demand sources only; the built
    # runtime packages in the auxiliary project are
    # invisible beside it. The flatpak repository paths
    # to the auxiliary project alone, whose download
    # element carries the Tumbleweed closure and whose
    # built packages carry the runtimes.
    main_download=""
fi
curl_bounded 60 --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/xml' \
    --data-binary @- "$BASE_URL/source/$PROJECT/_meta" <<XML
<project name="$PROJECT">
  <title>buildcrab stage 2 harness fixture</title>
  <description>Download-on-demand repository for the $FIXTURE_BACKEND backend so the scheduler can resolve the base-system dep set and dispatch to the harness worker.</description>
  <!-- Signing/publishing are not part of the harness comparison;
       the dev signd key fails digest checks and would leave the
       package stuck in signing. Build results and binaries stay
       visible through the API with publish disabled. -->
  <publish>
    <disable/>
  </publish>
  <debuginfo>
    <enable repository="$REPO"/>
  </debuginfo>
  <repository name="$REPO">
    $aux_path
    $main_download
    <arch>$ARCH</arch>
  </repository>
</project>
XML

echo "Uploading fixture project config ..."
# Local config additions (the Leap variant) append to the
# carried config, and the sccache corpus package is
# provisioned the way a real project enables it: the
# project config selects the sccache type and scopes
# useccache to that package, so the scheduler adds the
# sccache dependency and the worker dispatch carries the
# cache flags (its spec refuses a compiler environment
# not naming sccache). Both appends ride the same
# assembled config; neither replaces the other. Scoped
# to tiers carrying the package, so other configs stay
# the plain carried config plus any variant additions.
config_file="$FIXTURE_CONF"
sccache_selected=0
case " ${PACKAGES[*]} " in
    *" buildcrab-sccache "*) sccache_selected=1 ;;
esac
config_ensure_newline() {
    # $1 = assembled config: one separator newline before
    # an append, exactly when the file does not end with
    # one. Bounded like every provision read, and a read
    # failure propagates instead of looking like a
    # trailing newline (command substitution strips a
    # trailing newline, so empty means the config
    # already ends with one, or is empty).
    local last_byte
    last_byte="$(budget_run_bounded 30 tail -c 1 "$1")" || exit 1
    if [ -n "$last_byte" ]; then
        printf '\n' >> "$1"
    fi
}
if [ -n "$FIXTURE_CONF_ADDITIONS" ] \
    || [ "$sccache_selected" -eq 1 ]; then
    config_tmp="$(mktemp)"
    budget_run_bounded 30 cat "$FIXTURE_CONF" > "$config_tmp"
    if [ -n "$FIXTURE_CONF_ADDITIONS" ]; then
        config_ensure_newline "$config_tmp"
        budget_run_bounded 30 cat "$FIXTURE_CONF_ADDITIONS" \
            >> "$config_tmp"
    fi
    if [ "$sccache_selected" -eq 1 ]; then
        config_ensure_newline "$config_tmp"
        printf '%s\n' \
            'BuildFlags: ccachetype:sccache' \
            'BuildFlags: useccache:buildcrab-sccache' \
            >> "$config_tmp"
    fi
    config_file="$config_tmp"
fi
curl_bounded 60 --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/octet-stream' \
    --data-binary @"$config_file" "$BASE_URL/source/$PROJECT/_config"
if [ -n "$config_tmp" ]; then
    rm -f "$config_tmp"
    config_tmp=""
fi

provision_fixture_package() {
    # $1 = corpus package: create it and upload its sources.
    # A flavor entry (package:flavor) is the OBS build
    # identity; the source package it provisions is the part
    # before the colon, carrying the spec, changes, and the
    # _multibuild file that declares the flavor. A corpus
    # package with sources beyond spec+changes keeps them
    # together under corpus/<short name>/; the rest sit
    # beside this script.
    local pkg="$1"
    local base="${pkg%%:*}"
    local pkg_dir
    pkg_dir="$(fixture_package_dir "$base")"
    check_baselibs_conf "$base" "$pkg_dir" || return 1
    echo "Creating fixture package $base ..."
    curl_bounded 60 --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/xml' \
        --data-binary @- "$BASE_URL/source/$PROJECT/$base/_meta" <<XML
<package name="$base" project="$PROJECT"><title>buildcrab harness corpus package</title><description>Corpus package for the buildcrab OBS harness.</description></package>
XML
    FILES=()
    package_files "$FIXTURE_BACKEND" "$base"
    for file in "${FILES[@]}"; do
        path="$pkg_dir/$file"
        if [ ! -f "$path" ]; then
            echo "corpus file missing for $FIXTURE_BACKEND/$base: $path" >&2
            exit 1
        fi
        if [ "$FIXTURE_BACKEND" = productcompose ] \
            && [ "$file" = "$base.productcompose" ]; then
            # The corpus recipe names both modelled leg
            # architectures; the composer links every
            # named architecture, so the uploaded recipe
            # names the leg arch only. Any other
            # architectures shape refuses instead of
            # uploading a recipe for another leg.
            local arch_tmp
            arch_tmp="$(mktemp)"
            if ! budget_run_bounded 30 awk \
                -v arch="$ARCH" '
                /^architectures: \[x86_64, aarch64\]$/ {
                    print "architectures: [" arch "]"
                    seen++
                    next
                }
                { print }
                END { if (seen != 1) exit 1 }
            ' "$path" > "$arch_tmp"; then
                rm -f "$arch_tmp"
                echo "productcompose corpus recipe $path does not carry the modelled architectures line; refusing" >&2
                exit 1
            fi
            path="$arch_tmp"
        fi
        if [ "$FIXTURE_BACKEND" = rpm ] \
            && [ "$file" = "_modulemd.yml" ]; then
            # The corpus sidecar names the x86_64 stream;
            # the stream arch is the leg arch the module
            # publishes for, so the uploaded sidecar names
            # it. Any other arch shape refuses instead of
            # uploading a stream for another leg.
            local arch_tmp
            arch_tmp="$(mktemp)"
            if ! budget_run_bounded 30 awk \
                -v arch="$ARCH" '
                /^  arch: x86_64$/ {
                    print "  arch: " arch
                    seen++
                    next
                }
                { print }
                END { if (seen != 1) exit 1 }
            ' "$path" > "$arch_tmp"; then
                rm -f "$arch_tmp"
                echo "modulemd corpus sidecar $path does not carry the modelled arch line; refusing" >&2
                exit 1
            fi
            path="$arch_tmp"
        fi
        curl_bounded 60 --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/octet-stream' \
            --data-binary @"$path" \
            "$BASE_URL/source/$PROJECT/$base/$file"
        if [ "$path" != "$pkg_dir/$file" ]; then
            rm -f "$path"
        fi
    done
    if [ "$FIXTURE_BACKEND" = rpm ]; then
        # The .changes entry is the corpus SOURCE_DATE_EPOCH:
        # both arms stamp the same changelog and build with the
        # same epoch, so payload digests compare exact.
        curl_bounded 60 --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/octet-stream' \
            --data-binary @"$pkg_dir/$base.changes" \
            "$BASE_URL/source/$PROJECT/$base/$base.changes"
        # Present exactly for flavor identities and validated
        # whole (preflight above); a base package without one
        # uploads none.
        if [ -f "$pkg_dir/$base.multibuild" ]; then
            curl_bounded 60 --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/octet-stream' \
                --data-binary @"$pkg_dir/$base.multibuild" \
                "$BASE_URL/source/$PROJECT/$base/_multibuild"
        fi
    fi
    if is_baselibs_package "$base"; then
        curl_bounded 60 --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/octet-stream' \
            --data-binary @"$pkg_dir/baselibs.conf" \
            "$BASE_URL/source/$PROJECT/$base/baselibs.conf"
    fi
}

for pkg in "${PACKAGES[@]}"; do
    provision_fixture_package "$pkg"
done

# Flatpak runtime binaries enter the main repository as
# aggregates of the auxiliary packages: a repository path
# alone does not put built packages in the pool beside
# download-on-demand sources, the aggregate copies do.
if [ "$FIXTURE_BACKEND" = flatpak ]; then
    for pkg in "${AUX_PACKAGES[@]}"; do
        echo "Creating runtime aggregate package $pkg ..."
        curl_bounded 60 --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/xml' \
            --data-binary @- "$BASE_URL/source/$PROJECT/$pkg/_meta" <<XML
<package name="$pkg" project="$PROJECT"><title>buildcrab harness corpus auxiliary aggregate</title><description>Aggregate of the auxiliary runtime package.</description></package>
XML
        curl_bounded 60 --fail-with-body -sS "${auth[@]}" -X PUT -H 'Content-Type: application/xml' \
            --data-binary @- "$BASE_URL/source/$PROJECT/$pkg/_aggregate" <<XML
<aggregatelist><aggregate project="$AUX_PROJECT"><package>$pkg</package></aggregate></aggregatelist>
XML
    done
fi

# A path-only repository (flatpak, kiwi) has no download
# element of its own and no cookie stamps; the buildinfo
# wait below covers its auxiliary packages.
if [ -n "$main_download" ]; then
    echo "Waiting for the download-on-demand daemon to recheck $PROJECT/$REPO ..."
    deadline="$(budget_deadline "$DOD_RECHECK_TIMEOUT_SECONDS")"
    BUDGET_WAIT_DEADLINE="$deadline"
    dod_started=$SECONDS
    dod_last_report=$SECONDS
    while true; do
        request_dod_rechecks
        # shellcheck disable=SC2016 # awk field, no shell expansion
        cookie_epoch="$(budget_run_bounded 10 "$ENGINE" exec "$BACKEND_CONTAINER" cat "$dod_cookie" 2>/dev/null | budget_run_bounded 10 awk '{print $1}' || true)"
        if dod_cookie_proves_recheck "$cookie_before" "$created_at" \
            "$cookie_epoch" "$DOD_RECHECK_TIMEOUT_SECONDS"; then
            echo "Download-on-demand daemon rechecked $PROJECT/$REPO."
            break
        fi
        if [ "$SECONDS" -ge "$deadline" ]; then
            echo "download-on-demand daemon did not recheck $PROJECT/$REPO within $((SECONDS - dod_started))s (cap ${DOD_RECHECK_TIMEOUT_SECONDS}s, budget remaining $(budget_remaining)s, cookie '${cookie_epoch:-absent}')" >&2
            unset BUDGET_WAIT_DEADLINE
            budget_run_bounded 30 "$ENGINE" exec "$BACKEND_CONTAINER" sh -c 'ls -la /srv/obs/dods/ 2>&1; tail -40 /srv/obs/log/bs_dodup.log 2>&1' >&2 || true
            exit 1
        fi
        if [ $((SECONDS - dod_last_report)) -ge 60 ]; then
            dod_last_report=$SECONDS
            echo "still waiting for the download-on-demand recheck ($((SECONDS - dod_started))s, cookie '${cookie_epoch:-absent}', budget remaining $(budget_remaining)s) ..."
        fi
        budget_poll_sleep "$deadline" 10 || true
    done
    unset BUDGET_WAIT_DEADLINE
fi

buildinfo_resolved() {
    # $1 = buildinfo body file; prints the bdep count when the
    # document is complete and resolved, nonzero otherwise
    # with the rejection reason on stderr, so the wait below
    # can preserve why the last judged body refused instead
    # of reporting a bare timeout.
    # Parse the complete XML against the shared model in
    # obs_model.py (the same buildinfo schema run-harness.sh
    # judges the unresolvable diagnostic with, each field in
    # its domain): a truncated body containing a bdep prefix
    # could hide a later error element, so substring presence
    # is not resolution evidence. The expected project/
    # repository/arch/package identity ($PROJECT/$REPO/
    # $ARCH/$PACKAGE) is threaded in unconditionally and the
    # document must carry it exactly. The parse draws from
    # the aggregate budget.
    budget_run_bounded 30 python3 /dev/fd/3 "$SCRIPT_DIR" "$1" \
        "${PROJECT:-}" "${REPO:-}" "${ARCH:-}" \
        "${PACKAGE:-}" "${FIXTURE_BACKEND:-}" 3<<'PYEOF'
import sys

sys.path.insert(0, sys.argv[1])
import obs_model

with open(sys.argv[2], "rb") as body:
    data = body.read()
# The shared strict byte/construct model: UTF-8 only, no
# DOCTYPE, comment, processing instruction, CDATA, markup
# declaration or namespace construct is modelled evidence.
root, problem = obs_model.parse_xml_document(data)
if problem is not None or root is None:
    print(f"buildinfo {problem or 'is not modelled'}",
          file=sys.stderr)
    sys.exit(1)
# A document for another project, repository, arch, or
# package (or naming none of them), an error anywhere in
# it, a nested or nameless bdep, an empty preinstall
# image, or any unmodelled buildinfo field (see obs_model)
# is not resolution evidence for this package.
expect = dict(
    project=sys.argv[3], repository=sys.argv[4],
    arch=sys.argv[5], package=sys.argv[6],
    backend=sys.argv[7])
if obs_model.buildinfo_modelled(root, expect) is not True:
    # Diagnostics only; the verdict above stands whatever
    # the reason probe returns, and a model without the
    # probe still refuses with the generic phrase.
    probe = getattr(obs_model, "buildinfo_problem", None)
    reason = probe(root, expect) if callable(probe) else None
    print(reason if type(reason) is str and reason
          else "buildinfo is not modelled", file=sys.stderr)
    sys.exit(1)
errors = [child for child in root if child.tag == "error"]
if errors:
    text = " ".join((errors[0].text or "").split())
    print(f"buildinfo carries an error: {text[:500]}",
          file=sys.stderr)
    sys.exit(1)
deps = [child for child in root if child.tag == "bdep"]
if not deps:
    print("buildinfo carries no bdep elements", file=sys.stderr)
    sys.exit(1)
print(len(deps))
PYEOF
}

echo "Waiting for the $PACKAGE buildinfo to resolve ..."
buildinfo_url="$BASE_URL/build/$PROJECT/$REPO/$ARCH/$PACKAGE/_buildinfo"
deadline="$(budget_deadline "$POLL_TIMEOUT_SECONDS")"
BUDGET_WAIT_DEADLINE="$deadline"
buildinfo_started=$SECONDS
buildinfo_last_report=$SECONDS
body_file="$(mktemp)"
reason_file="$(mktemp)"
# Removed by the cleanup_temp_files EXIT trap above.
# The last judged evidence, preserved across polls: a
# later 404/transport-empty poll, or an empty judged 200,
# must not overwrite the HTTP status, body and rejection
# reason of the buildinfo that actually refused, or the
# timeout diagnostic reports an empty body and no reason
# for a shaped refusal.
preserved_http=""
preserved_body=""
preserved_reason=""
attempt=0
while true; do
    attempt=$((attempt + 1))
    http_code="$(curl_bounded 120 -sS -o "$body_file" -w '%{http_code}' "${auth[@]}" "$buildinfo_url")" || http_code=000
    case "$http_code" in
        200|404|000|429|5??) ;;
        *)
            echo "buildinfo request failed with HTTP $http_code:" >&2
            unset BUDGET_WAIT_DEADLINE
            budget_run_bounded 30 cat "$body_file" >&2 || true
            exit 1
            ;;
    esac
    last_body="$(budget_run_bounded 30 cat "$body_file")" || last_body=""
    if [ "$http_code" = "200" ]; then
        if deps="$(buildinfo_resolved "$body_file" \
                2>"$reason_file")"; then
            echo "Buildinfo resolved after $attempt poll(s): $deps deps."
            break
        fi
        if [ -n "$last_body" ] || [ -z "$preserved_body" ]; then
            preserved_http="$http_code"
            preserved_body="$last_body"
            preserved_reason="$(budget_run_bounded 30 head -c 500 "$reason_file")" || preserved_reason=""
        fi
    elif [ -n "$last_body" ] && [ -z "$preserved_body" ]; then
        # No judged buildinfo yet: keep the first non-empty
        # error body as the diagnostic, not whichever empty
        # poll happens to land on the deadline.
        preserved_http="$http_code"
        preserved_body="$last_body"
        preserved_reason="buildinfo request returned HTTP $http_code"
    fi
    if [ "$SECONDS" -ge "$deadline" ]; then
        echo "buildinfo did not resolve within cap ${POLL_TIMEOUT_SECONDS}s (budget remaining $(budget_remaining)s, last HTTP $http_code, preserved HTTP ${preserved_http:-none})" >&2
        echo "buildinfo rejection: ${preserved_reason:-no buildinfo body was judged}" >&2
        printf '%s\n' "$preserved_body" >&2
        unset BUDGET_WAIT_DEADLINE
        budget_run_bounded 30 "$ENGINE" exec "$BACKEND_CONTAINER" sh -c \
            'ls -la /srv/obs/dods/.failed/ 2>&1; cat /srv/obs/dods/.failed/* 2>/dev/null; tail -40 /srv/obs/log/bs_dodup.log 2>&1' >&2 || true
        exit 1
    fi
    if [ $((SECONDS - buildinfo_last_report)) -ge 60 ]; then
        buildinfo_last_report=$SECONDS
        echo "still waiting for the buildinfo ($((SECONDS - buildinfo_started))s, $attempt polls, budget remaining $(budget_remaining)s) ..."
        # bs_dodup stamps the cookie even when the fetch errors,
        # and its next scheduled check is far out; keep requesting
        # rechecks (main and auxiliary) so one transient fetch
        # failure recovers here instead of leaving the
        # repository unresolvable.
        request_dod_rechecks
    fi
    budget_poll_sleep "$deadline" 10 || true
done
unset BUDGET_WAIT_DEADLINE

# Buildinfo resolving is not payload readiness: the scheduler
# blocks every package on "downloading N dod packages" until
# the payload lands, and that download belongs to provision,
# not to a package's build wait. Wait here, inside the same
# aggregate budget, until no corpus package is blocked on it.
echo "Waiting for the download-on-demand payload ..."
payload_deadline="$(budget_deadline "$PAYLOAD_TIMEOUT_SECONDS")"
# shellcheck disable=SC2034 # read by budget.sh bounded calls
BUDGET_WAIT_DEADLINE="$payload_deadline"
payload_started=$SECONDS
payload_last_report=$SECONDS
while true; do
    blocked="$(curl_bounded 30 -fsS "${auth[@]}" \
        "$BASE_URL/build/$PROJECT/_result" 2>/dev/null \
        | dod_payload_state "${PACKAGES[@]}")" \
        || blocked="${blocked:-result lookup failed}"
    if [ -z "$blocked" ]; then
        echo "Download-on-demand payload ready after $((SECONDS - payload_started))s."
        break
    fi
    if [ "$SECONDS" -ge "$payload_deadline" ]; then
        echo "download-on-demand payload not ready within $((SECONDS - payload_started))s (cap ${PAYLOAD_TIMEOUT_SECONDS}s, budget remaining $(budget_remaining)s): $blocked" >&2
        unset BUDGET_WAIT_DEADLINE
        budget_run_bounded 30 "$ENGINE" exec "$BACKEND_CONTAINER" sh -c \
            'tail -40 /srv/obs/log/bs_dodup.log 2>&1' >&2 || true
        exit 1
    fi
    if [ $((SECONDS - payload_last_report)) -ge 60 ]; then
        payload_last_report=$SECONDS
        echo "still waiting for the download-on-demand payload ($((SECONDS - payload_started))s, budget remaining $(budget_remaining)s): $blocked"
        # A failed payload fetch is the same transient
        # as in the buildinfo wait: keep requesting
        # rechecks so it recovers inside this wait
        # instead of polling to the deadline.
        request_dod_rechecks
    fi
    budget_poll_sleep "$payload_deadline" 10 || true
done
unset BUDGET_WAIT_DEADLINE

echo "Fixture project $PROJECT is ready."
