#!/usr/bin/env bash
# Verdict for a failed report-only obs-harness leg
# (deb/arch/flatpak until claimed): neutralise the failure
# only for the exact expected class of an unclaimed
# backend -- a well-formed dual-run report naming the
# backend's smoke tier exactly (tier_packages in
# corpus.sh), whose stock baseline is clean, with no
# package step failures and differences present,
# consistent with the per-package comparator verdicts. The unclaimed engine refuses the
# dispatched packages at init, so those differences are
# prep evidence, not a regression. Anything else -- a
# missing or malformed report, stock or package-step
# failures, a failed harness with no differences -- fails
# closed so the leg goes red. Claiming a backend flips
# its CI leg to gating and this script no longer runs
# for it; the backend list here is the second lock, so a
# gating leg can never be neutralised by mistake.
#
# Usage: report-only-verdict.sh <deb|arch|flatpak> <report>
# The report and the verdict land in $GITHUB_STEP_SUMMARY
# when set; the neutral verdict also emits a ::warning::
# naming the leg report-only until claimed.
set -uo pipefail

backend="${1:-}"
report="${2:-}"
if [ "$#" -ne 2 ]; then
    echo "usage: report-only-verdict.sh <deb|arch|flatpak> <dualrun-report.txt>" >&2
    exit 2
fi
case "$backend" in
    deb|arch|flatpak) ;;
    *)
        echo "report-only verdict: backend '$backend' is not a report-only backend; refusing to neutralise" >&2
        exit 1
        ;;
esac

# write_summary <verdict line>: the heading, the verdict,
# and the report verbatim when it can be read. A summary
# that cannot be written is a failure: the neutral
# presentation must not silently lose the evidence.
write_summary() {
    [ -n "${GITHUB_STEP_SUMMARY:-}" ] || return 0
    {
        echo "## obs-harness ($backend, report-only)"
        echo
        echo "$1"
        if [ -f "$report" ] && [ -r "$report" ]; then
            echo
            echo '```text'
            cat "$report"
            echo
            echo '```'
        fi
    } >> "$GITHUB_STEP_SUMMARY" 2>/dev/null
}

fail_closed() {
    echo "report-only verdict: $1; failing closed" >&2
    if ! write_summary "Report-only verdict failed closed: $1. The leg is red; the report artifact carries the evidence."; then
        echo "report-only verdict: cannot write step summary: $GITHUB_STEP_SUMMARY" >&2
    fi
    exit 1
}

if [ ! -e "$report" ]; then
    fail_closed "report not found: $report"
fi
if [ ! -f "$report" ]; then
    fail_closed "report is not a regular file: $report"
fi
if [ ! -s "$report" ]; then
    fail_closed "report is malformed: empty report"
fi

mapfile -t lines < "$report"
malformed() {
    fail_closed "report is malformed: $1"
}
# Header and the three counts as the final three lines,
# each count canonical (no sign, no leading zeros, at
# most six digits: counts are package counts) and each
# count label appearing exactly once in the report.
[ "${#lines[@]}" -ge 7 ] \
    || malformed "too few lines for a dual-run report"
[ "${lines[0]}" = "dual-run report: $backend smoke tier" ] \
    || malformed "header does not name the $backend smoke tier"
packages_line="${lines[1]}"
case "$packages_line" in
    "packages: "*) packages_line="${packages_line#packages: }" ;;
    *) malformed "missing packages line" ;;
esac
[ "${lines[2]}" = "engine info: dualrun/buildcrab-info.json" ] \
    || malformed "missing engine info line"
count_value() {
    # $1 label, $2 line; echoes the value or fails.
    local label="$1" line="$2" value
    case "$line" in
        "$label: "*) value="${line#"$label: "}" ;;
        *) return 1 ;;
    esac
    case "$value" in
        0) ;;
        [1-9]*)
            case "$value" in
                *[!0-9]*) return 1 ;;
            esac
            ;;
        *) return 1 ;;
    esac
    [ "${#value}" -le 6 ] || return 1
    printf '%s\n' "$value"
}
total="${#lines[@]}"
stock_failures="$(count_value "stock baseline shape failures" \
    "${lines[total - 3]}")" \
    || malformed "stock baseline count is not the third-from-last line"
package_failures="$(count_value "package step failures" \
    "${lines[total - 2]}")" \
    || malformed "package step count is not the second-from-last line"
differences="$(count_value "packages with differences" \
    "${lines[total - 1]}")" \
    || malformed "difference count is not the last line"
for label in "stock baseline shape failures" \
        "package step failures" "packages with differences"; do
    occurrences=0
    for line in "${lines[@]}"; do
        case "$line" in
            "$label:"*) occurrences=$((occurrences + 1)) ;;
        esac
    done
    [ "$occurrences" -eq 1 ] \
        || malformed "'$label' appears $occurrences times"
done

# The packages line is the backend's smoke tier exactly,
# single-sourced in corpus.sh beside this script: a
# report omitting a negative control, or substituting
# another package for one, is not the expected class
# however consistent its sections and counts are.
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ ! -r "$script_dir/corpus.sh" ]; then
    fail_closed "corpus.sh beside the verdict script is unreadable"
fi
# shellcheck disable=SC1091 # corpus.sh beside this script
. "$script_dir/corpus.sh"
PACKAGES=()
if ! tier_packages "$backend" smoke; then
    fail_closed "no smoke tier modelled for backend $backend"
fi
expected_packages="${PACKAGES[*]}"
[ "$packages_line" = "$expected_packages" ] \
    || malformed "packages line '$packages_line' is not the $backend smoke tier '$expected_packages'"

# The packages line names each package once; the sections
# between the header and the counts name the same
# packages in the same order, each with at least one
# comparator verdict line, never both clean and
# differing. The differing-section count must equal the
# reported difference count.
read -r -a packages <<< "$packages_line"
[ "${#packages[@]}" -ge 1 ] \
    || malformed "packages line names no package"
declare -A seen_packages=()
for pkg in "${packages[@]}"; do
    case "$pkg" in
        [A-Za-z0-9]*)
            case "$pkg" in
                *[!A-Za-z0-9._+:-]*)
                    malformed "package name '$pkg' is not a package name"
                    ;;
            esac
            ;;
        *) malformed "package name '$pkg' is not a package name" ;;
    esac
    [ -z "${seen_packages[$pkg]:-}" ] \
        || malformed "package '$pkg' is named twice"
    seen_packages["$pkg"]=1
done
section_index=-1
section_verdicts=0
section_clean=0
section_differs=0
differing_sections=0
close_section() {
    [ "$section_index" -ge 0 ] || return 0
    [ "$section_verdicts" -ge 1 ] \
        || malformed "section for ${packages[section_index]} has no comparator verdict"
    if [ "$section_clean" -eq 1 ] && [ "$section_differs" -eq 1 ]; then
        malformed "section for ${packages[section_index]} claims both clean and differences"
    fi
    if [ "$section_differs" -eq 1 ]; then
        differing_sections=$((differing_sections + 1))
    fi
}
for ((i = 3; i < total - 3; i++)); do
    line="${lines[i]}"
    case "$line" in
        "--- "*)
            close_section
            section_index=$((section_index + 1))
            [ "$section_index" -lt "${#packages[@]}" ] \
                || malformed "more package sections than packages"
            [ "$line" = "--- ${packages[section_index]}" ] \
                || malformed "section '$line' does not name ${packages[section_index]}"
            section_verdicts=0
            section_clean=0
            section_differs=0
            ;;
        "dualrun: "*)
            [ "$section_index" -ge 0 ] \
                || malformed "comparator verdict before any package section"
            pkg="${packages[section_index]}"
            case "$line" in
                "dualrun: $pkg: clean")
                    section_clean=1
                    ;;
                "dualrun: $pkg: "*)
                    section_differs=1
                    ;;
                *)
                    malformed "comparator verdict '$line' does not name $pkg"
                    ;;
            esac
            section_verdicts=$((section_verdicts + 1))
            ;;
        *)
            # Other section content is comparator evidence;
            # its shape is the comparator's contract, not
            # this verdict's.
            ;;
    esac
done
close_section
[ "$section_index" -eq "$((${#packages[@]} - 1))" ] \
    || malformed "package sections do not cover every package"
[ "$differing_sections" -eq "$differences" ] \
    || malformed "$differing_sections differing section(s) but packages with differences: $differences"

if [ "$stock_failures" != "0" ]; then
    fail_closed "stock baseline shape failures: $stock_failures (want 0)"
fi
if [ "$package_failures" != "0" ]; then
    fail_closed "package step failures: $package_failures (want 0)"
fi
if [ "$differences" = "0" ]; then
    fail_closed "packages with differences: 0; a failed harness with no differences is not the expected report-only class"
fi

verdict="unclaimed engine differences are expected until $backend is claimed; stock baseline clean, no package step failures, $differences package(s) with differences"
if ! write_summary "Report-only leg: $verdict. The report artifact carries the evidence."; then
    echo "report-only verdict: cannot write step summary: $GITHUB_STEP_SUMMARY" >&2
    exit 1
fi
echo "::warning::obs-harness ($backend, report-only): $verdict. Report in the step summary and artifacts."
echo "report-only verdict: $backend expected class; neutralising the harness failure"
