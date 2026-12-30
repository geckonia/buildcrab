# shellcheck shell=bash
# Engine argv grammar, the single source both classifiers
# share: capture-shim.sh (is this invocation lifecycle, so
# recording failure only warns?) and run-harness.sh
# classify_argv (is this capture a build, lifecycle, or
# bad?). The option arity and verb tables live only here;
# the two sides deriving different verdicts from one parse
# can never disagree on whether a recording is a build.
# Mirrors obs.rs parse(): --flag=value and -flag forms,
# value flags consume the next token unless it starts with
# - (except --kiwi-parameter, whose value is one kiwi-ng
# parameter taken verbatim, dash-prefixed included),
# recipes are positionals, a lifecycle verb beside a
# recipe or any build flag is contradictory (bad), inert
# VM plumbing stays lifecycle.
#
# engine_grammar_parse "$@" sets:
#   EG_VERBS      lifecycle verbs seen (kill/wipe/sysrq)
#   EG_RECIPES    positional count
#   EG_BUILD_FLAG a build flag was seen
#   EG_BAD        malformed/contradictory argv
#   EG_HAS_ROOT   a root flag was seen
#   EG_ROOT       last root value
#   EG_RECIPE     last positional
#   EG_RECIPE_INDEX  argv index of the last positional (-1)
# EG_* are the parse result, read by the callers.
# shellcheck disable=SC2034
engine_grammar_parse() {
    local token name inline has_inline value
    local -a args=("$@")
    EG_VERBS=0
    EG_RECIPES=0
    EG_BUILD_FLAG=0
    EG_BAD=0
    EG_HAS_ROOT=0
    EG_ROOT=""
    EG_RECIPE=""
    EG_RECIPE_INDEX=-1
    local i=0 n=${#args[@]}
    while [ "$i" -lt "$n" ]; do
        token="${args[$i]}"
        i=$((i + 1))
        case "$token" in
            -?*) ;;
            *)
                EG_RECIPES=$((EG_RECIPES + 1))
                EG_RECIPE="$token"
                EG_RECIPE_INDEX=$((i - 1))
                continue
                ;;
        esac
        name="${token#-}"
        name="${name#-}"
        case "$name" in
            -*|"") EG_BAD=1; break ;;
        esac
        inline=""
        has_inline=0
        case "$name" in
            *=*)
                has_inline=1
                inline="${name#*=}"
                name="${name%%=*}"
                [ -n "$inline" ] || EG_BAD=1
                ;;
        esac
        # Value for a value flag: inline, else the next
        # token unless it starts with - (engine grammar).
        value="$inline"
        case "$name" in
            ccache)
                # Bare --ccache (bs_worker spelling) or
                # --ccache=sccache only; any other inline
                # value is what obs.rs refuses, and the bare
                # form never consumes the next token.
                if [ "$has_inline" -eq 1 ] \
                    && [ "$inline" != sccache ]; then
                    EG_BAD=1
                fi
                EG_BUILD_FLAG=1
                continue
                ;;
            kill|wipe)
                [ "$has_inline" -eq 1 ] && EG_BAD=1
                EG_VERBS=$((EG_VERBS + 1))
                continue
                ;;
            clean|no-init|noinit|statistics|norootforbuild|changelog|\
            debuginfo|debug|baselibs|baselibs-internal|checks|\
            no-checks|nochecks|sccache|ccache-create-archive|\
            copy-sources-asis|linksources|no-timestamps|signdummy)
                [ "$has_inline" -eq 1 ] && EG_BAD=1
                EG_BUILD_FLAG=1
                continue
                ;;
            vm-disk-clean|vmdisk-clean|vm-use-mkfs-copyin|vm-watchdog)
                [ "$has_inline" -eq 1 ] && EG_BAD=1
                continue
                ;;
            kiwi-parameter)
                # The value is one kiwi-ng parameter and
                # most spellings start with - (--ignore-repos,
                # --add-repo, ...), so obs.rs takes the next
                # token verbatim for this flag alone; a
                # missing or empty value is bad. Falls
                # through to the build-flag arm below, so a
                # lifecycle verb beside it is contradictory.
                if [ "$has_inline" -eq 0 ]; then
                    if [ "$i" -lt "$n" ] && [ -n "${args[$i]}" ]; then
                        value="${args[$i]}"
                        i=$((i + 1))
                    else
                        EG_BAD=1
                    fi
                fi
                ;;
            sysrq|root|rpmlist|dist|configdir|arch|hostarch|host-arch|\
            logfile|uid|release|buildflavor|build-flavor|obs-multibuild|obsmultibuild|obs-package|\
            obspackage|disturl|incarnation|buildtime|vcs|reason|jobs|\
            threads|define|with|without|extra-packs|extrapacks|X|\
            target|stage|buildtool-opt|ccache-type|sccache-uri|\
            sccache-archive|pkg-ccache|repos-directory|oldpackages|vm-memory|xenmemory|memory|\
            vm-disk-size|vmdisk-rootsize|vm-swap-size|vmdisk-swapsize|\
            vm-type|verbose|vm-disk|vm-swap|xenswap|swap|\
            vm-disk-filesystem|vmdisk-filesystem|\
            vm-disk-filesystem-options|vmdisk-filesystem-options|\
            vm-disk-mount-options|vmdisk-mount-options|vm-hugetlbfs|\
            hugetlbfs|vm-kernel|vm-initrd|vm-cmdline|vm-user|cachedir)
                if [ "$has_inline" -eq 0 ]; then
                    if [ "$i" -lt "$n" ]; then
                        case "${args[$i]}" in
                            -*|"") EG_BAD=1 ;;
                            *)
                                value="${args[$i]}"
                                i=$((i + 1))
                                ;;
                        esac
                    else
                        EG_BAD=1
                    fi
                fi
                ;;
            *)
                EG_BAD=1
                ;;
        esac
        [ "$EG_BAD" -ne 0 ] && break
        case "$name" in
            sysrq)
                EG_VERBS=$((EG_VERBS + 1))
                [ "${#value}" -eq 1 ] || EG_BAD=1
                ;;
            root)
                EG_HAS_ROOT=1
                EG_ROOT="$value"
                ;;
            vm-type)
                case "$value" in
                    none|chroot|podman|docker|nspawn) ;;
                    *) EG_BAD=1 ;;
                esac
                ;;
            ccache-type)
                # obs.rs refuses any type but sccache.
                [ "$value" = sccache ] || EG_BAD=1
                EG_BUILD_FLAG=1
                ;;
            verbose|vm-disk|vm-swap|xenswap|swap|\
            vm-disk-filesystem|vmdisk-filesystem|\
            vm-disk-filesystem-options|vmdisk-filesystem-options|\
            vm-disk-mount-options|vmdisk-mount-options|vm-hugetlbfs|\
            hugetlbfs|vm-kernel|vm-initrd|vm-cmdline|vm-user|cachedir)
                ;;
            *) EG_BUILD_FLAG=1 ;;
        esac
    done
}
