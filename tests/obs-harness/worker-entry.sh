#!/usr/bin/env bash
# Worker container entry: populate $statedir/build, then start one
# bs_worker.
#
# Nothing in the dev stack creates $statedir/build (the directory
# bs_worker execs `build/build` from and loads Build/*.pm from);
# packaged installs symlink it to /usr/lib/build. The harness
# creates it as a directory of symlinks to /usr/lib/build/* so the
# `build` entry alone can be swapped:
#   stock control:  build -> /usr/lib/build/build   (default)
#   dual-run arms:  BUILD_ENGINE=/harness/capture-shim.sh with
#                   ENGINE_TARGET=/usr/lib/build/build (stock)
#                   or ENGINE_TARGET=/harness/buildcrab (engine)
#   buildcrab:      BUILD_ENGINE=/harness/buildcrab (direct)
# Everything else, including the Perl Build/*.pm modules, stays
# stock in every arm.
#
# bs_worker is exec'd directly instead of via
# contrib/start_development_worker because that script cannot pass
# --nocodeupdate: without it, bs_worker fetches the build code
# from the reposerver on the first job and replaces $statedir/build
# wholesale (getcode), silently overwriting the engine swap. The
# remaining arguments mirror start_development_worker -w 1.
set -euo pipefail

# The backend/variant/arch identity validates before
# any worker setup: compose passes FIXTURE_ARCH beside
# FIXTURE_VARIANT, and a direct compose invocation with
# an unmodelled arch, unknown variant, or inconsistent
# pair (leap/aarch64) must refuse here, not register
# the wrong hostarch silently. The decision is
# corpus.sh's, shared with run-harness, stand-up, and
# provision-fixture; an unset arch resolves from the
# variant.
# The repro outer umask (run-harness.sh repro mode; the
# canonical 0022 elsewhere): judged before any setup, so
# an unmodelled mask refuses instead of perturbing by
# accident. The perturbed TMPDIR must exist for the
# worker's own temp files.
case "${REPRO_UMASK:-0022}" in
    0[0-7][0-7][0-7]) umask "${REPRO_UMASK:-0022}" ;;
    *)
        echo "worker-entry: REPRO_UMASK is not an octal mask: ${REPRO_UMASK:-}" >&2
        exit 1
        ;;
esac
mkdir -p "${TMPDIR:-/tmp}"
# Repro outer dimensions beyond the environment values
# compose carries (run-harness.sh repro mode; canonical
# defaults elsewhere): HOME must exist, the build-root
# path stays under the worker cache tree this entry
# creates, the CPU affinity is a modelled CPU list the
# worker is pinned to with taskset (nproc inside the
# build then reports the pinned count), and the
# statedir/build symlink creation order is sorted or
# reverse (readdir order of that directory). Anything
# unmodelled refuses before setup instead of perturbing
# by accident or silently not perturbing.
HOME="${HOME:-/root}"
export HOME
case "$HOME" in
    /*) mkdir -p "$HOME" ;;
    *)
        echo "worker-entry: HOME is not absolute: ${HOME:-}" >&2
        exit 1
        ;;
esac
build_root="${REPRO_BUILD_PATH:-/var/cache/obs/worker/root_1}"
case "$build_root" in
    /var/cache/obs/*) ;;
    *)
        echo "worker-entry: REPRO_BUILD_PATH must be under /var/cache/obs: $build_root" >&2
        exit 1
        ;;
esac
case "/$build_root/" in
    */../*|*/./*)
        echo "worker-entry: REPRO_BUILD_PATH must not contain dot segments: $build_root" >&2
        exit 1
        ;;
esac
case "${REPRO_CPU_AFFINITY:-}" in
    '') ;;
    *[!0-9,]*|,*|*,|*,,*)
        echo "worker-entry: REPRO_CPU_AFFINITY is not a CPU list: $REPRO_CPU_AFFINITY" >&2
        exit 1
        ;;
    *)
        if ! command -v taskset >/dev/null 2>&1; then
            echo "worker-entry: REPRO_CPU_AFFINITY set but taskset is unavailable; refusing unpinned" >&2
            exit 1
        fi
        # Canonical numeric IDs, no duplicates: taskset reads
        # 0,00 as the single CPU 0, which would fake a count
        # perturbation. Then verify the effective mask: the
        # kernel silently intersects the requested set with
        # the container's allowed CPUs, so a requested pair
        # can land as one CPU; refuse instead of recording a
        # perturbation that did not happen.
        cpu_seen=" "
        IFS=, read -ra cpu_ids <<<"$REPRO_CPU_AFFINITY"
        for cpu_id in "${cpu_ids[@]}"; do
            case "$cpu_id" in
                0?*)
                    echo "worker-entry: REPRO_CPU_AFFINITY has a non-canonical CPU id: $REPRO_CPU_AFFINITY" >&2
                    exit 1
                    ;;
            esac
            case "$cpu_seen" in
                *" $cpu_id "*)
                    echo "worker-entry: REPRO_CPU_AFFINITY repeats a CPU: $REPRO_CPU_AFFINITY" >&2
                    exit 1
                    ;;
            esac
            cpu_seen="$cpu_seen$cpu_id "
        done
        effective="$(taskset -c "$REPRO_CPU_AFFINITY" sh -c 'sed -n "s/^Cpus_allowed_list:[[:space:]]*//p" /proc/self/status')" || effective=""
        effective_ids=""
        IFS=, read -ra effective_parts <<<"$effective"
        for part in "${effective_parts[@]}"; do
            case "$part" in
                *-*)
                    for ((cpu_id = ${part%-*}; cpu_id <= ${part#*-}; cpu_id++)); do
                        effective_ids="${effective_ids:+$effective_ids,}$cpu_id"
                    done
                    ;;
                '') ;;
                *) effective_ids="${effective_ids:+$effective_ids,}$part" ;;
            esac
        done
        requested_sorted="$(printf '%s\n' "${cpu_ids[@]}" | sort -n | paste -sd, -)"
        if [ "$effective_ids" != "$requested_sorted" ]; then
            echo "worker-entry: REPRO_CPU_AFFINITY $REPRO_CPU_AFFINITY lands as effective mask ${effective:-unreadable}; refusing a CPU perturbation that did not happen (two allowed CPUs required)" >&2
            exit 1
        fi
        ;;
esac
case "${REPRO_DIR_ORDER:-sorted}" in
    sorted|reverse) ;;
    *)
        echo "worker-entry: REPRO_DIR_ORDER is not modelled: $REPRO_DIR_ORDER" >&2
        exit 1
        ;;
esac
# The repro build uid/gid (capture-shim rewrites the
# engine argv --uid to it): modelled pair or refuse
# before setup, never perturb by accident.
if [ -n "${REPRO_UID_GID:-}" ] \
    && ! [[ $REPRO_UID_GID =~ ^[1-9][0-9]*:[1-9][0-9]*$ ]]; then
    echo "worker-entry: REPRO_UID_GID is not a uid:gid pair: $REPRO_UID_GID" >&2
    exit 1
fi
# The repro payload directory order (the engine
# executor reverses payload entry order inside the
# root before the first build step): modelled value
# or refuse before setup, never perturb by accident.
case "${BUILDCRAB_PAYLOAD_DIR_ORDER:-}" in
    ''|stock|reverse) ;;
    *)
        echo "worker-entry: BUILDCRAB_PAYLOAD_DIR_ORDER is not modelled: $BUILDCRAB_PAYLOAD_DIR_ORDER" >&2
        exit 1
        ;;
esac
# The repro hostname is the container hostname compose
# set; the kernel name itself (uname -n), not the
# shell's possibly stale $HOSTNAME, is what the worker
# id check below verifies it against.
actual_hostname="$(uname -n)"
worker_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091 # corpus.sh beside this script
. "$worker_dir/corpus.sh"
validate_worker_identity() {
    # $1 backend, $2 variant, $3 arch (may be empty);
    # prints the resolved arch.
    require_backend worker-entry "$1" || return 1
    validate_fixture_identity "$1" "$2" "$3"
}
FIXTURE_BACKEND="${FIXTURE_BACKEND:-rpm}"
FIXTURE_VARIANT="${FIXTURE_VARIANT:-tumbleweed}"
FIXTURE_ARCH="$(validate_worker_identity "$FIXTURE_BACKEND" \
    "$FIXTURE_VARIANT" "${FIXTURE_ARCH:-}")" || exit 1
require_fixture_host_arch worker-entry "$FIXTURE_ARCH" \
    "$(uname -m)" || exit 1

# WORKER_STATEDIR is supported only under /srv/obs/run:
# that is the tree the ownership adjustment below
# chowns to obsrun, and setup_build_dir rm -rf's
# $statedir/build, so an override elsewhere would run
# with the wrong ownership and delete outside the
# worker tree. Refuse before the marker or any setup.
statedir="${WORKER_STATEDIR:-/srv/obs/run/worker/1}"
while case "$statedir" in */) true ;; *) false ;; esac; do
    statedir="${statedir%/}"
done
case "/$statedir/" in
    */../*|*/./*)
        echo "worker-entry: WORKER_STATEDIR must not contain dot segments: $statedir" >&2
        exit 1
        ;;
esac
case "$statedir" in
    /srv/obs/run/*) ;;
    *)
        echo "worker-entry: WORKER_STATEDIR must be under /srv/obs/run: $statedir" >&2
        exit 1
        ;;
esac

# obs-build detects a container by /run/.containerenv: podman
# writes it, docker does not. Only with the marker does
# init_buildsystem bind-mount the buildroot devices itself
# (create_dev_binds) and unmount them again in
# clean_build_root (remove_dev_binds). Without it, the
# mknod shim's binds survive the clean, dev/null stays a
# character device, the next sequential build on the same
# root skips create_devs, loses the dev/fd symlink the clean
# removed, and brp scripts fail on /dev/fd/63. The worker is
# a container under either engine, so ensure the marker;
# never overwrite the runtime's own file.
ensure_container_marker() {
    if [ ! -e "$1" ]; then
        touch "$1"
        echo "worker-entry: created container marker $1"
    fi
}
ensure_container_marker "${WORKER_CONTAINER_MARKER:-/run/.containerenv}"

setup_build_dir() {
    # $1 = statedir, $2 = stock build dir, $3 = harness dir.
    # The stock symlink loop runs first; the engine swap and
    # the mknod/init_buildsystem shims overwrite their stock
    # links after it, so the final targets are the shims --
    # a loop running last would silently restore stock
    # init_buildsystem and lose the dev/fd repair.
    local statedir="$1" stock_dir="$2" harness_dir="$3" f
    rm -rf "$statedir/build"
    mkdir -p "$statedir/build"
    local stock_files=("$stock_dir"/*) i
    if [ "${REPRO_DIR_ORDER:-sorted}" = reverse ]; then
        for ((i = ${#stock_files[@]} - 1; i >= 0; i--)); do
            f="${stock_files[i]}"
            ln -sfn "$f" "$statedir/build/$(basename "$f")"
        done
    else
        for f in "${stock_files[@]}"; do
            ln -sfn "$f" "$statedir/build/$(basename "$f")"
        done
    fi
    if [ -n "${BUILD_ENGINE:-}" ]; then
        ln -sfn "$BUILD_ENGINE" "$statedir/build/build"
    fi
    # Rootless user namespaces forbid mknod; provide device
    # nodes by bind mount instead (see mknod-bind-shim.sh).
    # The engine puts $BUILD_DIR first in PATH (build
    # script), ahead of /usr/bin, so the shims live in the
    # statedir/build symlink directory.
    ln -sfn "$harness_dir/mknod-bind-shim.sh" "$statedir/build/mknod"
    ln -sfn "$harness_dir/init-buildsystem-shim.sh" \
        "$statedir/build/init_buildsystem"
}

mkdir -p "$build_root" /var/cache/obs/worker/cache
echo "worker-entry: repro outer home=$HOME build_path=$build_root cpu_affinity=${REPRO_CPU_AFFINITY:-unpinned} dir_order=${REPRO_DIR_ORDER:-sorted} hostname=$actual_hostname uid_gid=${REPRO_UID_GID:-stock} payload_dir_order=${BUILDCRAB_PAYLOAD_DIR_ORDER:-stock}"
setup_build_dir "$statedir" /usr/lib/build /harness
echo "worker-entry: build engine: $(readlink -f "$statedir/build/build")"
ls -l "$statedir/build/build"
echo "worker-entry: init_buildsystem shim: $statedir/build/init_buildsystem"
echo "worker-entry: mknod shim: $statedir/build/mknod"

# bubblewrap cannot create a user namespace inside the
# build-root chroot; on the flatpak leg bind the shim
# installer over call-flatpak-builder (see
# call-flatpak-builder-shim.sh). The recipe calls
# $BUILD_DIR/call-flatpak-builder and BUILD_DIR is
# /usr/lib/build, not this directory, so a symlink here
# would never be reached. The helper is a flatpak-only
# prerequisite: rpm/deb/arch/apk/kiwi/preinstallimage
# workers start without it,
# and a missing helper fails only the flatpak leg.
# A second run in the same mount namespace must not copy
# the already-bound shim over the preserved stock binary
# or stack another bind: the shim would then exec itself.
# The mount table is the evidence -- a bind already on
# the target means the first run's install stands.
call_flatpak_builder_bound() {
    # $1 = target path, $2 = mountinfo to read.
    awk -v target="$1" '$5 == target { found = 1 }
        END { exit(found ? 0 : 1) }' "$2"
}
install_call_flatpak_builder_shim() {
    # $1 = backend, $2 = target, $3 = stock copy,
    # $4 = shim, $5 = mountinfo to read.
    case "$1" in
        flatpak) ;;
        rpm|deb|arch|apk|kiwi|preinstallimage|docker|productcompose)
            echo "worker-entry: call-flatpak-builder shim not needed for $1 backend"
            return 0
            ;;
        *)
            echo "worker-entry: unknown backend $1" >&2
            return 1
            ;;
    esac
    if call_flatpak_builder_bound "$2" "$5"; then
        echo "worker-entry: call-flatpak-builder shim already bound; stock copy preserved"
    else
        install -D -m 0755 "$2" "$3" || return 1
        mount --bind "$4" "$2" || return 1
        echo "worker-entry: call-flatpak-builder shim bound over $2"
    fi
}
install_call_flatpak_builder_shim \
    "$FIXTURE_BACKEND" \
    /usr/lib/build/call-flatpak-builder \
    /usr/local/lib/call-flatpak-builder-stock \
    /harness/call-flatpak-builder-shim.sh \
    /proc/self/mountinfo

# A qemu-emulation fixture builds its arch on this
# worker: bs_worker registers the fixture hostarch so
# the scheduler dispatches that repository here, and
# the build root executes through the host
# qemu-<arch> binfmt registration (native on a host of
# the same arch). Without either, the root binaries
# cannot execute, so refuse by name instead of
# dispatching jobs that fail inside the root.
# binfmt_registration_ok <registration-file>: enabled,
# binfmt_misc itself enabled (the sibling status file:
# a handler can read enabled while the kernel will not
# invoke it), and pinned by the F flag. Foreign
# binaries run after entering the build root; without F
# the kernel resolves the interpreter path inside that
# root, where a host/container path check establishes
# nothing. With F the kernel holds the host binary
# open, so the path need not exist in the image or root.
binfmt_registration_ok() {
    local registration="$1" flags
    grep -qx enabled "$registration" 2>/dev/null || return 1
    grep -qx enabled "$(dirname "$registration")/status" \
        2>/dev/null || return 1
    flags="$(sed -n 's/^flags: //p' \
        "$registration" 2>/dev/null)"
    case "$flags" in
        *F*) return 0 ;;
        *) return 1 ;;
    esac
}

# The variant/arch pair already validated above; only
# the fixture hostarch registration and its binfmt
# prerequisite remain here. i586 keeps the worker's
# native-compat registration; x86_64 registers
# explicitly so a foreign host dispatches it through
# qemu-x86_64 instead of hanging undispatchable.
worker_arch_args=()
case "$FIXTURE_ARCH" in
    aarch64|ppc64le|s390x|riscv64|x86_64)
        if [ "$(uname -m)" != "$FIXTURE_ARCH" ] \
            && ! binfmt_registration_ok \
                "/host-binfmt-misc/qemu-$FIXTURE_ARCH"; then
            echo "worker-entry: $FIXTURE_ARCH fixture needs a $FIXTURE_ARCH host or an enabled F-pinned qemu-$FIXTURE_ARCH binfmt registration with binfmt_misc enabled" >&2
            exit 1
        fi
        worker_arch_args=(--arch "$FIXTURE_ARCH")
        ;;
esac

# The Factory config constrains ppc64le jobs to
# hardware:cpu:flag power8, and bs_worker derives cpu
# flags from /proc/cpuinfo: an emulated ppc64le worker
# on a foreign host advertises the host flags and no
# job dispatches. Present a POWER9 cpuinfo for that
# leg; the qemu-ppc64le root executes power8 code.
if [ "$FIXTURE_ARCH" = ppc64le ] \
    && [ "$(uname -m)" != ppc64le ]; then
    printf 'processor\t: 0\ncpu\t\t: POWER9 (architected), altivec supported\n' \
        > /tmp/cpuinfo-ppc64le
    if ! mount --bind /tmp/cpuinfo-ppc64le /proc/cpuinfo; then
        echo "worker-entry: ppc64le fixture needs a bind-mounted POWER9 /proc/cpuinfo for the power8 constraint; refusing" >&2
        exit 1
    fi
fi

chown -R obsrun:obsrun /srv/obs/run/
# The worker id is stable across repro arms: the hostname
# is a perturbed dimension there, and a hostname-derived
# id would leave the baseline worker registered stale.
# Outside repro mode REPRO_HOSTNAME is empty and the id
# keeps its hostname-derived shape.
worker_id="$actual_hostname:1"
if [ -n "${REPRO_HOSTNAME:-}" ]; then
    if [ "$actual_hostname" != "$REPRO_HOSTNAME" ]; then
        echo "worker-entry: repro hostname $REPRO_HOSTNAME is not effective (uname -n=$actual_hostname)" >&2
        exit 1
    fi
    worker_id="repro-worker:1"
fi
worker_cmd=(/obs/src/backend/bs_worker --hardstatus
    "${worker_arch_args[@]}"
    --root "$build_root"
    --statedir "$statedir" \
    --id "$worker_id" \
    --reposerver http://backend:5252 \
    --hostlabel OBS_WORKER_SECURITY_LEVEL_ \
    --jobs 1 \
    --cachedir /var/cache/obs/worker/cache \
    --cachesize 3967
    --nocodeupdate)
if [ -n "${REPRO_CPU_AFFINITY:-}" ]; then
    exec taskset -c "$REPRO_CPU_AFFINITY" "${worker_cmd[@]}"
fi
exec "${worker_cmd[@]}"
