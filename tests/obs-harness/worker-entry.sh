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
ensure_container_marker /run/.containerenv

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
    for f in "$stock_dir"/*; do
        ln -sfn "$f" "$statedir/build/$(basename "$f")"
    done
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

statedir=/srv/obs/run/worker/1
mkdir -p /var/cache/obs/worker/root_1 /var/cache/obs/worker/cache
setup_build_dir "$statedir" /usr/lib/build /harness
echo "worker-entry: build engine: $(readlink -f "$statedir/build/build")"
ls -l "$statedir/build/build"
echo "worker-entry: init_buildsystem shim: $statedir/build/init_buildsystem"
echo "worker-entry: mknod shim: $statedir/build/mknod"

# bubblewrap cannot create a user namespace inside the
# build-root chroot; bind the shim installer over
# call-flatpak-builder (see call-flatpak-builder-shim.sh).
# The recipe calls $BUILD_DIR/call-flatpak-builder and
# BUILD_DIR is /usr/lib/build, not this directory, so a
# symlink here would never be reached.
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
if call_flatpak_builder_bound \
        /usr/lib/build/call-flatpak-builder \
        /proc/self/mountinfo; then
    echo "worker-entry: call-flatpak-builder shim already bound; stock copy preserved"
else
    install -D -m 0755 /usr/lib/build/call-flatpak-builder \
        /usr/local/lib/call-flatpak-builder-stock
    mount --bind /harness/call-flatpak-builder-shim.sh \
        /usr/lib/build/call-flatpak-builder
    echo "worker-entry: call-flatpak-builder shim bound over /usr/lib/build/call-flatpak-builder"
fi

chown -R obsrun:obsrun /srv/obs/run/
exec /obs/src/backend/bs_worker --hardstatus \
    --root /var/cache/obs/worker/root_1 \
    --statedir "$statedir" \
    --id "$HOSTNAME:1" \
    --reposerver http://backend:5252 \
    --hostlabel OBS_WORKER_SECURITY_LEVEL_ \
    --jobs 1 \
    --cachedir /var/cache/obs/worker/cache \
    --cachesize 3967 \
    --nocodeupdate
