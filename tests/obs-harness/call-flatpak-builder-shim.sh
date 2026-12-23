#!/usr/bin/env bash
# call-flatpak-builder replacement for the harness worker.
#
# Stock obs-build runs flatpak-builder in the build-root
# chroot, where bubblewrap cannot create a user namespace
# (see bwrap-no-userns-shim.py). Install that shim into
# the build root and point flatpak at it through
# bwrap, then exec the stock copy worker-entry
# preserved before bind-mounting this shim over
# /usr/lib/build/call-flatpak-builder: recipe,
# unshare, mounts and bundle creation stay stock in both
# arms. Installed as $statedir/build/call-flatpak-builder
# by worker-entry.sh, like the mknod shim.
set -u

root=
prev=
for arg in "$@"; do
    if [ "$prev" = --root ]; then
        root=$arg
    fi
    prev=$arg
done
if [ -z "$root" ]; then
    echo "call-flatpak-builder-shim: no --root in: $*" >&2
    exit 1
fi
# flatpak reads FLATPAK_BWRAP for the bwrap path, but the
# build script sanitises the environment before the
# recipe runs, so the variable never reaches the chroot.
# Replace the build root's bwrap with the shim instead,
# keeping the real binary beside it for the shim to exec.
if [ ! -e "$root/usr/bin/bwrap-real" ]; then
    if ! mv "$root/usr/bin/bwrap" "$root/usr/bin/bwrap-real"; then
        echo "call-flatpak-builder-shim: cannot move $root/usr/bin/bwrap aside" >&2
        exit 1
    fi
fi
if ! install -m 0755 /harness/bwrap-no-userns-shim.py \
        "$root/usr/bin/bwrap"; then
    echo "call-flatpak-builder-shim: cannot install bwrap shim into $root" >&2
    exit 1
fi
exec /usr/local/lib/call-flatpak-builder-stock "$@"
