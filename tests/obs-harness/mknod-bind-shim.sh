#!/usr/bin/env bash
# mknod replacement for the rootless worker container.
#
# A rootless user namespace forbids creating device nodes
# (mknod: Operation not permitted), which is how obs-build's
# create_devs populates $BUILD_ROOT/dev. The same devices are
# available in the worker container's own /dev, so bind-mount
# the matching node onto the target instead — the standard
# rootless-container way to provide /dev entries. Installed as
# $statedir/build/mknod by worker-entry.sh; the engine puts
# $BUILD_DIR first in PATH, so only the engine's host-side init
# sees it and the chroot has its own /usr/bin/mknod.
#
# Targets with no matching container device (loop0..3 when the
# host has no loop devices) become plain files: create_devs
# ignores mknod failure today, and an rpm chroot build does not
# open them. The substitution is announced on stderr so it is
# visible in the build log, never silent.
set -u

mode=
target=
while [ $# -gt 0 ]; do
    case "$1" in
        -m|--mode)
            if [ $# -lt 2 ]; then
                echo "mknod-bind-shim: $1 needs a mode argument" >&2
                exit 1
            fi
            mode=$2; shift 2 ;;
        -m*) mode=${1#-m}; shift ;;
        --mode=*) mode=${1#--mode=}; shift ;;
        -Z|--context|--context=*) shift ;;
        --)
            shift
            if [ $# -gt 0 ]; then
                target=$1; shift
            fi
            break ;;
        -*) shift ;;
        *) target=$1; shift; break ;;
    esac
done

if [ -z "$target" ]; then
    echo "mknod-bind-shim: no target in: $*" >&2
    exit 1
fi

name=$(basename "$target")
source=/dev/$name
mkdir -p "$(dirname "$target")"
rm -f "$target"
if [ -c "$source" ] || [ -b "$source" ]; then
    touch "$target"
    if mount --bind "$source" "$target"; then
        exit 0
    fi
    echo "mknod-bind-shim: bind mount $source -> $target failed" >&2
    exit 1
fi

echo "mknod-bind-shim: no container device $source; plain file for $target" >&2
touch "$target"
[ -n "$mode" ] && chmod "$mode" "$target" 2>/dev/null
exit 0
