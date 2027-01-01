#!/bin/sh
# Local dual-run comparison for baselibs generation in both
# forms.
#
# The OBS corpus package's baselibs-deb.conf generates
# nothing for its architecture, so generation itself has
# Stock forces baselibs when a
# baselibs-deb.conf sits beside the recipe, copies its
# mkbaselibs and the global deb config into the build
# root, and runs mkbaselibs with both configs over the
# built packages after the build. This script runs that
# stock arm (the host obs-build mkbaselibs and
# baselibs_global-deb.conf, from
# ${BUILDCRAB_STOCK_BUILD_DIR:-/usr/lib/build}) and the
# engine arm (the e2e-live runner: deb_baselibs_builds and
# deb_dsc_baselibs_builds, claimed Debian 13 tuple) over
# the same fixture sources in the same Debian 13 e2e
# image and compares, per form, the artifact name set,
# the built and generated .deb identity fields, relation
# fields by value (the empty relation fields stock
# mkbaselibs writes compare as absent, the engine
# dropping reset relations instead), payload
# listing/content, the generated DEBIAN listing with
# modes, its postinst and md5sums bytes, the .dsc
# identity, the source tarball payload listing (entry
# prefix waived), and the .changes/.buildinfo
# Source/Version identity. Build-date-bearing content
# and the generated control field order are not
# compared, matching the claimed entry's waived
# differences. The fixtures carry a local 64bit target;
# the 32bit, -devel, and global-target spellings, like
# the refusal shapes, are asserted at the
# declare/validate_init/plan level in the deb backend
# unit tests, not dual-run here.
set -eu
cd "$(dirname "$0")/.."

stock_build_dir=${BUILDCRAB_STOCK_BUILD_DIR:-/usr/lib/build}
for stock_file in mkbaselibs baselibs_global-deb.conf; do
    if [ ! -r "$stock_build_dir/$stock_file" ]; then
        echo "deb-baselibs-dualrun: stock $stock_file not readable in $stock_build_dir; set BUILDCRAB_STOCK_BUILD_DIR to an obs-build lib dir" >&2
        exit 1
    fi
done

image=localhost/buildcrab-e2e-deb:latest
work=$(mktemp -d)
kept_roots=
cleanup() {
    rm -rf "$work"
    for kept in $kept_roots; do
        if [ -d "$kept" ]; then
            rm -rf "$kept" 2>/dev/null || podman unshare rm -rf "$kept"
        fi
    done
}
trap cleanup EXIT

mkdir "$work/stock-tools"
cp "$stock_build_dir/mkbaselibs" "$work/stock-tools/"
cp "$stock_build_dir/baselibs_global-deb.conf" "$work/stock-tools/"

podman build -t "$image" \
    -f crates/buildcrab/tests/e2e-corpus/deb/Containerfile \
    crates/buildcrab/tests/e2e-corpus/deb >/dev/null

# compare <label> <stock-dir> <engine-dir>
compare() {
    cmp_label=$1; cmp_stock=$2; cmp_engine=$3
    podman run --rm --network=none \
        -v "$cmp_stock:/stock:ro,z" \
        -v "$cmp_engine:/engine:ro,z" \
        -e LABEL="$cmp_label" \
        "$image" sh -c '
        set -eu
        stem=buildcrab-e2e-hello_1.2.3
        generated=buildcrab-e2e-hello-64bit_1.2.3_arm64.deb
        payload=./usr/share/buildcrab-e2e-hello/hello.txt
        # Producer status is judged before any sort or
        # transform, as in deb-overlay-dualrun.sh.
        tmp=$(mktemp -d)
        capture() {
            cap_label=$1; cap_out=$2; shift 2
            if ! "$@" >"$cap_out"; then
                echo "producer failed: $cap_label" >&2
                exit 1
            fi
        }
        sorted_listing() {
            sl_label=$1; sl_out=$2; shift 2
            capture "$sl_label" "$sl_out.raw" "$@"
            sort "$sl_out.raw" >"$sl_out"
        }
        same_listing() {
            same_label=$1; same_stock=$2; same_engine=$3
            if ! cmp -s "$same_stock" "$same_engine"; then
                echo "$same_label differs:" >&2
                echo "stock:" >&2; cat "$same_stock" >&2
                echo "engine:" >&2; cat "$same_engine" >&2
                exit 1
            fi
        }
        sorted_listing "stock artifact names" "$tmp/stock-names" ls /stock
        sorted_listing "engine artifact names" "$tmp/engine-names" ls /engine
        same_listing "artifact names" "$tmp/stock-names" "$tmp/engine-names"
        for deb in ${stem}_all.deb $generated; do
            for field in Package Version Architecture Maintainer Section Priority Description; do
                stock_field=$(dpkg-deb --field "/stock/$deb" "$field")
                engine_field=$(dpkg-deb --field "/engine/$deb" "$field")
                if [ "$stock_field" != "$engine_field" ]; then
                    echo "$deb $field differs: $stock_field vs $engine_field" >&2
                    exit 1
                fi
            done
            # Reset relations compare by value: stock
            # writes them empty, the engine drops them.
            for field in Depends Pre-Depends Provides Recommends Suggests Replaces Conflicts Enhances; do
                stock_field=$(dpkg-deb --field "/stock/$deb" "$field" 2>/dev/null || true)
                engine_field=$(dpkg-deb --field "/engine/$deb" "$field" 2>/dev/null || true)
                if [ "$stock_field" != "$engine_field" ]; then
                    echo "$deb $field differs: $stock_field vs $engine_field" >&2
                    exit 1
                fi
            done
            capture "stock .deb payload" "$tmp/stock-payload.raw" dpkg-deb --contents "/stock/$deb"
            awk "{print \$6}" "$tmp/stock-payload.raw" >"$tmp/stock-payload.mid"
            sort "$tmp/stock-payload.mid" >"$tmp/stock-payload"
            capture "engine .deb payload" "$tmp/engine-payload.raw" dpkg-deb --contents "/engine/$deb"
            awk "{print \$6}" "$tmp/engine-payload.raw" >"$tmp/engine-payload.mid"
            sort "$tmp/engine-payload.mid" >"$tmp/engine-payload"
            same_listing "$deb payload" "$tmp/stock-payload" "$tmp/engine-payload"
            capture "stock payload content" "$tmp/stock-hello.tar" dpkg-deb --fsys-tarfile "/stock/$deb"
            capture "stock payload content" "$tmp/stock-hello" tar -xOf "$tmp/stock-hello.tar" "$payload"
            capture "engine payload content" "$tmp/engine-hello.tar" dpkg-deb --fsys-tarfile "/engine/$deb"
            capture "engine payload content" "$tmp/engine-hello" tar -xOf "$tmp/engine-hello.tar" "$payload"
            same_listing "$deb payload content" "$tmp/stock-hello" "$tmp/engine-hello"
        done
        # The generated DEBIAN listing with modes, and
        # its postinst and md5sums bytes exactly.
        for arm in stock engine; do
            capture "$arm generated DEBIAN" "$tmp/$arm-ctrl.tar" dpkg-deb --ctrl-tarfile "/$arm/$generated"
            capture "$arm generated DEBIAN listing" "$tmp/$arm-ctrl.raw" tar -tvf "$tmp/$arm-ctrl.tar"
            awk "{print \$1, \$6}" "$tmp/$arm-ctrl.raw" >"$tmp/$arm-ctrl.mid"
            sort "$tmp/$arm-ctrl.mid" >"$tmp/$arm-ctrl"
            capture "$arm generated postinst" "$tmp/$arm-postinst" tar -xOf "$tmp/$arm-ctrl.tar" ./postinst
            capture "$arm generated md5sums" "$tmp/$arm-md5sums" tar -xOf "$tmp/$arm-ctrl.tar" ./md5sums
        done
        same_listing "generated DEBIAN listing" "$tmp/stock-ctrl" "$tmp/engine-ctrl"
        same_listing "generated postinst" "$tmp/stock-postinst" "$tmp/engine-postinst"
        same_listing "generated md5sums" "$tmp/stock-md5sums" "$tmp/engine-md5sums"
        dsc=${stem}.dsc
        for field in Source Version Binary Architecture Maintainer Build-Depends; do
            stock_field=$(grep "^$field:" "/stock/$dsc")
            engine_field=$(grep "^$field:" "/engine/$dsc")
            if [ "$stock_field" != "$engine_field" ]; then
                echo ".dsc $field differs: $stock_field vs $engine_field" >&2
                exit 1
            fi
        done
        tarball=${stem}.tar.xz
        capture "stock source tarball" "$tmp/stock-tar.raw" tar -tf "/stock/$tarball"
        sed "s|^[^/]*/||" "$tmp/stock-tar.raw" >"$tmp/stock-tar.mid"
        sort "$tmp/stock-tar.mid" >"$tmp/stock-tar"
        capture "engine source tarball" "$tmp/engine-tar.raw" tar -tf "/engine/$tarball"
        sed "s|^[^/]*/||" "$tmp/engine-tar.raw" >"$tmp/engine-tar.mid"
        sort "$tmp/engine-tar.mid" >"$tmp/engine-tar"
        same_listing "source tarball payload" "$tmp/stock-tar" "$tmp/engine-tar"
        for file in ${stem}_amd64.changes ${stem}_amd64.buildinfo; do
            for field in Source Version; do
                stock_field=$(grep "^$field:" "/stock/$file")
                engine_field=$(grep "^$field:" "/engine/$file")
                if [ "$stock_field" != "$engine_field" ]; then
                    echo "$file $field differs: $stock_field vs $engine_field" >&2
                    exit 1
                fi
            done
        done
        tr "\n" " " <"$tmp/stock-names" >"$tmp/clean-names"
        echo "deb baselibs $LABEL dual-run clean: $(cat "$tmp/clean-names")"
    '
}

# engine_arm <case> <deb-name> <out-dir>
engine_arm() {
    case_name=$1; deb_name=$2; out=$3
    BUILDCRAB_E2E_KEEP=1 cargo run --locked -p buildcrab --features e2e-live \
        --bin e2e-live -- "$case_name" >"$work/$case_name.log" 2>&1 || {
        cat "$work/$case_name.log" >&2
        exit 1
    }
    sed -n 's/^keeping case root //p' "$work/$case_name.log" >"$work/$case_name.kept"
    kept=$(tail -n 1 "$work/$case_name.kept")
    if [ -z "$kept" ] || [ ! -d "$kept/root" ]; then
        echo "deb-baselibs-dualrun: engine case root not kept for $case_name" >&2
        cat "$work/$case_name.log" >&2
        exit 1
    fi
    kept_roots="$kept_roots $kept"
    find "$kept/root" -name "$deb_name" >"$work/$case_name.debs" 2>/dev/null || true
    engine_deb=$(head -n 1 "$work/$case_name.debs")
    if [ -z "$engine_deb" ]; then
        echo "deb-baselibs-dualrun: engine .deb not found under $kept/root" >&2
        exit 1
    fi
    engine_dir=$(dirname "$engine_deb")
    mkdir "$out"
    # Copy every artifact file, not the stem glob, so a
    # stray file beside the artifacts reaches the
    # artifact-names compare instead of being masked.
    for artifact in "$engine_dir"/*; do
        if [ -f "$artifact" ]; then
            cp "$artifact" "$out/"
        fi
    done
}

# Stock baselibs generation, as stock create_baselibs
# runs it in the root: mkbaselibs with the global deb
# config and the local baselibs-deb.conf over the built
# package, writing the generated package to
# /usr/src/packages/DEBS. The fixture rules call the
# staged dependency binary the engine case installs;
# the stock arm seeds the same path with a no-op, as in
# deb-overlay-dualrun.sh.
# The fragment expands in the container shell, not here.
# shellcheck disable=SC2016
stock_baselibs='
        mkdir -p /usr/src/packages/DEBS
        # Stock mkbaselibs writes the reset relation
        # fields empty in hash order, and dpkg-deb
        # intermittently segfaults on that control
        # layout while mkbaselibs still exits 0 with no
        # generated package. Retry the stock generation
        # a bounded number of times; a run that never
        # generates fails the comparison instead of comparing
        # a missing package.
        attempt=0
        until test -f /usr/src/packages/DEBS/buildcrab-e2e-hello-64bit_1.2.3_arm64.deb; do
            attempt=$((attempt + 1))
            if test "$attempt" -gt 10; then
                cat /tmp/mkbaselibs.log >&2
                echo "stock mkbaselibs generated no package in 10 attempts" >&2
                exit 1
            fi
            perl /stock-tools/mkbaselibs \
                -c /stock-tools/baselibs_global-deb.conf \
                -c "$1" \
                /tmp/buildcrab-e2e-hello_1.2.3_all.deb \
                >/tmp/mkbaselibs.log 2>&1 || {
                cat /tmp/mkbaselibs.log >&2
                exit 1
            }
        done
        cp /tmp/buildcrab-e2e-hello_1.2.3* /out/
        cp /usr/src/packages/DEBS/buildcrab-e2e-hello-64bit_1.2.3_arm64.deb /out/
'

# Control form stock arm: build the staged tree, then
# generate baselibs from its baselibs-deb.conf.
mkdir "$work/stock-control"
podman run --rm --network=none \
    -v "$PWD/crates/buildcrab/tests/e2e-corpus/deb/baselibs:/src:ro,z" \
    -v "$work/stock-tools:/stock-tools:ro,z" \
    -v "$work/stock-control:/out:z" \
    "$image" sh -c '
        set -eu
        printf "#!/bin/sh\nexit 0\n" > /usr/bin/buildcrab-e2e-dep
        chmod +x /usr/bin/buildcrab-e2e-dep
        cp -a /src /tmp/BUILD
        cd /tmp/BUILD
        dpkg-buildpackage -us -uc >/tmp/stock-build.log 2>&1 || {
            cat /tmp/stock-build.log >&2
            exit 1
        }
        set -- /tmp/BUILD/baselibs-deb.conf
    '"$stock_baselibs"
engine_arm deb_baselibs_builds buildcrab-e2e-hello_1.2.3_all.deb "$work/engine-control"
compare control "$work/stock-control" "$work/engine-control"

# .dsc form stock arm: extract the source, build it,
# then generate baselibs from the baselibs-deb.conf
# beside the .dsc.
mkdir "$work/stock-dsc"
podman run --rm --network=none \
    -v "$PWD/crates/buildcrab/tests/e2e-corpus/deb/dsc-baselibs:/src:ro,z" \
    -v "$work/stock-tools:/stock-tools:ro,z" \
    -v "$work/stock-dsc:/out:z" \
    "$image" sh -c '
        set -eu
        printf "#!/bin/sh\nexit 0\n" > /usr/bin/buildcrab-e2e-dep
        chmod +x /usr/bin/buildcrab-e2e-dep
        cp -a /src/. /tmp/
        cd /tmp
        dpkg-source -x buildcrab-e2e-hello_1.2.3.dsc >/tmp/extract.log 2>&1 || {
            cat /tmp/extract.log >&2
            exit 1
        }
        cd buildcrab-e2e-hello-1.2.3
        dpkg-buildpackage -us -uc >/tmp/stock-build.log 2>&1 || {
            cat /tmp/stock-build.log >&2
            exit 1
        }
        set -- /tmp/baselibs-deb.conf
    '"$stock_baselibs"'
        rm /out/buildcrab-e2e-hello_1.2.3.dsc.orig 2>/dev/null || true
    '
engine_arm deb_dsc_baselibs_builds buildcrab-e2e-hello_1.2.3_all.deb "$work/engine-dsc"
compare dsc "$work/stock-dsc" "$work/engine-dsc"
