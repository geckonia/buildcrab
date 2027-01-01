#!/bin/sh
# Local dual-run comparison for the debian.obscpio overlay in
# both forms.
#
# The OBS corpus cannot carry the control form: package
# sources upload as flat files, so no nested debian/ tree
# dual-runs there. Stock unpacks a sibling debian.obscpio
# over the source root before recipe preparation (control
# form: its debian/ entries merge over the staged tree;
# .dsc form: over the extracted tree), then builds
# source-inclusive. This script runs that stock arm and
# the engine arm (the e2e-live runner: deb_obscpio_builds
# and deb_dsc_obscpio_builds, claimed Debian 13 tuple)
# over the same fixture trees in the same Debian 13 e2e
# image and compares, per form, the artifact name set,
# the .deb identity fields and payload listing/content,
# the .dsc identity, the source tarball payload listing
# (entry prefix waived), and the .changes/.buildinfo
# Source/Version identity. Build-date-bearing content is
# not compared, matching the claimed entry's waived
# differences. The control fixture's archive carries the
# package identity (control and changelog merge over the
# tree); the .dsc fixture's archive replaces the install
# file so the payload gains the overlay copy. The
# creating-tree spelling and obscpio combined with the
# overlay, build.origtar, the stamp, or build.script,
# like the subset and refusal shapes, are asserted at
# the declare/validate_init/plan level in the deb
# backend unit tests, not dual-run here.
set -eu
cd "$(dirname "$0")/.."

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

podman build -t "$image" \
    -f crates/buildcrab/tests/e2e-corpus/deb/Containerfile \
    crates/buildcrab/tests/e2e-corpus/deb >/dev/null

# compare <label> <stock-dir> <engine-dir> <stem> <payload>
compare() {
    label=$1; stock=$2; engine=$3; stem=$4; payload=$5
    podman run --rm --network=none \
        -v "$stock:/stock:ro,z" \
        -v "$engine:/engine:ro,z" \
        -e STEM="$stem" -e PAYLOAD="$payload" -e LABEL="$label" \
        "$image" sh -c '
        set -eu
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
        deb=${STEM}_all.deb
        for field in Package Version Architecture Maintainer Section Priority Description; do
            stock_field=$(dpkg-deb --field "/stock/$deb" "$field")
            engine_field=$(dpkg-deb --field "/engine/$deb" "$field")
            if [ "$stock_field" != "$engine_field" ]; then
                echo ".deb $field differs: $stock_field vs $engine_field" >&2
                exit 1
            fi
        done
        capture "stock .deb payload" "$tmp/stock-payload.raw" dpkg-deb --contents "/stock/$deb"
        awk "{print \$6}" "$tmp/stock-payload.raw" >"$tmp/stock-payload.mid"
        sort "$tmp/stock-payload.mid" >"$tmp/stock-payload"
        capture "engine .deb payload" "$tmp/engine-payload.raw" dpkg-deb --contents "/engine/$deb"
        awk "{print \$6}" "$tmp/engine-payload.raw" >"$tmp/engine-payload.mid"
        sort "$tmp/engine-payload.mid" >"$tmp/engine-payload"
        same_listing ".deb payload" "$tmp/stock-payload" "$tmp/engine-payload"
        capture "stock payload content" "$tmp/stock-hello.tar" dpkg-deb --fsys-tarfile "/stock/$deb"
        capture "stock payload content" "$tmp/stock-hello" tar -xOf "$tmp/stock-hello.tar" "$PAYLOAD"
        capture "engine payload content" "$tmp/engine-hello.tar" dpkg-deb --fsys-tarfile "/engine/$deb"
        capture "engine payload content" "$tmp/engine-hello" tar -xOf "$tmp/engine-hello.tar" "$PAYLOAD"
        same_listing "payload content" "$tmp/stock-hello" "$tmp/engine-hello"
        dsc=${STEM}.dsc
        for field in Source Version Binary Architecture Maintainer Build-Depends; do
            stock_field=$(grep "^$field:" "/stock/$dsc")
            engine_field=$(grep "^$field:" "/engine/$dsc")
            if [ "$stock_field" != "$engine_field" ]; then
                echo ".dsc $field differs: $stock_field vs $engine_field" >&2
                exit 1
            fi
        done
        tarball=${STEM}.tar.xz
        capture "stock source tarball" "$tmp/stock-tar.raw" tar -tf "/stock/$tarball"
        sed "s|^[^/]*/||" "$tmp/stock-tar.raw" >"$tmp/stock-tar.mid"
        sort "$tmp/stock-tar.mid" >"$tmp/stock-tar"
        capture "engine source tarball" "$tmp/engine-tar.raw" tar -tf "/engine/$tarball"
        sed "s|^[^/]*/||" "$tmp/engine-tar.raw" >"$tmp/engine-tar.mid"
        sort "$tmp/engine-tar.mid" >"$tmp/engine-tar"
        same_listing "source tarball payload" "$tmp/stock-tar" "$tmp/engine-tar"
        for file in ${STEM}_amd64.changes ${STEM}_amd64.buildinfo; do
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
        echo "deb obscpio $LABEL dual-run clean: $(cat "$tmp/clean-names")"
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
        echo "deb-obscpio-dualrun: engine case root not kept for $case_name" >&2
        cat "$work/$case_name.log" >&2
        exit 1
    fi
    kept_roots="$kept_roots $kept"
    find "$kept/root" -name "$deb_name" >"$work/$case_name.debs" 2>/dev/null || true
    engine_deb=$(head -n 1 "$work/$case_name.debs")
    if [ -z "$engine_deb" ]; then
        echo "deb-obscpio-dualrun: engine .deb not found under $kept/root" >&2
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

# Control form stock arm: unpack the archive over the
# staged tree, then the stock build command. The fixture
# rules call the staged dependency binary the engine case
# installs; the stock arm seeds the same path with a
# no-op, as in deb-overlay-dualrun.sh.
mkdir "$work/stock-control"
podman run --rm --network=none \
    -v "$PWD/crates/buildcrab/tests/e2e-corpus/deb/obscpio:/src:ro,z" \
    -v "$work/stock-control:/out:z" \
    "$image" sh -c '
        set -eu
        printf "#!/bin/sh\nexit 0\n" > /usr/bin/buildcrab-e2e-dep
        chmod +x /usr/bin/buildcrab-e2e-dep
        cp -a /src /tmp/BUILD
        cd /tmp/BUILD
        cpio --extract --make-directories --unconditional --preserve-modification-time --no-absolute-filenames --quiet < debian.obscpio
        rm debian.obscpio
        dpkg-buildpackage -us -uc >/tmp/stock-build.log 2>&1 || {
            cat /tmp/stock-build.log >&2
            exit 1
        }
        cp /tmp/buildcrab-e2e-obscpio_1.2.5* /out/
    '
engine_arm deb_obscpio_builds buildcrab-e2e-obscpio_1.2.5_all.deb "$work/engine-control"
compare control "$work/stock-control" "$work/engine-control" \
    buildcrab-e2e-obscpio_1.2.5 \
    ./usr/share/buildcrab-e2e-obscpio/hello.txt

# .dsc form stock arm: extract the source, unpack the
# archive over the extracted tree, then build.
mkdir "$work/stock-dsc"
podman run --rm --network=none \
    -v "$PWD/crates/buildcrab/tests/e2e-corpus/deb/dsc-obscpio:/src:ro,z" \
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
        cpio --extract --make-directories --unconditional --preserve-modification-time --no-absolute-filenames --quiet < ../debian.obscpio
        dpkg-buildpackage -us -uc >/tmp/stock-build.log 2>&1 || {
            cat /tmp/stock-build.log >&2
            exit 1
        }
        cp /tmp/buildcrab-e2e-hello_1.2.3* /out/
        rm /out/buildcrab-e2e-hello_1.2.3.dsc.orig 2>/dev/null || true
    '
engine_arm deb_dsc_obscpio_builds buildcrab-e2e-hello_1.2.3_all.deb "$work/engine-dsc"
compare dsc "$work/stock-dsc" "$work/engine-dsc" \
    buildcrab-e2e-hello_1.2.3 \
    ./usr/share/buildcrab-e2e-hello/obscpio/hello.txt
