#!/bin/sh
# Local dual-run comparison for the control-form
# debian.control/debian.changelog overlay.
#
# The OBS corpus cannot carry this shape: package sources
# upload as flat files, so no nested debian/control tree
# dual-runs there. Stock builds the shape from a source
# tree (scmsync): recipe_prepare_dsc moves the sources to
# BUILD, moves debian.control/debian.changelog over
# debian/, and dpkg-buildpackage builds source-inclusive.
# This script runs that stock arm and the engine arm
# (the e2e-live runner, deb_overlay_builds, claimed Debian
# 13 tuple) over the same fixture tree in the same Debian
# 13 e2e image and compares the artifact name set, the
# .deb identity fields (Package, Version, Architecture,
# Maintainer, Section, Priority, Description) and payload
# listing/content, the .dsc identity (Source, Version,
# Binary, Architecture, Maintainer, Build-Depends), the
# source tarball payload listing (entry prefix waived),
# and the .changes/.buildinfo Source/Version identity.
# Build-date-bearing content (.buildinfo and .changes
# checksums and dates, Installed-Size) is not compared,
# matching the claimed entry's waived differences. The
# fixture is the debian/control recipe spelling carrying
# both overlays; the debian.control spelling and each
# single-overlay subset are asserted directly at the
# declare/validate_init/plan level in the deb backend
# unit tests, not dual-run here.
set -eu
cd "$(dirname "$0")/.."

image=localhost/buildcrab-e2e-deb:latest
fixture=crates/buildcrab/tests/e2e-corpus/deb/overlay
work=$(mktemp -d)
kept=
cleanup() {
    rm -rf "$work"
    if [ -n "$kept" ] && [ -d "$kept" ]; then
        rm -rf "$kept" 2>/dev/null || podman unshare rm -rf "$kept"
    fi
}
trap cleanup EXIT

podman build -t "$image" \
    -f crates/buildcrab/tests/e2e-corpus/deb/Containerfile \
    crates/buildcrab/tests/e2e-corpus/deb >/dev/null

# Stock arm: the recipe_prepare_dsc control-form steps and
# the stock build command, in the e2e image. The fixture
# rules call the staged dependency binary the engine case
# installs; the stock arm seeds the same path with a no-op
# so the comparison judges the overlay shape, not the
# dependency install the corpus already proves.
mkdir "$work/stock"
podman run --rm --network=none \
    -v "$PWD/$fixture:/src:ro,z" \
    -v "$work/stock:/out:z" \
    "$image" sh -c '
        set -eu
        printf "#!/bin/sh\nexit 0\n" > /usr/bin/buildcrab-e2e-dep
        chmod +x /usr/bin/buildcrab-e2e-dep
        cp -a /src /tmp/BUILD
        cd /tmp/BUILD
        if test -d debian; then
            for f in debian.control debian.changelog; do
                test -f "$f" || continue
                mv "$f" "debian/${f#debian.}"
            done
        fi
        dpkg-buildpackage -us -uc >/tmp/stock-build.log 2>&1 || {
            cat /tmp/stock-build.log >&2
            exit 1
        }
        cp /tmp/buildcrab-e2e-overlay_1.2.4* /out/
    '

# Engine arm: the claimed-tuple live e2e case, keeping its
# case root so the artifacts compare against stock.
BUILDCRAB_E2E_KEEP=1 cargo run --locked -p buildcrab --features e2e-live \
    --bin e2e-live -- deb_overlay_builds >"$work/engine.log" 2>&1 || {
    cat "$work/engine.log" >&2
    exit 1
}
sed -n 's/^keeping case root //p' "$work/engine.log" >"$work/kept-roots"
kept=$(tail -n 1 "$work/kept-roots")
if [ -z "$kept" ] || [ ! -d "$kept/root" ]; then
    echo "deb-overlay-dualrun: engine case root not kept" >&2
    cat "$work/engine.log" >&2
    exit 1
fi
find "$kept/root" -name 'buildcrab-e2e-overlay_1.2.4_all.deb' >"$work/engine-debs" 2>/dev/null || true
engine_deb=$(head -n 1 "$work/engine-debs")
if [ -z "$engine_deb" ]; then
    echo "deb-overlay-dualrun: engine .deb not found under $kept/root" >&2
    exit 1
fi
engine_dir=$(dirname "$engine_deb")
mkdir "$work/engine"
cp "$engine_dir"/buildcrab-e2e-overlay_1.2.4* "$work/engine/"

# Compare inside the image, where dpkg-deb lives.
podman run --rm --network=none \
    -v "$work/stock:/stock:ro,z" \
    -v "$work/engine:/engine:ro,z" \
    "$image" sh -c '
        set -eu
        # Producer status is judged before any sort or
        # transform: a pipeline reports only its last
        # command, so two truncated archives emitting
        # identical partial listings would compare clean.
        # Every producer captures to a temp file first.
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
        payload_listing() {
            pl_label=$1; pl_out=$2; pl_deb=$3
            capture "$pl_label" "$pl_out.raw" dpkg-deb --contents "$pl_deb"
            awk "{print \$6}" "$pl_out.raw" >"$pl_out.mid"
            sort "$pl_out.mid" >"$pl_out"
        }
        payload_content() {
            pc_label=$1; pc_out=$2; pc_deb=$3; pc_payload=$4
            capture "$pc_label" "$pc_out.tar" dpkg-deb --fsys-tarfile "$pc_deb"
            capture "$pc_label" "$pc_out" tar -xOf "$pc_out.tar" "$pc_payload"
        }
        sorted_listing "stock artifact names" "$tmp/stock-names" ls /stock
        sorted_listing "engine artifact names" "$tmp/engine-names" ls /engine
        same_listing "artifact names" "$tmp/stock-names" "$tmp/engine-names"
        deb=buildcrab-e2e-overlay_1.2.4_all.deb
        for field in Package Version Architecture Maintainer Section Priority Description; do
            stock_field=$(dpkg-deb --field "/stock/$deb" "$field")
            engine_field=$(dpkg-deb --field "/engine/$deb" "$field")
            if [ "$stock_field" != "$engine_field" ]; then
                echo ".deb $field differs: $stock_field vs $engine_field" >&2
                exit 1
            fi
        done
        payload_listing "stock .deb payload" "$tmp/stock-payload" "/stock/$deb"
        payload_listing "engine .deb payload" "$tmp/engine-payload" "/engine/$deb"
        same_listing ".deb payload" "$tmp/stock-payload" "$tmp/engine-payload"
        payload=./usr/share/buildcrab-e2e-overlay/hello.txt
        payload_content "stock payload content" "$tmp/stock-hello" "/stock/$deb" "$payload"
        payload_content "engine payload content" "$tmp/engine-hello" "/engine/$deb" "$payload"
        same_listing "payload content" "$tmp/stock-hello" "$tmp/engine-hello"
        dsc=buildcrab-e2e-overlay_1.2.4.dsc
        for field in Source Version Binary Architecture Maintainer Build-Depends; do
            stock_field=$(grep "^$field:" "/stock/$dsc")
            engine_field=$(grep "^$field:" "/engine/$dsc")
            if [ "$stock_field" != "$engine_field" ]; then
                echo ".dsc $field differs: $stock_field vs $engine_field" >&2
                exit 1
            fi
        done
        tarball=buildcrab-e2e-overlay_1.2.4.tar.xz
        capture "stock source tarball" "$tmp/stock-tar.raw" tar -tf "/stock/$tarball"
        sed "s|^[^/]*/||" "$tmp/stock-tar.raw" >"$tmp/stock-tar.mid"
        sort "$tmp/stock-tar.mid" >"$tmp/stock-tar"
        capture "engine source tarball" "$tmp/engine-tar.raw" tar -tf "/engine/$tarball"
        sed "s|^[^/]*/||" "$tmp/engine-tar.raw" >"$tmp/engine-tar.mid"
        sort "$tmp/engine-tar.mid" >"$tmp/engine-tar"
        same_listing "source tarball payload" "$tmp/stock-tar" "$tmp/engine-tar"
        for file in buildcrab-e2e-overlay_1.2.4_amd64.changes buildcrab-e2e-overlay_1.2.4_amd64.buildinfo; do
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
        echo "deb overlay dual-run clean: $(cat "$tmp/clean-names")"
    '
