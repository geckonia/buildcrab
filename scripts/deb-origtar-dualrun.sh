#!/bin/sh
# Local dual-run proof for the control-form build.origtar
# gzip export.
#
# The OBS corpus cannot carry this shape: package sources
# upload as flat files, so no build.origtar directory
# dual-runs there. Stock builds the shape from a source
# tree (scmsync): recipe_prepare_dsc exports each
# build.origtar/*.tar gzipped beside the topdir
# (dsc_export_origtar), removes the directory, moves the
# sources to BUILD, and dpkg-buildpackage builds
# source-inclusive. This script runs that stock arm and
# the engine arm (scripts/e2e-live.sh deb_origtar_builds,
# claimed Debian 13 tuple) over the same fixture tree in
# the same Debian 13 e2e image and compares the artifact
# name set, the .deb identity fields (Package, Version,
# Architecture, Maintainer, Section, Priority,
# Description) and payload listing/content, the .dsc
# identity (Source, Version, Binary, Architecture,
# Maintainer, Build-Depends), the source tarball payload
# listing (entry prefix waived, so a build.origtar tree
# leaking into either source package differs), the
# .changes/.buildinfo Source/Version identity, and the
# exported upstream.tar.gz tar payload (listing, content,
# and decompressed bytes). The gzip header timestamp is
# not compared: stock gzip stamps wall-clock time, the
# engine exports with gzip -n, matching the claim
# evidence waived differences. Build-date-bearing content
# (.buildinfo and .changes checksums and dates,
# Installed-Size) is not compared either. The fixture is
# the gzip form; the pristine-tar delta form recreates
# through a different tool, is asserted at the
# declare/validate_init/plan level in unit tests, and
# still refuses on the claimed tuple.
set -eu
cd "$(dirname "$0")/.."

image=localhost/buildcrab-e2e-deb:latest
fixture=crates/buildcrab/tests/e2e-corpus/deb/origtar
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

# Stock arm: the recipe_prepare_dsc control-form steps
# (dsc_export_origtar, then the move to BUILD) and the
# stock build command, in the e2e image. The fixture
# rules call the staged dependency binary the engine case
# installs; the stock arm seeds the same path with a
# no-op so the comparison judges the origtar shape, not
# the dependency install the corpus already proves.
mkdir "$work/stock"
podman run --rm --network=none \
    -v "$PWD/$fixture:/src:ro,z" \
    -v "$work/stock:/out:z" \
    "$image" sh -c '
        set -eu
        printf "#!/bin/sh\nexit 0\n" > /usr/bin/buildcrab-e2e-dep
        chmod +x /usr/bin/buildcrab-e2e-dep
        cp -a /src /tmp/SOURCES
        for tar in /tmp/SOURCES/build.origtar/*.tar; do
            gzip < "$tar" > "/tmp/$(basename "$tar").gz"
        done
        rm -rf /tmp/SOURCES/build.origtar
        mv /tmp/SOURCES /tmp/BUILD
        cd /tmp/BUILD
        dpkg-buildpackage -us -uc >/tmp/stock-build.log 2>&1 || {
            cat /tmp/stock-build.log >&2
            exit 1
        }
        cp /tmp/buildcrab-e2e-origtar_1.2.3* /tmp/upstream.tar.gz /out/
    '

# Engine arm: the claimed-tuple live e2e case, keeping its
# case root so the artifacts compare against stock.
BUILDCRAB_E2E_KEEP=1 scripts/e2e-live.sh deb_origtar_builds \
    >"$work/engine.log" 2>&1 || {
    cat "$work/engine.log" >&2
    exit 1
}
kept=$(sed -n 's/^keeping case root //p' "$work/engine.log" | tail -n 1)
if [ -z "$kept" ] || [ ! -d "$kept/root" ]; then
    echo "deb-origtar-dualrun: engine case root not kept" >&2
    cat "$work/engine.log" >&2
    exit 1
fi
engine_deb=$(find "$kept/root" -name 'buildcrab-e2e-origtar_1.2.3_all.deb' 2>/dev/null | head -n 1)
if [ -z "$engine_deb" ]; then
    echo "deb-origtar-dualrun: engine .deb not found under $kept/root" >&2
    exit 1
fi
engine_dir=$(dirname "$engine_deb")
mkdir "$work/engine"
cp "$engine_dir"/buildcrab-e2e-origtar_1.2.3* "$work/engine/"
# The export lands beside the source root, in the same
# artifact directory as the .deb; a copy anywhere else in
# the case root is not the exported artifact.
if [ ! -f "$engine_dir/upstream.tar.gz" ]; then
    echo "deb-origtar-dualrun: engine upstream.tar.gz not beside the .deb in $engine_dir" >&2
    exit 1
fi
cp "$engine_dir/upstream.tar.gz" "$work/engine/"

# Compare inside the image, where dpkg-deb lives.
podman run --rm --network=none \
    -v "$work/stock:/stock:ro,z" \
    -v "$work/engine:/engine:ro,z" \
    "$image" sh -c '
        set -eu
        stock_names=$(cd /stock && ls | sort)
        engine_names=$(cd /engine && ls | sort)
        if [ "$stock_names" != "$engine_names" ]; then
            echo "artifact names differ:" >&2
            echo "stock: $stock_names" >&2
            echo "engine: $engine_names" >&2
            exit 1
        fi
        deb=buildcrab-e2e-origtar_1.2.3_all.deb
        for field in Package Version Architecture Maintainer Section Priority Description; do
            stock_field=$(dpkg-deb --field "/stock/$deb" "$field")
            engine_field=$(dpkg-deb --field "/engine/$deb" "$field")
            if [ "$stock_field" != "$engine_field" ]; then
                echo ".deb $field differs: $stock_field vs $engine_field" >&2
                exit 1
            fi
        done
        stock_payload=$(dpkg-deb --contents "/stock/$deb" | awk "{print \$6}" | sort)
        engine_payload=$(dpkg-deb --contents "/engine/$deb" | awk "{print \$6}" | sort)
        if [ "$stock_payload" != "$engine_payload" ]; then
            echo ".deb payload differs:" >&2
            echo "stock: $stock_payload" >&2
            echo "engine: $engine_payload" >&2
            exit 1
        fi
        payload=./usr/share/buildcrab-e2e-origtar/hello.txt
        stock_hello=$(dpkg-deb --fsys-tarfile "/stock/$deb" | tar -xO "$payload")
        engine_hello=$(dpkg-deb --fsys-tarfile "/engine/$deb" | tar -xO "$payload")
        if [ "$stock_hello" != "$engine_hello" ]; then
            echo "payload content differs" >&2
            exit 1
        fi
        dsc=buildcrab-e2e-origtar_1.2.3.dsc
        for field in Source Version Binary Architecture Maintainer Build-Depends; do
            stock_field=$(grep "^$field:" "/stock/$dsc")
            engine_field=$(grep "^$field:" "/engine/$dsc")
            if [ "$stock_field" != "$engine_field" ]; then
                echo ".dsc $field differs: $stock_field vs $engine_field" >&2
                exit 1
            fi
        done
        tarball=buildcrab-e2e-origtar_1.2.3.tar.xz
        stock_tar=$(tar -tf "/stock/$tarball" | sed "s|^[^/]*/||" | sort)
        engine_tar=$(tar -tf "/engine/$tarball" | sed "s|^[^/]*/||" | sort)
        if [ "$stock_tar" != "$engine_tar" ]; then
            echo "source tarball payload differs:" >&2
            echo "stock: $stock_tar" >&2
            echo "engine: $engine_tar" >&2
            exit 1
        fi
        for file in buildcrab-e2e-origtar_1.2.3_amd64.changes buildcrab-e2e-origtar_1.2.3_amd64.buildinfo; do
            for field in Source Version; do
                stock_field=$(grep "^$field:" "/stock/$file")
                engine_field=$(grep "^$field:" "/engine/$file")
                if [ "$stock_field" != "$engine_field" ]; then
                    echo "$file $field differs: $stock_field vs $engine_field" >&2
                    exit 1
                fi
            done
        done
        stock_orig=$(tar -tzf /stock/upstream.tar.gz | sort)
        engine_orig=$(tar -tzf /engine/upstream.tar.gz | sort)
        if [ "$stock_orig" != "$engine_orig" ]; then
            echo "exported origtar listing differs:" >&2
            echo "stock: $stock_orig" >&2
            echo "engine: $engine_orig" >&2
            exit 1
        fi
        stock_orig_sum=$(gzip -dc /stock/upstream.tar.gz | sha256sum | awk "{print \$1}")
        engine_orig_sum=$(gzip -dc /engine/upstream.tar.gz | sha256sum | awk "{print \$1}")
        if [ "$stock_orig_sum" != "$engine_orig_sum" ]; then
            echo "exported origtar payload bytes differ" >&2
            exit 1
        fi
        echo "deb origtar dual-run clean: $stock_names" | tr "\n" " "
        echo
    '
