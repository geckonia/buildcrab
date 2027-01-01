#!/bin/sh
# Local dual-run comparison for the stamped include-binaries
# quilt rebuild and the 3.0 (git) bundle.
#
# Stock build-recipe-dsc prepares a .dsc source by
# dpkg-source -x into BUILD, stamps the extracted
# changelog version with +<release> when the .dsc carries
# OBS-DCH-RELEASE: 1 (no debian.* sibling, so no
# debtransform), and builds with dpkg-buildpackage
# -us -uc, adding --source-option=--include-binaries when
# a quilt .dsc carries DEBTRANSFORM-FILES. This script
# runs that stock arm and the engine arms
# (the e2e-live runner: deb_dsc_stampinc_builds and
# deb_dsc_git_builds, claimed Debian 13 tuple) over the
# same fixture sources in the same Debian 13 e2e image
# and compares, per shape, the artifact name set, the
# .deb identity fields and payload listing/content, the
# .dsc identity, and the .changes/.buildinfo
# Source/Version identity. The stampinc fixture's debian
# tarball carries a binary file under debian/ with no
# include-binaries list, so the source rebuild only
# succeeds with --include-binaries; the comparison also
# covers the rebuilt debian tarball listing, the binary
# bytes, the generated include-binaries list, the
# stamped changelog head, and the orig tarball payload.
# The git fixture comparison covers the rebuilt bundle
# heads. Build-date-bearing content (.buildinfo and
# .changes checksums and dates, Installed-Size) is not
# compared, matching the claimed entry's waived
# differences.
set -eu
cd "$(dirname "$0")/.."

image=localhost/buildcrab-e2e-deb:latest
stampinc_fixture=crates/buildcrab/tests/e2e-corpus/deb/dsc-stampinc
git_fixture=crates/buildcrab/tests/e2e-corpus/deb/dsc-git
work=$(mktemp -d)
kept_stampinc=
kept_git=
cleanup() {
    rm -rf "$work"
    for kept in "$kept_stampinc" "$kept_git"; do
        if [ -n "$kept" ] && [ -d "$kept" ]; then
            rm -rf "$kept" 2>/dev/null || podman unshare rm -rf "$kept"
        fi
    done
}
trap cleanup EXIT

podman build -t "$image" \
    -f crates/buildcrab/tests/e2e-corpus/deb/Containerfile \
    crates/buildcrab/tests/e2e-corpus/deb >/dev/null

# Stock arms: the recipe_prepare_dsc extract and stamp
# steps and the dsc_build command, in the e2e image. The
# fixture rules call the staged dependency binary the
# engine cases install; the stock arm seeds the same path
# with a no-op so the comparison judges the .dsc shapes,
# not the dependency install the corpus already proves.
mkdir "$work/stock-stampinc" "$work/stock-git"
podman run --rm --network=none \
    -v "$PWD/$stampinc_fixture:/stampinc:ro,z" \
    -v "$PWD/$git_fixture:/git:ro,z" \
    -v "$work/stock-stampinc:/out-stampinc:z" \
    -v "$work/stock-git:/out-git:z" \
    "$image" sh -c '
        set -eu
        printf "#!/bin/sh\nexit 0\n" > /usr/bin/buildcrab-e2e-dep
        chmod +x /usr/bin/buildcrab-e2e-dep
        mkdir /tmp/SOURCES
        cp /stampinc/* /tmp/SOURCES/
        dpkg-source -x /tmp/SOURCES/buildcrab-e2e-stampinc_1.2.3-1.dsc \
            /tmp/BUILD >/dev/null 2>&1
        cd /tmp/BUILD
        dpkg-parsechangelog > /tmp/changelog-fields
        grep -E "^Source:" /tmp/changelog-fields > /tmp/changelog-source
        package=$(awk "{print \$NF}" /tmp/changelog-source)
        grep -E "^Version:" /tmp/changelog-fields > /tmp/changelog-version
        version=$(awk "{print \$NF}" /tmp/changelog-version)
        sed -i "s/${package} (${version})/${package} (${version}+6.1)/" \
            debian/changelog
        dpkg-buildpackage -us -uc --source-option=--include-binaries \
            >/tmp/stock-stampinc.log 2>&1 || {
            cat /tmp/stock-stampinc.log >&2
            exit 1
        }
        cp /tmp/buildcrab-e2e-stampinc_1.2.3-1+6.1* \
            /tmp/buildcrab-e2e-stampinc_1.2.3.orig.tar.gz /out-stampinc/
        mkdir /tmp/GSOURCES
        cp /git/* /tmp/GSOURCES/
        dpkg-source -x /tmp/GSOURCES/buildcrab-e2e-git_1.2.3.dsc \
            /tmp/GBUILD >/dev/null 2>&1
        cd /tmp/GBUILD
        dpkg-buildpackage -us -uc >/tmp/stock-git.log 2>&1 || {
            cat /tmp/stock-git.log >&2
            exit 1
        }
        cp /tmp/buildcrab-e2e-git_1.2.3* /out-git/
    '

# Engine arms: the claimed-tuple live e2e cases, keeping
# each case root so the artifacts compare against stock.
run_engine() {
    case_name=$1
    deb_name=$2
    out_dir=$3
    BUILDCRAB_E2E_KEEP=1 cargo run --locked -p buildcrab --features e2e-live \
        --bin e2e-live -- "$case_name" >"$work/engine-$case_name.log" 2>&1 || {
        cat "$work/engine-$case_name.log" >&2
        exit 1
    }
    sed -n 's/^keeping case root //p' \
        "$work/engine-$case_name.log" >"$work/kept-$case_name"
    kept=$(tail -n 1 "$work/kept-$case_name")
    if [ -z "$kept" ] || [ ! -d "$kept/root" ]; then
        echo "deb-dsc-shapes-dualrun: engine case root not kept for $case_name" >&2
        cat "$work/engine-$case_name.log" >&2
        exit 1
    fi
    find "$kept/root" -name "$deb_name" >"$work/engine-debs-$case_name" 2>/dev/null || true
    engine_deb=$(head -n 1 "$work/engine-debs-$case_name")
    if [ -z "$engine_deb" ]; then
        echo "deb-dsc-shapes-dualrun: engine .deb not found under $kept/root" >&2
        exit 1
    fi
    engine_dir=$(dirname "$engine_deb")
    mkdir "$out_dir"
    for artifact in "$engine_dir"/*; do
        if [ -f "$artifact" ]; then
            cp "$artifact" "$out_dir/"
        fi
    done
    echo "$kept"
}
kept_stampinc=$(run_engine deb_dsc_stampinc_builds \
    buildcrab-e2e-stampinc_1.2.3-1+6.1_all.deb "$work/engine-stampinc")
kept_git=$(run_engine deb_dsc_git_builds \
    buildcrab-e2e-git_1.2.3_all.deb "$work/engine-git")

# Compare inside the image, where dpkg-deb and git live.
podman run --rm --network=none \
    -v "$work/stock-stampinc:/stock-stampinc:ro,z" \
    -v "$work/engine-stampinc:/engine-stampinc:ro,z" \
    -v "$work/stock-git:/stock-git:ro,z" \
    -v "$work/engine-git:/engine-git:ro,z" \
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
        compare_shape() {
            stock_dir=$1
            engine_dir=$2
            deb=$3
            dsc=$4
            changes=$5
            buildinfo=$6
            payload=$7
            sorted_listing "stock artifact names" "$tmp/stock-names" ls "$stock_dir"
            sorted_listing "engine artifact names" "$tmp/engine-names" ls "$engine_dir"
            same_listing "artifact names in $stock_dir" "$tmp/stock-names" "$tmp/engine-names"
            for field in Package Version Architecture Maintainer Section Priority Description; do
                stock_field=$(dpkg-deb --field "$stock_dir/$deb" "$field")
                engine_field=$(dpkg-deb --field "$engine_dir/$deb" "$field")
                if [ "$stock_field" != "$engine_field" ]; then
                    echo ".deb $field differs: $stock_field vs $engine_field" >&2
                    exit 1
                fi
            done
            payload_listing "stock .deb payload" "$tmp/stock-payload" "$stock_dir/$deb"
            payload_listing "engine .deb payload" "$tmp/engine-payload" "$engine_dir/$deb"
            same_listing ".deb payload" "$tmp/stock-payload" "$tmp/engine-payload"
            payload_content "stock payload content" "$tmp/stock-hello" "$stock_dir/$deb" "$payload"
            payload_content "engine payload content" "$tmp/engine-hello" "$engine_dir/$deb" "$payload"
            same_listing "payload content" "$tmp/stock-hello" "$tmp/engine-hello"
            for field in Format Source Version Binary Architecture Maintainer Build-Depends; do
                stock_field=$(grep "^$field:" "$stock_dir/$dsc")
                engine_field=$(grep "^$field:" "$engine_dir/$dsc")
                if [ "$stock_field" != "$engine_field" ]; then
                    echo ".dsc $field differs: $stock_field vs $engine_field" >&2
                    exit 1
                fi
            done
            for file in "$changes" "$buildinfo"; do
                for field in Source Version; do
                    stock_field=$(grep "^$field:" "$stock_dir/$file")
                    engine_field=$(grep "^$field:" "$engine_dir/$file")
                    if [ "$stock_field" != "$engine_field" ]; then
                        echo "$file $field differs: $stock_field vs $engine_field" >&2
                        exit 1
                    fi
                done
            done
            tr "\n" " " <"$tmp/stock-names" >"$tmp/clean-names"
            echo "deb dsc dual-run clean: $(cat "$tmp/clean-names")"
        }
        compare_shape /stock-stampinc /engine-stampinc \
            buildcrab-e2e-stampinc_1.2.3-1+6.1_all.deb \
            buildcrab-e2e-stampinc_1.2.3-1+6.1.dsc \
            buildcrab-e2e-stampinc_1.2.3-1+6.1_amd64.changes \
            buildcrab-e2e-stampinc_1.2.3-1+6.1_amd64.buildinfo \
            ./usr/share/buildcrab-e2e-stampinc/hello.txt
        debian_tar=buildcrab-e2e-stampinc_1.2.3-1+6.1.debian.tar.xz
        sorted_listing "stock debian tarball" "$tmp/stock-debian" tar -tf "/stock-stampinc/$debian_tar"
        sorted_listing "engine debian tarball" "$tmp/engine-debian" tar -tf "/engine-stampinc/$debian_tar"
        same_listing "rebuilt debian tarball listing" "$tmp/stock-debian" "$tmp/engine-debian"
        for entry in debian/blob.bin debian/source/include-binaries debian/changelog; do
            capture "stock debian entry" "$tmp/stock-entry" tar -xOf "/stock-stampinc/$debian_tar" "$entry"
            capture "engine debian entry" "$tmp/engine-entry" tar -xOf "/engine-stampinc/$debian_tar" "$entry"
            same_listing "rebuilt debian tarball $entry" "$tmp/stock-entry" "$tmp/engine-entry"
        done
        orig_tar=buildcrab-e2e-stampinc_1.2.3.orig.tar.gz
        sorted_listing "stock orig tarball" "$tmp/stock-orig" tar -tzf "/stock-stampinc/$orig_tar"
        sorted_listing "engine orig tarball" "$tmp/engine-orig" tar -tzf "/engine-stampinc/$orig_tar"
        same_listing "orig tarball listing" "$tmp/stock-orig" "$tmp/engine-orig"
        compare_shape /stock-git /engine-git \
            buildcrab-e2e-git_1.2.3_all.deb \
            buildcrab-e2e-git_1.2.3.dsc \
            buildcrab-e2e-git_1.2.3_amd64.changes \
            buildcrab-e2e-git_1.2.3_amd64.buildinfo \
            ./usr/share/buildcrab-e2e-git/hello.txt
        sorted_listing "stock git bundle heads" "$tmp/stock-heads" git bundle list-heads /stock-git/buildcrab-e2e-git_1.2.3.git
        sorted_listing "engine git bundle heads" "$tmp/engine-heads" git bundle list-heads /engine-git/buildcrab-e2e-git_1.2.3.git
        same_listing "git bundle heads" "$tmp/stock-heads" "$tmp/engine-heads"
    '
