#!/bin/sh
# Local dual-run proof for the stamped include-binaries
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
# (scripts/e2e-live.sh deb_dsc_stampinc_builds and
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
# compared, matching the claim evidence waived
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
        package=$(dpkg-parsechangelog | grep -E "^Source:" | awk "{print \$NF}")
        version=$(dpkg-parsechangelog | grep -E "^Version:" | awk "{print \$NF}")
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
    BUILDCRAB_E2E_KEEP=1 scripts/e2e-live.sh "$case_name" \
        >"$work/engine-$case_name.log" 2>&1 || {
        cat "$work/engine-$case_name.log" >&2
        exit 1
    }
    kept=$(sed -n 's/^keeping case root //p' \
        "$work/engine-$case_name.log" | tail -n 1)
    if [ -z "$kept" ] || [ ! -d "$kept/root" ]; then
        echo "deb-dsc-shapes-dualrun: engine case root not kept for $case_name" >&2
        cat "$work/engine-$case_name.log" >&2
        exit 1
    fi
    engine_deb=$(find "$kept/root" -name "$deb_name" 2>/dev/null | head -n 1)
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
        compare_shape() {
            stock_dir=$1
            engine_dir=$2
            deb=$3
            dsc=$4
            changes=$5
            buildinfo=$6
            payload=$7
            stock_names=$(cd "$stock_dir" && ls | sort)
            engine_names=$(cd "$engine_dir" && ls | sort)
            if [ "$stock_names" != "$engine_names" ]; then
                echo "artifact names differ in $stock_dir:" >&2
                echo "stock: $stock_names" >&2
                echo "engine: $engine_names" >&2
                exit 1
            fi
            for field in Package Version Architecture Maintainer Section Priority Description; do
                stock_field=$(dpkg-deb --field "$stock_dir/$deb" "$field")
                engine_field=$(dpkg-deb --field "$engine_dir/$deb" "$field")
                if [ "$stock_field" != "$engine_field" ]; then
                    echo ".deb $field differs: $stock_field vs $engine_field" >&2
                    exit 1
                fi
            done
            stock_payload=$(dpkg-deb --contents "$stock_dir/$deb" | awk "{print \$6}" | sort)
            engine_payload=$(dpkg-deb --contents "$engine_dir/$deb" | awk "{print \$6}" | sort)
            if [ "$stock_payload" != "$engine_payload" ]; then
                echo ".deb payload differs:" >&2
                echo "stock: $stock_payload" >&2
                echo "engine: $engine_payload" >&2
                exit 1
            fi
            stock_hello=$(dpkg-deb --fsys-tarfile "$stock_dir/$deb" | tar -xO "$payload")
            engine_hello=$(dpkg-deb --fsys-tarfile "$engine_dir/$deb" | tar -xO "$payload")
            if [ "$stock_hello" != "$engine_hello" ]; then
                echo "payload content differs" >&2
                exit 1
            fi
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
            echo "deb dsc dual-run clean: $stock_names" | tr "\n" " "
            echo
        }
        compare_shape /stock-stampinc /engine-stampinc \
            buildcrab-e2e-stampinc_1.2.3-1+6.1_all.deb \
            buildcrab-e2e-stampinc_1.2.3-1+6.1.dsc \
            buildcrab-e2e-stampinc_1.2.3-1+6.1_amd64.changes \
            buildcrab-e2e-stampinc_1.2.3-1+6.1_amd64.buildinfo \
            ./usr/share/buildcrab-e2e-stampinc/hello.txt
        debian_tar=buildcrab-e2e-stampinc_1.2.3-1+6.1.debian.tar.xz
        stock_debian=$(tar -tf "/stock-stampinc/$debian_tar" | sort)
        engine_debian=$(tar -tf "/engine-stampinc/$debian_tar" | sort)
        if [ "$stock_debian" != "$engine_debian" ]; then
            echo "rebuilt debian tarball listing differs:" >&2
            echo "stock: $stock_debian" >&2
            echo "engine: $engine_debian" >&2
            exit 1
        fi
        for entry in debian/blob.bin debian/source/include-binaries debian/changelog; do
            stock_sum=$(tar -xOf "/stock-stampinc/$debian_tar" "$entry" | sha256sum | awk "{print \$1}")
            engine_sum=$(tar -xOf "/engine-stampinc/$debian_tar" "$entry" | sha256sum | awk "{print \$1}")
            if [ "$stock_sum" != "$engine_sum" ]; then
                echo "rebuilt debian tarball $entry differs" >&2
                exit 1
            fi
        done
        orig_tar=buildcrab-e2e-stampinc_1.2.3.orig.tar.gz
        stock_orig=$(tar -tzf "/stock-stampinc/$orig_tar" | sort)
        engine_orig=$(tar -tzf "/engine-stampinc/$orig_tar" | sort)
        if [ "$stock_orig" != "$engine_orig" ]; then
            echo "orig tarball listing differs" >&2
            exit 1
        fi
        compare_shape /stock-git /engine-git \
            buildcrab-e2e-git_1.2.3_all.deb \
            buildcrab-e2e-git_1.2.3.dsc \
            buildcrab-e2e-git_1.2.3_amd64.changes \
            buildcrab-e2e-git_1.2.3_amd64.buildinfo \
            ./usr/share/buildcrab-e2e-git/hello.txt
        stock_heads=$(git bundle list-heads /stock-git/buildcrab-e2e-git_1.2.3.git | sort)
        engine_heads=$(git bundle list-heads /engine-git/buildcrab-e2e-git_1.2.3.git | sort)
        if [ "$stock_heads" != "$engine_heads" ]; then
            echo "git bundle heads differ:" >&2
            echo "stock: $stock_heads" >&2
            echo "engine: $engine_heads" >&2
            exit 1
        fi
    '
