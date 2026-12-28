#!/bin/sh
# Local dual-run proof for the modulemd sidecar stamp on
# the Factory x86_64 tuple.
#
# Stock stamps the shape after packaging: rpmbuild builds
# the spec, then writemodulemd reads the _modulemd.yml
# sidecar beside it and writes OTHER/_modulemd.yaml with
# artifacts.rpms carrying every built NEVRA,
# license.content the sorted unique package licenses, and
# the source component ref the disturl. This script runs
# that stock arm (rpmbuild + writemodulemd from the build
# package, in a Tumbleweed image derived from the rpm e2e
# image) and the engine arm
# (scripts/e2e-live.sh rpm_modulemd_builds, claimed
# Factory x86_64 tuple) over the same fixture tree with
# the same disturl, and compares the artifact name set
# (rpmlint.log is engine-only here; the plain spec shape
# already proves it), the _modulemd.yaml bytes exact --
# document markers, key order, NEVRA order, license and
# ref slots -- and each RPM's identity, license, and
# payload listing. Build-date-bearing RPM header fields
# (buildhost, buildtime, payload mtimes) are not
# compared, matching the claim evidence waived
# differences. The fixture is the _modulemd.yml spelling
# carrying dependencies, profiles, api, components, and
# a module license; exotic stream shapes refuse
# fail-closed instead of stamping verbatim, and the .pst
# reader, non-rpm sidecar stamp, and stream-arch equality
# stay tracked separately, not dual-run here.
set -eu
cd "$(dirname "$0")/.."

image=localhost/buildcrab-e2e-rpm:latest
stock_image=localhost/buildcrab-modulemd-stock:latest
fixture=crates/buildcrab/tests/e2e-corpus/rpm/modulemd
disturl=obs://build.opensuse.org/openSUSE:Factory/buildcrab-e2e-modulemd/0123456789abcdef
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
    -f crates/buildcrab/tests/e2e-corpus/rpm/Containerfile \
    crates/buildcrab/tests/e2e-corpus/rpm >/dev/null
mkdir "$work/stock-image"
# writemodulemd requires YAML::XS, which the build
# package does not pull in; perl-YAML-LibYAML provides it.
printf 'FROM %s\nRUN zypper --non-interactive install --no-recommends build perl-YAML-LibYAML && zypper clean --all\n' \
    "$image" >"$work/stock-image/Containerfile"
podman build -t "$stock_image" \
    -f "$work/stock-image/Containerfile" \
    "$work/stock-image" >/dev/null

# Stock arm: rpmbuild over the fixture spec, then
# writemodulemd over the sidecar with the built RPMs as
# the manifest, in the path order the engine stamp sorts
# its artifact tree into. The fixture spec calls the
# staged dependency binary the engine case installs; the
# stock arm seeds the same path with a no-op so the
# comparison judges the modulemd shape, not the
# dependency install the corpus already proves.
mkdir "$work/stock"
podman run --rm --network=none \
    -v "$PWD/$fixture:/src:ro,z" \
    -v "$work/stock:/out:z" \
    -e "DISTURL=$disturl" \
    "$stock_image" sh -c '
        set -eu
        printf "#!/bin/sh\nexit 0\n" > /usr/bin/buildcrab-e2e-dep
        chmod +x /usr/bin/buildcrab-e2e-dep
        rpmbuild -ba \
            --define "_topdir /tmp/top" \
            --define "_sourcedir /src" \
            /src/buildcrab-e2e-modulemd.spec \
            >/tmp/stock-build.log 2>&1 || {
            cat /tmp/stock-build.log >&2
            exit 1
        }
        find /tmp/top/RPMS /tmp/top/SRPMS -name "*.rpm" | sort \
            > /tmp/manifest
        test -s /tmp/manifest
        /usr/lib/build/writemodulemd --disturl "$DISTURL" \
            /src/_modulemd.yml /tmp/manifest > /out/_modulemd.yaml
        while IFS= read -r rpm; do
            cp "$rpm" /out/
        done < /tmp/manifest
    '

# Engine arm: the claimed-tuple live e2e case, keeping
# its case root so the artifacts compare against stock.
BUILDCRAB_E2E_KEEP=1 scripts/e2e-live.sh rpm_modulemd_builds \
    >"$work/engine.log" 2>&1 || {
    cat "$work/engine.log" >&2
    exit 1
}
kept=$(sed -n 's/^keeping case root //p' "$work/engine.log" | tail -n 1)
if [ -z "$kept" ] || [ ! -d "$kept/root" ]; then
    echo "modulemd-dualrun: engine case root not kept" >&2
    cat "$work/engine.log" >&2
    exit 1
fi
mkdir "$work/engine"
for name in buildcrab-e2e-modulemd-1.2.3-1.noarch.rpm \
    buildcrab-e2e-modulemd-1.2.3-1.src.rpm \
    rpmlint.log _modulemd.yaml; do
    found=$(find "$kept/root" -name "$name" 2>/dev/null | head -n 1)
    if [ -z "$found" ]; then
        echo "modulemd-dualrun: engine artifact $name not found under $kept/root" >&2
        exit 1
    fi
    cp "$found" "$work/engine/"
done

stock_names=$(cd "$work/stock" && find . -maxdepth 1 -type f -printf '%f\n' | sort)
engine_names=$(cd "$work/engine" && find . -maxdepth 1 -type f -printf '%f\n' | grep -vx rpmlint.log | sort)
if [ "$stock_names" != "$engine_names" ]; then
    echo "artifact names differ:" >&2
    echo "stock: $stock_names" >&2
    echo "engine: $engine_names" >&2
    exit 1
fi
if ! cmp -s "$work/stock/_modulemd.yaml" "$work/engine/_modulemd.yaml"; then
    echo "_modulemd.yaml bytes differ (stock vs engine):" >&2
    diff -u "$work/stock/_modulemd.yaml" \
        "$work/engine/_modulemd.yaml" >&2 || true
    exit 1
fi

# Compare RPM identity, license, and payload listing
# inside the stock image, where rpm lives.
podman run --rm --network=none \
    -v "$work/stock:/stock:ro,z" \
    -v "$work/engine:/engine:ro,z" \
    "$stock_image" sh -c '
        set -eu
        for rpm in buildcrab-e2e-modulemd-1.2.3-1.noarch.rpm \
            buildcrab-e2e-modulemd-1.2.3-1.src.rpm; do
            for arm in stock engine; do
                rpm -qp --queryformat \
                    "%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}|%{LICENSE}\n" \
                    "/$arm/$rpm" > "/tmp/$arm.identity"
                rpm -qpl "/$arm/$rpm" | sort > "/tmp/$arm.payload"
            done
            if ! cmp -s /tmp/stock.identity /tmp/engine.identity; then
                echo "$rpm identity differs:" >&2
                diff -u /tmp/stock.identity /tmp/engine.identity >&2 || true
                exit 1
            fi
            if ! cmp -s /tmp/stock.payload /tmp/engine.payload; then
                echo "$rpm payload differs:" >&2
                diff -u /tmp/stock.payload /tmp/engine.payload >&2 || true
                exit 1
            fi
        done
    '

echo "modulemd dual-run clean: $stock_names" | tr '\n' ' '
echo
cat "$work/stock/_modulemd.yaml"
