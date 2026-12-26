#!/usr/bin/env bash
# Fetch the pinned real Factory source packages for the
# rpm real tier into a cache directory, one directory per
# package holding exactly the manifest files from
# corpus.sh plus the checked-in fixed .changes entry.
#
# Usage: fetch-real-corpus.sh <cache-dir> [package...]
# With no package, every real-tier package is fetched.
# REAL_CORPUS_BASE_URL overrides the source repository
# base (the Tumbleweed source repository by default).
#
# The pinned sha256 is the package identity: a download
# that does not match refuses, an extracted set that
# differs from the manifest refuses, and a spec whose
# Name: is not the package refuses. The cache marker
# names the pinned digest and the per-file digests of
# the extracted manifest; a cache directory is reused
# without a download only when its set is exactly the
# manifest plus the checked-in .changes entry and the
# marker, and every digest still verifies.
set -euo pipefail

if [ "$#" -lt 1 ]; then
    echo "usage: fetch-real-corpus.sh <cache-dir> [package...]" >&2
    exit 1
fi
CACHE_DIR="$1"
shift
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091 # corpus.sh beside this script
. "$SCRIPT_DIR/corpus.sh"
BASE_URL="${REAL_CORPUS_BASE_URL:-https://download.opensuse.org/source/tumbleweed/repo/oss/src}"

for tool in curl sha256sum rpm2cpio cpio; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "fetch-real-corpus: $tool is required and not on PATH; refusing" >&2
        exit 1
    fi
done

PACKAGES=("$@")
if [ "${#PACKAGES[@]}" -eq 0 ]; then
    tier_packages rpm real
fi

mkdir -p "$CACHE_DIR"
for pkg in "${PACKAGES[@]}"; do
    if ! real_package "$pkg"; then
        echo "fetch-real-corpus: $pkg is not a real-tier package; refusing" >&2
        exit 1
    fi
    read -r srpm sha256 <<<"$(real_package_srpm "$pkg")"
    FILES=()
    package_files rpm "$pkg"
    dest="$CACHE_DIR/$pkg"
    if [ -f "$dest/.pinned" ] \
        && [ "$(head -n 1 "$dest/.pinned")" = "$sha256" ]; then
        # Reuse only an exact, intact cache: the set is
        # the manifest plus .changes and the marker (no
        # extra entry, symlink or otherwise, for the
        # provisioner to upload), .changes is the
        # checked-in entry, and every manifest digest in
        # the marker still verifies. Anything else
        # refetches instead of dual-running a corpus the
        # pin does not name.
        cached_set="$(cd "$dest" && find . -mindepth 1 \
            ! -type d -printf '%P\n' | sort)"
        declared_set="$(printf '%s\n' "${FILES[@]}" \
            "$pkg.changes" .pinned | sort)"
        marker_files="$(tail -n +2 "$dest/.pinned" \
            | cut -c 67- | sort)"
        manifest_set="$(printf '%s\n' "${FILES[@]}" | sort)"
        if [ "$cached_set" = "$declared_set" ] \
            && [ "$marker_files" = "$manifest_set" ] \
            && cmp -s "$dest/$pkg.changes" \
                "$SCRIPT_DIR/corpus/real/$pkg.changes" \
            && tail -n +2 "$dest/.pinned" \
                | (cd "$dest" && sha256sum -c --quiet -); then
            echo "fetch-real-corpus: $pkg pinned sources cached"
            continue
        fi
        echo "fetch-real-corpus: $pkg cache does not verify against the pin; refetching"
    fi
    work="$(mktemp -d "$CACHE_DIR/.fetch-$pkg.XXXXXX")"
    trap 'rm -rf "$work"' EXIT
    echo "fetch-real-corpus: downloading $srpm ..."
    curl -fLsS --max-time 300 "$BASE_URL/$srpm" -o "$work/$srpm"
    if ! printf '%s  %s\n' "$sha256" "$work/$srpm" \
        | sha256sum -c --quiet -; then
        echo "fetch-real-corpus: $srpm does not match the pinned sha256 $sha256; refusing" >&2
        exit 1
    fi
    mkdir "$work/src"
    (cd "$work/src" && rpm2cpio "$work/$srpm" \
        | cpio -idm --quiet --no-absolute-filenames)
    # The extracted set is exactly the manifest: an extra
    # or missing file means the pin and the manifest
    # disagree, and provisioning either shape would dual-run
    # a corpus nobody declared.
    extracted="$(cd "$work/src" && find . -mindepth 1 \
        ! -type d -printf '%P\n' | sort)"
    declared="$(printf '%s\n' "${FILES[@]}" | sort)"
    if [ "$extracted" != "$declared" ]; then
        echo "fetch-real-corpus: $srpm payload differs from the manifest for $pkg; refusing" >&2
        echo "declared: $(echo "$declared" | tr '\n' ' ')" >&2
        echo "extracted: $(echo "$extracted" | tr '\n' ' ')" >&2
        exit 1
    fi
    if ! grep -qE "^Name:[[:space:]]+${pkg}[[:space:]]*$" \
        "$work/src/$pkg.spec"; then
        echo "fetch-real-corpus: $pkg.spec does not name package $pkg; refusing" >&2
        exit 1
    fi
    cp "$SCRIPT_DIR/corpus/real/$pkg.changes" "$work/src/"
    {
        printf '%s\n' "$sha256"
        (cd "$work/src" && sha256sum "${FILES[@]}")
    } > "$work/src/.pinned"
    rm -rf "$dest"
    mv "$work/src" "$dest"
    rm -rf "$work"
    trap - EXIT
    echo "fetch-real-corpus: $pkg pinned sources ready"
done
