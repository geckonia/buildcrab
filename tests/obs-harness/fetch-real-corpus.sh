#!/usr/bin/env bash
# Fetch the pinned real source packages for one backend
# real tier into a cache directory, one directory per
# package holding exactly the manifest files from
# corpus.sh (plus the checked-in fixed .changes entry
# for rpm).
#
# Usage: fetch-real-corpus.sh <cache-dir> <backend>
#        <variant> [package...]
# With no package, every real-tier package of the
# backend is fetched. REAL_CORPUS_BASE_URL overrides the
# download base for every pinned file (the pinned URL
# by default); the file name and digest stay pinned, so
# a mirror or fixture base cannot change the corpus.
#
# The pinned sha256 values are the package identity: a
# download that does not match refuses, a materialised
# file set that differs from the manifest refuses, and
# a recipe that does not name the package refuses (the
# nameless preinstallimage recipe excepted: its pinned
# digest is the identity). A
# cache directory whose marker names the pins and holds
# every manifest file is reused without a download.
# Arch and flatpak recipes carry a network source
# upstream; exactly that source is rewritten to the
# uploaded pinned file, any other shape refuses. The
# kiwi description carries a network repository
# upstream; exactly that repository element is dropped
# (the OBS project path supplies the fixture
# repository), any other repository shape refuses. The
# Factory preinstallimage recipe carries no Name: line
# and materialises byte-identical to upstream: stock
# and the modelled core read the identity from the
# package, not the recipe.
set -euo pipefail

if [ "$#" -lt 3 ]; then
    echo "usage: fetch-real-corpus.sh <cache-dir> <backend> <variant> [package...]" >&2
    exit 1
fi
CACHE_DIR="$1"
BACKEND="$2"
VARIANT="$3"
shift 3
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091 # corpus.sh beside this script
. "$SCRIPT_DIR/corpus.sh"
require_backend fetch-real-corpus "$BACKEND" || exit 1
if [ "$(fixture_variant_status "$BACKEND" "$VARIANT")" != ok ]; then
    echo "fetch-real-corpus: variant $VARIANT is not modelled for $BACKEND; refusing" >&2
    exit 1
fi
export FIXTURE_VARIANT="$VARIANT"
# A variant with no pinned real sources (kiwi
# factory-aarch64) refuses by name here, before the
# cache directory is created, through the shared
# corpus.sh decision.
validate_tier_variant fetch-real-corpus "$BACKEND" real \
    "$VARIANT" || exit 1

for tool in curl sha256sum python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "fetch-real-corpus: $tool is required and not on PATH; refusing" >&2
        exit 1
    fi
done
if [ "$BACKEND" = rpm ]; then
    for tool in rpm2cpio cpio; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            echo "fetch-real-corpus: $tool is required and not on PATH; refusing" >&2
            exit 1
        fi
    done
fi

PACKAGES=("$@")
if [ "${#PACKAGES[@]}" -eq 0 ]; then
    tier_packages "$BACKEND" real
fi

mkdir -p "$CACHE_DIR"
for pkg in "${PACKAGES[@]}"; do
    if ! real_package "$BACKEND" "$pkg"; then
        echo "fetch-real-corpus: $pkg is not a $BACKEND real-tier package; refusing" >&2
        exit 1
    fi
    if ! pins="$(real_pins "$BACKEND" "$VARIANT" "$pkg")"; then
        echo "fetch-real-corpus: no pinned real sources for $BACKEND/$pkg on variant $VARIANT; refusing" >&2
        exit 1
    fi
    transformed_pin="$(real_transformed "$BACKEND" "$pkg" || true)"
    FILES=()
    package_files "$BACKEND" "$pkg"
    dest="$CACHE_DIR/$pkg"
    if [ -f "$dest/.pinned" ]; then
        # Reuse only an exact, digest-verified cache: the
        # marker names the pins plus the transformed
        # recipe digest where the fetch rewrites one, the
        # file set is exactly the manifest, and every
        # pinned or transformed file still hashes to its
        # recorded digest. Anything else refetches.
        if python3 - "$dest" "$pins" "$BACKEND" "$pkg" \
            "$SCRIPT_DIR" "$transformed_pin" \
            "${FILES[@]}" <<'PYEOF'
import hashlib
import pathlib
import sys

dest = pathlib.Path(sys.argv[1])
pins, backend, pkg = sys.argv[2], sys.argv[3], sys.argv[4]
script_dir = pathlib.Path(sys.argv[5])
transformed_pin = sys.argv[6]
files = sys.argv[7:]
marker = (dest / ".pinned").read_text().splitlines()
pin_lines = pins.splitlines()
if marker[:len(pin_lines)] != pin_lines:
    sys.exit(1)
extra = marker[len(pin_lines):]
digests = {}
for line in pin_lines:
    _url, sha, name = line.split(" ")
    digests[name] = sha
transformed = 0
for line in extra:
    parts = line.split()
    if len(parts) == 3 and parts[0] == "transformed":
        # Only a recipe with a pinned transformed digest
        # is rewritten, and the marker must claim exactly
        # that digest: a self-asserted transformed digest
        # is not the pinned corpus.
        if not transformed_pin or transformed:
            sys.exit(1)
        pin_sha, pin_file = transformed_pin.split(" ")
        if parts[1] != pin_sha or parts[2] != pin_file:
            sys.exit(1)
        transformed += 1
        digests[parts[2]] = parts[1]
    elif len(parts) == 2:
        # Per-file digests never overwrite a pin digest:
        # the corpus.sh pin is authoritative, the marker
        # only extends it to extracted manifest files.
        if parts[1] in digests and digests[parts[1]] != parts[0]:
            # The transformed recipe line already replaced
            # its pin; its per-file line must agree.
            sys.exit(1)
        digests.setdefault(parts[1], parts[0])
    else:
        sys.exit(1)
# A rewritten recipe's cache carries exactly one
# transformed line: without it the untransformed pinned
# file would verify against the download digest and
# provision a shape the fresh fetch refuses to build.
if transformed_pin and transformed != 1:
    sys.exit(1)
expected = set(files) | {".pinned"}
if backend == "rpm":
    expected.add(f"{pkg}.changes")
actual = {str(p.relative_to(dest)) for p in dest.rglob("*") if not p.is_dir()}
if actual != expected:
    sys.exit(1)
for name in files:
    if name not in digests:
        sys.exit(1)
for name, sha in digests.items():
    path = dest / name
    if not path.is_file() or path.is_symlink():
        if name in files:
            sys.exit(1)
        continue
    if hashlib.sha256(path.read_bytes()).hexdigest() != sha:
        sys.exit(1)
if backend == "rpm":
    checked = script_dir / "corpus" / "real" / f"{pkg}.changes"
    if (dest / f"{pkg}.changes").read_bytes() != checked.read_bytes():
        sys.exit(1)
PYEOF
        then
            echo "fetch-real-corpus: $BACKEND/$pkg pinned sources cached"
            continue
        fi
        echo "fetch-real-corpus: $BACKEND/$pkg cache does not verify against the pin; refetching"
    fi
    work="$(mktemp -d "$CACHE_DIR/.fetch-$pkg.XXXXXX")"
    trap 'rm -rf "$work"' EXIT
    mkdir "$work/dl" "$work/src"
    while read -r url sha256 file; do
        if [ -n "${REAL_CORPUS_BASE_URL:-}" ]; then
            url="$REAL_CORPUS_BASE_URL/$file"
        fi
        echo "fetch-real-corpus: downloading $file ..."
        # Only a local fixture base goes direct: a proxy
        # from the environment must not aim a loopback or
        # file fetch at another host. The pinned upstream
        # download and a public mirror keep the proxy the
        # network requires (HTTPS_PROXY).
        proxy_args=()
        # Bound the host the way require_loopback_base_url
        # bounds it (case-insensitive scheme/host,
        # localhost. and the expanded ::1 accepted): the
        # host ends at a numeric port, a path, or
        # end-of-string, so userinfo and lookalike hosts
        # are not loopback.
        base_lower="$(printf '%s' "${REAL_CORPUS_BASE_URL:-}" \
            | tr '[:upper:]' '[:lower:]')"
        if [[ "$base_lower" == file://* ]] || [[ "$base_lower" =~ ^https?://(localhost\.?|127\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|\[::1\]|\[0:0:0:0:0:0:0:1\])(:[0-9]*)?(/|$) ]]; then
            proxy_args=(--noproxy '*')
        fi
        curl ${proxy_args[@]+"${proxy_args[@]}"} \
            -fLsS --max-time 600 "$url" \
            -o "$work/dl/$file"
        if ! printf '%s  %s\n' "$sha256" "$work/dl/$file" \
            | sha256sum -c --quiet -; then
            echo "fetch-real-corpus: $file does not match the pinned sha256 $sha256; refusing" >&2
            exit 1
        fi
    done <<<"$pins"
    if [ "$BACKEND" = rpm ]; then
        srpm="$(printf '%s\n' "$pins" | cut -d" " -f3)"
        # Portable extraction: BSD cpio has no
        # --no-absolute-filenames. List first and refuse
        # absolute or parent-escaping entries, then extract
        # the verified-relative set.
        rpm2cpio "$work/dl/$srpm" > "$work/src.cpio"
        # Capture the listing to a file before judging it:
        # grep -q on a pipe can exit on an early match and
        # SIGPIPE cpio, and under pipefail that non-zero
        # pipeline would read as "no escaping entry" and let
        # the extraction below run on the escaping set.
        cpio -it --quiet < "$work/src.cpio" > "$work/src.listing"
        # A grep error (exit 2) is not a no-match (exit 1):
        # an unjudgeable listing refuses instead of letting
        # extraction run on an unjudged set.
        grep_status=0
        grep -Eq '(^/|(^|/)\.\.(/|$))' "$work/src.listing" \
            || grep_status=$?
        if [ "$grep_status" -eq 0 ]; then
            echo "fetch-real-corpus: $srpm carries an absolute or escaping path; refusing" >&2
            exit 1
        elif [ "$grep_status" -ne 1 ]; then
            echo "fetch-real-corpus: cannot judge the $srpm cpio listing; refusing" >&2
            exit 1
        fi
        # A symlink or hardlink entry can point extraction
        # outside the work tree even with a relative name,
        # and a device, fifo, or socket entry has no place
        # in a source package: refuse every entry kind but
        # regular files and directories. The verbose
        # listing carries the mode string; a link count
        # above 1 on a regular file is a hardlink. An awk
        # error refuses like the grep error above; exit 3
        # is the refused-entry verdict.
        cpio -itv --quiet < "$work/src.cpio" > "$work/src.verbose"
        awk_status=0
        awk '$1 !~ /^[-d]/ { found = 1 }
             $1 ~ /^-/ && $2 > 1 { found = 1 }
             END { if (found) exit 3 }' "$work/src.verbose" \
            || awk_status=$?
        if [ "$awk_status" -eq 3 ]; then
            echo "fetch-real-corpus: $srpm carries a symlink, device, fifo, socket, or hardlink entry; refusing" >&2
            exit 1
        elif [ "$awk_status" -ne 0 ]; then
            echo "fetch-real-corpus: cannot judge the $srpm cpio listing; refusing" >&2
            exit 1
        fi
        (cd "$work/src" && cpio -idm --quiet < "$work/src.cpio")
        cp "$SCRIPT_DIR/corpus/real/$pkg.changes" "$work/src/"
    else
        cp "$work/dl"/* "$work/src/"
    fi
    # Rewrite exactly the upstream network source to the
    # uploaded pinned file; any other recipe shape
    # refuses instead of silently building a variant.
    python3 - "$BACKEND" "$pkg" "$work/src" <<'PYEOF'
import pathlib
import sys

backend, pkg, root = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
def sub(path, old, new):
    text = path.read_text()
    if text.count(old) != 1:
        sys.exit(f"fetch-real-corpus: {path.name} does not carry the pinned {old!r} exactly once; refusing")
    path.write_text(text.replace(old, new))

if backend == "kiwi" and pkg == "tumbleweed-container":
    recipe = root / "tumbleweed-container.kiwi"
    text = recipe.read_text()
    repository = (
        '    <repository type="rpm-md" alias="Tumbleweed">\n'
        '        <source path="https://download.opensuse.org/'
        'tumbleweed/repo/oss"/>\n'
        '    </repository>\n'
    )
    if text.count(repository) != 1:
        sys.exit("fetch-real-corpus: tumbleweed-container.kiwi "
                 "repository shape refused")
    text = text.replace(repository, "")
    if "<repository" in text or "<source" in text:
        sys.exit("fetch-real-corpus: tumbleweed-container.kiwi "
                 "still names a repository; refusing")
    recipe.write_text(text)
elif backend == "arch" and pkg == "cowsay":
    recipe = root / "PKGBUILD"
    sub(recipe, "makedepends=('git')", "makedepends=()")
    sub(recipe, "source=(\"git+https://github.com/cowsay-org/cowsay.git#tag=v${pkgver}\")",
        "source=(\"cowsay-${pkgver}.tar.gz\")")
    sub(recipe, "sha256sums=('9903bad2f81823d70b7dbdfcbe0c18d269359a84572be8e926e3747561e05884')",
        "sha256sums=('c15bc10712835d3a9bcda780dc9453362567bf48d1185905dc7ef2334d79aadd')")
    sub(recipe, "cd ${pkgname}", "cd ${pkgname}-${pkgver}")
elif backend == "flatpak" and pkg == "converternow":
    recipe = root / "flatpak.yaml"
    text = recipe.read_text()
    marker = "    sources:\n"
    if text.count(marker) != 1:
        sys.exit("fetch-real-corpus: flatpak.yaml sources shape refused")
    head = text.split(marker)[0]
    head = head.replace("mv git_repo/linux/${FLATPAK_ID}.desktop ${FLATPAK_ID}.desktop",
                        "cp ${FLATPAK_ID}.desktop ${FLATPAK_ID}.desktop.build")
    head = head.replace("desktop-file-edit ${FLATPAK_ID}.desktop",
                        "desktop-file-edit ${FLATPAK_ID}.desktop.build")
    head = head.replace("install -Dm644 -t \"${FLATPAK_DEST}/share/applications/\" ${FLATPAK_ID}.desktop",
                        "install -Dm644 ${FLATPAK_ID}.desktop.build \"${FLATPAK_DEST}/share/applications/${FLATPAK_ID}.desktop\"")
    head = head.replace("install -Dm644 git_repo/assets/app_icons/logo.svg",
                        "install -Dm644 logo.svg")
    head = head.replace("install -Dm644 git_repo/linux/${FLATPAK_ID}.appdata.xml",
                        "install -Dm644 ${FLATPAK_ID}.appdata.xml")
    if "git_repo" in head.replace("cleanup:\n  - /git_repo\n", ""):
        sys.exit("fetch-real-corpus: flatpak.yaml still names git_repo; refusing")
    recipe.write_text(head + marker + """      - type: archive
        only-arches: [x86_64]
        dest: ConverterNOW
        path: converternow-linux-x86_64.tar.gz
        sha256: b7e0d7dc194182a36362f08a6771465c50c07195d0696e0c6ec11adf5a69054f
      - type: file
        path: io.github.ferraridamiano.ConverterNOW.desktop
      - type: file
        path: io.github.ferraridamiano.ConverterNOW.appdata.xml
      - type: file
        path: logo.svg
""")
PYEOF
    # The materialised set is exactly the manifest: an
    # extra or missing file means the pin and the
    # manifest disagree, and provisioning either shape
    # would dual-run a corpus nobody declared.
    # Portable find spelling: BSD find has no -printf.
    extracted="$(cd "$work/src" && find . -mindepth 1 ! -type d -print | sed 's|^\./||' | sort)"
    if [ "$BACKEND" = rpm ]; then
        declared="$(printf '%s\n' "${FILES[@]}" "$pkg.changes" | sort)"
    else
        declared="$(printf '%s\n' "${FILES[@]}" | sort)"
    fi
    if [ "$extracted" != "$declared" ]; then
        echo "fetch-real-corpus: pinned payload differs from the manifest for $BACKEND/$pkg; refusing" >&2
        echo "declared: $(echo "$declared" | tr '\n' ' ')" >&2
        echo "extracted: $(echo "$extracted" | tr '\n' ' ')" >&2
        exit 1
    fi
    recipe="$(backend_recipe "$BACKEND" "$pkg")"
    case "$BACKEND" in
        rpm)
            grep -qE "^Name:[[:space:]]+${pkg}[[:space:]]*$" \
                "$work/src/$recipe" || {
                echo "fetch-real-corpus: $recipe does not name package $pkg; refusing" >&2
                exit 1
            }
            ;;
        deb)
            grep -qE "^Source: ${pkg}$" "$work/src/$recipe" || {
                echo "fetch-real-corpus: $recipe does not name package $pkg; refusing" >&2
                exit 1
            }
            ;;
        arch|apk)
            grep -qE "^pkgname=${pkg}$" "$work/src/$recipe" || {
                echo "fetch-real-corpus: $recipe does not name package $pkg; refusing" >&2
                exit 1
            }
            ;;
        flatpak)
            grep -qE "^app-id: io.github.ferraridamiano.ConverterNOW$" \
                "$work/src/$recipe" || {
                echo "fetch-real-corpus: $recipe does not name the pinned app; refusing" >&2
                exit 1
            }
            ;;
        kiwi)
            grep -qE '<image schemaversion="[^"]+" name="Tumbleweed-container">' \
                "$work/src/$recipe" || {
                echo "fetch-real-corpus: $recipe does not name the pinned image; refusing" >&2
                exit 1
            }
            ;;
        preinstallimage)
            # The Factory recipe is nameless upstream and
            # materialises byte-identical; the pinned
            # download digest is its identity, judged
            # above, so no name check applies.
            ;;
    esac
    printf '%s\n' "$pins" > "$work/src/.pinned"
    if [ -n "$transformed_pin" ]; then
        recipe_file="$(backend_recipe "$BACKEND" "$pkg")"
        transformed_sha="$(sha256sum "$work/src/$recipe_file" \
            | cut -d' ' -f1)"
        if [ "$transformed_sha $recipe_file" != "$transformed_pin" ]; then
            echo "fetch-real-corpus: transformed $recipe_file does not match the pinned transformed digest; refusing" >&2
            exit 1
        fi
        printf 'transformed %s %s\n' \
            "$transformed_sha" "$recipe_file" \
            >> "$work/src/.pinned"
    fi
    (cd "$work/src" && sha256sum "${FILES[@]}") >> "$work/src/.pinned"
    rm -rf "$dest"
    mv "$work/src" "$dest"
    rm -rf "$work"
    trap - EXIT
    echo "fetch-real-corpus: $BACKEND/$pkg pinned sources ready"
done
