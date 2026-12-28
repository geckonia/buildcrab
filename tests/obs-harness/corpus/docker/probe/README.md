# Docker corpus probe evidence

Stock shape probed from the installed obs-build
(`Build/Docker.pm` `showcontainerinfo`/`parse`,
`build-recipe-docker`, `Build/SimpleJSON.pm`), not from
documentation. The `.containerinfo` goldens in this
directory are stock output for the `Dockerfile.*`
inputs beside them, generated with a fixed
`--buildtime 1700000000`:

```sh
perl -I/usr/lib/build -MBuild::Docker \
  -e Build::Docker::showcontainerinfo -- \
  --disturl obs://example.invalid/demo/example-app \
  --release 7 --buildtime 1700000000 \
  Dockerfile.full example-app-1.2.3.x86_64-7.tar \
  "example/app:1.2.3-4 example/app" > full.containerinfo
perl -I/usr/lib/build -MBuild::Docker \
  -e Build::Docker::showcontainerinfo -- \
  --buildtime 1700000000 Dockerfile.repos container.tar \
  "example/app:latest example/app:2.0" > repos.containerinfo
perl -I/usr/lib/build -MBuild::Docker \
  -e Build::Docker::showcontainerinfo -- \
  --buildtime 1700000000 --annotationfile annotation.xml \
  Dockerfile.repos container.tar "example/app:2.0" \
  > annotation.containerinfo
```

## Stock containerinfo shape

- Rendering: sorted keys, three-space indent,
  `"key" : value`, trailing newline.
- `buildtime`: always present, a number (the worker
  buildtime, else the current time).
- `name`: only from `#!BuildName:`; the sidecar has no
  tag fallback. `version`: `#!BuildVersion:`, else the
  first tag whose tag part starts with a digit.
  `release`: the scheduler release argument, not
  `#!BuildRelease:` (the directive only expands
  `<RELEASE>` in tags). `milestone`: `#!Milestone:`.
- `tags`: every build tag, untagged references gaining
  `:latest`. `file`: the saved archive name.
  `disturl`: only when the worker passes one; stock
  also appends it as an image `LABEL`.
- `repos`: recipe image repositories first, last added
  first (`RUN zypper ar` / `obs_pkg_mgr add_repo`;
  priority a string holding `99 - priority`), then
  annotation repositories (priority a number). The two
  priority shapes coexist in one document.
- `base_registry_refname` / `base_registry_digest` /
  `base_registry_fatdigest`: only from the base
  container annotation, only with a base container.

## Stock artifacts beside the archive

`build-recipe-docker` writes into the `DOCKER` result
directory, named from one stem (`name-version`, else
the first tag retagged with version/flavour, else the
first tag; `/` and `:` become `-`, non-linux OS
appends `_<os>`, then `.<arch>` and `-<release>`):
`<stem>.tar`, `<stem>.containerinfo`,
`<stem>.packages`, `<stem>.basepackages` (with a base
container), `<stem>.pkgsummaries` (when summaries are
enabled), and one SBOM per requested format,
`<stem>.spdx.json` / `<stem>.cdx.json` /
`<stem>.spdx3.json`, generated from the saved archive
by `generate_sbom --dist "$BUILD_DIST" --configdir
"$CONFIG_DIR" --arch "$BUILD_ARCH" --format <format>`
(vcs/disturl/buildtime stamps when set,
`--container-docker-archive`, then
`--no-files-generation` under
`#!SbomNoFilesGeneration`) when the project config
carries `BuildFlags: sbom:spdx` / `sbom:cyclonedx` /
`sbom:spdx3`, one run per format `sort -u`, stdout to
the sidecar; a generation failure fails the build and
an empty result is removed (`test -s ... || rm -f`),
so the sidecar is optional even when requested.
Stock runs generation host-side; the modelled step
runs in the prepared root with the request's
dist/configdir, so the tool and the named dist
config must be present in the root — host-side
execution and a clean dual-run over an SBOM shape are
NOT-PROVEN, and no docker entry is claimed. Each
`dockerarg:NAME=value` passes as `--build-arg` in config order, then
`BUILD_FLAVOR=<flavor>` for a flavour build.

Deliberate divergences from stock, recorded for the
dual-run comparator as intentional, not parity
failures (parity is stock behaviour minus its bugs):
stock silently ignores a `dockerarg` value not
matching `[a-zA-Z0-9_]*=*`, where buildcrab refuses
that shape by name instead of dropping it
(digit-start and dash/dot/colon names stamp as stock
stamps them); the stock
`create_container_package_list` exits 0 with an empty
`.packages` when skopeo/umoci are missing (probed on
a saved scratch archive) and the stock recipe ignores
its exit status, where the modelled introspection
step fails closed naming the missing tool. Stock
removes an empty SBOM result and succeeds, shipping
no SBOM for a requested format (`test -s ... ||
rm -f` above; `generate_sbom` prints its JSON
document on success, so empty stdout on exit 0 is
anomalous); the modelled step fails closed naming
the format and the artifact is required. An empty `.packages`
from an image with no rpm packages is stock shape
and stays. Base images load from
`containers/*.tar*`: `docker load` when the archive
carries `manifest.json`, `docker import` under the
`FROM` tag otherwise. The build runs with the OBS
repositories prepared under `SOURCES/repos` and
`--network=host`; the modelled buildcrab core refuses
that shape by name instead.

## Corpus packages

`buildcrab-hello` (`FROM scratch`, two tags),
`buildcrab-extra` (base image is the hello tag, so the
dual-run exercises base-image loading and the
milestone field), `buildcrab-failing` (copies an absent
file), `buildcrab-unresolvable` (base image nothing
provides). No package is claimed and no harness leg
exists yet: the fixtures are prep evidence until the
backend, comparator, and harness wiring land and a
clean full dual-run claims the entry.
