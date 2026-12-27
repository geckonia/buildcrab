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
`<stem>.spdx.json` / `<stem>.cdx.json`, generated from
the saved archive by `generate_sbom` when the project
config carries `BuildFlags: sbom:spdx` /
`sbom:cyclonedx` (`#!SbomNoFilesGeneration` passes
`--no-files-generation`). Base images load from
`containers/*.tar*`: `docker load` when the archive
carries `manifest.json`, `docker import` under the
`FROM` tag otherwise. The build runs with the OBS
repositories prepared under `SOURCES/repos` and
`--network=host`; the modelled buildcrab core refuses
that shape by name instead.
The modelled core generates the package sidecars by
introspection (podman export of the built/base image,
the image rpm chrooted when present, else the root rpm
over the unpacked rootfs; empty list for an image with
no rpmdb) in the stock query formats
`NAME|EPOCH|VERSION|RELEASE|ARCH|DISTURL|LICENSE` and,
for summaries, `NAME|EPOCH|VERSION|RELEASE|ARCH|SUMMARY`.
The `UPLOAD` copy branch is unreachable in the modelled
core: only the refused OBS-repositories shape uploads
there. Summaries enablement is judged from the staged
`repos/.pkgsummaries` marker, as stock judges it.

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
