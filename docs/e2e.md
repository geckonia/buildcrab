# Live end-to-end harness

Opt-in suite that builds real recipes with each format's official
builder inside a podman container, over a root prepared by
`buildcrab-core`, and returns artifacts through artifact collection.
It is not part of the default gate: the tests are `#[ignore]`d and
refuse to run without `BUILDCRAB_E2E_LIVE=1`, so a green result
always means a build actually ran.

## Run

```sh
scripts/e2e-live.sh              # whole corpus, serial
scripts/e2e-live.sh rpm_hello    # one case by name filter
```

Requirements: podman on `PATH`; network access the first time each
backend image is prepared. Builds themselves run with
`--network=none`, as the `abuild` user (uid/gid 1000) in the prepared
root, which is bind-mounted at `/buildroot`. Sources are staged at
`/buildroot/home/abuild/src`; builders write to
`/buildroot/home/abuild/out` unless the format's tool owns its output
location. `BUILDCRAB_E2E_KEEP=1` keeps the per-case root (sources,
`out/build.log`, artifacts) after the run instead of deleting it.

## What a case proves

Per case, in order:

1. `prepare_root` prepares the root (directories, engine files,
   `abuild` account).
2. The recipe is detected through the core registry with every
   backend registered, and `declare` must name the expected output
   (apk declaration is unsupported by design and asserted as such).
3. The backend's `build_command` argv runs inside the container
   through `run_container` (typed argv, no shell, no network);
   output is captured to `out/build.log`. The rpm case also stages
   the topdir from the backend's staging plan.
4. `artifacts::collect` collects the declared globs from the root.
   Collected file names must match the declaration exactly (name
   and version), and artifacts must be non-empty.
5. Where the format has a metadata query tool, the artifact's own
   metadata (name, version, arch) is read back inside the container
   and must match the declaration.
6. A deliberately broken recipe per backend must fail closed:
   non-zero builder exit, the failure marker in the log, and
   artifact collection failing with no match. No artifact is
   reported for a failed build.

## Images

One derived image per backend, built from
`crates/buildcrab/tests/e2e-corpus/<backend>/Containerfile` when
absent and cached as `localhost/buildcrab-e2e-<backend>:latest`.
The base is the format's home distribution; the image adds only the
official builder and the build dependencies the corpus declares
(the engine dependency-install step is not wired to the backends
yet, so the image preinstalls them). `BUILDCRAB_E2E_IMAGE_<BACKEND>`
overrides the image for a run (the override is used as-is, never
rebuilt).

## Corpus

Small real packages: one payload file, real recipe format, official
builder, real artifact metadata. The corpus proves the engine path
per format; it is not the dual-run corpus that claims a format as
supported (see `design.md`).

| Backend | Builder argv (backend) | Image base | Good case | Broken case |
|---|---|---|---|---|
| rpm | `rpmbuild -ba --target x86_64` | openSUSE Tumbleweed + `rpm-build` | `buildcrab-e2e-hello-1.2.3-1.noarch.rpm` + `.src.rpm`, metadata via `rpm -qp` | `%install` exits 3 |
| deb | `dpkg-buildpackage --build=any,all --unsigned-source --unsigned-changes` | Ubuntu 24.04 + `build-essential`, `dpkg-dev`, `debhelper` | `buildcrab-e2e-hello_1.2.3_all.deb`, metadata via `dpkg-deb --field` | `dh` build override exits 3 |
| arch | `makepkg --noconfirm --log --holdver` | Arch Linux + `base-devel` | `buildcrab-e2e-hello-1.2.3-1-any.pkg.tar.zst`, metadata via `.PKGINFO` | `build()` exits 3 |
| apk | `abuild` (see gaps) | Alpine + `alpine-sdk` | `buildcrab-e2e-hello-1.2.3-r0.apk`, metadata via `.PKGINFO` | `build()` exits 3 |
| flatpak | `flatpak-builder` + `flatpak build-bundle` | Ubuntu 24.04 + `flatpak-builder`, Freedesktop 24.08 runtime/SDK | blocked, see gaps | blocked, see gaps |

The flatpak case additionally needs the Freedesktop runtime/SDK in
the image, so it is opt-in on top of the suite opt-in:
`BUILDCRAB_E2E_FLATPAK=1 scripts/e2e-live.sh flatpak`. Without it
the case reports itself skipped with the reason; it never reports a
build that did not run.

## Gaps the corpus pins

Each gap has a case or an explicit harness step, so fixing the
engine turns the pin red and the workaround comes out.

- **SELinux relabel.** The runner invocation carries no relabel
  option; on an SELinux host the container cannot read the
  bind-mounted root. The harness relabels the staged root to
  `container_file_t` before the build and fails closed when it
  cannot.
- **apk `abuild -r`.** The backend command installs build
  dependencies through the setuid `abuild-apk` helper and requires
  `abuild` group membership; the runner drops all capabilities,
  sets `no-new-privileges`, and sets no supplementary groups, so
  the backend argv cannot run today. `apk_backend_command_gap`
  pins that failure. The corpus cases run plain `abuild` with
  dependencies preinstalled in the image, and say so. Signing is
  engine configuration that does not exist yet: the harness
  generates the ephemeral key (`abuild-keygen -a -n`) and points
  `APK` at a keys directory so `apk index` trusts it.
- **flatpak bubblewrap.** `flatpak-builder` sandboxes modules with
  bwrap; nested in the runner's cap-dropped, `no-new-privileges`
  container bwrap cannot mount proc. Only a privileged container
  works, and the runner has no privileged/sandbox mode. The
  flatpak cases pin the bwrap failure shape; no bundle is claimed.
  The bundle step is also a second command the backend trait does
  not carry, so the harness invokes `bundle_command` itself.
- **flatpak JSON BuildVersion.** The backend accepts a
  `#!BuildVersion:` line in a JSON manifest; `flatpak-builder`
  rejects it as a parse error. The corpus manifest is YAML, where
  the line is a comment.
- **Dependency installation.** Backends declare dependencies
  (deb `build-essential`/`debhelper-compat`, arch `base-devel`,
  flatpak runtime/SDK), but no engine step installs them into the
  root yet; corpus images preinstall them. Arch `PKGDEST` and apk
  `REPODEST` are likewise harness-set environment, not engine
  configuration.

## Seams

The harness driving code is a temporary orchestrator stand-in: no
engine pipeline or verdict type exists yet, so it wires
detect/declare/stage/build/collect itself. Assertions target
outcomes only (exit, log marker, collected artifact names,
artifact metadata), never argv or trait shape. When the engine
pipeline lands, the stand-in is replaced by that entry point and
assertions move to its verdict; the corpus, images, and expected
outcomes stay.
