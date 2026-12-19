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
backend image is prepared. On an SELinux host the harness relabels
the staged root to `container_file_t` before the build (the runner
invocation carries no relabel option); without that the container
cannot read the bind-mounted root. Builds themselves run with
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
2. The official builder runs inside the container through
   `run_container` (typed argv, no shell, no network); output is
   captured to `out/build.log`.
3. `artifacts::collect` collects the declared glob from the root.
   The collected file name must match the declaration exactly
   (name and version), and the artifact must be non-empty.
4. Where the format has a metadata query tool, the artifact's own
   metadata (name, version, arch) is read back inside the container
   and must match the declaration.
5. A deliberately broken recipe per backend must fail closed:
   non-zero builder exit, the failure marker in the log, and
   artifact collection failing with no match. No artifact is
   reported for a failed build.

## Images

One derived image per backend, built from
`crates/buildcrab/tests/e2e-corpus/<backend>/Containerfile` when
absent and cached as `localhost/buildcrab-e2e-<backend>:latest`.
The base is the format's home distribution; the image adds only the
official builder. `BUILDCRAB_E2E_IMAGE_<BACKEND>` overrides the
image for a run (the override is used as-is, never rebuilt).

## Corpus

Small real packages: one payload file, real recipe format, official
builder, real artifact metadata. The corpus proves the engine path
per format; it is not the dual-run corpus that claims a format as
supported (see `design.md`).

| Backend | Builder | Image base | Good case | Broken case |
|---|---|---|---|---|
| rpm | `rpmbuild -bb` | openSUSE Tumbleweed + `rpm-build` | `buildcrab-e2e-hello-1.2.3-1.noarch.rpm`, metadata via `rpm -qp` | `%install` exits 3 |
| deb | `dpkg-buildpackage -b` | Ubuntu 24.04 + `build-essential`, `dpkg-dev`, `debhelper` | `buildcrab-e2e-hello_1.2.3_all.deb`, metadata via `dpkg-deb --field` | `dh` build override exits 3 |
| arch | `makepkg` | Arch Linux + `base-devel` | `buildcrab-e2e-hello-1.2.3-1-any.pkg.tar.zst`, metadata via `.PKGINFO` | `build()` exits 3 |
| apk | `abuild` | Alpine + `alpine-sdk` | `buildcrab-e2e-hello-1.2.3-r0.apk`, metadata via `.PKGINFO` | `build()` exits 3 |
| flatpak | `flatpak-builder` + `flatpak build-bundle` | Ubuntu 24.04 + `flatpak-builder` | `org.buildcrab.E2eHello.flatpak` | module build exits 3 |

The flatpak case additionally needs the Freedesktop runtime/SDK in
the image, so it is opt-in on top of the suite opt-in:
`BUILDCRAB_E2E_FLATPAK=1 scripts/e2e-live.sh flatpak`. Without it
the case reports itself skipped with the reason; it never reports a
build that did not run.

## Backend integration

Stage 1 drives the core path that exists today
(`prepare_root` + `run_container` + artifact collection) with the
builder argv declared in the corpus table in
`crates/buildcrab/tests/live_e2e.rs`. No backend is merged yet, so
no case exercises a backend's `declare`/`build_command`, and the
harness does not copy backend code to stand in for one. When a
backend lands, its cases take argv and declared outputs from the
backend (through the registry) instead of the corpus table; the
assertions stay the same. Until then a case proves the
root/container/artifact path for its format, not backend recipe
parsing or declaration.
