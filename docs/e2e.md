# Live end-to-end harness

Suite that builds real recipes with each format's official
builder under the deployment executor: the static test
binary embedding the engine, running as root inside a
per-backend podman container, driving
`buildcrab_core::engine::run` with `RootExecutor` over a
prepared root, with the buildcrab binary beside it as the
identity-drop helper. The corpus proves the deployment
executor shape; the binary surface itself (argv, layout
construction) is not what it drives. Fixture e2e
(`crates/buildcrab/tests/fixture_e2e.rs`) runs in the unit
gate: generated payloads per backend, detect/declare/plan,
no containers or network.

Corpus runs weekly in CI and on demand (`e2e-full`), locally
with `scripts/e2e-live.sh`. It is integration evidence only.

Tests are `#[ignore]`d only so the unit gate does not build
containers; the CI jobs run them explicitly with `--ignored`.

## Run

```sh
scripts/e2e-live.sh                   # whole corpus, serial
scripts/e2e-live.sh rpm_hello_builds  # one case by exact name
```

Named cases are validated against the ignored test list
before anything runs: an unknown, partial or duplicated name
fails closed, so a renamed test cannot silently drop a
backend from the corpus.

Requirements: an x86_64 Linux host with podman, `sudo`, and
`unshare` on `PATH`; network access the first time each
backend image is prepared. The script builds the test binary
and the buildcrab helper binary as static-pie release
binaries, because both execute inside backend containers
whose libc differs from the host's, and hands them to the
harness through `BUILDCRAB_E2E_TEST_BINARY` and
`BUILDCRAB_E2E_HELPER_BINARY`. `BUILDCRAB_E2E_KEEP=1` keeps
the per-case directory (prepared root, sources, staged deps,
`out/build.log`, `out/verdict.json`) after the run instead
of deleting it.

## What a case proves

Per case, in order:

1. The backend image is built from its `Containerfile`
   (layer-cached; `BUILDCRAB_E2E_IMAGE_<BACKEND>` overrides
   it as-is). Inside a privileged, network-less container
   running as root, a prep script copies the image rootfs
   into the prepared root at `/buildroot`, seeds the
   `abuild` build user (uid/gid 399), asserts the staged
   dependency payload is absent from the root, and builds
   the dependency package(s) into `/deps-src` with the
   image's own packaging tools.
2. The container root's supplementary groups are dropped
   through the buildcrab identity helper
   (`setgroups([])`, `setgid`, `setuid`, verified), then
   the engine runs the claimed tuple for the backend:
   detection by recipe, root install steps against the
   prepared root, build steps chrooted into it at the step
   identity.
3. Assertions target the verdict: backend, outcome, stage
   results (`init`/`install` succeeded; `build`/`artifacts`
   by case shape), manifest completeness, and the exact
   artifact name set with nonzero sizes. The build log must
   carry the install scriptlet's root identity line and the
   build step's identity line, each ending the log line
   exactly so a supplementary group list cannot pass.
4. Where the format has a metadata query tool, the primary
   artifact's own metadata (name, version, arch) is read
   back inside the container. The primary artifact's owner
   is the build user in every claimed plan shape.
5. A deliberately broken recipe per backend fails closed:
   install succeeds, the build stage fails with the failure
   marker in the log, artifacts are skipped, and the
   manifest is the incomplete partial set.

The prepared root comes from the backend image, the
preinstall-root shape; the staged dependency payload is
not image-preinstalled and reaches the root only through
the plan's install steps, and the recipe build requires
it. Full closure installation is dual-run evidence for the
claimed entries (see `design.md`); the corpus proves the
deployment executor's install-then-build plan per claimed
backend.

## Images

One derived image per backend, built from
`crates/buildcrab/tests/e2e-corpus/<backend>/Containerfile`
and cached as `localhost/buildcrab-e2e-<backend>:latest`.
The base is the claimed distro; the image adds the official
builder and the tools the prep script packages the staged
dependency with.

## Corpus

Small real packages: one payload file, real recipe format,
official builder, real artifact metadata, one staged
dependency payload per case. Every case builds for a
claimed entry; a unit test pins the case tuples to the
claimed entries and requires a case per claimed backend.

| Backend | Claimed tuple | Image base | Good case | Broken case |
|---|---|---|---|---|
| rpm | `openSUSE:Factory` x86_64 | openSUSE Tumbleweed + `rpm-build`, `rpmlint` | binary rpm + srpm + `rpmlint.log`, metadata via `rpm -qp` | `%install` exits 3 |
| deb | `debian` 13 x86_64 | Debian 13 + `build-essential`, `dpkg-dev`, `debhelper`, `fakeroot`, `pristine-tar`, `git` | `.deb` + `.changes` + `.buildinfo` from `debian/control`, the `debian.control` overlay, the `build.origtar` export, `.dsc`+tarball, stamped `.dsc`, stamped include-binaries quilt, and 3.0 (git) bundle fixtures, metadata via `dpkg-deb --field` | `dh` build override exits 3 |
| arch | `archlinux` x86_64 | Arch Linux + `base-devel` | `.pkg.tar.zst`, plus the release-stamped pkgrel, metadata via `.PKGINFO` | `build()` exits 3 |
| apk | `alpine` 3.20 x86_64, declaration-less | Alpine 3.20 + `alpine-sdk` | `.apk` + `APKINDEX.tar.gz` + ephemeral public key, metadata via `.PKGINFO` | `build()` exits 3 |
| flatpak | `org.freedesktop.Platform` 24.08 x86_64, rpm closure | Ubuntu 24.04 + `flatpak-builder`, `rpm`, `python3`, Freedesktop 24.08 runtime/SDK | `.flatpak` bundle under `OTHER/` | module build exits 3 |

Identity by backend: install steps run as root; rpm, deb,
arch, and apk builds run as the build user (uid/gid 399,
empty supplementary groups). The flatpak closure shape
runs `flatpak-builder` as root with the no-userns bwrap
shim — the kernel refuses user namespaces to a chrooted
process — so the module identity is root with empty
supplementary groups, and `flatpak build-bundle` runs as
the build user and owns the bundle. The flatpak image
carries the Freedesktop runtime/SDK; prep harvests them
into the staged tarball packages, the root copy excludes
`var/lib/flatpak`, and the install steps unpack the
runtime/SDK into the root, so its first preparation
downloads both.

## Executor shapes

`RootExecutor` is the deployment executor: in deployment
the binary runs as root inside the per-build container or
Pod, install steps run as root against the prepared root,
and build steps chroot into it at the step identity,
dropping through the helper sequence `setgroups([])`,
`setgid`, `setuid` with empty supplementary groups and the
target uid/gid verified before exec; a denied sequence
refuses Unsupported naming the construct, never inheriting
groups. The corpus drives that executor from the static
test binary embedding the engine, with the buildcrab
binary as the identity-drop helper;
`engine_setgroups_drop_and_denial` proves both drop paths
against the real binary. Identity switching is Linux-only:
other Unix platforms run exact-identity steps only and
refuse a differing identity Unsupported, and non-Unix
platforms refuse every step Unsupported.

The per-step container executor is a library and test
shape only and carries no deployment claim.
`container_isolation_proof` runs adversarial recipe code in
that shape and asserts outcomes: loopback-only network,
host filesystem/processes/shared memory unreachable (the
root's `proc`/`sys` are empty directories, shared memory a
private bounded tmpfs, `dev/pts` a fresh devpts), zero
capabilities, `no-new-privileges`, setuid/setgroups/mount
refused, read-only image rootfs, pids and memory limits
enforced, and the prepared root writable on an
SELinux-enforcing host through the runner's shared relabel
with no harness `chcon`. `container_nested_userns_proof`
proves flatpak bubblewrap's declared nested-userns step
shape in that executor, and the undeclared refusal on an
SELinux-enforcing host.

## Notes

- A JSON flatpak manifest carrying a `#!BuildVersion:` line
  is `Unsupported`: `flatpak-builder` rejects it as a parse
  error. The corpus manifest is YAML, where the line is a
  comment the backend reads.
- Deb artifacts land beside the source root, so the deb
  layout carries the OBS topdir (`usr/src/packages/...`)
  and the plan declares the artifact directory for creation
  and ownership hand-over. A layout whose artifact
  directory is the root itself (the default top-level
  `SOURCES`) or a system-tree ancestor refuses at plan
  time, as layout and plan directories naming a system
  tree refuse at construction: the recursive ownership
  hand-over must never chown a system tree. Other backends
  use root-level layout directories; flatpak's sandbox
  reserves `/usr`, so its build directory must not sit
  under it.
