# Live end-to-end harness

Suite that builds real recipes with each format's official
builder inside a podman container, over a root prepared by
`buildcrab-core`, and returns artifacts through artifact collection.
Fixture e2e (`crates/buildcrab/tests/fixture_e2e.rs`) runs in
the unit gate: generated payloads per backend, detect/declare/
plan, no containers or network.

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

Requirements: podman, `sudo`, and `unshare` on `PATH`; network access the first time each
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
3. The backend plan's build steps run inside the container
   through `run_container` (typed argv, no shell, no network),
   with the step environment and workdir; output is captured to
   `out/build.log`. The rpm case also stages the topdir from the
   backend's staging plan. The harness runs corpus build
   commands as the build user and, outside the isolated apk
   install case, runs no install step (see gaps).
4. `artifacts::collect` collects the declared globs from the root.
   Collected file names must match the declaration: exact name
   and version where the declaration is exact, wildcard name
   for placeholder outputs (the apk public key). Artifacts
   must be non-empty.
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
official builder and the build dependencies the corpus declares.
Install plans exist for deb, Arch, and rpm and the engine executes
them, but the harness does not drive install steps, so the image
preinstalls the dependencies. `BUILDCRAB_E2E_IMAGE_<BACKEND>`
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
| deb | `dpkg-buildpackage --build=any,all --unsigned-source --unsigned-changes` (`.dsc` form: `dpkg-source --extract` first) | Ubuntu 24.04 + `build-essential`, `dpkg-dev`, `debhelper` | `buildcrab-e2e-hello_1.2.3_all.deb` from both `debian/control` and `.dsc`+tarball fixtures, metadata via `dpkg-deb --field` | `dh` build override exits 3 |
| arch | `makepkg --config ../makepkg.conf --skippgpcheck -so`/`-ef`/`-ef --allsource` (`-p PKGBUILD.buildcrab-stamped` when stamped), artifacts under `ARCHPKGS/` | Arch Linux + `base-devel` | `buildcrab-e2e-hello-1.2.3-1-any.pkg.tar.zst`, plus the release-stamped `buildcrab-e2e-hello-1.2.3-6.1-any.pkg.tar.zst`, metadata via `.PKGINFO` | `build()` exits 3 |
| apk | `abuild-keygen -a -n`, then `abuild -m`; isolated install case runs `apk --root <root> add` batches | Alpine + `alpine-sdk` | `buildcrab-e2e-hello-1.2.3-r0.apk`, metadata via `.PKGINFO`; staged makedepends verified inside the build root and absent outside it | `build()` exits 3 |
| flatpak | `flatpak-builder` + `flatpak build-bundle` | Ubuntu 24.04 + `flatpak-builder`, Freedesktop 24.08 runtime/SDK | `org.buildcrab.E2eHello-1.2.3.flatpak` under `OTHER/` | module build exits 3 |

The flatpak image carries the Freedesktop runtime/SDK, so its
first preparation downloads both.

## Isolation proof

`container_isolation_proof` runs adversarial recipe code in
the runner shape and asserts outcomes: loopback-only network,
host filesystem/processes/shared memory unreachable (the
root's `proc`/`sys` are empty directories, shared memory a
private bounded tmpfs, `dev/pts` a fresh devpts), zero
capabilities, `no-new-privileges`, setuid/setgroups/mount
refused, read-only image rootfs, pids and memory limits
enforced, and the prepared root writable on an
SELinux-enforcing host through the runner's shared relabel
with no harness `chcon`. Both proof cases run in the corpus.

## Gaps the corpus pins

Each gap has a case or an explicit harness step, so fixing the
engine turns the pin red and the workaround comes out.

- **flatpak bubblewrap.** `flatpak-builder` sandboxes modules with
  bwrap. The builder step declares nested user namespaces and
  the runner disables the SELinux label and unmasks /proc for
  that invocation alone, which an enforcing host requires
  for bwrap's devpts/proc mounts; no privileged container
  is involved.
  `container_nested_userns_proof` proves the declared shape
  everywhere and the undeclared refusal on an enforcing host
  (a permissive host needs no label change, so CI proves the
  declared shape only). The
  plan carries both steps (`flatpak-builder`, then
  `flatpak build-bundle`) and the harness runs the plan build
  steps at its forced workdir. `flatpak build-bundle` does not
  create the bundle directory, so the plan declares the layout
  other directory (`OTHER/` in the corpus layout) in its
  directories and the harness creates the plan directories
  before running the steps.
- **flatpak JSON BuildVersion.** A `#!BuildVersion:` line in a
  JSON manifest is `Unsupported`: `flatpak-builder` rejects it
  as a parse error. The corpus manifest is YAML, where the line
  is a comment the backend reads.
- **Dependency installation.** Deb, Arch, and rpm plans carry
  install steps over staged `deps/...` files and the engine
  executes them at the root; a flatpak plan installs exactly
  the declared runtime/SDK pair staged as `.flatpak` bundles
  into the root's `var/lib/flatpak` (every flatpak
  installation directory pinned inside the root on the
  install and builder steps, after uninstalling whatever
  the system directory already held) and refuses any other
  resolved dependency, RPM/tarball runtime unpack included;
  apk unpacks the bootstrap set (preinstall and
  vminstall) with host tar, initialises the apk
  database, and installs the caller-resolved closure
  in one chroot `apk add --allow-untrusted
  --no-network --no-progress /deps/...` transaction
  as root, and `abuild -m` builds as the build user.
  Corpus images preinstall the declared dependencies
  for the build cases; the isolated
  `apk_install_plan_targets_prepared_root` case
  stages local makedepends absent from the initial root,
  executes the apk install steps as root, and verifies
  each package inside the build root and absent outside it.
  Deb, Arch, rpm, and flatpak install argv remains
  unit-tested, not corpus-proven.
  Arch `PKGDEST` is harness-set environment; the apk plan sets
  `REPODEST` and the signing environment itself.
- **Step workdir and identity.** A step with no workdir runs at
  the root in every executor; install argv and the rpm/flatpak/apk
  build argv and environment are root-relative, and root-relative step argv
  and environment paths resolve against the root as the step
  sees it. The harness honours step workdir and environment,
  resolving root-relative paths against its staged source
  tree stand-in, but forces the build user for corpus build
  commands; only the isolated apk install case runs root
  install steps, so a full root-install-then-build-user-build
  plan is not corpus-proven.
- **Executor deployment.** The binary runs steps in-root
  (`RootExecutor`); the per-step container executor is
  library-only. The engine owns the identity drop: a step at a
  different identity re-executes the binary as a helper running
  `setgroups([])`, `setgid`, `setuid`, verifying empty
  supplementary groups and the target uid/gid before exec; a
  denied sequence (rootless user namespace gid_map deny
  included) refuses Unsupported naming the construct, never
  inheriting groups. Identity switching is Linux-only: other
  Unix platforms run exact-identity steps only and refuse a
  differing identity Unsupported, and non-Unix platforms
  refuse every step Unsupported.
  `engine_setgroups_drop_and_denial` proves
  both paths. The container shape instead
  carries the runtime's numeric-user supplementary default
  (primary gid alone, no `--group-add` ever emitted). No
  corpus case yet proves a full install-then-build plan under
  either executor shape.

## Seams

The harness driving code is a temporary orchestrator stand-in: the
engine pipeline and verdict exist (`buildcrab-core::engine`), but
the harness wires detect/declare/stage/build/collect itself and
does not drive install steps or step identity.
Assertions target outcomes only (exit, log marker, collected
artifact names, artifact metadata), never argv or trait shape.
Replacing the stand-in with the engine entry point moves
assertions to its verdict; the corpus, images, and expected
outcomes stay.
