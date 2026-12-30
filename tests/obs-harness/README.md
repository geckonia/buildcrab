# OBS harness

A real OBS instance with one build worker, for validating
the buildcrab engine against the normal OBS flow: scheduler dispatch,
`bs_worker`, the build engine invocation, and result collection
through the API. It reuses geectl's live fixture
(`tests/live/provision.sh` and its compose stack) for
db/cache/backend/frontend and adds the worker that fixture
deliberately omits.

The harness dual-runs the corpus: the stock arm and the
buildcrab engine arm build the same packages sequentially on
the same instance, each arm provisioning a fresh fixture
project (a retained main project is deleted first, so the
scheduler revision counter resets), and the recorded
captures are compared package by package. Both arms sit behind the capture shim,
which records the exact invocation `bs_worker` makes — argv,
environment, `.build.*` inputs, exit code — and delegates
verbatim to the arm's engine (`/usr/lib/build/build` for stock,
the copied `/harness/buildcrab` binary for the engine arm), so
exit codes are observed symmetrically; the OBS API does not
expose them. Lifecycle calls delegate the same way: an engine
that refuses `--kill` or `--wipe` is recorded refusing, never
masked by the stock engine.

Comparisons must stay clean on every leg: the
assertions are not weakened to pass, and every package
is attempted so all differences report together.
Modelled semantics execute on every tuple; a leg with
no CI entry dual-runs under the same assertions
locally.

A corpus run records nothing in the code: a clean run
changes nothing and needs no stamp update, and a run that
produces a difference opens an issue carrying the report.

The real tier (`run-harness.sh real <backend>`) dual-runs
pinned real source packages per entry under the
same assertions: rpm `cowsay`/`haveged`/`jq` (Factory
pins; Leap 16.0 pins under the leap variant, Factory
pins on the factory cross variants), deb `netbase`/`hostname`
(Debian 13 native), arch `cowsay`, apk `tree` (Alpine
3.20), and flatpak `converternow` (Freedesktop 24.08).
Kiwi's real tier pins `tumbleweed-container` and
preinstallimage's pins the openSUSE:Factory
`preinstallimage-base` recipe at a pinned revision, the
same way.
The synthetic corpus cannot cover real recipe shapes --
large dependency closures, scriptlets, `%check`,
debuginfo, subpackages -- so this tier runs beside the
synthetic one. Sources are not
checked in: `fetch-real-corpus.sh` downloads every
pinned file into `REAL_CORPUS_CACHE` (under
`HARNESS_STATE` by default, per backend and variant),
verifies its sha256, and materialises exactly the
manifest file list single-sourced in `corpus.sh`; a
moved pin or a payload that differs from the manifest
refuses before provisioning. Arch and flatpak recipes
carry a network source upstream; the fetch rewrites
exactly that source to the uploaded pinned file and
refuses any other shape, so the build fetches nothing.
The kiwi description carries a network repository
upstream; the fetch drops exactly that repository
element and refuses any other repository shape. The
Factory preinstallimage recipe carries no `Name:` line
(the OBS package name supplies the identity upstream)
and materialises byte-identical to upstream.
Each rpm package carries the checked-in fixed `.changes`
entry under `corpus/real/`, so both arms build with the
same `SOURCE_DATE_EPOCH`. The real tier is local
like the full tier; CI never runs it.

The rpm corpus dual-runs on the `FIXTURE_VARIANT`
dimension: `tumbleweed`, `leap`, `leap-aarch64`,
`factory-aarch64`, `factory-i586`, `factory-ppc64le`,
`factory-s390x`, and `factory-riscv64` select the OBS
project, download repository, project config, and
fixture arch as one identity; the corpus packages and
assertions are the same. The `leap` leg builds x86_64
and the `leap-aarch64` leg builds aarch64 against the
Leap 16.0 aarch64 repository with the same project
config, in its own project. The deb corpus dual-runs on `tumbleweed`
(Debian trixie main), `debian12` (Debian bookworm
main), and `debian-unstable` (Debian sid main) the
same way, each in its own project with its release deb project
config; the debian12 and debian-unstable legs default
to aarch64 and allow x86_64. The factory-i586 leg
(the baselibs leg) builds i586 against
the ports/i586 repository and paths to an auxiliary
x86_64 Tumbleweed project
(`buildcrab:stage2-rpm-i586-kernel`): the maintained
config's `VMinstall: kernel-obs-build` is the x86_64
kernel exported to i586, which the ports repository
alone does not provide, so the auxiliary repository
carries the x86_64 download element plus the i586
export-target arch, and a stub kernel-obs-build builds
in the auxiliary so a built x86_64 binary exports to
i586 under the stock ExportFilter -- download-on-demand
binaries do not cross that filter. The stock Factory
shape (both arches in one project, kernel exported
across) split so the corpus builds i586 only. The
factory-ppc64le, factory-s390x, and factory-riscv64
legs build against
the ports/ppc, ports/zsystems, and ports/riscv
repositories. The cross legs run the worker with
`--arch <arch>` and execute the build root through the
host `qemu-<arch>` binfmt (or a native host). Kiwi dual-runs on `tumbleweed`
(x86_64) and `factory-aarch64` (aarch64, detached
scheduler start) the same way, each leg with its own
main and auxiliary project and repository identity;
a foreign arch on either kiwi leg refuses by name.
The kiwi real tier is tumbleweed-only (the pinned
description is the x86_64 Tumbleweed container
description): `real kiwi` on `factory-aarch64`
refuses by name before stand-up, while the synthetic
tiers dual-run on both legs.
Preinstallimage dual-runs on `tumbleweed` (x86_64) and
`factory-aarch64` (aarch64, detached scheduler start)
the same way, each leg with its own project and
repository identity; a foreign arch on either
preinstallimage leg refuses by name. The modelled
engine archive follows the stock compression
choice in the root closure (`preinstallimage.tar.zst`
with zstd present, `preinstallimage.tar.gz`
otherwise); the comparator pairs archive payload
rows across either name on either arm.

Backends: rpm, deb, arch, flatpak,
apk, kiwi, preinstallimage, docker, and
productcompose (smoke and full tiers dual-run against
stock and report differences on every leg. Kiwi's real
tier pins the upstream
kiwi-descriptions Tumbleweed container description, its
network repository dropped at fetch since the OBS project
path supplies the fixture repository, and
preinstallimage's real tier pins the Factory
`preinstallimage-base` recipe byte-identical, `Name:`
line absent as upstream. Preinstallimage has no failing
package -- the stock build only tars the installed
root -- so its smoke tier is hello/unresolvable and
full adds extra),
selected as `run-harness.sh <tier> <backend>` and provisioned
into one OBS project each (`buildcrab:stage2` for rpm
Tumbleweed, `buildcrab:stage2-rpm-<variant>` for the other rpm
variants (leap, leap-aarch64, aarch64, i586, ppc64le,
s390x, riscv64), `buildcrab:stage2-deb-debian12` and
`buildcrab:stage2-deb-debian-unstable` for the deb
release legs, `buildcrab:stage2-kiwi-aarch64` for the
kiwi aarch64 leg,
`buildcrab:stage2-preinstallimage-aarch64` for the
preinstallimage aarch64 leg, `buildcrab:stage2-<backend>`
for the rest)
with the same
package names. The corpus, tiers, projects, recipes, and
upload files are single-sourced in `corpus.sh`. The apk
engine-only repository index and ephemeral signing
public key are named waived differences whose content
the comparator verifies: the index signature against
the carried key, and its records against the engine
packages field for field.

Repository shapes, as provisioned by
`provision-fixture.sh`: deb is one project per leg
(`buildcrab:stage2-deb`, `buildcrab:stage2-deb-debian12`,
`buildcrab:stage2-deb-debian-unstable`) whose repository
carries a download-on-demand element (repotype deb
against the leg's Debian release main: trixie,
bookworm, sid); arch is two projects -- the main
`buildcrab:stage2-arch` repository carries the Arch core
download element and paths to the auxiliary
`buildcrab:stage2-arch-extra` project, whose repository
carries the Arch extra download element (the core closure
alone misses packages the corpus closure needs); flatpak
is two projects -- the main `buildcrab:stage2-flatpak`
repository carries no download element of its own and
paths only to the auxiliary
`buildcrab:stage2-flatpak-runtime` project, whose
repository carries the Tumbleweed download element and
builds the corpus runtime packages
(`corpus/flatpak/runtime`, against the reduced Tumbleweed
config), which then enter the main repository as
aggregates; kiwi is two projects per leg -- the main
`buildcrab:stage2-kiwi` repository paths only to the
auxiliary `buildcrab:stage2-kiwi-tw` project, whose
repository carries the Tumbleweed download element under
the reduced Tumbleweed config (its top-level
`kiwi-image:oem`/`iso` substitutes resolve the stock
virtuals; the engine declaration carries the chosen
type's virtuals; the stock all-types collection is
intentional divergence, comparator shape in #185); the
factory-aarch64 leg is the same shape as
`buildcrab:stage2-kiwi-aarch64` pathing only to
`buildcrab:stage2-kiwi-tw-aarch64`, whose download
element carries the aarch64 ports Tumbleweed repository,
so neither leg reuses the other's identity or captures;
preinstallimage is one rpm-shaped project per leg
(`buildcrab:stage2-preinstallimage`, and
`buildcrab:stage2-preinstallimage-aarch64` for the
factory-aarch64 leg, whose download element carries the
aarch64 ports Tumbleweed repository) whose repository
carries the download element under the maintained
Tumbleweed config, because stock finds a single-file
`_preinstallimage` package in a Tumbleweed project and
derives the build type from the recipe name, so neither
leg reuses the other's identity or captures. The corpus
kiwi recipes carry a repository element whose source is
`obsrepositories:/`: the scheduler builds the kiwi image
pool from the recipe repository elements, expanding that
pseudo-url to the project search path, so without it the
pool is empty and every image package is unresolvable
however the path and download-on-demand pool are
provisioned. The arch project config carries the
`Release: <CI_CNT>.<B_CNT>` template: the engine stamps
pkgrel with the scheduler incarnation while stock leaves
the recipe pkgrel (openSUSE/obs-build#984), a named waived
difference the comparator pins on the engine arm. The aux
project names are single-sourced in
`corpus.sh` (`fixture_aux_project`). Project configs are
`corpus/<backend>.conf` (`Type: dsc`/`arch`/`flatpak`/`apk`/`kiwi`;
flatpak's is only the type/support lines, the Tumbleweed
closure inherited through the repository path; apk's
carries the Alpine 3.20 `RepoURL`, the single source the
download element must agree with); rpm and
preinstallimage carry the maintained Tumbleweed config
instead of a corpus config. The arch
shape is in the full-tier corpus: hello, extra, failing,
and unresolvable, as are the deb shape on Debian 13, the
flatpak shape on the Freedesktop Platform 24.08 runtime,
and the apk shape on Alpine 3.20; their smoke legs gate
in CI. A wrong shape fails as a stock baseline failure
with the captures in the report, never as a silent pass.
Claiming a backend adds its claimed entry and CI leg in
one change. No claimed entry is added by the harness
itself.

## CI

`.github/workflows/obs-harness.yml` runs the smoke tier
engine-only (`run-harness.sh smoke <backend> engine`): the
buildcrab arm alone, gated on the corpus shape (expected
result and binaries per package). CI never dual-runs: the
stock comparison is local, and CI does not re-run the
stock arm on every change. The workflow file lists the
CI legs. The job runs weekly and
on manual
dispatch, and never runs the full corpus. Artifacts carry
the engine-only report with the captures either way.

The full corpus dual-run is local: run it weekly or on
demand on a local box, where the cargo build is
parallel and the download-on-demand and container caches stay
warm between runs:

```sh
GEECTL_DIR=/path/to/geectl \
HARNESS_STATE=$HOME/scratch/buildcrab-obs-harness \
  bash tests/obs-harness/run-harness.sh full rpm
# deb/arch/flatpak/apk/kiwi/preinstallimage/docker/productcompose full tiers, one backend at a time:
GEECTL_DIR=/path/to/geectl \
HARNESS_STATE=$HOME/scratch/buildcrab-obs-harness \
  bash tests/obs-harness/run-harness.sh full deb
```

The kiwi oem leg needs a worker venue with a usable
loop device: `losetup` on the raw image, `partx --add`
partition registration, partition device nodes in the
chroot `/dev` (the init shim mounts devtmpfs on the
kiwi leg where mounting is permitted), and mounting
the root partition. A rootless worker cannot register
partitions or mount the image filesystem, so the oem
build refuses there; a rootful privileged worker can.
The loop driver must not auto-scan partitions
(`max_part=0`): with partscan on, `partx --add` fails
on the already-registered partitions. On a macOS host
the worker is a Linux container, so the engine binary
is a Linux build supplied through `BUILDCRAB_BIN`
(its info surface is answered in a Linux container),
the OBS source checkout sits on a case-sensitive
filesystem (`src/backend/build/Build.pm` collides with
`Build/` otherwise), and the OBS images are the
host-arch builds of the upstream recipes.

Both tiers write `dualrun/dualrun-report.txt` (dual mode:
per-package comparator verdicts, stock-shape and
package-step failure counts; engine mode: corpus-shape and
package-step failure counts; claimed-entry info alongside
in `dualrun/buildcrab-info.json`). CI uploads it with the captures
and snapshots either way. A per-package step failure (snapshot,
rebuild, wait, capture, shape) is recorded and the corpus
continues, so the report covers every package; a malformed
snapshot is a comparator difference, never a pass
and never a crash hiding the rest. The tier package lists
are single-sourced in `corpus.sh`, shared by the driver and
the fixture provisioner.

The reproducible perturbed-rerun gate runs the engine arm
twice on the smoke/full tiers (every backend), the
second under a perturbed outer environment (timezone,
locale, `TMPDIR`, umask, junk environment, `HOME`, CPU
affinity pinned with `taskset` so the CPU count differs,
worker build-root path, statedir/build symlink creation
order, worker hostname, build uid/gid, payload
directory order, later wall time),
and requires
a byte-identical
artifact manifest
per package with zero normalization (`repro-gate.py`;
run records are presence-checked, never hashed, and an
unperturbed rerun refuses). The matched profile epoch is
declared, never invented:

```sh
GEECTL_DIR=/path/to/geectl \
HARNESS_STATE=$HOME/scratch/buildcrab-obs-harness \
FIXTURE_REPRO_EPOCH=1765972800 \
  bash tests/obs-harness/run-harness.sh smoke rpm repro
```

It writes `dualrun/repro-report.txt`. In dual mode the
same declaration (rpm only) shrinks the comparator
buildhost/buildtime and payload-mtime waivers to exact
profile values; without it the waivers stay. The build
uid/gid perturbs through the capture shim rewriting the engine argv `--uid` on
well-formed build invocations only (baseline 399:399,
perturbed 1000:1000, `--norootforbuild` stripped,
lifecycle and every other shape verbatim, `argv` and
`argv-delegated` both recorded); the driver verifies
every build capture's delegated argv carries exactly
the declared pair on every `--uid` token and no
`--norootforbuild` outside a `--kiwi-parameter`
value, failing the package in that arm otherwise.
The worker id is held
stable across arms so the perturbed hostname leaves no
stale registration (worker-entry verifies it with
`uname -n`). Payload directory order inside the build
root perturbs through the engine executor in the
harness build (`--features obs-harness`, which
`run-harness.sh` builds; the default binary refuses
the request; `BUILDCRAB_PAYLOAD_DIR_ORDER=reverse` recreates
payload entries in reverse readdir order before the
first build step, refusing when nothing reorders);
the driver verifies every build capture's recorded
environment carries exactly the declared value,
failing the package in that arm otherwise.

CI runs the stack under docker compose on the GitHub runner,
where the privileged worker container is genuinely privileged;
the geectl fixture is checked out at a pinned commit.
`run-harness.sh` is the driver both tiers share.
It builds the engine binary from this tree with cargo
(`BUILDCRAB_BIN` copies a prebuilt one instead), copies it into
the harness mount, records its `info` output (claimed entries
included) under `dualrun/`, and fails rather than skips when a
tier cannot run. Each dispatched package gates on a job
dispatched for that arm (job-history and capture snapshots,
rebuild request, newer job-history entry and a new capture for
the recipe backing the result), so a warm rerun cannot pass on
a previous run's result; inherited `BUILD_ENGINE`/`ENGINE_TARGET`
values are ignored. `test-shims.sh` covers the shims and that
driver logic against stubs, `test-dualrun-compare.py` covers
the comparator against fabricated snapshots,
`test-repro-gate.py` covers the perturbed-rerun gate, and
all run in CI before the stack stand-up.

## Run

Rootless podman on x86_64 is the local venue; CI uses
docker (`COMPOSE="docker compose"`). State lives under
`HARNESS_STATE`, never `/tmp`.

```sh
GEECTL_DIR=/path/to/geectl \
HARNESS_STATE=$HOME/scratch/buildcrab-obs-harness \
  bash tests/obs-harness/stand-up.sh
```

That provisions OBS (loopback, port 3000), starts the worker and
the download-on-demand daemon, and creates project
`buildcrab:stage2` with a Tumbleweed download-on-demand
repository and the smoke packages (`buildcrab-hello`,
`buildcrab-failing`, `buildcrab-unresolvable`). The scheduler
dispatches them to the worker; watch the result:

```sh
curl -u Admin:opensuse http://127.0.0.1:3000/build/buildcrab:stage2/_result
curl -u Admin:opensuse \
  http://127.0.0.1:3000/build/buildcrab:stage2/standard/x86_64/buildcrab-hello
```

`Admin`/`opensuse` is the OBS development bootstrap admin for the
ephemeral loopback instance, never a real credential.

One arm by hand (records the invocation, delegates to the
named engine):

```sh
BUILD_ENGINE=/harness/capture-shim.sh \
ENGINE_TARGET=/usr/lib/build/build bash tests/obs-harness/stand-up.sh
BUILD_ENGINE=/harness/capture-shim.sh \
ENGINE_TARGET=/harness/buildcrab bash tests/obs-harness/stand-up.sh
```

The dual-run is local: stock arm, engine arm, comparison.
It is the default mode; CI does not run it. Smoke is the
three-package tier, `full` the whole corpus:

```sh
# smoke dual-run, rpm (backend defaults to rpm)
GEECTL_DIR=/path/to/geectl \
HARNESS_STATE=$HOME/scratch/buildcrab-obs-harness \
  bash tests/obs-harness/run-harness.sh smoke rpm
# full dual-run corpus, one backend at a time
# (rpm|deb|arch|flatpak|apk; read dualrun/dualrun-report.txt
# before the next backend overwrites it)
GEECTL_DIR=/path/to/geectl \
HARNESS_STATE=$HOME/scratch/buildcrab-obs-harness \
  bash tests/obs-harness/run-harness.sh full deb
```

`run-harness.sh <tier> <backend> engine` runs the buildcrab
arm alone against the corpus shape; that is the CI gate
for claimed entries.

Captures land in `tests/obs-harness/captures/<utc>-<pid>/`
(gitignored): `argv`, `target`, `env` (secret-looking values
redacted whole-record, so multiline values cannot leak),
`cwd`, `inputs/` (`.build.config`, `.build.rpmlist`,
`.build.meta`, recipe), `root-listing`, `exit-code`,
`duration-s`. Snapshots land in
`tests/obs-harness/dualrun/<arm>/<package>/` (gitignored):
`result.json`, `binaries.txt`, `binaries.tsv` (size and mtime
per listed binary), `log.txt`, downloaded binaries
under `files/`, and per-binary `<fmt>/<name>.meta` /
`.payload` evidence (`rpm`, `deb`, `arch`, `flatpak`, or `apk` by
filename suffix; `snapshot-extract.py` writes the non-rpm
evidence and fails closed naming a missing tool or malformed
member). Only the directories the binary list needs are
created; an empty format directory no binary needs is
unlisted evidence and diffs. One backend runs at a time;
its report is read before the next backend overwrites
`dualrun/`.
A rebuild after changing the engine needs a new source
revision or a rebuild request; a package stuck in `signing`
ignores rebuild requests.

Teardown: geectl's `tests/live/teardown.sh` with the same
`COMPOSE_PROJECT_NAME` and `OBS_SOURCE_DIR`, including
`docker-compose.worker.yml` in the compose file list so the
worker container is removed too.

## The patch point

`bs_worker` execs exactly `$statedir/build/build` (plus
`--kill`/`--sysrq`/`--wipe` lifecycle calls) and loads the Perl
`Build/*.pm` modules from the same directory. Nothing in the dev
stack creates `$statedir/build`; `worker-entry.sh` creates it as
symlinks to `/usr/lib/build/*` so the `build` entry alone swaps
between stock, capture shim, and buildcrab. The Perl modules stay
stock in every arm.

Two conditions make the swap stick:

- `bs_worker` runs with `--nocodeupdate`. Without it, the worker
  fetches the build code from the reposerver on the first job
  and replaces `$statedir/build` wholesale (`getcode`), silently
  overwriting the swapped engine. `contrib/start_development_worker`
  cannot pass the flag, so `worker-entry.sh` execs `bs_worker`
  directly with the same remaining arguments.
- Device nodes are bind-mounted, never `mknod`ed: a rootless
  user namespace forbids `mknod`, and a real node would break
  the build user and rpmcrab in the rootless venue.
  `mknod-bind-shim.sh`, installed as `$statedir/build/mknod`
  (the engine puts `$BUILD_DIR` first in `PATH`), bind-mounts
  the matching device from the worker container's `/dev`;
  targets with no container device (loop nodes) become plain
  files, announced in the build log. obs-build's own
  container path does the same binds and, critically,
  unmounts them in `clean_build_root` — but it gates both on
  `/run/.containerenv`, which podman writes and docker does
  not. Without the marker the binds survive the clean, the
  next sequential build on the same root skips `create_devs`,
  loses the `dev/fd` symlink, and brp scripts fail on
  `/dev/fd/63`.
  `worker-entry.sh` therefore ensures the marker exists —
  the worker is a container under either engine — without
  overwriting the runtime's own file.

## Backend config the harness sets

- `LIVE_ENABLE_DOD=1` at provision time: without
  `enable_download_on_demand` the scheduler never writes a
  doddata entry and the fixture repository never resolves
  (`unresolvable preinstalls: nothing provides rpm`).
- Signing disabled (`$BSConfig::sign = undef;` appended to
  `BSConfig.pm`): signing is gated on `$BSConfig::sign` alone,
  not on the publish flag, and the development signd key fails
  digest checks, leaving successful builds stuck in `signing`.
  The spelling avoids the `our $sign = ...` form
  `start_development_backend` rewrites on every start, and a
  trailing `1;` keeps the module returning true.
- Publish disabled on the fixture project: publishing is not
  part of the comparison; build results and binaries stay
  visible through the API (`succeeded`/`unpublished`).
- `bs_dodup` started by hand in the backend container: the
  development backend does not start it.

Restarting the backend wedges a running worker (stale worker
code, RPC timeouts); restart or recreate the worker after any
backend restart.

## Corpus

Smallest first, same instance and project config per backend,
sequential arms (stock, then engine) at the same srcmd5.
Package names repeat across backends; recipes live flat for
rpm (`<package>.spec`) and under
`corpus/<backend>/<package>/` for the rest.

1. `buildcrab-hello` — smoke + full tiers, every backend.
2. `buildcrab-flavor:extra` — rpm full; multibuild flavor;
   the spec `Name:` carries the flavor segment
   (`buildcrab-flavor%{?flavor:-%{flavor}}`), the build
   only succeeds when the substituted flavor carries the
   dispatched flavor, and the payload records it.
3. `buildcrab-extra` — deb/arch/flatpak/apk full; the richer
   shape per format (deb split package with postinst and
   conffile, arch split package with install hooks and a
   backup conffile, flatpak two modules, apk split package
   with a post-install script).
4. `buildcrab-failing` — smoke + full tiers, every backend;
   the build step exits 1, failure shape.
5. `buildcrab-unresolvable` — smoke + full tiers, every
   backend; scheduler-side control, no dispatch. The missing
   dependency is `buildcrab-nonexistent-dependency` in each
   format's own spelling (spec BuildRequires, .dsc
   Build-Depends, PKGBUILD makedepends, flatpak runtime,
   APKBUILD makedepends).
6. `buildcrab-genbuildreqs` — rpm full;
   `%generate_buildrequires` additional set in
   `OTHER/_generated_buildreqs`, build succeeds.
   `buildcrab-modulemd` — rpm full; a `_modulemd.yml`
   sidecar beside the spec (the `.yaml` spelling is an
   OBS module-definition package and never dispatches),
   stamped into
   `OTHER/_modulemd.yaml` with the built NEVRAs.
7. `buildcrab-transform-diff`, `buildcrab-transform-quilt`,
   `buildcrab-transform-archive`, `buildcrab-transform-zst`
   — deb full; debtransform template shapes (1.0 diff with
   generated changelog, 3.0 (quilt) with
   FILES-TAR/series/binary file/release stamp,
   debian-in-archive with overlay control, 1.0 diff with a
   zstd debian archive).
8. `buildcrab-quilt`, `buildcrab-component`,
   `buildcrab-diff`, `buildcrab-clearsigned`,
   `buildcrab-buildscript`, `buildcrab-baselibs` — deb
   full; stock shapes (quilt orig/debian tarballs, a
   quilt component orig tarball, 1.0 orig plus diff, a
   clearsigned
   `.dsc`, a `build.script` replacing the build command, a
   `baselibs-deb.conf` with no target for the built
   architecture).
9. Real tier: the pinned real source packages per
   claimed entry (above).

Upload forms: rpm `.spec` plus every manifest source file
for a real-tier package and the `_modulemd.yml` sidecar
for the modulemd package; deb `.dsc` plus its source set
(native tarball, quilt orig/debian, 1.0 orig/diff,
clearsigned, `build.script` and `baselibs-deb.conf`
siblings) and the debtransform template `.dsc` plus its
upstream tarball and sibling overlays (the native pair is
regenerated deterministically from
`corpus/deb/<package>/src/` by `corpus/deb/make-dsc.py`,
the stock-shape upload sets by `corpus/deb/make-stock.py`,
the transform tarballs by `corpus/deb/make-transform.py`,
and `--check` in CI catches a stale set; the control-form
overlay and `build.origtar` export are not in the corpus,
whose upload shape is flat files — both are claimed
shapes compared by the local scripts
(`scripts/deb-overlay-dualrun.sh`,
`scripts/deb-origtar-dualrun.sh`, the origtar fixture
mixing the gzip and pristine-tar delta forms), as are
the stamped include-binaries quilt rebuild and the
3.0 (git) bundle (`scripts/deb-dsc-shapes-dualrun.sh`,
against the stock build-recipe-dsc prepare and build
steps), the `debian.obscpio` overlay in either form
(`scripts/deb-obscpio-dualrun.sh`, against the stock
unpack-over-tree steps), and baselibs generation in
either form (`scripts/deb-baselibs-dualrun.sh`, against
stock `mkbaselibs` with the global deb config; the
corpus `buildcrab-baselibs` config generates nothing
for its architecture); arch `PKGBUILD`
plus sources (`.SRCINFO` stays in the corpus and the pair is
drift-checked by `corpus/arch/check-srcinfo.py` in CI, but
it is not uploaded: OBS rejects dotfile source names with
`invalid_file_name_error`); flatpak `flatpak.yaml` plus its
file sources. Arch and flatpak recipes share one name across
packages, so capture correlation also checks the recorded
recipe content names the package.

Per package, the comparison asserts: result code, job code,
and recorded exit code (an unchanged job, exit 2, retains
the previous build's captures and diffs); the
binary list exactly, including SRPM, debuginfo, `_buildenv`,
`_statistics`, and any `OTHER` entries; package metadata
minus build-specific lines (rpm buildhost/buildtime, deb
`Installed-Size`, arch `builddate`/`packager` and the
`# Generated by makepkg <version>` comment -- any other
`#` line compares as written; identity --
which must match the binary filename -- dependencies,
scriptlets, changelog, maintainer-script and
`.INSTALL` modes and digests under the framed deb/arch
meta encoding, flatpak ref and app metadata); payload
paths, entry types, sizes, modes, per-file digests, link
targets, device numbers, and rpm hardlink grouping (the
payload verifier appends the link count and canonical
path to each --dump row, so hardlinks diff against
identical copies; mtimes dropped, uid/gid compared exact;
container members the evidence cannot encode refuse
extraction instead of dropping silently); other artifact
content by digest
(`_buildenv` by presence, `_statistics` by XML shape with the
total time required; binaries are wiped before each arm's
rebuild, and binaries predating the request are stale
evidence and diff); and the log stage-marker sequence
(started, building, rpmbuild sections, `Wrote:` artifacts,
finished/failed). The scheduler release incarnation
(counter and bcnt) is scheduler state: each arm's fresh
fixture project resets the counter for the same srcmd5,
while bcnt depends on settle dispatch, so the counter,
the srcmd5, and the `_buildenv` bdep closure compare
exact across arms and only the bcnt drops -- a differing
counter is a retained fixture project, a differing
srcmd5 or closure is fixture drift. Binary identity,
Wrote markers, and the
modelled meta fields carrying the incarnation compare
normalized, the SRPM spec compares by the digest of its
text with the incarnation normalized in the preamble
Release token (read from the source rpm itself), and
the incarnation itself is pinned per arm against the `_buildenv`
release/bcnt/versrel the scheduler assigned, and only
that verified stamp (rpm/arch release, flatpak suffix,
deb `+stamp`) drops out of the comparison, so an engine
rendering a stamp of its own choosing still diffs. On
arch the plain recipe pkgrel stock leaves in place of
the stamp drops the same way (the parity-compat
divergence), and the worker hostname in the collected
`makepkg.conf` PACKAGER normalizes, since the worker
container is recreated between arms. The
`_statistics` download subtree is worker cache state
between the arms, domain-checked per arm but not
shape-compared. Meta and payload pair across arms by
normalized identity, so no difference hides behind the
counter change. Corpus packages carry a fixed `.changes`
entry so SOURCE_DATE_EPOCH is the same in both arms and
payload digests, build-id included, compare exact. The
lint check-time report and summary duration are run
timing, dropped from the rpmlint.log comparison; the
engine arm lints with rpmcrab and the stock arm with
rpmlint, so each arm must carry its own tool frame
(banner, version, summary badness in the stock arm
alone), the frame canonicalizes per arm, and findings
compare verbatim. A flavor identity (`package:flavor`)
names the source package before the colon for spec and rpm
evidence; the identity itself compares exact in result and
`_buildenv` evidence. The failing package must fail the same way
in both arms, and the unresolvable package must not dispatch
in either. The stock arm also asserts the corpus baseline
shape (`_buildenv`/`_statistics` and a non-empty build log
on success on every backend, an empty binary list for the
unresolvable package;
on rpm also `rpmlint.log`, an SRPM, and a binary rpm;
the deliberate failure in the failing log,
`_generated_buildreqs` for
`buildcrab-genbuildreqs`, the flavor noarch rpm for
`buildcrab-flavor:extra`, and per backend the format
artifact itself -- `.deb`, `.pkg.tar.*`, `.flatpak`, or
`.apk`, plus the split subpackage for deb/arch/apk
`buildcrab-extra`), so a broken
baseline fails as a baseline, not as an engine difference. A malformed or incomplete snapshot diffs;
missing evidence never passes.

Retained local projects from a larger corpus: wipe before
rerun; removed packages block payload readiness.
