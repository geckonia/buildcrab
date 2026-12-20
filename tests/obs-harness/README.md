# OBS harness

A real OBS instance with one build worker, for proving the
buildcrab engine against the normal OBS flow: scheduler dispatch,
`bs_worker`, the build engine invocation, and result collection
through the API. It reuses geectl's live fixture
(`tests/live/provision.sh` and its compose stack) for
db/cache/backend/frontend and adds the worker that fixture
deliberately omits.

The harness dual-runs the corpus: the stock arm and the
buildcrab engine arm build the same packages sequentially on
the same instance, and the recorded evidence is compared
package by package. Both arms sit behind the capture shim,
which records the exact invocation `bs_worker` makes — argv,
environment, `.build.*` inputs, exit code — and delegates
verbatim to the arm's engine (`/usr/lib/build/build` for stock,
the copied `/harness/buildcrab` binary for the engine arm), so
exit codes are observed symmetrically; the OBS API does not
expose them. Lifecycle calls delegate the same way: an engine
that refuses `--kill` or `--wipe` is recorded refusing, never
masked by the stock engine.

No entry is claimed for any backend, so the engine refuses
builds at init. The comparison assertions are the claim gate;
they are not weakened to pass on an unclaimed format, and
every package is attempted so all differences report together.

Backends: rpm (the original corpus), deb, arch, and flatpak,
selected as `run-harness.sh <tier> <backend>` and provisioned
into one OBS project each (`buildcrab:stage2` for rpm,
`buildcrab:stage2-<backend>` for the rest) with the same
package names. The corpus, tiers, projects, recipes, and
upload files are single-sourced in `corpus.sh`. Apk is parked
(setuid abuild-apk against no-new-privileges) and refused by
name everywhere a backend is taken; it has no corpus, no CI
leg, and no claim path until that blocker moves.

The deb/arch/flatpak legs are prep, not proof: their
repository shapes (download-on-demand repotype deb against
Debian trixie, repotype arch against Arch core, flatpak
against the Tumbleweed rpm repository carrying the runtime
packages) and project configs (`corpus/<backend>.conf`,
`Type: dsc`/`arch`/`flatpak`) follow the OBS user guide and
have not yet run against a live instance. A wrong shape
fails as a stock baseline failure with the evidence in the
report, never as a silent pass; no live proof is claimed
here. Promotion per backend is the same gate as rpm: the
full-tier dual-run clean on a local box, then the claimed
entry added in the same change that reads the report. No
claimed entry is added by the harness itself.

## CI

`.github/workflows/obs-harness.yml` runs the smoke tier as a
mandatory matrix job (rpm, deb, arch, flatpak; one leg's
differences never cancel the others) on every pull request,
push to main, and manual dispatch: three tiny packages
(`buildcrab-hello`, `buildcrab-failing`,
`buildcrab-unresolvable` -- the success, failure, and
no-dispatch shapes) per backend dual-run, stock arm then
engine arm, compared. That proves harness wiring and
comparison in minutes; CI never runs the full corpus.

The full corpus dual-run is local promotion evidence: run it
on demand or nightly on a local box, where the cargo build is
parallel and the download-on-demand and container caches stay
warm between runs:

```sh
GEECTL_DIR=/path/to/geectl \
HARNESS_STATE=$HOME/scratch/buildcrab-obs-harness \
  bash tests/obs-harness/run-harness.sh full rpm
# deb/arch/flatpak full tiers, one backend at a time:
GEECTL_DIR=/path/to/geectl \
HARNESS_STATE=$HOME/scratch/buildcrab-obs-harness \
  bash tests/obs-harness/run-harness.sh full deb
```

Both tiers write `dualrun/dualrun-report.txt` (per-package
comparator verdicts, stock-shape and package-step failure
counts, claimed-entry info alongside in
`dualrun/buildcrab-info.json`): the diff report artifact a
promotion decision reads. CI uploads it with the captures and
snapshots either way. A per-package step failure (snapshot,
rebuild, wait, capture, shape) is recorded and the corpus
continues, so the report covers every package; malformed
snapshot evidence is a comparator difference, never a pass
and never a crash hiding the rest. The tier package lists
are single-sourced in `corpus.sh`, shared by the driver and
the fixture provisioner.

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
the comparator against fabricated snapshots, and both run in CI
before the stack stand-up.

## Run

Rootless podman on x86_64 is the proven local venue; CI uses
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

The smoke dual-run, with comparison, is the driver
(`full` for the whole corpus, local promotion evidence):

```sh
GEECTL_DIR=/path/to/geectl \
HARNESS_STATE=$HOME/scratch/buildcrab-obs-harness \
  bash tests/obs-harness/run-harness.sh smoke
```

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
`.payload` evidence (`rpm`, `deb`, `arch`, or `flatpak` by
filename suffix; `snapshot-extract.py` writes the non-rpm
evidence and fails closed naming a missing tool or malformed
member). Only the directories the binary list needs are
created; an empty format directory no binary needs is
unlisted evidence and diffs. One backend runs at a time; its report is read
before the next backend overwrites `dualrun/`.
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
- Device nodes come from `mknod-bind-shim.sh`, installed as
  `$statedir/build/mknod` (the engine puts `$BUILD_DIR` first in
  `PATH`). A rootless user namespace forbids `mknod`, so
  obs-build's `create_devs` fails and the buildroot `/dev/null`
  ends up a root-owned regular file that breaks the build user
  and rpmlint. The shim bind-mounts the matching device from the
  worker container's `/dev` instead. Targets with no container
  device (loop nodes) become plain files, announced in the build
  log.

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
rpm (`<package>.spec`) and under `corpus/<backend>/<package>/`
for the rest.

1. `buildcrab-hello` — smoke + full tiers, every backend.
2. `buildcrab-c` — rpm full; C compile with subpackage and
   debuginfo.
3. `buildcrab-python` — rpm full; noarch Python with
   scriptlets.
4. `buildcrab-extra` — deb/arch/flatpak full; the richer
   shape per format (deb split package with postinst and
   conffile, arch split package with install hooks and a
   backup conffile, flatpak two modules).
5. `buildcrab-failing` — smoke + full tiers, every backend;
   the build step exits 1, failure shape.
6. `buildcrab-unresolvable` — smoke + full tiers, every
   backend; scheduler-side control, no dispatch. The missing
   dependency is `buildcrab-nonexistent-dependency` in each
   format's own spelling (spec BuildRequires, .dsc
   Build-Depends, PKGBUILD makedepends, flatpak runtime).
7. A small real package per backend, once 1-6 are clean.

Upload forms: rpm `.spec`; deb `.dsc` plus its single native
tarball (the form both stock OBS and the buildcrab deb
backend model; orig/debian/component tarballs and
`debian.tar.*` overlays are not modelled and not in the
corpus -- the checked-in pair is regenerated deterministically
from `corpus/deb/<package>/src/` by `corpus/deb/make-dsc.py`,
and `--check` in CI catches a stale pair); arch `PKGBUILD`
plus `.SRCINFO` and sources (the pair is drift-checked by
`corpus/arch/check-srcinfo.py` in CI, since the scheduler
reads deps/arch from `.SRCINFO` and the build reads the
`PKGBUILD`); flatpak `flatpak.yaml` plus its
file sources. Arch and flatpak recipes share one name across
packages, so capture correlation also checks the recorded
recipe content names the package.

Per package, the comparison asserts: result code, job code,
and recorded exit code (0 and 2 are the same success); the
binary list exactly, including SRPM, debuginfo, `_buildenv`,
`_statistics`, and any `OTHER` entries; package metadata
minus build-specific lines (rpm buildhost/buildtime, deb
`Installed-Size`, arch `builddate`/`packager`; identity --
which must match the binary filename -- dependencies,
scriptlets, changelog, maintainer-script and
`.INSTALL` modes and digests under the framed deb/arch
meta encoding, flatpak ref and app metadata); payload
paths, entry types, sizes, modes, per-file digests, link
targets, and device numbers (mtimes and uids/gids dropped;
container members the evidence cannot encode refuse
extraction instead of dropping silently); other artifact
content by digest
(`_buildenv` by presence, `_statistics` by XML shape with the
total time required; binaries predating the arm's rebuild
request are stale evidence and diff, except on an unchanged
job); and the log stage-marker sequence
(started, building, rpmbuild sections, `Wrote:` artifacts,
finished/failed). The failing package must fail the same way
in both arms, and the unresolvable package must not dispatch
in either. The stock arm also asserts the corpus baseline
shape (SRPM/`_buildenv`/`_statistics` on success, debuginfo and
devel for `buildcrab-c`, the deliberate failure in the failing
log, and per backend the format artifact itself -- SRPM,
`.deb`, `.pkg.tar.*`, or `.flatpak`, plus the split
subpackage for deb/arch `buildcrab-extra`), so a broken
baseline fails as a baseline, not as an engine difference. A malformed or incomplete snapshot diffs;
missing evidence never passes.
