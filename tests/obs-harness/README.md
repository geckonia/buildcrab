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

rpm on Tumbleweed x86_64 and arch on Arch Linux x86_64
are claimed on this corpus, so their comparisons must stay
clean: the assertions are the claim gate, they are not
weakened to pass, and every package is attempted so all
differences report together. A corpus difference unclaims
the entry until it is re-proven. No deb/flatpak entry is
claimed, so the engine refuses those builds at init; their
legs are prep evidence under the same assertions, never
proof.

Backends: rpm (the original corpus), deb, arch, and flatpak,
selected as `run-harness.sh <tier> <backend>` and provisioned
into one OBS project each (`buildcrab:stage2` for rpm,
`buildcrab:stage2-<backend>` for the rest) with the same
package names. The corpus, tiers, projects, recipes, and
upload files are single-sourced in `corpus.sh`. Apk is
unparked and its engine parity is #61, but it has no harness
dimension yet -- the dual-run corpus and claimed entry are
#60 -- so it is refused by name everywhere a backend is
taken; it has no corpus and no CI leg until that slice lands.

The deb/flatpak legs are prep, not proof; the arch leg is
the claimed entry's gate. Their
repository shapes, as provisioned by
`provision-fixture.sh`: deb is one project
(`buildcrab:stage2-deb`) whose repository carries a
download-on-demand element (repotype deb against Debian
trixie main); arch is two projects -- the main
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
aggregates. The arch project config carries the
`Release: <CI_CNT>.<B_CNT>` template: the engine stamps
pkgrel with the scheduler incarnation while stock leaves
the recipe pkgrel (openSUSE/obs-build#984), a named waived
difference the comparator pins on the engine arm. The aux
project names are single-sourced in
`corpus.sh` (`backend_aux_project`). Project configs are
`corpus/<backend>.conf` (`Type: dsc`/`arch`/`flatpak`;
flatpak's is only the type/support lines, the Tumbleweed
closure inherited through the repository path). The arch shape is live-proven by the full-tier corpus:
hello, extra, failing, and unresolvable compare clean.
On each report-only leg the stock arm builds clean, the
engine arm refuses the dispatched packages at init
(flatpak carries no modelled distro identity; deb refuses
the buildconfig `Order:` line), the comparison diffs
exactly the two dispatched packages, and the
unresolvable package compares clean. That is prep
evidence for the repository shapes and the harness
wiring, not a backend claim: no deb/flatpak entry
is claimed, and the full-tier corpus on those backends
is not live-proven. A wrong shape fails as a stock
baseline failure with the evidence in the report, never
as a silent pass. Promotion per
backend is the same gate as rpm: the full-tier dual-run
clean on a local box, then the claimed entry added in the
same change that reads the report. No claimed entry is
added by the harness itself.

## CI

`.github/workflows/obs-harness.yml` runs the smoke tier as a
matrix job (rpm, deb, arch, flatpak; one leg's differences
never cancel the others) on every pull request, push to
main, and manual dispatch: three tiny packages
(`buildcrab-hello`, `buildcrab-failing`,
`buildcrab-unresolvable` -- the success, failure, and
no-dispatch shapes) per backend dual-run, stock arm then
engine arm, compared. The rpm and arch legs gate; deb/flatpak
legs are report-only prep until claimed (their engine arm
refuses at init, so they diff by design), and claiming a
backend flips its leg to gating in the same change.
Report-only is presentation, not a weaker assertion: the
check name carries a `report-only` suffix derived from
the matrix gating flag, the harness step is
continue-on-error, and `report-only-verdict.sh` then
neutralises its failure only for the exact expected
class -- a well-formed report, stock baseline clean, no
package step failures, differences present and consistent
with the per-package verdicts -- writing the report to
the step summary with a warning naming the leg
report-only until claimed. A missing or malformed report,
stock or package-step failures, a failed harness with no
differences, and any setup or toolchain failure fail the
leg. Artifacts carry the report either way. That proves
harness wiring and comparison in minutes; CI never runs
the full corpus.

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
  bash tests/obs-harness/run-harness.sh smoke rpm
```

The backend argument defaults to rpm; deb/arch/flatpak run
the same way, one backend at a time.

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
  the build user and rpmlint in the rootless venue.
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
rpm (`<package>.spec`, except `buildcrab-baselibs` under
`corpus/baselibs/` with its `baselibs.conf`) and under
`corpus/<backend>/<package>/` for the rest.

1. `buildcrab-hello` — smoke + full tiers, every backend.
2. `buildcrab-c` — rpm full; C compile with subpackage,
   debuginfo, and debugsource (fixture project enables
   debuginfo).
3. `buildcrab-python` — rpm full; noarch Python with
   scriptlets.
4. `buildcrab-flavor:extra` — rpm full; multibuild flavor;
   the spec `Name:` carries the flavor segment
   (`buildcrab-flavor%{?flavor:-%{flavor}}`), the build
   only succeeds when the substituted flavor carries the
   dispatched flavor, and the payload records it.
5. `buildcrab-sccache` — rpm full; C compile through the
   sccache wrapper, provisioned by project-config
   `ccachetype` / `useccache` buildflags; the build only
   succeeds when the compiler environment names sccache.
   OBS keeps the created `_ccache.tar` internal, outside
   the binary list both arms snapshot; when an archive
   does appear in a snapshot its tar shape and type marker
   are checked per arm and cache entries compare as run
   state.
6. `buildcrab-baselibs` — rpm full; library payload with an
   update-alternatives `%ghost` symlink, a pkgconfig file,
   and a `baselibs.conf` naming it for `32bit`. On x86_64
   there is no baselibs target, so both arms are the stock
   no-op and the comparison is spec-build/no-op parity;
   generation parity waits for a baselibs architecture in
   the corpus.
7. `buildcrab-extra` — deb/arch/flatpak full; the richer
   shape per format (deb split package with postinst and
   conffile, arch split package with install hooks and a
   backup conffile, flatpak two modules).
8. `buildcrab-failing` — smoke + full tiers, every backend;
   the build step exits 1, failure shape.
9. `buildcrab-unresolvable` — smoke + full tiers, every
   backend; scheduler-side control, no dispatch. The missing
   dependency is `buildcrab-nonexistent-dependency` in each
   format's own spelling (spec BuildRequires, .dsc
   Build-Depends, PKGBUILD makedepends, flatpak runtime).
10. `buildcrab-genbuildreqs` — rpm full;
   `%generate_buildrequires` additional set in
   `OTHER/_generated_buildreqs`, build succeeds.
11. A small real package per backend, once 1-10 are clean.

Upload forms: rpm `.spec`; deb `.dsc` plus its single native
tarball (the form both stock OBS and the buildcrab deb
backend model; orig/debian/component tarballs and
`debian.tar.*` overlays are not modelled and not in the
corpus -- the checked-in pair is regenerated deterministically
from `corpus/deb/<package>/src/` by `corpus/deb/make-dsc.py`,
and `--check` in CI catches a stale pair); arch `PKGBUILD`
plus sources (`.SRCINFO` stays in the corpus and the pair is
drift-checked by `corpus/arch/check-srcinfo.py` in CI, but
it is not uploaded: OBS rejects dotfile source names with
`invalid_file_name_error`); flatpak `flatpak.yaml` plus its
file sources. Arch and flatpak recipes share one name across
packages, so capture correlation also checks the recorded
recipe content names the package.

Per package, the comparison asserts: result code, job code,
and recorded exit code (an unchanged job, exit 2, retains
the previous build's evidence and diffs); the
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
targets, and device numbers (mtimes and uids/gids dropped;
container members the evidence cannot encode refuse
extraction instead of dropping silently); other artifact
content by digest
(`_buildenv` by presence, `_statistics` by XML shape with the
total time required; binaries are wiped before each arm's
rebuild, and binaries predating the request are stale
evidence and diff); and the log stage-marker sequence
(started, building, rpmbuild sections, `Wrote:` artifacts,
finished/failed). The scheduler release incarnation
(counter and bcnt) differs between the sequential arms (on
a fresh instance stock settles at 2.1 and its baseline
rebuild lands at 2.2, while the engine arm's re-upload of
the same srcmd5 dispatches no settle build and its baseline
lands at 4.1): binary identity, Wrote markers, and the
modelled meta fields carrying the incarnation compare
normalized, the SRPM spec digest drops and its size
compares with the incarnation digits removed (the stamped
spec carries the incarnation), and the incarnation itself
is pinned per arm against the `_buildenv`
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
rpmlint check-time report and summary duration are run
timing, dropped from the rpmlint comparison; findings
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
debuginfo, debugsource, and devel for `buildcrab-c`, the
deliberate failure in the failing log, debuginfo for
`buildcrab-sccache`, `_generated_buildreqs` for
`buildcrab-genbuildreqs`, the flavor noarch rpm for
`buildcrab-flavor:extra`, and per backend the format
artifact itself -- `.deb`, `.pkg.tar.*`, or `.flatpak`,
plus the split subpackage for deb/arch
`buildcrab-extra`), so a broken
baseline fails as a baseline, not as an engine difference. A malformed or incomplete snapshot diffs;
missing evidence never passes.
