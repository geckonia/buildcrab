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

rpm on Tumbleweed x86_64 is claimed on this corpus, so
the comparison must stay clean: the assertions are the claim
gate, they are not weakened to pass, and every package is
attempted so all differences report together. A corpus
difference unclaims the entry until it is re-proven.

## CI

`.github/workflows/obs-harness.yml` runs the smoke tier as a
mandatory job on every pull request, push to main, and manual
dispatch: three tiny packages (`buildcrab-hello`,
`buildcrab-failing`, `buildcrab-unresolvable` -- the success,
failure, and no-dispatch shapes) dual-run, stock arm then
engine arm, compared. That proves harness wiring and
comparison in minutes; CI never runs the full corpus.

The full corpus dual-run is local promotion evidence: run it
on demand or nightly on a local box, where the cargo build is
parallel and the download-on-demand and container caches stay
warm between runs:

```sh
GEECTL_DIR=/path/to/geectl \
HARNESS_STATE=$HOME/scratch/buildcrab-obs-harness \
  bash tests/obs-harness/run-harness.sh full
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
`result.json`, `binaries.txt`, `log.txt`, downloaded binaries
under `files/`, and per-rpm `rpm/<name>.meta` / `.payload`.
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

Smallest first, same instance and project config, sequential
arms (stock, then engine) at the same srcmd5:

1. `buildcrab-hello` — smoke + full tiers, both arms.
2. `buildcrab-c` — C compile with subpackage, debuginfo, and debugsource (fixture project enables debuginfo).
3. `buildcrab-python` — noarch Python with scriptlets.
4. `buildcrab-flavor:extra` — multibuild flavor; the spec
   `Name:` carries the flavor segment
   (`buildcrab-flavor%{?flavor:-%{flavor}}`), the build
   only succeeds when the substituted flavor carries the
   dispatched flavor, and the payload records it.
5. `buildcrab-sccache` — C compile through the sccache
   wrapper, provisioned by project-config `ccachetype` /
   `useccache` buildflags; the build only succeeds when the
   compiler environment names sccache. OBS keeps the
   created `_ccache.tar` internal, outside the binary list
   both arms snapshot; when an archive does appear in a
   snapshot its tar shape and type marker are checked per
   arm and cache entries compare as run state.
6. `buildcrab-baselibs` — full tier; library payload with an
   update-alternatives `%ghost` symlink, a pkgconfig file,
   and a `baselibs.conf` naming it for `32bit`. On x86_64
   there is no baselibs target, so both arms are the stock
   no-op and the comparison is spec-build/no-op parity;
   generation parity waits for a baselibs architecture in
   the corpus.
7. `buildcrab-failing` — smoke + full tiers; `%build` exits 1,
   failure shape.
8. `buildcrab-unresolvable` — smoke + full tiers;
   scheduler-side control, no dispatch.
9. `buildcrab-genbuildreqs` — full tier;
   `%generate_buildrequires` additional set in
   `OTHER/_generated_buildreqs`, build succeeds.
10. A small real Factory package, once 1-9 are clean.

Per package, the comparison asserts: result code, job code,
and recorded exit code (an unchanged job, exit 2, retains
the previous build's evidence and diffs); the
binary list exactly, including SRPM, debuginfo, `_buildenv`,
`_statistics`, and any `OTHER` entries; rpm metadata minus
buildhost/buildtime (identity, dependencies, scriptlets,
changelog); payload paths, sizes, modes, and per-file digests
(mtimes dropped); non-rpm artifact content by digest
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
is pinned per arm against the `_buildenv` release/bcnt the
scheduler assigned, so an engine rendering a release of its
own choosing still diffs. The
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
shape (SRPM/`_buildenv`/`_statistics` on success, debuginfo, debugsource, and
devel for `buildcrab-c`, the deliberate failure in the failing
log, debuginfo for `buildcrab-sccache`), so a broken
baseline fails as a baseline, not as an engine difference. A malformed or incomplete snapshot diffs;
missing evidence never passes.
