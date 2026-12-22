# OBS harness

A real OBS instance with one build worker, for proving the
buildcrab engine against the normal OBS flow: scheduler dispatch,
`bs_worker`, the build engine invocation, and result collection
through the API. It reuses geectl's live fixture
(`tests/live/provision.sh` and its compose stack) for
db/cache/backend/frontend and adds the worker that fixture
deliberately omits.

The harness records and compares; it does not freeze assertions
around the current engine seams. Comparison assertions belong to
the verdict/`engine::run` surface once that lands. Until then the
capture shim records the exact invocation `bs_worker` makes —
argv, environment, `.build.*` inputs, exit code — and delegates
to the stock engine, so the obs-compat surface is designed
against observed data.

## CI

`.github/workflows/obs-harness.yml` runs the harness as a
mandatory job, in two tiers:

- Smoke, on every pull request and push to main: stock arm and
  capture arm build `buildcrab-hello` end to end.
- Full, daily on schedule and on manual dispatch: the whole
  corpus on the stock arm, then the capture arm. The schedule
  also catches OBS-master and Tumbleweed snapshot drift.

CI runs the stack under docker compose on the GitHub runner,
where the privileged worker container is genuinely privileged;
the geectl fixture is checked out at a pinned commit.
`run-harness.sh` is the driver both tiers and local runs share;
it asserts OBS-visible state only (result code, binaries, log,
recorded invocation) and fails rather than skips when a tier
cannot run. Each arm gates on a job dispatched for that arm
(job-history snapshot, rebuild request, newer job-history entry
backing the result), so a warm rerun cannot pass on a previous
run's result; the stock arm clears any inherited `BUILD_ENGINE`.
`test-shims.sh` covers the shims and that driver logic against
stubs and runs in CI before the stack stand-up.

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
repository and the `buildcrab-hello` smoke package. The scheduler
dispatches it to the worker; watch the result:

```sh
curl -u Admin:opensuse http://127.0.0.1:3000/build/buildcrab:stage2/_result
curl -u Admin:opensuse \
  http://127.0.0.1:3000/build/buildcrab:stage2/standard/x86_64/buildcrab-hello
```

`Admin`/`opensuse` is the OBS development bootstrap admin for the
ephemeral loopback instance, never a real credential.

Capture arm (records the invocation, delegates to stock):

```sh
BUILD_ENGINE=/harness/capture-shim.sh bash tests/obs-harness/stand-up.sh
```

Captures land in `tests/obs-harness/captures/<utc>-<pid>/`
(gitignored): `argv`, `env` (secret-looking values redacted
whole-record, so multiline values cannot leak),
`cwd`, `inputs/` (`.build.config`, `.build.rpmlist`,
`.build.meta`, recipe), `root-listing`, `exit-code`,
`duration-s`. A rebuild after changing the engine needs a new
source revision or a rebuild request; a package stuck in
`signing` ignores rebuild requests.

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

Smallest first, same instance and project config, sequential
arms (stock, then capture/engine) at the same srcmd5:

1. `buildcrab-hello` — smoke tier, both arms.
2. `buildcrab-c` — C compile with subpackage, debuginfo, and debugsource (fixture project enables debuginfo).
3. `buildcrab-python` — noarch Python with scriptlets.
4. `buildcrab-failing` — `%build` exits 1; failure shape.
5. `buildcrab-unresolvable` — scheduler-side control, no
   dispatch.
6. A small real Factory package, once 1-5 are clean.

Per package, record exit code, artifact list, rpm metadata minus
buildhost/buildtime, payload lists, `_statistics` shape, log
stage markers, and the API-visible result, log, and binaries.
Assertions over these wait for the verdict surface; the harness
only guarantees the data is real.
