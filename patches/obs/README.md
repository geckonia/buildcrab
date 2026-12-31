# OBS worker patchset

Minimal OBS-side worker swap for the typed engine interface.
The patches are stored here and applied to an OBS checkout by
hand; nothing in this directory is applied automatically.

## Apply order

Apply in filename order against the OBS tree root.
The patch paths are relative to this buildcrab
checkout, not to the OBS tree, so name both checkouts:

```sh
git -C /path/to/open-build-service apply \
  /path/to/buildcrab/patches/obs/0001-worker-typed-manifest-verdict.patch
git -C /path/to/open-build-service apply \
  /path/to/buildcrab/patches/obs/0002-worker-typed-records-collection.patch
```

Check first with `git -C /path/to/open-build-service
apply --check <patch>` per patch, in the same order.

Both patches touch only `src/backend/bs_worker`.

1. `0001-worker-typed-manifest-verdict.patch` — the worker
   writes `.build.manifest.json` in the build root beside the
   stock argv invocation, unlinks any previous build's
   records, exports `BUILDCRAB_MANIFEST`,
   `BUILDCRAB_VERDICT`, and `BUILDCRAB_RPMCRAB_JSON` for the
   engine invocation, and after the build consumes
   `.build.verdict.json` and `.build.rpmcrab.json` when the
   engine wrote them, collecting them as `OTHER/verdict.json`
   and `OTHER/rpmcrab.json`. The engine is the producer: it
   validates the manifest before touching the root, writes
   the verdict document to `BUILDCRAB_VERDICT` on every
   outcome including init refusal, and copies the staged
   `OTHER/rpmcrab.json` to `BUILDCRAB_RPMCRAB_JSON` when the
   lint step produced one.
2. `0002-worker-typed-records-collection.patch` — follow-up
   builds carry `verdict.json` and `rpmcrab.json` forward
   with `rpmlint.log`, and provenance subjects exclude the
   typed records the same way they exclude `rpmlint.log`.

## Contract

- The manifest is versioned JSON: `contract_version`,
  `kind` (`obs-job-manifest`), project, package, repository,
  arch, hostarch, recipe file, `srcmd5`, the verdict and lint
  file names, and `fallback: stock-argv`.
- The stock argv invocation is unchanged. An engine that
  ignores the manifest and the environment builds exactly as
  before.
- A missing verdict is stated in the worker log and the
  stock exit-code judgement stands. An unparsable or
  off-schema verdict is stated and not collected. A verdict
  whose outcome disagrees with the exit code is stated; the
  stock exit judgement stands until the typed contract
  replaces it.
- A record is collected only as a regular non-symlink,
  non-hardlink file
  canonically contained in the build root (the
  `OTHER/rpmcrab.json` fallback: in the result directory),
  within its size bound (verdict 16 MiB, rpmcrab 256 MiB),
  and matching the typed schema: verdict
  `contract_version` 1, `outcome` `success`/`failure`,
  non-empty `stage`, `engine_version`; the lint record
  identity — `program` `rpmcrab` with `validator`
  absent or `rpmcrab`, carrying its findings and a
  numeric errors/warnings/filtered/packages/specfiles/
  exit_code summary (or the absent/broken status
  document: null summary, `status`, numeric
  `exit_code`); or `program` and `validator` both
  `rpmlint` where the old-distro fallback ran,
  carrying only rpmlint's exit verdict (`status`
  pass/findings/error/interrupted/signal agreeing
  with the documented exit code, or absent/broken
  beside its note) and `log: rpmlint.log` — no
  findings or summary keys, because rpmlint's report
  is never parsed and the raw log beside the record
  carries it whole. A mismatched program/validator
  pair is off-schema. A symlinked
  `OTHER` refuses the copy; a symlinked or hardlinked
  collection target is unlinked first, never written
  through, and a directory at the collection target
  refuses instead of receiving the record inside it.
  The manifest `.new` name is unlinked before
  writing for the same reason, and follow-up
  carry-forward copies only plain non-empty regular
  files into a non-symlink `OTHER`, judging the source
  whole before unlinking the target name, so an absent
  or empty source never deletes the previous record; a
  directory at the carry-forward target is left
  standing, stated. Refusals are stated in the log,
  never silent.
- A missing `rpmcrab.json` is stated and the `rpmlint.log`
  fallback stands. The rpmcrab summary line prints
  errors/warnings/filtered — the real summary fields;
  the rpmlint record prints validator, status, exit
  code, and log pointer; the status document prints
  its status. `rpmlint.log` and
  `TIME_rpmlint` are not renamed or removed by this
  patchset.
- The build-result UI does not consume the typed records in
  this patchset. Collection and the worker log are the only
  consumers.
