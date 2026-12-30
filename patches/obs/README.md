# OBS worker patchset

Minimal OBS-side worker swap for the typed engine interface.
The patches are stored here and applied to an OBS checkout by
hand; nothing in this directory is applied automatically.

## Apply order

Apply in filename order against the OBS tree root:

```sh
git apply patches/obs/0001-worker-typed-manifest-verdict.patch
git apply patches/obs/0002-worker-typed-records-collection.patch
```

Both patches touch only `src/backend/bs_worker`.

1. `0001-worker-typed-manifest-verdict.patch` — the worker
   writes `.build.manifest.json` in the build root beside the
   stock argv invocation, exports `BUILDCRAB_MANIFEST`,
   `BUILDCRAB_VERDICT`, and `BUILDCRAB_RPMCRAB_JSON` for the
   engine invocation, and after the build consumes
   `.build.verdict.json` and `.build.rpmcrab.json` when the
   engine wrote them, collecting them as `OTHER/verdict.json`
   and `OTHER/rpmcrab.json`.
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
  stock exit-code judgement stands. An unparsable verdict is
  stated and not collected. A verdict whose outcome
  disagrees with the exit code is stated; the stock exit
  judgement stands until the typed contract replaces it.
- A missing `rpmcrab.json` is stated and the `rpmlint.log`
  fallback stands. `rpmlint.log` and `TIME_rpmlint` are not
  renamed or removed by this patchset.
- The build-result UI does not consume the typed records in
  this patchset. Collection and the worker log are the only
  consumers.
