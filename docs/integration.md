# Integration: geectl, buildcrab, and OBS

Typed contract types, verdict and info output, and the engine
orchestrator live in `buildcrab-core`; the standalone binary
carries both caller surfaces below. Scope is in
[`design.md`](design.md). This document specifies the logical
contract between the engine and its callers; field-level schema
detail belongs to the contract types and their tests, not here.

## Surfaces and ownership

One engine, two caller surfaces:

- **geectl** (local): the engine is geectl re-executed inside its
  own container. The surface is a versioned JSON request/verdict
  contract, specified below: `info <info.json>`,
  `run <request.json> <verdict.json>`, and
  `shell <request.json> <result.json>` argv, verdict/result
  always written when the output path is writable, exit 0
  only on success (for shell: only when the shell ran; its
  exit code is result data). The
  standalone binary speaks the same argv, so recorded fixtures
  replay against either.
- **bs_worker** (OBS): the standalone buildcrab binary with no
  subcommand token. A first token of `info`, `run`, or `shell`
  is reserved for the JSON surface; a recipe literally named
  one of those builds after a bare `--` (`buildcrab -- run`),
  which ends option parsing in the OBS parser. A repeated
  scalar OBS flag is stock GetOptions last-wins; combinations
  that would drop a setting refuse naming both flags. The surface stays byte-compatible with the
  obs-build worker contract — argv, root layout, log shape,
  `_statistics`, exit semantics 0-4 and 9 for generated build-requires — and is not versioned by the
  scheme below. Deleted isolation and caller-owned work (VM
  types, shell, fetching, signing) refuse at init naming the
  flag; inert VM plumbing is accepted, ignored, and logged by
  name. `--signdummy` plants the stock dummy `sign` stub in
  the root before the first build step; it is not signing and
  no key enters the root. `--changelog` stamps the recipe's SUSE `.changes` onto
  the spec through the rpm backend (no `.changes`, or an empty
  one, builds without a stamp, logged; a malformed one
  refuses at init, and several beside the recipe select by
  stock `changelog2spec` selection; entries order and render by
  epoch, rendered in the first named zone, as stock converts them;
  the latest entry epoch also stamps `SOURCE_DATE_EPOCH` on
  every rpmbuild step (the generated baselibs packages'
  included), with file mtimes clamped to epoch+1, as stock
  obs-build derives it; other backends refuse the capability
  naming it). The rpm layout is the stock rpmbuild topdir
  (`home/abuild/rpmbuild` in the root, so build paths match
  stock); produced artifacts stage into the collection
  TOPDIR (`usr/src/packages`) bs_worker reads.
  `--baselibs-internal`, also passed unconditionally, is
  honoured through the rpm backend. Where generation would
  create nothing it is the stock no-op: no `baselibs.conf`
  at the sources root (or beside a subdirectory recipe)
  naming a built package (debuginfo/debugsource variants
  included) for an architecture with a baselibs target, where
  a conditional `BuildArch:` counts every architecture the
  package can build for, a `block!` line suppresses the
  package it sections (a `block!` in a regex package
  section refuses where it could block a named package,
  as regex matching is not modelled), and each config
  location is judged independently. Every consumed config
  is a declared input, so retargeting one changes the
  declaration with the generated outputs; a config already
  named as a Source is declared once. Modelled naming —
  narrowed to exactly one
  `32bit` or `64bit` target — generates the baselibs package
  in the root after `rpmbuild`: the source package's library
  payload as stock's global filter carries it (`.so`,
  `.so.*`, `.o`, `.a`, `.la`, `.pc` under any
  lib/lib64/libilp32 directory, minus the target type's
  exclusion) at the same paths (under the `prefix` when
  one is set, with local `baselib`/`config` filter rules
  adding, removing, moving, and symlinking payload in
  stock phase order), `*bin*-config` scripts relocated to
  the configdir (`/usr/lib/baselibs-<targettype>/bin` by
  default; kde-config and ghosts excluded, a
  generated-path collision refusing instead of stock's
  silent overwrite), parent directories `%dir` 0755 root
  except filesystem-owned ones and the prefix with its
  ancestors (without a filesystem package, parents stay
  owned where stock refuses to generate at all), a `%ghost`
  symlink kept as a ghost symlink with its recorded
  target, carried payload keeping its file-flag and
  verify metadata exactly (`%config` variants, `%doc`,
  `%license`, `%readme`, `%verify` in positive and
  not-bit-inverted form, caps included; stock renders
  either of missingok/noreplace as both and drops the
  caps bit, silent changes not replicated, and flag or
  verify bits with no exact directive rendering refuse
  naming the path), and auto-requires/provides with an
  ldconfig scriptlet pair. Two metadata shapes deliberately
  diverge from stock's loose forms, recorded as intentional
  divergences by the dual-run comparator: the ldconfig
  `%post`/`%postun` program pair (stock emits a shell
  `%post` only, so removal leaves a stale linker cache) and
  a generated `-devel` package requiring its base at the
  exact EVR (stock requires the version only, dropping epoch
  and release). `SOURCERPM` matches stock: the generated
  spec's main package carries the original source name and
  EVR, so provenance names the original source rpm. Prefixed bare naming
  (`targettype 32bit demo`) generates here although stock
  `mkbaselibs` silently drops it — its package collection
  never picks that form up — a deliberate divergence from
  a stock silent drop, not parity. The generated spec
  carries the source package's Distribution, Vendor, and
  Packager tags and its Disturl stamp, as stock's
  preamble does, and disables install-post processing
  as stock's generated spec does, so root brp scripts do
  not reprocess the already-built payload. The source
  changelog is carried as stock `mkbaselibs` copies it,
  each entry dated by the UTC date of its recorded
  time: a noon-UTC entry time (the rpmbuild shape)
  round-trips exactly, any other time re-stores as noon
  UTC on the same UTC date, where stock's localtime
  rendering shifts the date a day east of UTC. An
  unmodelled changelog record refuses instead of
  dropping the entry. Every `Prefixes` entry carries
  exactly where stock carries the first only and
  silently drops the rest, a GIF/XPM icon carries
  exactly where stock queries only the legacy ICON tag
  (emitted as spec text) and drops the GIF/XPM tags
  rpmbuild writes — a legacy ICON tag or two icon tags
  at once refuse — and file capabilities carry on the
  payload file where stock never queries FILECAPS and
  silently drops them, a deliberate divergence from
  that silent drop recorded here; capabilities on a
  `%ghost` payload and a relative or otherwise
  unmodelled prefix refuse naming the shape. Carried
  payload keeps its owner and group exactly as stock
  renders them and hardlinked payload stays one
  hardlink group; file lang metadata carries where
  stock drops FILELANGS silently, a deliberate
  divergence from that silent drop recorded here; an
  owner or lang value carrying spec syntax and a
  hardlink group carrying a `%ghost` member refuse
  naming the shape. Dependency directives
  (`provides`/`requires`/`prereq`/`recommends`/
  `supplements`/`suggests`/`obsoletes`/`conflicts`,
  quoted literal or `-regex` removal against the
  accumulated list), scriptlet directives
  (`pre`/`post`/`preun`/`postun`, quoted, merged with the
  ldconfig pair), and `autoreqprov` in the package's
  section shape the generated package as stock shapes it
  after the global config, as do filter rules in the
  section and the
  placement directives `prefix`/`extension`/`configdir`/
  `legacyversion` wherever they sit and `targetname`
  before any section or in the matching section, with
  `<name>`/`<targettype>`/`<targetarch>` and the
  placement placeholders substituted at planning in file
  order and `<version>`/`<release>`/`<evr>` from the
  built package; a legacy version stamps the release
  from the source build time under UTC where stock's
  localtime rendering shifts it east of UTC. `suggests`
  carries where stock collects it and never prints it,
  and `postun` lands in `%postun` where stock pushes it
  onto the preun list, and a dependency, scriptlet, or
  `autoreqprov` directive before any package section
  carries to every generated package where stock resets
  package matching after the global config and silently
  drops it, deliberate divergences from silent drops
  recorded here and by the comparator, like the carried
  file language. A shaping line in a
  regex section that could apply, a `<match1>`
  substitution after a regex section, a filter regex
  outside the fail-closed bound, and a program-form
  `post`/`postun` that cannot combine with the ldconfig
  pair refuse naming the line. Explicit source-package
  Requires/Obsoletes/Conflicts/Recommends and triggers
  are not carried, and a named package with no library,
  relocated-config, or symlink-rule payload fails the
  generation step.
  Naming outside the modelled core (unnarrowed naming
  matching several modelled or locally declared targets,
  debuginfo/debugsource
  variants or debuginfo generation, noarch or conditional
  architectures or subpackages, other target types,
  generated-name collisions, and shaping lines outside
  the modelled bound) refuses
  at init naming it, and `--baselibs` and other backends
  refuse naming the capability.
  Lifecycle verbs are marker-safe: `--wipe` removes only a
  root marked under the invoking identity (marker and
  `.build` owned by it, neither group- nor world-writable;
  marker content alone proves nothing) with no tied
  processes, no mount under it, and
  the caller standing
  outside it; `--kill` signals tied processes and their
  descendants, rescanning until none remain, so a respawned
  tied process is signalled too; `--sysrq` refuses —
  container isolation has no VM kernel. Tied-process
  verification is Linux `/proc` only, so `--wipe` and
  `--kill` refuse on other platforms naming the platform, and
  likewise refuse when enumeration is incomplete (hidepid) or
  a process that could be a build process started since the
  root was marked cannot be verified either way. A root
  marked before this ownership bound (marker handed to the
  build user) reads unmarked and has no engine removal
  path: `--clean` adoption on a later build, or manual
  removal.

Both surfaces drive the same engine and report the same stage
vocabulary: `init`, `install`, `scriptlet`, `build`, `artifacts`.
Deployment is the binary running as root inside the
per-build container or Pod, with `RootExecutor` as the
deployment executor; the per-step container executor is a
library and test shape only and carries no deployment
claim. Both surfaces use the same prepared-root execution
contract: install steps run as root against the root, build
steps chroot into it at the step identity, so a login-shell
build step sources the root profile on either surface.
A change to one surface must not silently change the other;
shared types carry the stage and verdict definitions.

Ownership follows the layer:

| Layer | Owner |
|---|---|
| Engine core, backends, distro-config parsing | buildcrab |
| Caller contract (request, verdict, exit semantics) | buildcrab |
| OBS access, buildinfo/buildconfig fetch, dependency resolution and download | geectl locally, OBS on workers |
| Container shape, local OBS provisioning, end-to-end local build | geectl |
| Scheduler, dispatch, publishing | buildcrab-scheduler |
| Signing | signer; engine never sees signing keys |

geectl is the integration harness: its end-to-end local-build
job provisions a local OBS instance, resolves dependencies from
buildinfo, drives the container shape under test, and asserts
the returned artifacts. That job exercises OBS + container +
engine together; buildcrab does not copy the harness. freshcrab is not a direct engine caller — it consumes
the verdict JSON geectl surfaces, so there is no third contract.

## Data flow

1. The caller reads the engine **info** output: engine version,
   supported contract range, and per backend its capabilities
   and claimed entries (format, distro, release, arches, mode,
   and waived differences).
   The backend builds every target it can model.
2. The caller resolves and downloads dependencies, materializes
   declared URL inputs to files, and writes the **request**.
3. The engine validates the request at the `init` stage, prepares
   the root, installs dependencies, runs scriptlets and the
   build tool with networking disabled, and collects artifacts.
4. The engine writes the **verdict** and exits zero only on a
   success verdict. The caller asserts on verdict fields and
   artifacts, never on scraped log text; the log is human
   diagnostics.

Request and verdict are JSON files; argv carries their paths,
never inline payloads.

## Interfaces

A request names: contract version; backend selection (explicit
id, or detection with ambiguity surfaced for explicit selection,
never resolved by registration order); required capabilities by
name; recipe and source tree; distro config and target arch;
materialized inputs (each declared URL with the file the caller
fetched for it); the resolved dependency set with caller-side
locations; resource limits and jobs; artifact and log locations.

A verdict names: contract version used, supported range, engine
version, backend id when one was selected; outcome (`success`
or `failure`, authoritative for whether the build succeeded);
the stage that failed, or the final stage on success; error
kind on failure; structured diagnostic detail naming what a
refusal names; the artifact manifest (relative paths, kind,
size, sha256, completeness flag — on failure the partial set,
marked incomplete); stage timings and counters; log location.

## Invariants

- **Fail closed.** Unsupported format, distro, arch, or
  capability, an unknown distro-config directive, and a config
  requiring an undeclared capability are refused at `init`,
  naming the unsupported thing. Nothing unsupported is silently
  ignored or approximated. A request field or dependency flag
  no layer honours (for example `metadata` on a backend that
  does not declare it, or the `memory_bytes`/`disk_bytes`
  isolation sizing the in-container executor cannot resize)
  refuses naming the field,
  at init; on the OBS surface that
  refusal happens before the build root is adopted, laid out,
  or marked, so it deletes nothing.
- **Parity records are data.** Engine info carries each
  backend's parity record machine-readably; modelled
  semantics execute on every tuple. An omitted release or
  empty arch list in a
  claimed entry is a wildcard over that axis. The entry's
  `waived_differences` name its intentional divergences from
  stock in full. Reproducibility is the intended
  invariant on every tuple, with ambient inputs faked or
  scrubbed by the canonical environment and no per-tuple
  claim; unpinned tool-internal bytes are a gap to fix,
  not a bound. Validation runs
  record nothing in the code:
  a clean run changes nothing, and a difference opens an
  issue. Distro
  support is data-driven — config data plus declared backend
  capabilities, never code branches keyed by distro or release
  name.
- **Canonical distro/release names.** Distro and release use
  one canonical form: ASCII alphanumeric segments joined by
  single separators (`.`, `-`, `_`, `+`, and `:` in the distro
  only), starting and ending alphanumeric. The preferred
  vocabulary is the OBS project name, with the release carried
  separately when the project name embeds it: `openSUSE:Factory`
  (no release), `openSUSE:Leap` / `16.0`, `SUSE:SLE-15` / `SP7`,
  `Debian` / `12`, `Ubuntu` / `24.04`, `Fedora` / `41`,
  `Alpine` / `3.22`, `Arch` (no release). A flatpak target
  names its runtime id and version in the same fields
  (`org.freedesktop.Platform` / `24.08`). Claimed entries match
  the request target by exact string: no case folding, aliasing,
  or normalization — `opensuse:factory` is a different
  target, and a non-canonical spelling (`openSUSE::Factory`,
  `Leap 16.0`) is refused at construction and on the wire. Each
  caller surface must send the canonical spelling. A buildconfig `Release:` macro template
  is not a distro release and travels as distro setting data.
- **The engine never fetches.** Dependency solving, download,
  and URL materialization are caller-side, before the
  network-disabled build. A backend never fetches from inside
  the root.
- **Outcome decides.** Only the exact outcome `success` is a
  success. Unknown top-level verdict fields are ignored
  (nested modelled types reject unknown fields); an unknown
  stage or error kind is preserved verbatim, never mapped to a
  default or to success.

## Error and auth boundaries

Error kinds distinguish engine failure, unsupported, contract
mismatch, invalid request, recipe-tool failure, caller
outcome (cancellation, resource-limit kill), and generated
build-requires the prepared root does not satisfy. A recipe
failure is never reported as an engine failure or the reverse,
and the engine claims no stage verdict for a build the caller
stopped. Dynamic build-requires (`%generate_buildrequires`)
declares the static set; the plan probes the generated set
before building and writes the additional requirements, by
exact name-plus-constraint difference, to
`OTHER/_generated_buildreqs`. When the build fails for missing
generated dependencies the verdict kind is
`generated-build-requires` and the caller re-resolves with that
set and redispatches; only the OBS adapter renders the kind as
the stock exit 9 bs_worker expects. Probe output is captured
separately and replayed only on failure, so the build log
carries the build's own %generate_buildrequires section once
and no temporary buildreqs Wrote line. A probe that breaks
its own contract — exit 11 with no buildreqs package, an
unreadable probe package, a failed probe-owned stage — is
an engine failure, never a recipe failure.

Exit status and verdict must agree. A missing, unparsable, or
schema-invalid verdict or info output is an engine failure:
the caller asserts no artifacts and surfaces a failure verdict
built from the request and its own observation, trusting no
field from the invalid output.

A declared URL is validated at `init` and refused when
malformed — including a stray `%` that does not start a full
hex triplet, which some URL parsers accept and preserve. The
contract claims no canonical form and no equivalence between
different spellings of a URL: a declared URL is identified by
its exact string, paired with the file the caller fetched for
it, and is never decoded or rewritten by the engine.

Credentials never enter the contract. No OBS credential is in
the request, signing keys never enter the build environment,
and fetching credentials stay caller-side. A credential-bearing
declared URL is refused at `init`; diagnostics never name a
declared URL by value, and such a request is never recorded in
a fixture or uploaded as a run artifact.

## Versioning

The contract version is a positive integer, independent of the
crate version. The pre-negotiation surface is invariant across
versions — the `contract_version` field and the argv positions
carrying request, verdict, and info paths never change — so any
engine can read the requested version and refuse cleanly.

- The request schema is exact per version: adding, removing, or
  renaming a field, changing its meaning or constraints, or
  changing a closed enum a caller may send is a new version.
  Backend ids, capability names, arch names, and artifact kinds
  are discovery vocabulary from the info output, not closed
  enums; adding one does not bump the version, and sending an
  undeclared one is rejected at `init`.
- Verdict output is additive within a version: new optional
  fields, stages, and error kinds do not bump it, and unknown
  top-level verdict fields are ignored. Info output is strict:
  unknown fields in info, backend info, claimed entries,
  and the contract range are rejected, so a
  claim a caller cannot fully read never widens discovery. The engine
  is strict about what it is asked to build; the caller is
  tolerant about diagnostics it does not yet understand.
- The caller selects the highest version both sides support.
  No common version is an `init`-stage contract mismatch,
  before root preparation: no partial build, no silent fallback
  to obs-build (fallback is an explicit caller flag). The
  mismatch verdict carries only the stable fields every version
  shares, so a caller that cannot speak the engine's version
  can still parse the refusal. A malformed request gets the
  same stable shape with error kind invalid request.
- A contract change lands in buildcrab with its recorded
  fixtures updated in the same change; geectl consumes it only
  through a pin bump whose end-to-end job passes.

## Validation

Each layer is validated where it lives; no layer copies
another layer's harness. A clean run records nothing in the
code; a difference opens an issue carrying the report.

- **buildcrab**: unit tests; the config corpus (every shipped
  distro config round-trips through the typed parser — corpus
  round-trip never licenses ignoring a directive at build
  time); the corpus harness per claimed entry (obs-build as
  comparator, recorded buildinfo, no OBS provisioning);
  contract tests replaying recorded geectl requests against
  the standalone binary.
- **Recorded requests** are recorded from geectl, not
  hand-written: request, referenced inputs, expected normalized
  verdict and manifest, replayable offline. A fixture is
  regenerated, never edited by hand to pass; a recording
  containing a credential is rejected, not scrubbed. Coverage:
  a success case per claimed entry and a case per failure
  stage, including a deliberate contract-mismatch recording.
  The contract CI job lands with the first fixture and fails
  on missing fixtures or incomplete coverage — a job with no
  fixtures would pass vacuously.
- **geectl pin**: CI checks out buildcrab at a full commit SHA
  (never a branch or floating tag) and builds against it; the
  shipped registry dependency declares the exact version
  containing that commit, and pin and declaration move together
  in one change gated by the end-to-end job. A red bump leaves
  the pin at the last green SHA; the pin is never moved past a
  red run by weakening an assertion.
