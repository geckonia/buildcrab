# OBS integration and typed-engine design

Status: design for review. No implementation phase starts until this
document is approved. Tracking: #470 (embedded-shell audit),
#456–#459 (scheduler/publisher leaves).

## 1. Problem

Buildcrab today is a drop-in obs-build replacement that reached parity
by, in places, emulating stock's shell glue inside Rust: roughly
1,378 lines of production embedded shell and about 23k lines of shell
test harness (`test-shims.sh`, `provision-fixture.sh`,
`run-harness.sh`, `corpus.sh`). That was the wrong trade. Parity is
the starting point, not the ceiling: where stock behaviour is
demonstrably wrong or fragile, buildcrab diverges deliberately with
evidence, and the OBS side is patched to expose a typed interface
instead of buildcrab scraping logs and shell exit codes forever.

The goal is a feature fix-set per part, end to end: typed engine
step, machine-format output, OBS patch consuming it, geectl typed
client where a client surface exists, consumer swap, shell deleted.
No part is "done" when only the engine half lands and OBS still
parses a text log on top.

## 2. Strict abstraction rule

A build step is exactly one of:

1. **Typed argv invocation** of a named in-root tool
   (`rpmbuild`, `dpkg-buildpackage`, `makepkg`, `abuild`,
   `kiwi-ng`, `flatpak-builder`, `rpmcrab`). Arguments are typed
   values rendered to argv; environment is a typed map.
2. **Typed executor operation** implemented in Rust: capture,
   publish, pin mode/mtime, expand root globs, symlink-safe write,
   archive judge, summary generation. Host-side against the root
   mount, or shipped in-root as a small typed helper binary where
   the executor is not a mount.
3. **Inherent recipe shell**: the recipe's own sections
   (`%build`, `debian/rules`, PKGBUILD `build()`, APKBUILD,
   kiwi `config.sh`, scriptlets, stock hook directories). This is
   the package's semantics, not engine logic, and stays.

Engine logic expressed as an embedded shell script is banned.
Enforcement: CI grep gate over `*_SCRIPT` constants and
`new_typed("/bin/sh"` outside an allowlist whose entries carry a
one-line justification (hook runner, recipe-inherent steps, test
fixtures). The allowlist only shrinks; its size is the phase
metric. OCR treats a new embedded-shell engine step as NO-GO, same
standing as a consumer filtering upstream grammar tokens.

Host-side judgement (parsing, planning, classifying, comparing)
is always typed Rust libraries, never shelling out to parse.
In-root execution uses the root's toolchain because the recipe
semantics live there; that boundary is deliberate and is not a
workaround.

## 3. OBS integration, end to end

### 3.1 Worker dispatch

Today: `bs_worker` invokes the binary with stock argv, root
layout, log shape, `_statistics`, exit codes 0–4 and 9. Buildcrab
keeps that surface byte-compatible as the fallback contract.

Target: OBS dispatches a typed job manifest (JSON, versioned):
sources with digests, buildconfig, repository cells, architecture,
constraints, declared inputs, signing mode (none/dummy/external),
and a result channel. Buildcrab returns a structured verdict:
stage reached, failure class, artifacts with digests and kinds,
statistics as typed fields, lint findings as machine records
(§3.3), reproducibility inputs actually used. Exit code remains
for the stock contract; the verdict is authoritative where OBS is
patched to read it.

OBS patch: worker dispatch writes the manifest beside the stock
argv invocation and reads the verdict when present; absence falls
back to stock log/exit judgement, never silently. Geectl's local
surface already speaks versioned JSON request/verdict
(`docs/integration.md`); the OBS manifest is the same contract
family, one schema, two transports.

### 3.2 Scheduler and publisher

Leaves #456–#459. Target: dependency expansion, publish set,
repository metadata generation, and signer handoff are typed
services with explicit inputs/outputs, replacing the
`Build/*.pm` contract and file-scraping between scheduler,
publisher, and worker. Each leaf ships as: OBS patch exposing the
typed surface, buildcrab/geectl consumer, deletion of the
emulation it replaces. Repository metadata (repodata, Release,
APKINDEX, flatpak summary) is generated from typed artifact
records, not by re-parsing published files. DOD/ExportFilter and
baselibs target selection are typed cell data (§3.5), not shell
generation.

### 3.3 Lint: rpmcrab machine format replaces rpmlint.log parsing

Today OBS collects `rpmlint.log` and parses text on top; buildcrab
produced that log by running rpmlint through an embedded shell
script. Both halves are wrong.

Target: the lint step runs **rpmcrab only** (never rpmlint, no
fallback, stated skip when absent from the root) and rpmcrab
exports a machine format: one record per finding (check id,
severity, package, path, message, details), plus a summary record
(counts by severity, tool version, config identity). Buildcrab
publishes `rpmcrab.json` as a first-class artifact and embeds the
summary in the verdict. OBS patch: artifact collection and the
build-result UI consume the JSON; the text log becomes a rendering
of the records for humans, generated, never parsed. Freshcrab's
collect gate consumes the same records typed through geectl,
instead of judging log text.

Compatibility during transition: `rpmlint.log` artifact name and
`TIME_rpmlint` statistic stay until the OBS patch lands, because
collection keys on them; renaming is part of the OBS patch, not a
unilateral engine change. The waived-difference registry states
the frame difference plainly in dual-run.

The same pattern applies to every check that today emits text for
a parser: lintian (deb), namcap-style checks (arch), abuild
checks (apk), kiwi validation. Machine record out, human text
rendered, nothing parses its own output.

### 3.4 Artifact collection and statistics

Artifacts are typed records: kind, name, digest, size, producing
step, declared inputs. Collection TOPDIR layout stays for the
stock contract; the verdict carries the records so OBS need not
glob and guess kinds from filenames. `_statistics` and
`_buildenv` shapes stay byte-compatible until the OBS patch reads
typed statistics from the verdict; then they become renderings.

### 3.5 Repository cells, DOD, baselibs

Repo-cell mapping, per-cell results, DOD/ExportFilter (including
i586 auxiliary exports), and baselibs target selection are typed
data in the manifest and verdict. Baselibs generation itself
(payload filter, relocation, generated spec) is engine logic and
moves to typed Rust operating on root files via executor
operations, with the `cpio` crate replacing `rpm2cpio`/`cpio`
shell-outs. No baselibs shell generation remains.

### 3.6 Signing

Keys never enter the root. Signing is an external typed handoff:
artifact digests out, signatures back, validity judged at signing
time (signature and keyring both valid → proceed; not provided →
flag; anything else fails closed). Previous/candidate signature
state is a typed OBS response consumed by freshcrab's gate, not
inferred from listings. `--signdummy` remains a dummy stub, never
signing.

### 3.7 Expanded source listing and incoming queue

OBS exposes the expanded source tree with provenance as a typed
response; freshcrab's collect gate and buildcrab's declared-input
judgement consume the same surface through geectl. Incoming/review
state (everything the acting login owns, comments and reviews as
typed events) is the same class of surface: typed events
escalating to the human in the UI, never log scraping. Delete
operations are typed async (accepted + completion), never a
transient 500 after the delete landed; empty-package
create/checkout/commit is typed end to end.

### 3.8 Container, kiwi, product metadata

`containerinfo`, SBOM, package summaries, and product metadata
are typed OBS responses generated from artifact records, not
in-root shell introspection scripts. Buildcrab emits the records;
OBS renders and publishes.

## 4. Harness reduction

The harness is ~23k lines of shell because fixtures, provisioning,
dual-run comparison, and corpus driving grew as scripts. Target:
a Rust xtask (`cargo xtask harness`) with typed fixtures.

- **Provisioning** (`provision-fixture.sh`, ~3.2k): typed fixture
  definitions in Rust; rootfs assembly via executor operations and
  typed argv (package manager invocation is inherent, the glue
  around it is not). Host architecture is modelled as data, never
  probed by stubbing `uname` in shell — the #469 i586 stub failure
  class disappears by construction.
- **Test shims** (`test-shims.sh`, ~13k): fake tools become small
  Rust helper binaries with typed behaviour tables, or in-process
  fakes behind the executor trait. A shim that must be an
  executable is a compiled fixture, not a heredoc.
- **Dual-run** (`run-harness.sh`, ~2.6k): comparator in Rust over
  typed verdicts and artifact records; waived differences are data
  with reasons, judged representative-only (one leg per engine,
  arch, and distro family; no permutation matrix).
- **Corpus** (`corpus.sh`, ~1.2k): typed corpus manifest, parallel
  driver in the xtask, results as records; a clean run records
  nothing, a diff opens an issue per gap.
- **Scripts/** (~1.9k): each script either becomes an xtask
  subcommand or is deleted with its caller.

Shell that remains in tests: recipe fixtures themselves (specs,
PKGBUILDs, rules files — inherent) and stock-arm invocation of
obs-build. Everything else is Rust. The grep gate (§2) covers the
harness tree too, with its own shrinking allowlist.

## 5. Per-vertical feature fix-sets

Each vertical ships as one fix-set: typed API, machine-format
outputs, OBS patch, geectl client surface where applicable,
consumer swap, shell deleted, dual-run evidence representative.

### 5.1 rpm

- Host judgement: `opensuse-spec-model` + `rpm-spec` (in tree).
  Librpm exists as a system C library; header queries could use
  it host-side, but `unsafe_code` is forbidden workspace-wide and
  no safe maintained Rust binding covers build semantics.
  Rpmbuild has no library API for running a build; recipe
  sections are shell. So: typed argv `rpmbuild` in-root is
  inherent, and claiming a library replaces it would be
  paper-over. What typed APIs replace is everything around it.
- Lint: rpmcrab machine format (§3.3), `OutputCapture` typed
  operation replacing the rpmlint shell script.
- Modulemd stamp: template fill + pin as typed capture/publish.
- Genbuildreqs probe: typed argv `rpmbuild -br`, diff judged
  host-side typed.
- Baselibs: typed Rust (§3.5).
- OBS patch: verdict + `rpmcrab.json` consumption, statistics
  typed, collection from artifact records.

### 5.2 deb

- Host judgement: `deb822-lossless`, `debversion` (in tree).
  Libdpkg/libapt are C/C++ with no stable Rust binding; the unsafe
  ban stands. `dpkg-buildpackage`/`dh` in-root is inherent
  (`debian/rules` is make/shell).
- Worst embedded-shell debt in the repo (~517 lines): epoch
  derive and build-date pin first (small, pure, typed), then
  archive judge and origtar handling, baselibs last. The
  SCRIPT_HEAD/BODY/TAIL interlock shrinks piece by piece; no
  big-bang rewrite.
- Lintian output becomes machine records (§3.3 pattern); OBS
  consumes records, not text.

### 5.3 apk

- No maintained Rust library for APKBUILD/abuild semantics;
  `.PKGINFO`/`APKINDEX` are simple formats parsed typed
  host-side already. `abuild` in-root inherent (APKBUILD is
  shell).
- Reproducibility judge script (~125 lines) becomes typed
  host-side judgement over artifact records.

### 5.4 arch

- Model citizen: `alpm-srcinfo`/`alpm-types` typed host-side,
  `makepkg` inherent, essentially no embedded shell. Keep as the
  reference shape; checks emit machine records.

### 5.5 flatpak

- Manifest parsing typed host-side; `flatpak-builder` inherent
  (module commands are shell). The embedded Python bwrap shim and
  its harness duplicate become a Rust shim binary. Summary/repo
  metadata from typed records (§3.2).

### 5.6 kiwi

- XML description parsed typed (`roxmltree`); kiwi is Python with
  no stable library API for image build; `kiwi-ng` step inherent.
- Six embedded scripts (~359 lines: package summaries, repos
  prep, container postprocess/archive-pin/SBOM, output pin) become
  typed capture/publish/summarize operations; summaries and SBOM
  are machine records OBS consumes typed (§3.8).

### 5.7 docker

- Dockerfile parsing typed host-side; builder inherent (RUN is
  shell). SBOM and archive-pin shell steps become typed
  operations; `containerinfo` from records (§3.8).

### 5.8 productcompose / preinstallimage

- Typed parsing already; output-pin script becomes a typed
  operation; product metadata as records (§3.8).

## 6. Phases

Each phase is its own PR, representative validation only, dual-run
comparator judging the same things throughout, waived-difference
registry updated only where behaviour genuinely diverges.

0. **Template**: rpmcrab-only lint + `OutputCapture` + grep gate.
   Establishes the typed-operation shape every later phase
   consumes. Scratch exists, gate green, awaiting approval.
1. **rpm remainder**: modulemd, genbuildreqs, baselibs typed.
   OBS patch for verdict/`rpmcrab.json` consumption lands with
   this phase so the fix-set is end to end.
2. **kiwi/docker/productcompose**: pin/SBOM/summary scripts to
   typed operations; OBS metadata consumption.
3. **deb**: epoch/date-pin, archive judge, origtar, baselibs.
   Long pole, sliced small.
4. **apk/flatpak**: repro judge typed, bwrap shim Rust.
5. **Harness**: xtask migration in slices (provisioning, shims,
   dual-run, corpus), interleaved with phases 1–4 where a phase
   touches the harness anyway; largest line-count win, test-only
   risk.
6. **Scheduler/publisher** (#456–#459): typed services as OBS
   patchsets, consumer-prep first — consumer code defines the
   exact API, then the OBS leaf, then swap and delete emulation.

## 7. Risks and open questions

- `OutputCapture` generality: if its shape only fits lint logs,
  phases fork it. Review the abstraction before it is
  load-bearing; pin/publish/frame/note are the operations every
  script performs.
- Executor boundary: typed operations run host-side against the
  root mount; a remote/non-mount executor needs the operations
  shipped in-root as a typed helper binary, not shell. Flagged,
  not solved speculatively.
- Behaviour drift: shell scripts encode years of symlink/race
  hardening. Each phase ports tests with the logic and dual-runs;
  exotic shapes fail closed.
- Rpmcrab provisioning: roots get rpmcrab via buildconfig hint
  translation; absent rpmcrab is a stated skip today. Hard-fail
  instead is a one-line policy change, owner's call.
- OBS patch acceptance: patchsets are prepared swap-ready;
  upstream adoption does not gate the engine work, and the stock
  contract remains the fallback until a patch lands.

## 8. Decisions needed

1. Approve the strict abstraction rule and grep gate (§2).
2. Approve phase order (§6), including harness interleaving.
3. Rpmcrab absent from root: stated skip or hard fail.
4. OBS patchset scope per phase as described (§3), prepared
   swap-ready without gating on upstream adoption.
