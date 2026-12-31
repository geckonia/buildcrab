# Scheduler and publisher core

`buildcrab-scheduler` is the decision core for the scheduler,
dispatch, and publisher roles. It is a pure library: typed inputs,
deterministic decisions, no I/O. The engine (`buildcrab-core`) does
not schedule, dispatch, sign, or publish; callers compose the core
with transport and storage.

## Decisions the core makes

| Decision | Input | Output |
|---|---|---|
| Dependency expansion (`expand`) | One target build arch; recipes with build requirements, provides, and conflicts; repository packages with provides and conflicts; buildconfig hints (`Substitute`, `Prefer`, `Conflict` groups) | Every recipe exactly once: an expanded job (dependencies naming selected recipe providers) with per-job buildinfo naming the exact selected build dependencies, or an `unsatisfiable` entry naming every requirement with no provider or no bound-satisfying provider, plus the deepest dead-end requirement when the rest conflict in every assignment |
| Job graph solving (`solve`) | Jobs with dependencies, priorities, worker constraints; terminal outcomes from earlier rounds | Every pending job classified exactly once: `ready` (dispatch order: priority descending, then job id), `blocked` (naming unsatisfied dependencies), `failed_dependencies`, `unresolvable` (dependency neither in the graph nor in the outcomes), or `cyclic` (dependency cycle, including self-dependency) |
| Dispatch (`dispatch`) | Ready jobs in dispatch order; workers with architecture, capabilities, memory, disk, busy state | One assignment per worker, best fit among free eligible workers (smallest memory, then disk, then worker id); every unassigned job names its reason: no worker for the architecture, missing capability, insufficient resources, or all eligible workers busy |
| Publish decision (`publish_decision`) | Previous publish set (or none) and next publish set for one project/repository/arch target | `Publish` with the added/removed/changed/unchanged file lists, or `SkipUnchanged` when republishing would change nothing |
| rpmmd metadata (`write_rpmmd`) | Publish set plus one typed package-header input per artifact, a repomd revision, and a timestamp | Deterministic uncompressed `repomd.xml` and `primary.xml`; header inputs and the publish set must agree exactly or the write is refused |

Architecture names, project and repository names, and artifact
kinds are opaque strings owned by the caller. Job ids are opaque;
the caller composes them and the core never parses them. Capability
names and EVR spellings are the exception: expansion judges them
with the shared `opensuse-spec-model` capability and EVR grammar,
so a name or bound that grammar refuses is refused, never widened.
Package names are judged by that capability grammar alone:
spec-model exposes no public package-name predicate, so refusing a
capability-shaped name that is not a package name is the caller's,
never a charset hand-rolled in the scheduler.

## Expansion model

Expansion consumes typed inputs, never recipe or buildconfig text:
the caller parses those into `RecipePackage`, `RepositoryPackage`,
and `ExpansionHints`. A requirement is a capability name with an
optional comparison and EVR bound; a provide is unversioned or
bounded with `=`, beside the implicit `name = evr` every package
carries. EVR ordering is RPM's — epoch, then version, then
release — and a bound reads by dependency overlap: an unnamed
release on either side overlaps, an unnamed epoch reads as 0. An
unversioned provide satisfies only an unversioned requirement.

`Substitute` rewrites a requirement name to every replacement,
carrying the bound, repeating on replacements and refusing a
cycle; hints are judged whole, so an unused substitute cycle or a
duplicated name inside one `Prefer`, replacement, or `Conflict`
group list is refused. Provider choice is deterministic
backtracking: requirements in rendered order, candidates ranked by
`Prefer` order, recipe in the input set over repository package,
highest satisfying provide EVR, highest package EVR, name, exact
arch over `noarch`, then identity; the first complete assignment
with no conflict wins. Conflicts come from recipe and repository
package `conflicts`, buildconfig `Conflict` groups, and two
providers of one package name in a single selected set; a provider
whose conflicts match its own provides is never selected (the
versioned `Conflicts: foo < 2` in `foo 2` matches no own provide
and stays selectable). The recipe output is not in its own
selected set, so a bootstrap recipe may build-require its own
name, and a `noarch` recipe draws build dependencies for the build
arch; a round whose arch is `noarch` is refused. Duplicate recipe
or repository identity (name, EVR, arch, judged on the parsed EVR
so `0:1.0-1` duplicates `1.0-1`) is refused, while a recipe beside
a repository package of the same identity is the bootstrap shape.
A recipe that cannot expand is not a job and carries no buildinfo;
a job depending on it keeps the edge, so `solve` classifies it
`unresolvable`. `BuildInfo::canonical_text` renders the package
line and sorted `bdep` lines deterministically and refuses
duplicate build dependencies; input order never changes expansion
output.

Rich (boolean) dependencies, transitive install closure over
repository packages, and non-RPM version orderings are unmodelled
in this layer: the first two are caller work feeding expansion,
the last is refused by the EVR grammar instead of guessed.

## Publisher metadata model

A `PublishSet` is the complete artifact set for one
project/repository/arch target; a publish replaces the set
wholesale. Each artifact carries a bare file name, an opaque kind,
a size, and a lowercase hex SHA-256. Duplicate file names, path
components in file names, and malformed checksums are refused.

`canonical_index` renders the set deterministically: a target line,
then one `file_name kind size_bytes sha256` line per artifact
sorted by file name. Input order never changes the output.

## Format writers

Each repository format is a writer consuming `PublishSet` plus its
own typed inputs; the model is extended per format need, never with
speculative core fields. rpmmd is the first writer: `write_rpmmd`
takes one `RpmmdPackage` header input per artifact (name, arch,
epoch/version/release, summary, description, license, the
provides/requires/conflicts/obsoletes, weak
recommends/suggests/supplements/enhances, and orderwithrequires
dependency entries, file list, and the other fields primary
metadata carries) bound to its artifact by file name. Size and
checksum come from the artifact, never restated in the header
input. An artifact without a header input, a header input naming
no artifact, a non-rpm artifact, a package arch outside the target
arch and `noarch`, a header range ending past its artifact, and
duplicate package identities are refused.

The writer emits uncompressed `primary.xml` and the `repomd.xml`
indexing it (checksum and size computed over the primary document),
packages sorted by file name, dependency entries and file lists
sorted and deduplicated, no clock reads: the caller supplies the
revision and timestamp, places `primary.xml` under `repodata/` and
the artifacts at the repository root, and owns compression and
signing. The remaining formats (zypp, susetags, debrepo, archrepo,
apkrepo, modulemd) are separate leaves on the same pattern.

## Boundaries

- Signing keys never enter the core. A signer consumes the
  canonical index or the published artifacts outside this crate.
- Recipe and buildconfig text parsing stays with the caller and
  the backends; expansion consumes the typed result. Buildinfo
  format writing (OBS buildinfo XML and friends) consumes
  `BuildInfo` outside this crate, like publish format writers.
- Repository-format metadata is written by format writers
  consuming `PublishSet` with their own typed inputs; the model
  carries no format-specific fields. rpmmd exists; zypp, susetags,
  debrepo, archrepo, apkrepo, and modulemd do not yet.
- Transport, persistence, worker protocol, and the service loop
  that feeds outcomes back into `solve` are caller concerns.
- A failed job's dependents do not run. Retrying is a caller
  decision: the caller re-enters the job without a terminal outcome
  and solves again.
