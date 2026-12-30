# Scheduler and publisher core

`buildcrab-scheduler` is the decision core for the scheduler,
dispatch, and publisher roles. It is a pure library: typed inputs,
deterministic decisions, no I/O. The engine (`buildcrab-core`) does
not schedule, dispatch, sign, or publish; callers compose the core
with transport and storage.

## Decisions the core makes

| Decision | Input | Output |
|---|---|---|
| Job graph solving (`solve`) | Jobs with dependencies, priorities, worker constraints; terminal outcomes from earlier rounds | Every pending job classified exactly once: `ready` (dispatch order: priority descending, then job id), `blocked` (naming unsatisfied dependencies), `failed_dependencies`, `unresolvable` (dependency neither in the graph nor in the outcomes), or `cyclic` (dependency cycle, including self-dependency) |
| Dispatch (`dispatch`) | Ready jobs in dispatch order; workers with architecture, capabilities, memory, disk, busy state | One assignment per worker, best fit among free eligible workers (smallest memory, then disk, then worker id); every unassigned job names its reason: no worker for the architecture, missing capability, insufficient resources, or all eligible workers busy |
| Publish decision (`publish_decision`) | Previous publish set (or none) and next publish set for one project/repository/arch target | `Publish` with the added/removed/changed/unchanged file lists, or `SkipUnchanged` when republishing would change nothing |

Architecture names, capability names, project and repository names,
and artifact kinds are opaque strings owned by the caller. Job ids
are opaque; the caller composes them and the core never parses them.

## Publisher metadata model

A `PublishSet` is the complete artifact set for one
project/repository/arch target; a publish replaces the set
wholesale. Each artifact carries a bare file name, an opaque kind,
a size, and a lowercase hex SHA-256. Duplicate file names, path
components in file names, and malformed checksums are refused.

`canonical_index` renders the set deterministically: a target line,
then one `file_name kind size_bytes sha256` line per artifact
sorted by file name. Input order never changes the output.

## Boundaries

- Signing keys never enter the core. A signer consumes the
  canonical index or the published artifacts outside this crate.
- Repository-format metadata (rpmmd, zypp, susetags, debrepo,
  archrepo, apkrepo, modulemd) is written by format writers
  consuming `PublishSet`; the model carries no format-specific
  fields.
- Dependency expansion from recipes and buildinfo — version
  constraints, provides, conflicts, substitutes — produces the job
  graph; the core solves the graph it is given and does not parse
  recipes.
- Transport, persistence, worker protocol, and the service loop
  that feeds outcomes back into `solve` are caller concerns.
- A failed job's dependents do not run. Retrying is a caller
  decision: the caller re-enters the job without a terminal outcome
  and solves again.
