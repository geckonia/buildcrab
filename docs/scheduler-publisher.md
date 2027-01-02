# Scheduler and publisher core

`buildcrab-scheduler` is the scheduler, dispatch, and publisher
implementation: deterministic decision core, service loop, concrete
file deployment, repository-format writers, and keyring custody
(Ed25519 files and legacy OpenPGP GnuPG homes). The engine (`buildcrab-core`) does not schedule, dispatch,
sign, or publish.

## Decisions the core makes

| Decision | Input | Output |
|---|---|---|
| Dependency expansion (`expand`) | One target build arch; recipes with build requirements, provides, and conflicts; repository packages with provides and conflicts; buildconfig hints (`Substitute`, `Prefer`, depreffered, `Conflict` groups) | Every recipe exactly once: an expanded job (dependencies naming selected recipe providers) with per-job buildinfo naming the exact selected build dependencies, or an `unsatisfiable` entry naming every requirement with no provider or no bound-satisfying provider, plus the deepest dead-end requirement when the rest conflict in every assignment |
| Job graph solving (`solve`) | Jobs with dependencies, priorities, worker constraints; terminal outcomes from earlier rounds | Every pending job classified exactly once: `ready` (dispatch order: priority descending, then job id), `blocked` (naming unsatisfied dependencies), `failed_dependencies`, `unresolvable` (dependency neither in the graph nor in the outcomes), or `cyclic` (dependency cycle, including self-dependency) |
| Dispatch (`dispatch`) | Ready jobs in dispatch order; workers with architecture, capabilities, memory, disk, busy state | One assignment per worker, best fit among free eligible workers (smallest memory, then disk, then worker id); every unassigned job names its reason: no worker for the architecture, missing capability, insufficient resources, or all eligible workers busy |
| Publish decision (`publish_decision`) | Previous publish set (or none) and next publish set for one project/repository/arch target | `Publish` with the added/removed/changed/unchanged file lists, or `SkipUnchanged` when republishing would change nothing |
| Repository metadata (`write_rpmmd`, `write_zypp`, `write_susetags`, `write_debrepo`, `write_archrepo`, `write_apkrepo`, `write_modulemd`) | Publish set plus typed per-format inputs | Deterministic rpmmd, zypp content, susetags, Debian Packages/Release, Arch desc/files, APKINDEX, and modulemd documents; inputs and the publish set must agree exactly or the write is refused |
| Publish signing (`sign_publish_set` / `verify_publish_set`, keyring) | A publish set, a file or GnuPG signer or public keyring, and the signing time | A `SignatureRecord` binding the canonical index digest, judged against key validity and revocation at signing time, or a refusal naming the mismatch |

Architecture names, project and repository names, and artifact
kinds are opaque strings owned by the caller. Job ids are opaque;
the caller composes them and the core never parses them. Capability
names and EVR spellings are the exception: expansion judges them
with the shared `opensuse-spec-model` capability and EVR grammar,
so a name or bound that grammar refuses is refused, never widened.
Package names are judged by that capability grammar, with one
scheduler rule beside it: a leading `-` is refused, because `-foo`
is the prjconf depreffered spelling, not a package name here.
Spec-model exposes no public package-name predicate, so refusing
any other capability-shaped name that is not a package name is the
caller's, never a charset hand-rolled in the scheduler.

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
repeating on replacements and refusing a cycle in the effective
substitutes. A bare replacement strips the original bound and a
copying replacement (stock's trailing `=`) carries it, the bound
surviving a chain only through copying steps; no replacements
remove the requirement, satisfied selecting nothing; a repeated
substitute for one package replaces the earlier entry whole, as
layered prjconf does. A stored replacement spelled as a bare
string reads as the bound-carrying form that spelling always
meant. Hints are judged whole, so an unused substitute cycle or a
duplicated name inside one `Prefer`, depreffered, replacement, or
`Conflict` group list is refused. Provider choice is deterministic
backtracking: requirements in rendered order, candidates ranked by
`Prefer` order, then neither preferred nor depreffered, then
depreffered order (stock's `Prefer: -foo`, typed without the dash;
a name in both lists ranks as preferred), recipe in the input set
over repository package, highest satisfying provide EVR, highest
package EVR, name, exact arch over `noarch`, then identity; the
first complete assignment with no conflict wins. Conflicts come from recipe and repository
package `conflicts`, buildconfig `Conflict` groups, and two
providers of one package name in a single selected set; conflicts
are judged against other selected providers only, never a
provider's own provides, so the exclusive-provide idiom
(`Provides: smtp_daemon` with `Conflicts: smtp_daemon`) is
selectable alone and conflicts every other provider of the
capability, and the versioned `Conflicts: foo < 2` in `foo 2`
only refuses other providers its bound matches. The recipe
output is not in its own selected set, so a bootstrap recipe may build-require its own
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

Rich dependencies are typed `DependencyExpr` values
(`and`/`or`/`not`/`with`/`without`/`if`/`unless`, with else
branches) judged truth-functionally over the selected set.
`DependencyExpr::parse` and conversion from spec-model's
`RichDependency` accept the canonical boolean text that grammar
records, parenthesised groups unwrapping to their operand; the
source grammar has no `not`, so a `Not` is hand-built only. The
old prjconf spellings that grammar does not record yet — `=>` and
`=<` bounds, `|` alternatives, `!foo` removal — are refused whole
here, never token-filtered into a judged shape; recording them is
spec-model grammar work.
`with` and `without` require one package to satisfy their
operands alone, and `then unless condition` without else is
satisfied by the condition or `then`, so `then` is required
only when the condition is absent. Selecting a recipe or
repository package pulls its install requirements into the selected set transitively, so
buildinfo names the whole closure and recipe providers in the
closure become job edges. Plain requirements judge before rich
ones, an already-satisfied requirement adds no second provider,
and transitive failures name the requirer chain. Non-RPM version
orderings are refused by the EVR grammar instead of guessed.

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
own typed inputs; the model carries no format-specific fields.
`write_rpmmd`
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

The rpmmd writer emits uncompressed `primary.xml` and the
`repomd.xml` indexing it. The same exact-agreement pattern covers
zypp `content` indexing susetags `packages`/`packages.DU`, Debian
`Packages` plus `Release`, Arch v2 `desc`/`files` entries,
`APKINDEX`, and a modulemd YAML stream (defaults, module, and
translations documents). Every writer is deterministic, reads no
clock, takes sizes and checksums from the artifacts, and refuses
missing, stray, duplicate, wrong-kind, wrong-suffix, or wrong-arch
inputs.

## Service loop

`ServiceLoop` composes the decisions; `ServiceDriver` runs it on
a cadence over the concrete file deployment. One step polls
outcome reports, records them
under the loop-owned retry policy, solves the graph, dispatches
ready jobs that are not already in flight, judges a publish
candidate when the caller supplies one, and persists state.

- State (`ServiceState`) carries the jobs, terminal outcomes,
  completed attempts, in-flight assignments, the recorded outcome
  history, and the last confirmed publish set. It serializes as one
  versioned value; unknown versions and internally inconsistent
  state are refused on restore. Storage is the caller's
  `StateStore` implementation, whose save replaces the state
  wholesale and atomically; the loop saves only when a step or
  mutation changed the state, and a failed save leaves the
  in-memory state ahead of the store until the next successful
  save. The history is retained whole for exact replay judgement,
  so state size grows with the total attempts ever recorded; one
  loop serves one build round.
- Worker traffic is the caller's `WorkerTransport` implementation.
  An assignment names job, worker, and attempt (counting from one,
  only increasing). A worker treats a repeated assignment with the
  same job and attempt as the same assignment; a crash between
  sending and persisting can resend that attempt to a different
  worker, and only the holder recorded in flight is authoritative,
  so a predecessor holder's report is refused and job execution
  must tolerate running more than once per attempt. An outcome
  report names the job, worker, and attempt it answers; exact
  replays deduplicate, conflicting, stale, or misaddressed reports
  are refused without being recorded, and conflicting reports for
  one attempt in one poll resolve `Failed` first. Intake order is
  fixed by the loop, independent of delivery order. Delivery is
  at-least-once: the transport retains every report until the loop
  acknowledges it after the intake judgement is durably persisted,
  so a crash between polling and persisting redelivers instead of
  losing the report.
- Retry policy (`RetryPolicy`) is owned by the loop: a failed job
  re-enters the graph until its total attempt cap is used, then its
  outcome is terminal `Failed` and dependents stay in
  `failed_dependencies`. A worker holding an in-flight assignment
  counts as busy for this loop whatever the caller reports. A
  stuck assignment is the caller's lease-expiry call:
  `abandon_in_flight` settles that attempt as failed under the
  same cap, frees the worker, and lets the next step dispatch the
  next attempt; the holder's late report then deduplicates or is
  refused as a conflicting replay.
- The publish hook judges the caller's candidate set against the
  last confirmed publish set. The baseline advances only when the
  caller confirms with `mark_published`, so an interrupted publish
  re-decides `Publish` instead of skipping. The confirmed set is
  trusted as-is; confirming a set for a different target makes
  later candidates for the old target fail until re-marked.
- `MemoryStore` and `MemoryTransport` are in-memory trait
  implementations for tests and single-process callers.
- `FileStateStore` persists state as JSON with atomic replace,
  file and directory sync, restricted permissions, bounded reads,
  and corrupt or inconsistent state refused untouched.
  `DirectoryWorkerTransport` durably delivers assignment files,
  retains outcome files until acknowledgement after persisted
  intake, quarantines malformed outcome files with bytes preserved,
  and `WorkerDirectory` is the worker side of the same protocol.
  `ServiceDriver` owns cadence, stop conditions, worker and publish
  hooks, and confirms the publish baseline only after the publish
  hook succeeds.
## Publisher signing

`sign_publish_set` signs the SHA-256 digest of the canonical
index through a `Signer`; `verify_publish_set` judges a
`SignatureRecord` against a publish set through a `Verifier`.
The concrete custody is `KeyFileSigner` (with `Ed25519FileSigner`
for callers that pin Ed25519), `OpenPgpGpgSigner` for existing
legacy OpenPGP RSA/DSA keys in a GnuPG home, plus `PublicKeyring`:
key files are permission-judged before the key is read, key
generation never overwrites custody, the keyring carries rotation
and revocation, and signing uses the keyring current key. Which
algorithms exist is a code-side allowlist
(`SUPPORTED_KEY_ALGORITHMS`: Ed25519 and legacy OpenPGP
RSA/DSA): entry
validation, verification, key generation, and key-file loading
dispatch per algorithm — the loader on the PKCS#8 OID inside the
file — and an algorithm outside the allowlist fails closed at
every entry point. The stored `public_key` is lowercase hex in
the encoding its algorithm defines (Ed25519: the raw 32-byte key;
legacy OpenPGP: the binary certificate, judged by system
GnuPG), deliberately not SPKI DER: the algorithm is already bound
in the entry and in every signed payload, so an SPKI wrapper
would duplicate that binding in a second place to cross-check,
add an ASN.1 parser to the trust path, and break existing v1
keyring entries. A future algorithm defines its own hex encoding
under its own name inside the same v1 text, so adding one is an
allowlist entry plus dispatch arms, not a format change.
Duplicate key material is judged on the `(algorithm, public_key)`
pair, and current-key signing takes any `Signer` and binds it to
the current entry by id, algorithm, material, and validity
window before signing. The keyring designates a single current
key and produces one record. Legacy OpenPGP signing exists so
a PTF or update for an old distribution is signed in the format
its installed keyring already trusts, with custody staying in
GnuPG and SHA-256 detached signatures verified against the
exported certificate before they are returned; legacy keys are
never generated here. A strict baked-in target policy
(`algorithm_allowed_for_publish_target`, no configuration knob)
allows legacy algorithms only for targets naming themselves
old-distro or PTF (SLE/SLES 11 or 12, Leap 15, PTF); Factory,
Tumbleweed, Leap 16, SLE 16, mixed, and unnamed targets refuse
legacy signing and legacy verification alike, so a legacy
signature cannot be downgraded onto a modern target. Policy
judges the canonical algorithm family
(`SigningAlgorithmFamily`), derived from the reported
algorithm name — a digest suffix does not change the family —
or declared explicitly by an external signer or verifier;
declaring a modern family never overrides a name that spells
a legacy one.
Certificate-internal revocation is absolute: a revoked legacy
signing key verifies nothing, including records claiming a
signing time before the revocation, unlike expiry which is
judged at signing time.
Dual-signing through a rotation
overlap and hybrid post-quantum signing are tracked in
[#486](https://github.com/geckonia/buildcrab/issues/486). The signed payload
binds the key id, the algorithm, the signing time, and the index digest, so a
third party cannot alter those fields or transplant a record
to another key or set. The binding does not prove when signing
happened: the key holder can sign a payload claiming any
`signed_at` inside the validity window at any later time. The
record serializes to a deterministic canonical text
form and parses back strictly: anything not byte-identical to
the canonical form is refused.

Validity and revocation are judged at signing time: a signature
counts when `signed_at` falls inside the key validity window and
before any revocation, bounds included. Signing outside the
window or at/after revocation is refused, and expiry or
revocation after signing does not invalidate the record —
verification takes no current-time input. A revoked-key holder
can backdate `signed_at`, so revocation time records compromise
time and freshness remains consumer policy.

## Boundaries

- Private key material lives only in file-signer memory
  and its permission-restricted file; it is never serialized,
  logged, or carried in errors. External signer services can
  implement the same `Signer`/`Verifier` traits.
- Trusted timestamping and freshness or rollback checks are
  consumer policy; a record proves the key holder signed the
  claimed fields at the claimed signing time.
- Recipe and buildconfig text parsing stays with the backends;
  expansion consumes the typed result, including rich
  dependencies and install requirements.
- Repository-format metadata writers consume `PublishSet` with
  typed per-format inputs; compression and placement of the
  emitted documents belong to the publishing caller.
- One scheduler process owns one state file and transport root.
  The driver cadence and hooks are deployment configuration.
  The `buildcrab-scheduler` binary is that deployment: `serve`
  runs the driver from a JSON config (static directory workers,
  or architecture pools creating one Kubernetes Job per
  assignment) and `worker` runs one assignment's build command
  and reports its outcome. See [`deployment.md`](deployment.md).
- A failed job's dependents do not run. Retrying is the loop's
  bounded policy, not a caller decision per failure.
