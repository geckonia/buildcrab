# Rust build engine replacing obs-build

Design scope only. Modelled semantics execute on every
tuple; unmodelled semantics fail loudly, never silently.
Integration with geectl and OBS is specified in
[`integration.md`](integration.md). Reproducible builds are
specified in [`reproducible-builds.md`](reproducible-builds.md).

## Problem

obs-build predates VMs and containers. Its premise — minimal
container + add deps + build software + return — is buried under
pre-container surface: 14 isolation backends (chroot, kvm, xen,
lxc, ec2, …), 20 recipe formats, 84 distro configs, ~31k lines of
Perl/shell. Consequences:

- Geectl carries ENGINE_PATCHES rewriting obs-build scripts
  in-container because the engine assumes chroot/VM mount
  ownership.
- Build failures surface as shell exit codes and log scraping, not
  structured stages.
- The reachable slice is effectively untested Perl; every change
  is fear, and anchor-line patching breaks on obs-build updates.
- Worker fleet management (VM images, bs_worker hosts) is bespoke
  where Kubernetes is the standard answer.

## Proposal

A Rust engine implementing only the premise, sold as an obs-build
worker-engine replacement — not an OBS backend replacement.
The engine does not schedule, sign, or publish; the scheduler and
publisher implementation is `buildcrab-scheduler`
([`scheduler-publisher.md`](scheduler-publisher.md)) and signing
stays with the signer. bs_worker is the OBS-side engine caller;
geectl is the local caller surface specified in
`integration.md`. What is implemented and what is left
behind as crust is specified below; nothing outside the
implemented set is in scope.

## Deployment model

| Layer | Mechanism |
|---|---|
| OBS services (API, scheduler, signer, publisher) | Helm-deployed |
| Worker fleet | Kubernetes replaces VM fleet management: no VM images, no bespoke worker hosts |
| Per build | One Pod: arch node pool, resource limits, no network, ephemeral storage, Pod security context isolating untrusted source builds |
| Engine | The binary runs as root inside the Pod, unchanged from the design below: root prep, dep install, recipe tool in prepared root, artifact return. `RootExecutor` is the deployment executor; the per-step container executor is a library and test shape only |
| Step containment | The Pod delegates a writable cgroup v2 subtree to the engine (its own cgroup must be writable: systemd `Delegate=yes` locally, a writable cgroup mount in the Pod). Each step then runs in its own child cgroup, placed by the helper before exec, and timeout/finish kills the whole cgroup — a descendant that leaves the process group with `setsid` does not outlive the step. Without delegation the executor contains by process group alone |
| Local builds | podman/docker under geectl; same engine, no cluster |
| Docker/podman recipes | podman/docker build delegated, nested where the recipe requires it |

Kubernetes non-goals — mapped, not magicked:

- Multi-arch: node pools per arch; qemu-user emulation remains
  for cross builds. K8s does not create hardware.
- Exclusive-hardware constraints: node selectors/taints, declared
  per project; not a scheduling guarantee the engine makes.
- Build cache locality: sccache is the cache; Pod placement does
  not promise warm local state.

## Benefits

- Structured failures: typed stages (init/install/scriptlet/build/artifacts)
  instead of parsing Perl log output; geectl and freshcrab get
  machine-readable build verdicts.
- Testability: Rust unit/integration tests with fixtures and a
  corpus compared against stock obs-build, replacing untested Perl.
- Security surface: no shell/Perl script surgery in the build
  root, memory-safe parsing, smaller trusted code in the Pod,
  keys never enter the build environment.
- Determinism: same inputs, same root prep; no distro-config
  drift, no anchor-line patching.
- Speed: single static binary, no Perl startup per stage.
- Maintainability: one language across geectl/freshcrab/engine,
  shared types.
- Fleet: Helm + Kubernetes standard deployment and scaling
  instead of bespoke VM management.
- Adoption: tested, container-native engine.

## Implemented core and remaining scope

The contract, backend plan trait, execution modes, claimed-entry
registry, and engine orchestrator (init, root preparation, install,
scriptlets, build, artifact collection, partial manifest, log, and
timeout) are implemented in `buildcrab-core`. Caller surface
adapters (OBS-compat argv and the JSON info/run/shell argv) are
implemented in the standalone binary. The container isolation
shape is exercised by the live e2e cases; the claimed
entries are reported in engine info. The
table below is remaining scope.

### Engine core

| Piece | What it does |
|---|---|
| Root prep | Container root bind (shared SELinux relabel), fresh devpts and private tmpfs shared memory, empty proc/sys, device subset, hostname, `abuild` user, fixed uid/gid mapping. No host proc/sys/pts/shm binds, no mount-ownership assumptions. |
| Dep install | Backend-owned mechanism inside the prepared root (rpm backend: `rpm --root` preinstall bootstrap `--noscripts`, then one dependency-ordered transaction installing every dependency with scriptlets, like stock obs-build). Preinstall-image tar extraction into fresh root. |
| Macro environment | Backend-owned (rpm backend: `.rpmmacros` from buildconfig `Macros:` verbatim + engine defines — topdir, dist, release, flavor, changelog, sccache). No macro evaluation in Rust. |
| Build invocation | Recipe tool run as `abuild` in root, jobs from host/dispatcher, log streamed with timestamp prefix, `_statistics` emitted. |
| Return | Artifacts collected from root, structured failure stage (init/install/scriptlet/build/artifacts) instead of shell exit codes. |
| Distro config | Typed parser for prjconf-format configs (Macros/Prefer/Substitute/BuildFlags/Release), round-trips all 84 shipped configs as corpus. |
| Isolation | Container only: no network (no host-network mode exists), capabilities dropped, `no-new-privileges`, read-only image rootfs, pids ceiling by default, caller cpu/memory limits, shared SELinux relabel of the root bind, private tmpfs shared memory and fresh devpts, no host proc/sys/pts/shm binds. A step declaring nested user namespaces (flatpak bubblewrap) gets the SELinux label disabled and /proc unmasked for that invocation alone (masks outside /proc stay; docker cannot scope the unmask and refuses nested steps). On OBS, the per-build Pod is the isolation boundary; locally, geectl's podman container. |
| Local mode | Engine runs inside geectl's container as geectl itself; same engine, no separate `build` package. |
| Shell | `shell <request.json> <result.json>` enters a prepared root: fragments run through the root's `/bin/sh` as the build user in the layout build directory, joined with `&&`, on stdin never argv, bounded by the request timeout, stdout/stderr/exit separate in the result. The shell runs as one build step through the in-root executor (proc/sys/dev mounts in a private namespace, chroot, identity drop, process-group and cgroup containment, timeout kill, bounded readers and stdin writer); a denied mount, chroot, or drop refuses by name. No interactive shell; the caller copies the preserved root in, so the shell cannot mutate the preserved tree. |
| Worker mode | Standalone binary under bs_worker, contract below. |
| Observability | Counters and stage timers (`buildcrab-core::metrics`): every stage times itself through one shared helper, events count by backend/result, aggregates render as machine-readable verdict lines. In-memory per invocation; the verdict is the durable record. |
| Benchmarking | Criterion benches for the hot paths, compiled in CI, informational on absolute time: a regression is measured against a baseline, not argued about. |

### Delegation boundaries (never reimplemented)

| Concern | Owner |
|---|---|
| Dependency expansion | Recipe/buildinfo expansion feeds the job graph; `buildcrab-scheduler` solves it; geectl locally |
| Macro expansion, spec parsing | rpmbuild |
| Scriptlet execution | rpm |
| Recipe builds | rpmbuild, flatpak-builder, kiwi-ng, podman/docker build, productcompose tooling |
| Compiler cache | sccache binary |
| Container mechanics | Kubernetes (OBS worker Pods); podman/docker (local geectl builds, docker recipes) |
| Fleet deployment/scaling | Helm + Kubernetes |
| Signing | OBS bs_signer, after worker return; engine never sees keys |
| Publishing decision, publish-set model | `buildcrab-scheduler`; repo-format metadata writers consume the model |
| Scheduling, dispatch, constraints | `buildcrab-scheduler` decision core, service loop, and concrete file deployment (atomic state store, directory worker transport, cadence driver) |
| Source/binary transport, result upload | bs_worker |

### Spec document model boundary

Literal spec grammar is `opensuse-spec-model`: bare-name
classification, macro-construct interior and spans,
definition grammar, rpm-provided macro facts. Line
formation for judgement is the rpm backend scan
(`crates/buildcrab-backends/src/rpm/scan.rs`), one
whole-file pass shared by changelog stamping, the
declaration summary, expected artifacts, and baselibs
validation. It guarantees, per physical line: kind
(normal, comment, `%dnl`, definition, definition
continuation), directive and column-0 section reading,
conditional depth, and per-target hazards for anything
that can introduce a `%changelog` or `%package` section
the literal text does not show — generation by
mechanism, spliced names, includes, tainted
invocations — plus include presence, literal `%package`
header positions (including `%dnl`-consumed ones), and
conditional balance. Consumers refuse or represent from
that result.

The model's document continuation and changelog-section
readings are not adopted; the scan is the final shape
for both. Those readings are literal by design: a glued
`%dnl` records no continuation because consumption
depends on whether the preceding construct expands to
text, conditions are recorded unevaluated, macro bodies
are not registered, and generation, include, and taint
hazards stay with the consumer. The scan's line
formation is exactly that judgement integrated:
definedness-dependent glued `%dnl`, branch-dead
registration suppression, definition-body joining for
taint registration, and side-effect judgement on
consumed lines. Reading continuation standing from the
model would delete none of it and add a second line
enumeration to reconcile where the model declines to
decide. The changelog boundary differs likewise: the
stamp ends the old section at the next real section
header and keeps that section, refuses scan hazards
anywhere in the file, and treats an indented
`%changelog` as body text; the literal section runs to
end of document, accepts an indented spelling as the
directive, and names no generation hazard. Adoption is
revisited only when a model reading guarantees the
scan's judgement inputs — expansion-dependent
consumption, evaluated branch state, registration — and
a differential proves net deletion in the scan or the
stamp. Differential tests pin the current boundary:
agreement where the literal reading decides, divergence
exactly where expansion policy decides.

### Pluggable backends

Recipe formats are backends behind a trait/registry in the core
(`buildcrab-core::backend`): each backend declares its inputs,
dependencies, and outputs in distro-neutral terms, plus typed
auxiliary-package media (source/debug disposition, in medium
order) and repository layering where the format carries them
(`buildcrab-core::declaration`; stock's pseudo-dependency
spelling of unordered repositories is never a dependency name),
and provides a
build plan — install steps, config files, staging, build steps,
and artifact specs — for the engine orchestrator. Execution modes
are engine-root, provider-owns-root, and declaration-less; a mode
the backend does not model refuses at init by name.
All backends live in one `buildcrab-backends` crate, one module
per format; the `buildcrab` crate carries only the CLI. One
backends crate is the cheaper shape: no per-format version
surfaces, and the binary depends on core plus backends only. The core carries no rpm
assumptions — version constraints, architecture names, distro
identifiers, and output kinds are opaque strings the backend owns.
rpm/spec, flatpak, kiwi, docker/podman, preinstallimage, and
productcompose are the OBS-first backends; deb, Arch (PKGBUILD), and
apk plug in through the same trait without core changes. That
pluggability is a requirement, not a nicety: an engine that only
builds rpm will not be picked up by OBS or anyone else. Backends are
not implemented in the core crate. A claimed entry is the tuple
(format, distro, release, arches, mode) plus its
`waived_differences`: intentional divergences from stock
(scheduler incarnation, worker timing and cache state) named
in full, never silently triaged. Reproducibility is the
intended invariant on every tuple, not a per-tuple claim
(see `docs/reproducible-builds.md` for where it is not
yet established). Info output carries
the tuple and waived differences.
Validation runs record nothing in the code: a clean corpus run changes nothing, and a run
that produces a difference opens an issue carrying the
report. A claim also audits the stock login environment: stock obs-build runs
the build tool through `su - <build user>`, so distro build
policy in the root profile (`SUSE_ZNOW`/`SUSE_ASNEEDED` on
openSUSE) is part of the build semantics; a backend whose stock
tool has profile semantics declares `Step::login_shell`, and
executors that cannot source the prepared root's profile refuse
the step instead of sourcing an image or host profile. Each
future claim repeats that audit for its own tool. The core owns the root,
isolation, invocation, and artifact return; distro-specific
environment preparation (dep-install mechanism, macro/config files,
scriptlet handling) is the backend's, declared through the trait —
the core never learns what `rpm --root` or `.rpmmacros` mean.
Declared URL inputs are materialized by the caller before the
request is sent; the engine never fetches, and a backend never
fetches from inside the root. Detection returns a backend
only for a unique match: when several backends claim a recipe, the
ambiguity is surfaced with every claiming backend id and the caller
selects explicitly — the registry never resolves it by registration
or id order, and exact patterns do not outrank another backend's
wildcard.

### Formats

Design scope: the formats the engine models. Which
(format, distro, release, arch) tuples carry parity evidence
is machine-readable in engine info (`buildcrab info`), not
stated here; a format below is modelled semantics, and an
unmodelled shape inside it refuses by name.

- rpm/spec — incl. baselibs, flavors, modulemd sidecar
  (`_modulemd.yml` beside the recipe, stamped into
  `OTHER/_modulemd.yaml` from the built RPMs in stock
  `writemodulemd` rendering shape — document markers,
  template key order, inline lists, folded description;
  a `.pst` sidecar (recorded scope decision: it is the
  production OBS input, so OBS-server module-stream
  builds stay on obs-build until a typed Storable reader
  safe on package-controlled input exists — the only
  Rust candidate, `chrysalis`, is unmaintained and
  aborts on crafted nesting/counts; revisit on a fixed
  release or another maintained reader), a
  non-regular-file sidecar,
  unmodelled document kinds, structural shapes stock
  would mangle, and exotic stream shapes refuse naming
  the construct or field — stock `writemodulemd` stamps
  a missing or punctuated NSVCA identity, an implausible
  arch, and non-mapping profiles/api/
  filter/buildopts sections verbatim, so the engine
  diverges fail-closed there instead of publishing a
  module document no repository metadata can select on;
  the stream arch must name the request arch or a
  modelled baselibs target the request generates, and
  every non-rpm backend refuses a non-empty sidecar by
  name at init/declare/plan instead of dropping the
  artifact stock stamps beside any recipe),
  cross/qemu arch
- flatpak — manifest parse
  (app-id/runtime/sdk), archive-source URL rewrite to local files
  for offline build, runtime/SDK tarball unpack, flatpak-builder +
  build-bundle delegation, single unsigned `.flatpak` bundle
  artifact in `OTHER/`
- kiwi images — narrow core modelled (one appliance
  type or one primary among several, the chosen type's
  stock virtuals `kiwi-image:`/`kiwi-filesystem:`/
  `kiwi-packagemanager:` as dependencies, bootstrap/image
  and matching build-type package sets, delete/uninstall
  removals, arch filters on preferences and packages,
  kiwi-ng delegation over the offline closure; stock
  collects every type's virtuals and ignores build-type
  sets, the engine diverges for its single `--type`
  build; the one modelled repository shape is
  `obsrepositories:/` (the scheduler expands it to the
  project search path; without it the image pool is
  empty); the scheduler `--kiwi-parameter` repository
  wiring (`--ignore-repos` plus staged
  `dir:///./repos/...` rpm-md triples in priority
  order) judges whole in the OBS adapter and the
  backend and carries into the kiwi-ng plan in the
  stock `build-recipe-kiwi` translation shape
  (`--ignore-repos-used-for-build` once, one
  `--add-repo <source>,rpm-md,,<priority>` per
  repository after `--target-dir`), any other kiwi
  parameter refusing by name; product type, other
  repository shapes,
  profiles, containerconfig, include, containers,
  extension, type boot, an optional chosen type, and
  unknown top-level elements refuse by name; a judged
  `container-timestamp`
  buildflag stamps the kiwi-ng `SOURCE_DATE_EPOCH` for
  the docker/oci container types; package-summaries
  enablement, carried as the `package_summaries`
  request field, the staged `repos/.pkgsummaries`
  marker stock judges, or a marker-only
  `--repos-directory`, generates `<stem>.pkgsummaries`
  for the container types by introspecting the saved
  container archive in stock summaries shape, failing
  closed where stock leaves an empty sidecar on
  introspection failure (deliberate divergence,
  named for the comparator as intentional divergence);
  enablement on a non-container type writes no
  sidecar, as stock judges the marker by type.
  SBOM generation is
  modelled: each `sbom:<format>` (spdx/cyclonedx/spdx3,
  sorted unique as stock) generates its sidecar from
  the built image root through the stock
  `generate_sbom` host-side, as stock runs it, with metadata
  vcs/disturl/buildtime stamps; stock copies the
  result beside each bundle `.packages` file under
  that file's stem and silently drops it when the
  bundle carries none; the modelled bundle step
  (`kiwi-ng result bundle` with the scheduler release
  stamp, unbundled result files replaced, the bundle
  changes.xz stock does not export dropped) runs
  before it, and the SBOM step writes beside the
  bundle `.packages` stem, failing closed on a
  missing `.packages` or an empty or failed
  generation instead, and no
  `--dist`/`--configdir` is passed, as stock passes
  none for the non-container types. A container type
  (docker/oci) generates each requested format from
  the saved container archive in the container
  postprocess, beside the archive under its stem
  (`<stem>.docker.spdx.json`, cyclonedx shortened to
  cdx), through `generate_sbom --dist/--configdir/
  --arch` with the metadata buildtime/vcs/disturl
  stamps and `--container-docker-archive` or
  `--container-oci-archive` by archive suffix, as
  stock passes them; the dist/configdir travel as
  the typed `sbom` request field, required for a
  container SBOM request and refused where no
  container generation consumes it, and the OBS
  adapter carries it exactly for the container
  types. Container postprocess is modelled for the
  docker/oci types in stock
  `postprocess_kiwi_containers` shape: a step after
  kiwi-ng uncompresses each bundle container archive
  (`.docker.tar.xz`/`.oci.tar.xz` to `.docker.tar`/
  `.oci.tar`, regenerating the `.sha256` beside the
  uncompressed name when the compressed sidecar
  exists, removing the compressed pair) and writes
  `<stem>.docker.containerinfo`/
  `<stem>.oci.containerinfo` in stock
  `Build::Kiwi::showcontainerinfo` shape (image name,
  first-preferences version, scheduler release,
  `OBS-Milestone`/`OBS-Imagerepo` comment fields,
  disturl/buildtime stamps, archive file name; tags
  ride only from containerconfig and the profile
  append only from profiles, both refused, and an
  `OBS-Profiles` comment on a container type refuses
  by name), before the summaries introspection pairs
  the uncompressed archive. Deliberate divergences,
  stock fail-open: stock silently removes an
  empty/failed containerinfo and succeeds, and
  succeeds with no container archive at all; the
  modelled step fails closed on a missing, empty,
  duplicated, or unmodelled-name archive, a
  pre-existing containerinfo or SBOM sidecar, a
  missing `generate_sbom`, and any
  uncompress/sha256/containerinfo/SBOM generation
  failure, empty SBOM included (stock deletes an
  empty or failed container SBOM result and
  succeeds); a failed step removes the containerinfo
  and SBOM sidecars it already wrote.
- docker/podman container recipes — narrow core modelled
  (single-stage `FROM scratch` or `FROM <image>` with
  build tags; the base image loads offline from the one
  staged noinstall archive dependency, podman build and
  save/push (OCI archive)
  `--pull=never` with the stock format/squash defaults
  pinned (`--format docker`, `--layers=false`;
  `container-build-format:oci`, `#!NoSquash`, and a
  non-gzip `container-compression-format` OCI archive
  judged whole, garbage values refusing instead of
  stock silently ignoring them), stock-stem `<stem>.tar` beside a
  `<stem>.containerinfo` sidecar in stock shape
  (BuildName/BuildVersion/Milestone/BuildTag plus
  scheduler release and metadata buildtime/disturl,
  the disturl also stamped as the
  `org.openbuildservice.disturl` image label stock
  appends, tag placeholders expanded as stock
  expands them);
  multi-stage, digest/port bases, remote assets, OBS
  repositories, and other `#!` directives except
  `#!NoSquash` and `#!SbomNoFilesGeneration` refuse
  by name;
  containerinfo repos/base-registry fields ride
  from the typed base-container annotation in request
  metadata (stock `containers/annotation`, numeric
  repo priorities, registry fields only with a base
  container and refused beside `FROM scratch` instead
  of stock's silent drop; a query/fragment repo URL
  and a registry refname naming another image than the
  `FROM` base refuse instead of stock rendering caller
  metadata verbatim into the published sidecar) while
  recipe repositories refuse with the offline build.
  Build arguments are modelled: each
  `dockerarg:NAME=value` passes as `--build-arg` in
  config order, then `BUILD_FLAVOR=<flavor>` stamps
  a flavour build as stock appends it (duplicate
  build-args last-wins); a malformed dockerarg stock
  silently drops refuses by name instead, a
  deliberate fail-closed divergence. `FROM`
  expansion judges as stock parse does: a pre-`FROM`
  `ARG` takes the dockerarg value over its default
  and `$NAME`/`${NAME}`/`${NAME:-word}`/
  `${NAME:+word}` expand from it, while an
  undeclared, valueless, or empty-valued variable
  stock expands to empty (declaring a `:latest`
  base) refuses naming it, a same-line `ARG`
  cross-reference stock pre-expands against prior
  variables refuses, and a `$` in `#!BuildTag:`
  refuses because stock never expands tags. The
  `.packages` sidecar always generates by
  introspecting the saved archive (skopeo through
  its transport -- `docker-archive`, or
  `oci-archive` beside a non-gzip compression as
  stock passes `--$archive_format` -- then umoci
  unpack, stock `rpm -qa` query format),
  `.basepackages` from the staged base archive
  (staying `docker-archive`, as stock saves the base
  container plain), and
  `.pkgsummaries` under package-summaries
  enablement (the `package_summaries` request field
  or the staged `repos/.pkgsummaries` marker); the
  stock introspection script exits 0
  with an empty sidecar when its tools are missing,
  so the modelled step fails closed instead, and
  the `repos/UPLOAD/packages` copy shape refuses.
  Stock introspects as root; the modelled step is
  a build-user step, unpacking rootless and
  chrooting the image rpm inside a nested user
  namespace declared on the step, with sys_chroot
  declared beside it so the container executor
  scopes CAP_SYS_CHROOT to that invocation (its
  cap-drop=ALL seccomp profile gates the chroot
  syscall even in the nested namespace).
  SBOM generation is modelled: each
  `sbom:<format>` (spdx/cyclonedx/spdx3, sorted
  unique as stock) generates its sidecar through
  the stock `generate_sbom` with the request's
  dist/configdir passed as stock
  `--dist`/`--configdir` beside `--arch`, the
  metadata vcs/disturl/buildtime stamps, and the
  archive flag matching the saved archive
  (`--container-oci-archive` beside a non-gzip
  compression, as stock switches it); a
  requested format with no dist/configdir refuses
  by name and a generation failure fails the build,
  as stock. Stock removes an empty result and
  succeeds, shipping no SBOM for a requested
  format; that fail-open shape diverges fail-closed
  here: an empty result fails the step naming the
  format and the artifact is required. Generation runs
  host-side, as stock runs it: the step declares host
  execution, so the tool and the named dist config are
  host inputs while the archive and sidecars are root
  files. A judged
  `container-timestamp` buildflag (numeric epoch,
  `source_date_epoch` through the typed request field /
  build-environment epoch, or `scm` through the sources
  `_scmsync.obsinfo` mtime) stamps podman
  `--timestamp=<epoch>`, garbage and a missing named
  input refusing instead of stock warn-and-continue.
  A declared `source_date_epoch` arms the reproducible
  profile: the timestamp stamps the declared epoch,
  plan steps carry the canonical environment plus
  `GOMAXPROCS=1` (the build step dropping the epoch
  podman refuses beside `--timestamp`), the profile
  reaches recipe `RUN` through `--env` stamps — the
  final image config carrying it in `Env`, diverging
  from stock — with declared `ENV`/`ARG`/`dockerarg:`
  carriers naming canonical keys judged against it,
  and the saved archive pins before sidecar
  introspection (OCI wrapper writer-retarred sorted,
  owner-zeroed, epoch-stamped; gzip archive file mode
  and mtime pinned).
  `Dockerfile.<flavor>` detection
  with the flavour judged against the variant, a
  flavour recipe without its variant refusing;
  package-summaries enablement, carried as the
  `package_summaries` request field, the staged
  `repos/.pkgsummaries` marker, or a marker-only
  `--repos-directory`, generates the sidecar above,
  and the field refuses on every backend but docker
  (generating) and kiwi (refusing by name))
- preinstallimage — narrow core modelled
  (`Name:`/`BuildRequires:`/`#!BuildIgnore:` with the
  stock keyword casing, comma tokenisation, and alias
  lines, version constraints and rich dependencies
  declared, arch/project qualifiers and scheduler
  directives refusing by name;
  uncompressed root tar over the stock top-level set,
  `<hdrmd5>  <package>` info lines from the
  solver-recorded header digests, and stock-shape
  compression (`zstd -19` when the root closure
  carries zstd, gzip otherwise, to the stock
  `preinstallimage.tar.zst`/`preinstallimage.tar.gz`
  name; neither tool fails closed).)
- productcompose — narrow core modelled
  (name/version/architectures/packagesets/content/unpack
  with flavor/architecture-filtered set resolution,
  flavors selected by variant, milestone stamping,
  iso/baseiso with the baseiso dependency and root step,
  qualified packageset references resolving under their
  architecture/flavor overrides, edition/update/
  product_directory_name/version_from_package as
  composer-delegated identity keys with flavor
  overrides, repodata/installcheck as
  composer-delegated tree keys with truthy-only
  flavor overrides (a repodata outside
  all/split and an installcheck entry other
  than ignore_errors refuse by name in the
  global value and every flavor, unselected
  included), top-level bcntsynctag as scheduler
  sync metadata (a bare tag reads as unset; an
  empty or flavor tag refuses), build_options as
  composer-delegated options with selected-flavor
  append and sequential remove_build_options (the
  OBS_unordered_product_repos switch declaring
  unordered repository layering typed on the
  declaration instead of as stock's
  pseudo-dependency, with a flavor-only statement
  of the switch and a flavor remove of the global
  switch refusing by name as the scheduler parser
  silently drops both, an option outside the
  composer schema in the global value or any
  flavor, a bare global or selected-flavor list, a
  top-level remove, and a flavor remove of an
  unset option refusing by name), source and
  debug medium dispositions declaring typed on the
  declaration in medium order (the scheduler
  supplies the auxiliary packages unless the
  global value is drop, the composer merges a
  truthy flavor value and links include into the
  main medium, split into its own medium, and drop
  or an unstated value nowhere, so unstated and
  flavor-drop-over-supplying-global declare
  supplied-unlinked, a flavor include/split over a
  global drop refuses, and a disposition outside
  drop/include/split in the global value or any
  flavor refuses), top-level
  scc as composer-carried product metadata and a
  packageset supportstatus in the composer
  l3/l2/acc/unsupported vocabulary (an scc
  outside the composer schema in the global value
  or any flavor, a selected-flavor scc the
  composer never merges, and a supportstatus
  outside that vocabulary refuse by name),
  constrained package specs declaring name with
  constraint (a constrained sub/intersect entry
  the scheduler resolves by name while the
  composer resolves by version refuses by name; a
  bare or byte-identical entry resolves the same
  in both), a stated product_compose_schema
  outside 0.1/0.2 refusing by name with the
  schema-0.0 packages/unpack_packages shape, a
  missing schema or vendor and an empty vendor
  refusing by name, the support-status override
  file and the updateinfo from/id-prefix keys as
  composer-delegated keys with their flavor merge
  rules (a non-string value in the global value
  or any flavor, an override path escaping the
  recipe directory, a null or regex-shaped id
  prefix, an empty updateinfo from, and a stated
  top-level block_updates_under_embargo key,
  which the composer never reads, refuse by
  name), product-composer delegation;
  dotted flavors, empty or dotted qualified
  flavors, non-scheduler architecture names,
  malformed qualifiers and other keys refuse by
  name)

The corpus harness compares each format against stock
obs-build — exit stage, artifact list, `rpm -qp` metadata
minus buildhost/time, payload lists, `_statistics` shape;
flatpak: bundle metadata + payload lists + naming. A clean
run records nothing; a difference opens an issue.

### Distros

| Status | Distros |
|---|---|
| Design-scope build targets | Tumbleweed, Leap 16.x, SLFO, SLE 15.7, Debian 13/unstable, Fedora, Arch, Alpine, Amazon Linux 2023 |
| Parse-but-unsupported | Remaining shipped configs — parser round-trips them, build target refused loudly |

Parity evidence per tuple is reported machine-readably by
engine info; this table is design scope only.

Distro support is data-driven: configs are parsed as data, support
is expressed as config data plus declared backend capabilities, and
no code branch is keyed by distro or release name. The parser and
backends carry no assumption that only current configs exist; a
config requiring an undeclared capability is refused at the init
stage, naming the capability.

### Worker contract

- bs_worker subprocess contract byte-compatible: argv, root layout
  (collection `TOPDIR/{SOURCES,OTHER,RPMS,SRPMS}`; rpmbuild itself
  runs in the stock topdir under the build user's home and its
  artifacts stage into TOPDIR), log shape, `_statistics`,
  exit semantics.
- Worker-grade: untrusted-source isolation, multi-arch native
  (x86_64/aarch64/ppc64le/s390x/riscv64) + qemu-user emulation,
  dispatcher constraints (jobs/disk/memory), `_buildenv`/`_buildinfo`
  artifacts, baselibs/flavor builds and the modulemd
  sidecar stamp.
- Fallback to obs-build is an explicit per-project/worker flag,
  visible in logs. No silent fallback inside the engine.

## Left behind as crust

| Crust | Reason |
|---|---|
| 13 of 14 isolation backends: kvm, zvm, qemu, openstack, ec2, lxc, xen, pvm, emulator, docker, nspawn, uml, chroot-as-default | Pre-container surface. Isolation is container-only; fleet management is Kubernetes' job. Deleted, not ported. |
| Bespoke worker VM images/hosts | Helm + Kubernetes deploy and scale the fleet. |
| ENGINE_PATCHES (bind-mount fallbacks patching obs-build scripts in-container) | Exists only because obs-build assumes chroot/VM mount ownership. Designed out by bind-only root prep. |
| `build` package install inside geectl container | Engine is geectl itself locally / standalone binary on workers. No distro-version drift, no script patching. |
| Icecream / distributed compile | sccache only. |
| Formats with no backend slot: snapcraft, appimage, helm, mkosi, livebuild, collax, fissile, mock, debootstrap, simpleimage | No backend slot, no claim. deb/dsc, Arch, and apk are backend slots (pluggable trait/registry); every other format enters scope only when a real instance asks. |
| Historical distro configs as build targets (majority of 84 configs, ~63k lines) | Parser corpus data only. A build-target claim is expressed as config data and declared backend capabilities, not release-specific code paths. Only unmodelled semantics refuse, by name. |
| `Build/*.pm` solver/format library server-side (11,260 lines: Rpm.pm expansion, repo metadata writers, Modulemd, etc.) | The decision core (job graph, dispatch, publish set) is `buildcrab-scheduler`. Recipe/buildinfo expansion and repo-format metadata writers consume it; the worker-side `writemodulemd` stamp over a `_modulemd.*` sidecar is engine scope and modelled in the rpm backend; a `.pst` sidecar refuses by recorded scope decision (no safe typed Storable reader). |
| OBS backend: bs_srcserver, bs_repserver, bs_warden, bs_signer, frontend | Untouched. Engine replaces only what bs_worker invokes; scheduler/dispatch/publisher decisions are `buildcrab-scheduler`. |
| Signing in engine | Keys never enter the build root; bs_signer signs after return. The `--signdummy` local stub is modelled in the OBS adapter: the dummy `sign` program is planted in the root before the first build step, as stock, so product builds produce the dummy signature shape the signer later replaces. |
| Ostree repo publishing, signed flatpak bundles | Current obs-build behaviour is unsigned bundle, ostree repo discarded. Parity scope; differentiator only if a real instance asks. |
| Non-archive flatpak sources (git/dir/patch/script) | Matched for parity; extension requires an explicit scope change, never silent. |
| Repo metadata generation in engine (Rpmmd/Zypp/Susetags/Debrepo/Archrepo/Apkrepo) | Publisher scope, not engine scope. Engine returns artifacts; format writers consume the `buildcrab-scheduler` publish set. |
| Hand-rolled parsing of YAML/JSON/manifests | Dedicated libraries (serde_yaml/serde_json). |
