# Reproducible builds

Reproducibility is the intended invariant on every tuple
the engine builds: identical declared inputs produce
hash-exact artifacts, with ambient inputs faked or
scrubbed by the canonical environment below. It is engine
behaviour, not a per-tuple claim: engine info carries no
reproducibility axis, and no tuple needs a validation run
before the behaviour applies. That invariant is not yet
established everywhere it applies: where a backend tool
writes bytes inside its artifacts — productcompose tree,
iso, and report contents, kiwi archive-internal bytes —
the profile pins the modelled shapes to the epoch and
refuses an unmodelled shape by name instead of passing
bytes that can still vary with a tool-internal timestamp
or ordering the environment and umask do not reach. Such
a shape is a gap to fix as found, not a bound on the
invariant and not a reason to gate the tuple. The core surface is
`buildcrab-core::reproducible`; the rpm, deb, arch, apk,
flatpak, preinstallimage, productcompose, and kiwi
backends consume it as a profile (below). Where stock
suse-build output is not reproducible, buildcrab
diverges deliberately to the reproducible behaviour and
names the difference in `waived_differences`; matching
stock non-reproducibility is not a parity goal. A
nondeterminism gap found anywhere is fixed as found.

## Definitions

- Declared inputs: source tree and revision, build-environment
  closure, release string, build counter, base-image digest,
  milestone, tool and compressor versions, and the
  reproducibility profile. Everything else is ambient and is
  faked or scrubbed.
- Hash-exact: identical declared inputs produce byte-identical
  unsigned artifacts across a second run under a perturbed
  outer environment (wall time, hostname, build path, uid, gid,
  username, umask, timezone, locale, CPU count, directory
  order, `HOME`, `TMPDIR`, junk environment) compared with zero
  normalization.
- Only artifacts are hashed. Logs, `_statistics`, and
  `_buildenv`/`_buildinfo` are run records, reported
  separately, never normalized into an artifact hash.
- The hash boundary is the unsigned artifact. Signing is a
  post-step and never feeds back; signed forms are outside the
  boundary. In-payload signing is a separate class.

## Canonical environment

One `SOURCE_DATE_EPOCH`, always set, derived from declared
inputs only: latest changelog entry epoch, else source-control
commit time, else a directly declared epoch, else the fixed
fallback `315532800`. Present inputs that disagree refuse
(precedence names the recorded source when present inputs
agree; it never picks a winner between differing epochs); a
derived epoch in the future refuses; wall clock and checkout
mtimes are never inputs. A backend profile that counts
rebuilds into the epoch adds the build counter, itself a
declared input, and records it in the derivation.

The canonical environment is fixed: hostname `reproducible`,
user `abuild` (uid/gid 1000), `HOME=/home/abuild`, build path
`/home/abuild/build`, `TZ=UTC`, `LC_ALL=C.UTF-8`, umask `022`,
`HOST=reproducible`, `PYTHONHASHSEED=0`,
`PYTHONDONTWRITEBYTECODE=1` (bytecode caches embed source
mtimes), `PERL_HASH_SEED=0`, `PERL_PERTURB_KEYS=0`,
`ZERO_AR_DATE=1`, fixed `PATH` and `TMPDIR`. Scrubbing an
outer environment keeps nothing ambient, including canonical
keys carrying non-canonical values. A proposed environment
that differs from the canonical profile is a profile override:
the result is stamped not-reproducible, never silently passed.
Payload mtimes clamp to the epoch, older intentional mtimes
preserved; generated metadata timestamps equal the epoch.
Directory entries, archive members, and artifact lists sort
bytewise. Identifiers are derived from namespace, label,
epoch, and input hash, never zeroed and never random.

## Bound

Canonical identity plus detection is the bound.
Metadata and epoch-aware or careless software are covered by
the canonical environment and deterministic writers. A recipe
embedding wall time, randomness, or a fresh UUID into payload
content cannot be post-normalized semantically, and
cryptographic randomness is never faked. Such escapes fail the
perturbed-rerun gate or go through the escape hatch; they are
never comparator-normalized. Clock virtualization is not part
of the bound. The gate detects only differences the chosen
perturbations trigger in the compared outputs; a clean rerun
does not establish that every source of variation would be
detected.

## Hash manifest

Two documents per build. The repro manifest is deterministic
and canonical, with no ambient timestamps or host values:
schema version, backend, declared-input hash, epoch and
derivation, canonical environment, tool and compressor
versions, backend profile values, and per-artifact path, SHA-256, size, role,
reproducibility class, exclusions, and sub-hashes. The run
record carries ambient detail for debugging and is never
hashed.

Reproducibility class is `exact`, `exact-unsigned`, or `none`
through the escape hatch. The escape hatch requires a reason
(`crypto-random`, `signing-key`, `mount-populated-fs`,
`upstream-tool-nondet`) and a linked tracking issue, stamped
into the manifest so consumers can refuse or warn. An exact
class with exclusions refuses; a `none` class without a
linked issue (`#<number>` or an https URL) refuses. Unknown backend or format shapes refuse
by name; a newly found nondeterminism source is faked,
hatched, or fixed as found.

## Verification

Two gates, kept separate:

- Repro gate: perturbed-environment rerun, byte-identical
  manifest, zero normalization. Failure names the first
  differing artifact. Parity waivers never apply here.
- Parity gate: the dual-run comparator. Hash comparison only
  under matched profiles (macros, epoch derivation including
  counter, compression and thread settings, debuginfo macros,
  signatures stripped); otherwise semantic comparison with the
  explicit waiver allowlist, minimal and shrinking.

Adversarial fixtures embed wall time, hostname, randomness,
fresh UUIDs, directory order, umask-created files, and
locale-sorted lists, and assert each shape is faked to
identical output or detected by the gate. Writer-level unit
tests and one tiny synthetic fixture per backend run in the
dev loop; the corpus tiers carry the stock comparison and
perturbed rerun per case on demand.

The corpus repro gate is `run-harness.sh <smoke|full>
<backend> repro` with a declared `FIXTURE_REPRO_EPOCH`:
the engine arm reruns under a perturbed outer environment
(timezone, locale, `TMPDIR`, umask, junk environment,
`HOME`, CPU affinity pinned so the CPU count differs,
worker build-root path, statedir/build symlink creation
order, worker hostname, build uid/gid, payload
directory order, later wall time)
and
`repro-gate.py` requires the
byte-identical artifact manifest, naming the first
differing artifact; an unperturbed rerun, a differing
declared epoch/profile, or a malformed capture refuses.
The build uid/gid perturbs through the capture shim,
which rewrites the engine argv `--uid` on well-formed
build invocations only (baseline 399:399, the abuild
identity, perturbed 1000:1000; `--norootforbuild`
stripped so the pair is not refused as disagreeing,
lifecycle and every other shape delegated verbatim,
both argv shapes recorded). The declared pair is not
taken on assertion: the driver verifies every build
capture's delegated argv carries exactly that pair on
every `--uid` token and no `--norootforbuild` outside
a `--kiwi-parameter` value, failing the package in
that arm otherwise. The
worker id is held stable across arms so the perturbed
hostname leaves no stale registration, and worker-entry
verifies the container hostname with `uname -n` before
setup. Payload directory order inside the build root
perturbs through the engine executor, in the harness
build only (`--features obs-harness`; the default
binary refuses the request):
`BUILDCRAB_PAYLOAD_DIR_ORDER=reverse` (baseline
`stock`) recreates every payload directory's entries
in reverse readdir order before the first build step,
preserving contents and directory timestamps, never
following symlinks or descending into mount crossings
or the root `dev`/`proc`/`sys`, and refusing the
build step when no directory actually reorders. The
declared value is not taken on assertion either: the
driver verifies every build capture's recorded
environment carries exactly that value, failing the
package in that arm otherwise. The dual-run comparator
shrinks its rpm buildhost/buildtime and payload-mtime
waivers only under the same declaration in dual mode:
`BUILDHOST` must be `reproducible`, `BUILDTIME` the
declared epoch, binary payload mtimes no later than
epoch+1, all exact across arms. Without the declaration
the waivers stay.

## Backend profiles

Each backend profile records its macros, epoch derivation,
counter handling, compression type and level with thread
settings pinned, and tool versions in the manifest. The
engine sets the profile itself instead of trusting project
configuration to carry it. Payload files are never silently
post-processed to force reproducibility; the environment is
fixed and the package is flagged. Writer-owned formats sort
and clamp archive members with numeric owners and
deterministic compression. Mount-populated filesystem images
are not bit-identical under an epoch alone and refuse by name
or go through the escape hatch; offline-populated image types
are the reproducible shape.

The rpm, arch, apk, flatpak, preinstallimage,
productcompose, and kiwi profiles arm on a
declared `source_date_epoch` (the adapter derives it
from the latest changelog entry; the backend invents no
epoch). The deb profile arms on every
engine-root build: a deb source always carries a
`debian/changelog`, and its latest entry is the epoch.
Build steps then carry the canonical build environment
(epoch, `TZ=UTC`, `LC_ALL=C.UTF-8`, hostname
`reproducible`, hash seeds); identity and path variables
stay executor-owned.

- rpm: the engine defines `want_reproducible_builds`,
  `source_date_epoch_from_changelog`,
  `clamp_mtime_to_source_date_epoch`,
  `build_mtime_policy`, `use_source_date_epoch_as_buildtime`,
  and `_buildhost reproducible` itself, stamps
  `SOURCE_DATE_EPOCH_MTIME` at epoch+1 beside the epoch, and
  strips payload compression thread flags at the same type
  and level, and pins the declared epoch as the
  `source_date_epoch` macro. Every step in the rpm plan
  carries the canonical epoch environment (the closure
  install steps, under the canonical umask) or that
  environment plus `SOURCE_DATE_EPOCH_MTIME` (rpmbuild,
  baselibs generation, the genbuildreqs probe, the
  rpmcrab log capture, the modulemd stamp, and the
  finalize-system / post-mkbaselibs-checks /
  post-build-checks hook steps), so no stock script or
  check stamps ambient time,
  hostname, or locale into the root or the artifact list;
  the writer-owned artifacts stamped directly
  (`OTHER/_generated_buildreqs`,
  `OTHER/rpmlint.log`, `OTHER/_modulemd.yaml`)
  pin mode 0644 and, under the epoch, the epoch+1 mtime
  clamp instead of ambient umask and wall time. Distro,
  caller, or recipe
  values that undefine a profile macro or set it to a
  non-profile value refuse naming the macro; a value
  already carrying the profile semantics passes (an rpm-true
  boolean spelling — `Y`/`yes` in any case or a nonzero
  number rpm reads as true (rpm parses numbers base 0, so
  a leading zero makes the value octal and `08`/`09`/`018`
  read as false), so the openSUSE `Y` and Fedora-style `1`
  spellings both judge true while `true`/`on` read false
  in rpm — or
  `build_mtime_policy clamp_to_buildtime`, the stock
  openSUSE value, which clamps to the package build time
  the profile forces to the declared epoch, the same
  threshold as `clamp_to_source_date_epoch`). A manual
  `_buildtime` override inconsistent with the declared
  epoch refuses the same way, as do
  a native-CPU flag (`-march=native`, `-mtune=native`,
  `-mcpu=native`) in the distro optflags setting or in any
  distro, caller, or recipe macro definition under any
  name, and an expansion-valued CPU flag (`-march=%{cpu}`
  or unbraced `-march=%cpu`, likewise `-mtune=`/`-mcpu=`)
  in the distro optflags setting or any such definition,
  so expanding another macro into `optflags` cannot
  smuggle a native baseline
  (other expansions pass when no walked definition carries
  a native or expansion-valued CPU flag: a recipe `optflags`
  self-reference appending a fixed baseline and the stock
  distro `%{?_lto_cflags}` reference are legitimate), a
  threaded recipe payload definition (a spec definition
  wins at parse, so it cannot be stripped in
  rpmmacros), a threaded payload shape that cannot be
  pinned, and a `source_date_epoch` or `_buildtime` macro
  definition inconsistent with the declared epoch from any
  source; a consistent definition passes. Debuginfo macros come from
  distro configuration, never invented.
- deb: build steps assert the dpkg-buildflags reproducible
  area (`timeless`, `fixfilepath`, `fixdebugpath`) through
  `DEB_BUILD_MAINT_OPTIONS` and pin `DPKG_DEB_THREADS_MAX`
  to one. The epoch is the final `debian/changelog`
  latest-entry timestamp, derived in the root with
  dpkg's own parser on the `dpkg-buildpackage`,
  debtransform, build-script, and baselibs steps alike,
  so the control tree, `debian.changelog` overlay,
  generated `.changes`, and archive-carried forms (`.dsc`
  tarballs, diff, bundle, obscpio overlay, transform
  archive) all derive from the changelog the build
  actually uses; a declared epoch disagreeing with it
  refuses instead of picking a winner, and the
  debtransform fake entry dates at the epoch. The
  canonical umask pins on the extraction, transform,
  obscpio overlay, stamp, origtar, build, and baselibs
  steps, so the regenerated source tarball member
  modes follow the profile, not the ambient umask.
  Every tar the debtransform step writes (the quilt
  debian tarball, the zip-converted orig tarball)
  clamps member mtimes to the epoch, older member
  mtimes preserved; a tarball converted from another
  tar form keeps its input members as they arrived.
  dpkg-genbuildinfo stamps wall-clock `Build-Date`
  regardless of `SOURCE_DATE_EPOCH`, so a pin step after
  the build rewrites it to the epoch and recomputes the
  `.changes` checksum rows naming the `.buildinfo`;
  exactly one regular pair, one canonical RFC 2822
  `Build-Date`, an `Environment` epoch row equal to the
  derived epoch, and one buildinfo row in every present
  modelled checksum field (`Checksums-Sha1` optional
  but complete, any other `Checksums-*` unmodelled) are
  the modelled shape; anything else refuses naming it
  and rewrites neither file. Provider-owns-root mode
  refuses a declared epoch, since sbuild derives its own
  and would drop it.
- arch: the canonical environment travels on every makepkg
  step (prepare, build, allsource), so makepkg unifies
  source and package file times and `.PKGINFO` builddate
  on the declared epoch instead of its start date. The
  generated `makepkg.conf` keeps the fixed or declared
  `PACKAGER` identity and, under the profile, re-asserts
  `export SOURCE_DATE_EPOCH=<declared epoch>` beside
  single-threaded compressor lines (`gzip -c -f -n`,
  `xz -c -z --threads=1 -`, `zstd -c -T1 --ultra -20 -`)
  after sourcing the root configuration, so neither a root
  epoch assignment nor the stock threaded zstd line can
  override the profile or make package bytes depend on
  the CPU count. Provider-owns-root mode refuses a
  declared epoch: makechrootpkg passes the epoch itself
  through, but the canonical environment and compressor
  profile have no spelling inside its chroot.
- apk: the canonical environment and the fixed packager
  identity (`buildcrab <abuild@buildcrab>`) travel on the
  abuild step, so `.PKGINFO` builddate derives from the
  declared epoch (winning over abuild's git-commit and
  `APKBUILD`-mtime derivations) and `packager` is the
  fixed identity. The ephemeral signing key and its
  `.SIGN` member stay outside the unsigned boundary.
  Provider-owns-root mode refuses a declared epoch:
  abuild rootbld constructs the chroot environment
  itself. Stock abuild reads its configuration files
  (the default configuration, `/etc/abuild.conf`, the
  user configuration, and an aports `.abuild` file)
  after the step environment, so an assignment there
  wins over the stamped profile values, and it prefers
  `pigz` over `gzip` when the root carries it, while
  pigz threads over every online processor with no
  environment spelling for its process count. The one
  exception is `PACKAGER`: stock `readconfig` restores
  the environment value after the configuration
  sequence, so an assignment there never wins over the
  stamped identity. A record step between keygen and
  abuild statically scans the configuration files for
  assignments naming profile keys and refuses a
  value disagreeing with the stamped one, an unjudged
  (skipped) configuration, or `pigz` presence in the
  root, naming the shape; agreeing assignments record
  as a machine JSON record and abuild runs on the
  stamped epoch and compressor. The scan does not
  evaluate conditional or indirect shell assignments,
  `PATH`/function compressor shapes, or aports
  derivation.

- docker: a declared `source_date_epoch` arms the
  profile with or without the `container-timestamp`
  buildflag: podman `--timestamp=<declared epoch>`
  stamps, every plan step (load, save/push, archive
  pin, packages, SBOM) carries the canonical build
  environment plus `GOMAXPROCS=1` (podman spells no
  compression thread option; the Go compression
  writers follow the scheduler count), and the
  containerinfo and SBOM buildtime stamps are the
  judged epoch instead of wall time or a differing
  metadata stamp. A flag naming a different epoch
  refuses. The build step environment drops
  `SOURCE_DATE_EPOCH`, which podman refuses beside
  `--timestamp` as ambiguous, and the canonical
  profile reaches the recipe `RUN` environment through
  podman `--env` stamps, the carrier that reaches
  `RUN` and instruction expansion over base-image
  `ENV` and `ARG` defaults; the final image config
  therefore carries the profile in its `Env`, a
  deliberate divergence from the stock recipe/base
  shape that leaves `RUN` ambient-shaped. A declared
  carrier naming a canonical key with a non-profile
  value — recipe `ENV`, `ARG` default, or
  `dockerarg:` — refuses instead of being silently
  overridden, an expansion-valued canonical carrier
  fails closed unjudged, and a `dockerarg:` naming
  `SOURCE_DATE_EPOCH` beside a stamped timestamp
  refuses as the podman ambiguity it is. After the
  save/push step the archive pins before the sidecars
  introspect it: a non-gzip OCI archive is
  writer-retarred with member order sorted, owners
  zeroed, modes pinned, and member mtimes stamped at
  the epoch, its member shape judged whole and GNU
  tar required, because the podman push stamps wrapper
  mtimes with wall time and ignores
  `SOURCE_DATE_EPOCH`; a gzip docker archive, whose
  save zeroes member mtimes, pins only the archive
  file mode and mtime, as the OCI archive file does
  beside its retar. A symlinked, non-regular, or
  hardlinked archive, and an OCI wrapper that cannot
  retar, refuse by name under the declared epoch
  instead of publishing the wrapper unpinned. The bound is the recipe's own
  command shape (a valueless predefined proxy `ARG`,
  which takes the host value into `RUN`, refuses as an
  unjudged host transfer): a `RUN` line assigning its own
  environment, and identity/path defaults (`HOME`,
  `PATH`, the UTS hostname) the base image and
  executor declare, stay declared-input-shaped,
  detected by the perturbed-rerun gate only when the
  chosen perturbations trigger it in the compared
  outputs.

- flatpak: the builder argv carries
  `--override-source-date-epoch=<declared epoch>`,
  replacing the builder default epoch (the manifest
  file's modification time before flatpak-builder 1.5,
  the fixed epoch 1321009871 since; an override of 0
  disables the epoch in the build environment, a shape
  the request contract already refuses) and
  `--disable-cache`, so no cached module result from an
  earlier build is reused; clean steps remove the
  OSTree repository and the builder state directory
  before the builder runs, so a reused root carries no
  parent commit into the export and no earlier builder
  state is read back, running as the builder does (as
  root in the rpm-closure shape); an undeclared job
  count pins to `--jobs=1` instead of following the
  CPU count; and the builder and bundle steps carry
  the canonical build environment in both execution
  modes, as do the rpm-closure install steps in the
  OBS closure shape, under the canonical umask,
  so closure install scriptlets see the declared epoch
  instead of ambient values. AppStream composition is
  not pinned to the epoch, so a manifest that does not
  set `appstream-compose: false` refuses under the
  profile, as does an active module setting
  `no-python-timestamp-fix`. A manifest
  `build-options` env entry naming a
  canonical profile key with a non-profile value
  refuses naming the key, at top level and in every
  module active for the arch, in the flat mapping and
  in the per-arch `arch` entry for the request arch, as
  does a canonical `secret-env` host transfer (in
  `build-options` or directly on a module; the value is
  host-side and unjudged) and a canonical `--env=` /
  `--unset-env=` carrier in `build-args` (an unparsable
  carrier fails closed, as does `--env-fd=`, whose
  contents cannot be judged); a consistent value
  passes, and other-arch or inactive entries never
  reach the build. `test-args` affect tests only, and
  `config-opts`, `secret-opts`, and `build-commands`
  are the recipe's own configure/build arguments, not
  judged env carriers. The step environment fixes the
  builder and bundle processes, and the canonical
  profile reaches the module sandbox through the
  manifest `build-options.env` carrier, the only env
  carrier flatpak-builder spells: an engine-root plan
  under a declared epoch always stages a rewritten
  manifest injecting the canonical profile into every
  active `build-options.env` scope itself (top level,
  its existing request-arch entry, every active module
  nested included, and each module's existing
  request-arch entry; an arch entry is never created),
  merged over the entries already there (a consistent
  canonical entry stays as written, a recipe-own entry
  and every other key carry over whole through a
  generic value rewrite, and a shape that cannot carry
  the carrier whole refuses), so the carrier does not
  rest on the builder merging env across scopes, in
  the same staged manifest that localises active URL
  sources when any exist. Provider-owns-root stages
  nothing, so under a declared epoch it refuses naming
  the sandbox env carrier and the missing scope/keys
  unless the manifest already carries every canonical
  key in every active scope, in which case the recipe
  delegates as written. Sandbox defaults such as `LC_ALL=en_US.utf8`
  therefore never stand in for the canonical profile.
  An epoch-less plan stages no profile env and is the
  stock shape exactly.

- preinstallimage: the closure install steps (under the
  canonical umask) and the records, tar, info, and
  compression steps carry the canonical build
  environment, tar member mtimes clamp
  to the declared epoch (older intentional mtimes
  preserved) with numeric owners, zstd compression
  pins to one thread instead of the stock `-T0` core
  count and gzip drops its header name/mtime, and
  `preinstallimage.info` and the compressed archive
  pin mode 0644 and the epoch
  mtime. The profile tar spelling is GNU tar only:
  bytewise member sort, pax atime/ctime deleted, POSIX
  ACLs and the `user.*` and `security.capability`
  extended attributes archived, host-label attribute
  namespaces not archived. A root without GNU tar
  refuses under a declared epoch instead of falling
  back to a spelling whose pax headers and member order
  carry ambient values. GNU tar archives a member's
  extended attributes in the root filesystem's
  listxattr order and spells no sort for them, so the
  tar step declares the executor-side ordering of the
  archive's pax extended-attribute records: after the
  tar command succeeds the executor sorts each
  header's attribute records bytewise by keyword,
  rewriting no other archive byte, and a member
  carrying more than one archived attribute archives
  to the same bytes on filesystems that list
  attributes in different orders. Attribute names
  that differ only past an `=` in the name spell the
  same pax keyword and refuse instead of sorting.

- productcompose: a declared `source_date_epoch` arms
  the profile instead of refusing at the request-field
  check: the closure install steps and the
  product-composer step (both under the canonical
  umask), the output pin step, and the milestone
  writer step carry the canonical build environment,
  and the writer-owned milestone stamps pin mode 0644
  and the epoch mtime, removing any pre-existing stamp
  first. Between the composer and the milestone writer
  the output shape and the modelled internal bytes
  pin: every output file, directory, and symlink mtime
  stamps at the epoch (a tree file hardlinked to the
  package pool keeps the pool mtime, and refuses when
  its bytes would be rewritten), top-level
  iso/report/checksum files pin mode 0644 and the
  product directory 0755, repodata timestamps
  (repomd revision when epoch-shaped, data timestamps,
  package time stamps, updateinfo issued/updated
  dates) and gzip member headers pin with repomd
  checksums, open checksums, and sizes regenerated
  over the pinned data, media.1/media and content
  timestamp lines pin, report date/time stamps pin,
  iso primary and supplementary volume descriptor
  dates, directory record dates, and Rock Ridge TF
  timestamps pin, and checksum sidecars naming a
  pinned file regenerate in their modelled shape
  (a self-naming or cyclic sidecar refuses instead of
  publishing stale digests; repomd hrefs resolve by
  the percent/entity-decoded name they spell, and
  comment-embedded shapes are never rewritten). A
  special file in the output, a top-level symlink or
  hardlinked regular file, an empty output, and an
  unmodelled shape in a modelled position (a malformed
  or UDF iso, an iso boot descriptor or application
  data carrying a timestamp, an unmodelled report
  stamp in text, a comment, or a processing
  instruction, a checksum shape naming a pinned file,
  a signature or key naming pinned repodata or another
  modelled file, unmodelled repodata content beside
  the modelled XML) refuse by name instead of passing
  with composer-internal bytes unpinned.

- kiwi: a declared `source_date_epoch` arms the profile
  on the offline archive types (`docker`, `oci`, `wsl`,
  `appx`, `tbz`): the kiwi-ng step and the closure
  install transactions run under the canonical umask,
  and they and every writer step beside them (container
  postprocess, package summaries, SBOM generation)
  carry the canonical build environment, and the
  containerinfo/SBOM buildtime stamps are the judged
  epoch instead of wall time or a differing metadata
  stamp. A declared epoch beside a mount-populated
  filesystem or disk type (`oem`, `iso`, `kis`, `pxe`, a
  filesystem type, or an unmodelled type) refuses by
  name: an epoch alone does not make a mounted
  filesystem image bit-identical. A judged
  `container-timestamp` flag (numeric,
  `source_date_epoch`, or `scm`) stamps the same
  environment on the docker/oci container types stock
  stamps; a flag naming a different epoch than the
  declared one refuses instead of picking a winner, a
  `source_date_epoch` flag with no declared epoch
  refuses, an explicit zero flag pin stays the stock
  stamp alone with no profile armed, and a numeric or
  `scm` flag on a mount-populated type passes judged
  and unstamped as stock does, as does a
  `source_date_epoch` flag naming the declared epoch
  there. Under the profile the archive-internal
  bytes and writer-owned output shape pin after
  kiwi-ng, pin-or-refuse: a
  docker/oci archive pins its image config
  `created`/history stamps and the
  `org.opencontainers.image.created` label/annotation
  at the epoch, its layer tar members (order
  preserved, mtimes clamped to the epoch, owner
  uid/gid and modes preserved, owner names empty,
  gzip headers at the epoch with no filename), and
  every digest naming them (layer diff_ids,
  config/manifest digests, blob names, descriptor
  sizes; a hybrid archive carrying both the docker
  and oci graphs pins both), then retars the
  wrapper sorted with
  zeroed owners, pinned modes, and epoch member
  mtimes (the travelling checksum sidecars --
  `.sha256`, another algorithm, a sums record --
  regenerated over the pinned bytes in their modelled
  shape, a signature sidecar or an archive-name
  variant beside the modelled archive refusing, SBOM
  generation reading the pinned archive; legacy
  layer `json`/`VERSION`/`repositories` members judge
  whole with every timestamp field pinned, and a
  duplicate JSON key in a canonicalised document
  refuses); a `tbz` root archive pins its tar
  members the same way under a fixed-level bzip2
  recompress; an `appx`/`wsl` zip package sorts
  members bytewise, pins DOS and UT/NTFS member
  timestamps at the epoch (other extra fields and
  comments dropped, external attributes and the
  stored/deflate choice preserved, deflate at a
  fixed level), and pins a nested root archive
  member inside (a nested archive under an unmodelled
  compression -- zip, xz, zstd and kin, by name or by
  content magic -- refuses), and a `wsl` root tar.gz
  pins as a layer does. A shape the pin does not
  model — an unmodelled member, media type, or
  compression (zstd/xz layers included), a signed
  appx shape, a digest or diff_id naming other bytes,
  a symlinked, non-regular, or hardlinked archive —
  refuses by name with the original bytes standing
  instead of pinning as found. After every writer
  step every top-level regular artifact file,
  dotfiles included, pins mode 0644 and the epoch
  mtime, a top-level symlink or directory pins its
  own mtime, and a top-level special or hardlinked
  file, an empty target, and a missing or empty
  beside directory refuse by name; a non-container
  archive type pins its top-level regular artifact
  files and the SBOM sidecar the same way. Payload content a recipe
  embeds stays declared content, detected by the
  perturbed rerun only when its perturbations
  trigger it in the compared outputs.
  The closure install steps carry the canonical
  build environment under the canonical umask and the
  judged epoch, declared or flag-only alike; an
  explicit zero flag pin stamps `SOURCE_DATE_EPOCH=0`
  alone there, as on the build steps, and arms no pin.
