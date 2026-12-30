# Post-build-checks and brp-check-suse: inventory and judging

Upstream inventory at openSUSE/post-build-checks
`8ed5e73338d8a7f6c809c64c890c6418bc97e1d6` and
openSUSE/brp-check-suse
`a0eb4bac1393cad2f794c0a38f3e390882ef9494`. The scripts run
inside obs-build (post-build-checks after rpmbuild, brp
inside rpmbuild `%install`); the dual-run comparator judges
their verdict evidence in each arm's log through
`postcheck_model.py`. System tools run the checks; no check
is reimplemented here.

Trust criterion: upstream tooling carries no synthetic
validation of its own; building the distro is how it
validated itself, which is not a guarantee. A script is
consumed as-is only where its behaviour is pinned
synthetically here — fixture signatures in
`test-dualrun-compare.py`, corpus log framing, and
fail-closed verdict judging — the way spec-cleaner replaced
`format_spec_file` only where quality/trust failed. Where a
verdict cannot be pinned, it is untrusted and a typed
validated check owns it instead (rpmcrab lint), or the
judging wraps it as Unknown. Distro-builds-therefore-works
is never the evidence.

Classes:

- `judge` — the verdict is judged in the dual-run: a failure
  in a succeeded arm diffs, failure sets must match across
  arms, and an infra failure that stops the check running
  is Unknown and diffs in either arm.
- `rpmcrab-lint` — static package-content lint. The check
  belongs in rpmcrab; the dual-run compares the rpmlint.log
  findings verbatim (tool frame canonicalized: rpmcrab in
  the engine arm, rpmlint in the stock arm) and does not
  re-judge the warning.
- `no-merit` — mutation, setup, cleanup, or notification
  with no package verdict. Its effect, where it has one, is
  judged by the binary list and payload comparison.

Verdicts, per script:

- `trust/consume` — simple script doing its job; consumed
  as-is, wrapped by the judging or effect comparison named
  in its validation pin.
- `untrusted` — no verdict is consumed from it; a typed
  check elsewhere owns the verdict, or it has none to give.
  Replacing it inside buildcrab has no merit while no
  verdict is taken from it.

## post-build-checks

| Script | Class | Verdict | Validation pin / evidence |
| --- | --- | --- | --- |
| `checks/00-check-install-rpms:31` | judge | trust/consume | `failed to install rpms, aborting build` and scriptlet warnings while the built rpms install, including `%posttrans` warnings upstream ignores (openSUSE/post-build-checks#28); signature fixtures, stock presence bracket |
| `checks/50-check-binary-kernel-log:145` | no-merit | untrusted | kernel-module error notification, no exit verdict; complex log mining with no fixture pin, so no verdict is consumed and none is invented |
| `checks/50-check-core-files:3` | no-merit | untrusted | warning only, `exit 0` at `:13`; no verdict exists to pin |
| `checks/50-check-debuginfo:39` | no-merit | trust/consume | deletes empty debuginfo/debugsource, `exit 0` at `:46`; the binary list pins the result |
| `checks/50-check-filelist:13` with `checks-data/checkdirs:45` | judge | trust/consume | `directories not owned by a package:` and each listed line; `checkdirs:38` dying on `rpm pipe` is Unknown; signature fixtures |
| `checks/50-check-gconf-scriptlets:38` | judge | trust/consume | `ERROR: ... Missing or incorrect schemas installation`, missing `%gconf_schemas_prereq` at `:44`; both signature fixtures |
| `checks/50-check-installtest:33` | judge | trust/consume | pre/postinstall and pre/postuninstall script failures at `:33`/`:43`/`:53`/`:63`, script modifies filelist at `:71`; `proc is not mounted` at `:17` is Unknown; signature fixtures |
| `checks/50-check-invalid-provides:14` | judge | trust/consume | unversioned self-provide; signature fixture; the static form is also rpmcrab-lint material |
| `checks/50-check-invalid-requires:20` | judge | trust/consume | `"..." is not allowed as Requires.` plus the debuginfo/debugsource half at `:26`: `dependency check for ...:` header, then `rpm -q --whatprovides` evidence (`package ... is not installed`, `no package provides ...`) at `:34`; both halves fixture-pinned |
| `checks/50-check-kernel-build-id:150` | judge | trust/consume | `BuildID Mismatch` at `:150`/`:167`; `IGNORE_BUILDID_MISMATCH` opt-out at `:171` converts the evidence to an opt-out finding; giving-up and unable-to-verify paths (`:15`, `:95`, `:102`) are Unknown, nothing-to-verify at `:97` carries no finding |
| `checks/50-check-lanana:27` | rpmcrab-lint | untrusted | LSB name warnings; the failure flag is commented out at `:28` and `:47`, so no verdict is consumed; rpmcrab lint owns the static check |
| `checks/50-check-libtool-deps:205` | rpmcrab-lint | untrusted | errors are warnings, `exit 0` at `:220` before `exit $RC`; no verdict is consumed; rpmcrab lint owns the static check |
| `checks/50-check-packaged-twice:18` with `checks-data/findfileconflicts:520` | judge | trust/consume | any findfileconflicts output exits 1: `found conflict of ... with ...:` at `:520`, `Bad rpm` warnings, `missing rpm tags` at `:172`, and any other output line under the check are failure evidence; fixture-pinned |
| `checks/50-check-permissions:34` | judge | trust/consume | `ERROR: chkstat --level ... modified package`, permission-level error at `:11`; dead debuginfo skip at `:18` does not weaken the chkstat diff verdict; signature fixtures |
| `checks/98-revert-uname-hack:8` | no-merit | trust/consume | uname symlink cleanup; no verdict, effect is root state the payload comparison covers |
| `checks/99-check-remove-rpms:105` | judge | trust/consume | `failed to remove rpms, aborting build`; scriptlet warnings while the built rpms remove; `proc is not mounted` at `:41` is Unknown; stock presence bracket |
| `post-mkbaselibs-checks/01-delete-x86_64-subarches:13` | no-merit | trust/consume | baselibs cleanup mutation; the binary list pins the result, baselibs generation is its own slice |
| `finalize-system/*` | no-merit | trust/consume | build-root setup before the build, not a post-build verdict; effect pinned by the build that follows |
| `suse-buildsystem.sh:1` | no-merit | trust/consume | build-policy environment, judged through the payload it produces |

`rpm --verify` (openSUSE/post-build-checks#55) has no
upstream check script. The verify verdicts the existing
scripts produce are judged: the installtest filelist diff
(`50-check-installtest:70`, `rpm -Vp` before and after the
scriptlets), the permissions `rpm -V` diff
(`50-check-permissions:36`), and verify output rows inside
the postcheck section.

Skipped postchecks are Unknown, never a clean verdict:
`skipping installation due to cross_sysroot being set.`
(`00-check-install-rpms:25`) and the installtest/removal
skips that follow it mean the checks never ran.

## brp-check-suse

| Script | Class | Verdict | Validation pin / evidence |
| --- | --- | --- | --- |
| `brp-05-permissions:14` | no-merit | trust/consume | chkstat mutation; payload modes compare exact; `NO_BRP_PERMISSIONS` skip at `:8` is a declared opt-out the payload judges |
| `brp-15-strip-debug:26` | no-merit | trust/consume | strip mutation; payload digests compare exact, so swallowed strip failures at `:29` are pinned by effect; `NO_BRP_STRIP_DEBUG` skip at `:8` likewise |
| `brp-25-symlink:34` | judge | trust/consume | self-pointing link, link into the build root at `:47`, automake target at `:52`, dangling target at `:60`; process substitution at `:77` needs `/dev/fd` (openSUSE/brp-check-suse#54) and a missing `/dev/fd`, a missing `brp-symlink.prg`, or its segfault is Unknown; signature fixtures, brp presence |
| `brp-50-generate-fips-hmac:20` | judge | trust/consume | fipshmac failure and missing fipshmac at `:24`; both signature fixtures, brp presence |
| `brp-75-ar:17` | no-merit | trust/consume | ar normalization mutation; payload digests pin the effect, swallowed objcopy failures included; its process substitution needs `/dev/fd` and a missing `/dev/fd` is Unknown; `NO_BRP_AR` skip at `:12` is a declared opt-out |
| `prg-brp-symlink/main.cpp` | judge | trust/consume | through `brp-25-symlink`; recursion on a self-pointing link (openSUSE/brp-check-suse#53) segfaults, the check never completes, and the judging wraps that as Unknown — a package in that state cannot pass clean, so the defect is pinned rather than trusted |

Declared opt-outs are modelled as evidence, not waived and
not failures. `NO_BRP_STALE_LINK_ERROR=yes` still prints
the dangling-target error at `brp-25-symlink:60` and only
suppresses the failure at `:63`, so the evidence is an
opt-out finding: clean in a succeeded arm, and brp opt-out
sets must match across arms because brp runs in both.
`IGNORE_BUILDID_MISMATCH` likewise prints the mismatch
before `Ignoring BuildID mismatch` at
`50-check-kernel-build-id:173`; that opt-out is postcheck
evidence in both arms (both run post-build-checks) and
its set must match across arms like the brp opt-out. Mutation
opt-outs (`NO_BRP_PERMISSIONS`, `NO_BRP_STRIP_DEBUG`,
`NO_BRP_AR`) carry no finding; the payload comparison
judges their effect.

## Exit-path enumeration

Every non-zero exit in the inventoried scripts, against
modelled evidence. A path with no modelled evidence would
be a silent pass; there are none left in the judge class.

- `00-check-install-rpms:33`, `99-check-remove-rpms:107`:
  failed install/remove lines plus scriptlet warnings.
- `50-check-filelist:17` via `checkdirs:58`: unowned
  directory header and list; `checkdirs:38` die is Unknown.
- `50-check-gconf-scriptlets:53`: both ERROR signatures.
- `50-check-installtest:17` proc Unknown; `:35`/`:45`/
  `:55`/`:65` script failures; `:75` filelist diff.
- `50-check-invalid-provides:23`,
  `50-check-invalid-requires:42`: forbidden-requires line
  and whatprovides evidence under its header.
- `50-check-kernel-build-id:176`: mismatch, unless the
  declared opt-out resets it; giving-up paths exit 0 and
  are Unknown.
- `50-check-packaged-twice:20`: any findfileconflicts
  output, conflict, bad-rpm, or die line alike.
- `50-check-permissions:56`: expected-level and chkstat
  modified-package errors, plus the `rpm -V` diff.
- `50-check-lanana:59` is unreachable (flag commented out,
  and set in a subshell); `50-check-libtool-deps:220`
  exits 0 before its verdict. Both are untrusted above.
- `brp-25-symlink:80`: self, build-root, automake, and
  dangling (opt-out) evidence; `/dev/fd`, missing helper,
  and segfault are Unknown.
- `brp-50-generate-fips-hmac:21`/`:25`: both signatures.
- Mutation scripts have no verdict exit to model:
  `brp-05-permissions` propagates a chkstat failure as its
  own exit, `brp-15-strip-debug` and `brp-75-ar` swallow
  tool failures; in each case the payload comparison pins
  the mutation result exact.

## Judging rules

`postcheck_model.findings` extracts findings from one log;
`postcheck_model.diffs` judges the pair:

- Unknown diffs in either arm, whatever the result and
  however identical both arms are.
- A failure in a succeeded arm diffs. A `%posttrans`
  scriptlet warning in a succeeded build is a finding, not
  ignored log text.
- Failure sets must match across arms, counts included,
  with subjects normalized across the scheduler release
  incarnation. A matched failure in two failed arms is
  parity; a failure in one arm only diffs naming the check.
- Opt-out evidence is not a succeeded-arm failure. Brp
  and post-build-checks opt-out sets must match across
  arms: both check sets run in both arms.
- Scriptlet warnings judge only inside the postcheck
  section, where the built rpms install and remove.
  Dependency-install scriptlet warnings in the base system
  are not the built package's verdict.
- An unmodelled `ERROR:` line inside the postcheck or brp
  section is a finding under the running check, never
  waived log text. Scoped verdict shapes that are not
  `ERROR:` lines — whatprovides evidence, any
  packaged-twice output, checkdirs and kernel giving-up
  lines — are modelled under their check. The
  dependency-check scope consumes only whatprovides
  evidence (a provider package line, the not-installed
  shapes, an rpm error); any other line ends it and
  judges normally, so a verdict shape after the header
  is never swallowed for want of a running marker. A
  unique verdict shape names its check and scope follows
  it, so its detail lines (a conflict or unowned list,
  the unversioned self-provide line under its `ERROR:`
  header) judge under that check; a detail line without
  its header is itself evidence, never waived.
- Presence is judged where the arm runs the checks by
  definition: both arms run post-build-checks (the
  engine as its post-build-checks step), so a succeeded
  arm in either role must carry the post-build-checks
  bracket (`00-check-install-rpms` and
  `99-check-remove-rpms` running) and the judged brp
  calls (`brp-25-symlink`, `brp-50-generate-fips-hmac`).
  Silent absence is Unknown. A failed arm may have
  failed before either section, so absence there does
  not diff.

## Upstream quality: consume where pinned, replace where not

The check sets are consumed as installed distro policy:
obs-build and rpmbuild run the scripts in the build root,
and the dual-run judges their verdicts. No script crosses
to replace-in-buildcrab at the pinned commits: every judge
script is a simple script whose verdict shapes are pinned
by fixtures and wrapped fail-closed, every mutation is
pinned by exact payload comparison, and the scripts whose
verdicts cannot be pinned (binary-kernel-log, core-files,
lanana, libtool-deps) are untrusted and consumed for no
verdict at all — rpmcrab lint owns the static forms. A
geckonia fork would own distro-policy divergence for
scripts whose verdicts this judging already surfaces
fail-closed.

Named defects, compensated by judging or classification
rather than a fork or replacement:

- `%posttrans` scriptlet failures during install/remove
  are ignored upstream
  (openSUSE/post-build-checks#28,
  `checks/00-check-install-rpms:31` judges only the rpm
  exit code). Judged here as findings in a succeeded arm.
- `brp-25-symlink:77` and `brp-75-ar:18` use bash process
  substitution and fail without `/dev/fd`
  (openSUSE/brp-check-suse#54). Judged Unknown (infra),
  never a package failure or a silent pass. The engine
  root provides `/dev/fd`; a missing one is root-prep
  evidence.
- `prg-brp-symlink` recurses on a self-pointing link
  (openSUSE/brp-check-suse#53); the check never completes.
  Judged Unknown. `brp-25-symlink:34` also prints the
  undefined `$orig_link_dest` in that error.
- Warning-only verdicts: core-files
  (`checks/50-check-core-files:3`), lanana (failure flag
  commented out, `checks/50-check-lanana:28`), and
  libtool-deps (`exit 0` before `exit $RC`,
  `checks/50-check-libtool-deps:220`). Untrusted as
  verdicts; no dual-run finding is invented for a verdict
  upstream does not make.
- `checks/50-check-permissions:18` tests `$pkg` where the
  loop variable is `$i`, so its debuginfo skip is dead;
  the chkstat diff verdict itself is sound and judged.
- Mutation scripts swallow tool failures
  (`brp-15-strip-debug:29` strip `|| :`,
  `brp-75-ar:17` objcopy `|| true`). Payload digests and
  modes compare exact, so the mutation result is judged
  even where the tool failure is not.
- Neither repository carries CI; brp-check-suse has one
  fixture test (`prg-brp-symlink/Makefile` check target),
  post-build-checks has none. That is exactly why trust
  here rests on the fixture/corpus pins above, not on
  upstream validation. The pins are also an upstream
  contribution surface (fork, branch, pull request for
  review), not a reason to maintain a geckonia fork of
  distro policy.

Replace trigger, if it ever fires: a judge script whose
verdict shapes can no longer be pinned synthetically — a
failure mode with no log evidence, or evidence the judging
cannot distinguish from success — or the engine running
post-build-checks itself and needing fixed scripts in the
root that upstream will not take. That script then gets a
typed validated replacement in buildcrab, or a fork, on
its own evidence. Until then, defects go upstream as small
fixes and the judging here stays fail-closed over the
scripts as installed.
