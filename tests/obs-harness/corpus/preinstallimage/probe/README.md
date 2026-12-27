# Preinstallimage corpus probe evidence

Stock shape probed from the installed obs-build
(`Build/Rpm.pm` `parse`, `build-recipe-preinstallimage`,
`init_buildsystem`, `build`, `build-vm`), not from
documentation. No package is claimed and no harness leg
exists yet: the fixtures are prep evidence until the
backend archive/info shape, the comparator, and the
harness wiring land and a clean full dual-run claims
the entry.

## Stock recipe parsing

The `_preinstallimage` recipe parses through the spec
parser (`Build::Rpm::parse`), probed directly:

- The keyword is lowercased before matching, so
  `name:`, `buildrequires:`, and `#!buildignore:` are
  the same lines as their canonical spellings, and
  whitespace before the colon is accepted.
- The dependency list splits on commas and whitespace
  (`bash, coreutils`, `bash,coreutils`, and a trailing
  comma all declare the bare names); a comma is never
  part of a declared name.
- `BuildPrereq:` and `#!BuildRequires:` add
  dependencies; `BuildConflicts:`, `#!BuildConflicts:`,
  and `#!BuildIgnore:` drop them (the `-package`
  packdeps form). The name is the first token of the
  `Name:` value, and a repeated `Name:` keeps the last
  value; the modelled core refuses a repeat instead.
- Stock acts on further `#!` directives the modelled
  core does not: `#!AlsoNative:`/`#!OnlyNative:`
  dependency lists, `#!BuildConstraint:`,
  `#!BuildTarget:`, `#!RemoteAsset:`, and bare
  `#!ForceMultiVersion`/`#!NativeBuild`/
  `#!NoUseForBuild`. The modelled core refuses an
  unknown `#!` directive by name rather than ignoring
  it. The keyword is anchored at the line start, so an
  indented tag line is not a keyword and an indented
  `#!` line is a comment; a leading `!` dependency is
  the conflict packdep form, not a bare name, and
  refuses like a leading `-`.
- A version constraint (`bash >= 5`), an arch/project
  qualifier (`bash [x86_64]`, filtered against the
  target), and a rich dependency (`(aaa or bbb)`) are
  stock shapes the modelled core refuses by name
  rather than approximating.

## Stock archive and info shape

`recipe_build_preinstallimage` runs early, right after
the root installs, and never runs a recipe build
script:

- The tar is uncompressed `preinstallimage.tar` over
  the root top-level entries, excluding `.build*`
  (except `.build.kernel.*`, `.build.hostarch.*`,
  `.build.initrd.*`, and `.build.console.*`, which are
  packaged), `.init_b_cache`, `.preinstallimage*`,
  `.srcfiles*`, `.pkgs`, `.rpm-cache`, `installed-pkg`,
  `proc`, and `sys`, with `--one-file-system`. The tar
  tool is `bsdtar --format pax --chroot` when present,
  else `tar`.
- `preinstallimage.info` carries one
  `<hdrmd5>  <package>` line per installed package, in
  `.preinstall_image/` filename order. `init_buildsystem`
  records each package's header md5 there while
  installing (computed from the rpm file when the
  recipe is `_preinstallimage`); the info file is not
  an rpmdb query, and the header md5 is not queryable
  from the installed root (`rpm --qf '%{HDRMD5}'` is an
  unknown tag).
- Compression runs on the host after the build, not in
  the root: `preinstallimage_compress` replaces the tar
  with `zstd --rm -19 -T0` output when zstd is present,
  else `gzip` output. The publisher therefore sees
  `preinstallimage.tar.zst` or `preinstallimage.tar.gz`
  beside `preinstallimage.info`, under `OTHER/`.

The modelled core diverges from that shape today: it
tars the root directly as `preinstallimage.tar.gz` and
writes name/EVR/arch info lines from the root rpmdb.
Closing the gap needs the header-md5 source decided
(rpmlist `rpmid:` values, or computing them from the
staged rpm files), the host-side compression point and
the resulting artifact naming modelled, and the tar
top-level set judged against the engine root layout.
That modelling, the harness leg (`corpus.sh`, project
provisioning, comparator archive/info shape), and the
clean dual-run are the claim work; none of it is
claimed here.

## Corpus packages

`buildcrab-hello` (the plain success shape),
`buildcrab-extra` (comma list plus a lowercase
`#!buildignore:` dropping one entry, so the dual-run
exercises the stock tokenisation end to end), and
`buildcrab-unresolvable` (a dependency nothing
provides, the scheduler no-dispatch shape). There is
no failing package: the stock build step only tars the
installed root, so no recipe shape fails the build
itself; engine refusal shapes are unit-tested in the
backend instead.
