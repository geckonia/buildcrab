# Preinstallimage corpus probe evidence

Stock shape probed from the installed obs-build
(`Build/Rpm.pm` `parse`, `build-recipe-preinstallimage`,
`init_buildsystem`, `build`, `build-vm`), not from
documentation. No package is claimed: the fixtures are
prep evidence until the backend archive/info shape
reaches stock parity and a clean full dual-run claims
the entry.

## Stock recipe parsing

The `_preinstallimage` recipe parses through the spec
parser (`Build::Rpm::parse`), probed directly:

- `Name:` is optional: the Factory
  `preinstallimage-base`/`preinstallimage-minimal`
  recipes carry `BuildRequires:` and `#!BuildIgnore:`
  lines only, the OBS package name supplying the
  identity, and stock builds them as-is. The modelled
  core accepts the absent name the same way; a repeated
  or empty `Name:` still refuses.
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

The modelled core carries that shape: the tar step
enumerates the stock top-level set judged against the
engine root layout (layout directories excluded
wherever the request places them; a top-level entry
carrying whitespace refuses instead of word-splitting
silently, a deliberate fail-closed divergence), the
info lines come from the solver-recorded header
digests (the rpmlist `rpmid:` values for the files
stock computes the digest from while installing,
refusing an installed package without one), the
`.preinstall_image/` records stock packages are
written before the tar from the same installed set
and digests, with EVR, buildtime, and arch judged
from the installed root rpmdb (a root without rpm,
or a package the rpmdb does not carry exactly once
under its own name, refuses instead of tarring a
record set stock would never produce), the tar tool
is chosen by
root presence where stock chooses by host presence,
and compression pins
the stock-preferred `zstd -19` shape so the declared
`preinstallimage.tar.zst` name is static, where stock
compresses on the host and falls back to gzip without
zstd. The clean dual-run remains the claim work;
none of it is claimed here.

The corpus legs are wired: the preinstallimage backend
in `corpus.sh` (smoke hello/unresolvable, full adds
extra, projects, recipe, package files, tumbleweed
x86_64 and factory-aarch64 aarch64 variants; the real
tier pins the openSUSE:Factory `preinstallimage-base`
recipe at revision 7, digest-pinned fetch, as unclaimed
prep evidence -- its closure is the maintained
Tumbleweed config's preinstall set the fixture projects
carry, and the recipe materialises byte-identical,
`Name:` line absent as upstream), fixture
provisioning into the rpm-shaped project per leg
(`buildcrab:stage2-preinstallimage` and
`buildcrab:stage2-preinstallimage-aarch64`; stock finds
a single-file `_preinstallimage` package in a
Tumbleweed project and derives the build type from the
recipe name, so each project carries the maintained
Tumbleweed config and its leg's download element, with
no auxiliary project), and comparator wiring that
models the exact stock artifact names
(`preinstallimage.info` beside one
`preinstallimage.tar.zst`/`tar.gz`), the root archive
payload rows, and the info line shape. Archive rows
normalize only framing -- one leading `./` and the `.`
root entry, member order, mtimes, and uname/gname --
and compare path, kind, mode, uid, gid, xattrs (the
bsdtar SCHILY/LIBARCHIVE encodings must agree), size,
file digest, and link/device targets, with compression
pinned by the archive name and the zst/gz name
difference itself reported. Info rows carry the shape
tag, so a stock/modelled shape difference still
reports per package, and a malformed line identical
in both arms refuses by name. The aarch64 leg's
dual-run evidence is the same prep-evidence shape as
x86_64: differences report, no entry is claimed. Left
for the claiming change: a clean full-tier dual-run
against stock obs-build. The claimed entry, README
status, and
integration status move only with that report.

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
