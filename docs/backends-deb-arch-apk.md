# Deb, Arch, and apk backends

Contract for the deb, Arch, and apk backends in
`crates/buildcrab-backends/`. Declaration and build plans are
implemented and registered with the engine orchestrator. The
claimed entries are the README status line (canonical, not
restated here); an entry not claimed there refuses at init
until its dual-run corpus is clean.

One shape, mirroring rpm: narrow declaration through a
dedicated parser where a static declaration format exists, and
the distro's own build tool inside the engine-prepared root.
The engine owns isolation, dependency installation, and
artifact return. Deb, Arch, and apk also advertise
provider-owns-root, where the distro's clean-room wrapper
owns root preparation and dependency installation instead
(see Official clean-room wrappers); no provider entry is
claimed, so a provider request refuses at init as unclaimed
until dual-run evidence covers it. Rpm is engine-root only.
No shell recipe is evaluated; the Arch parses are the
literal declaration and the release stamp
below, judged by a dedicated bash parser and never
evaluated. OBS rejects dotfile source names, so an OBS arch
package carries no `.SRCINFO`: declaration reads the literal
PKGBUILD metadata assignments and refuses a non-literal
value, a duplicate, or an assignment outside the modelled
top level and package bodies, naming the variable.

| | Declaration | Build in prepared root | Artifacts |
|---|---|---|---|
| deb | `debian/control`, `debian.control`, or `.dsc` via `deb822-lossless` crate (Apache-2.0), Debian versions via `debversion` crate (Apache-2.0) | both forms build source-inclusive with `-sa`, stamped or not; `.dsc` first extracts with `dpkg-source --extract` | `*.deb` required, `*.changes`/`*.buildinfo`/`*.dsc` and the rebuilt source set optional beside the source root; a stamped build declares the exact stamped `.deb`/`.changes`/`.dsc`/source names, all required, `*.buildinfo` optional |
| arch | literal PKGBUILD assignments via `tree-sitter-bash`, or `.SRCINFO` via official `alpm-srcinfo`/`alpm-types` (Apache-2.0 OR MIT) when present | stock shape: tar-extract preinstall, one chroot `pacman -U` transaction, then `makepkg --config ../makepkg.conf --skippgpcheck` prepare/build/allsource, plus `-p PKGBUILD.buildcrab-stamped` when a release stamp applies | `ARCHPKGS/*.pkg.tar.zst`; exact stamped names plus an exact optional debug-package name when a release stamp applies |
| apk | none exists: `APKBUILD` is shell, no static form, no maintained parser crate — declaration is `Unsupported` | engine unpacks the bootstrap set (preinstall and vminstall) into the root with host tar (the host has no apk), initialises the apk database, and installs the caller-resolved closure in one chroot `apk add --allow-untrusted --no-network --no-progress /deps/...` transaction, then `abuild-keygen -a -n` and `abuild -m` (sources recipe, builds, indexes) | `OTHER/**/*.apk`, `OTHER/**/APKINDEX.tar.gz`, and the ephemeral public key, all required and declared |

Arch honours the `release` request field as a pkgrel stamp:
only the concrete `<CI_CNT>.<B_CNT>` form OBS substitutes from
its release template, judged by the alpm `PackageRelease`
parser in canonical spelling; any other shape refuses at
init naming the field. makepkg has no supported pkgrel
override (a trailing `pkgrel=` argument and a `pkgrel`
environment value both lose to the recipe assignment), so
the plan stages a recipe copy, `PKGBUILD.buildcrab-stamped`,
beside the untouched original and makepkg reads it through
`-p`. The copy rewrites exactly one literal top-level
`pkgrel=` line, before any function definition and outside
any conditional block, subshell, group, pipeline, or list,
whose value equals the `.SRCINFO` pkgrel, alone on its
line but for a trailing semicolon or comment. The
modelled shape is an allowlist: the dedicated bash
parser (`tree-sitter-bash`) parses the recipe without
error, from modelled node kinds within a bounded
nesting depth; every name position (assignment,
declaration, dynamic target, loop variable, unset, file
descriptor allocation) carries an identifier-validated
literal other than `pkgrel`, except the one literal
assignment; every command word is a modelled literal
external command, path, recipe function, or builtin in
the modelled set, with modelled options and shell modes
only; every direct arithmetic-evaluating text position
(an arithmetic command or expansion, `let`, a
`[[ ... ]]` comparison operand, a test `-v` operand
subscript in every spelling, an expansion subscript,
offset, or length, an array or assignment subscript, a
declaration assignment subscript, and a string
literal inside an arithmetic context) is judged on its
literal text and refuses a direct assignment to
`pkgrel` or an indirect expansion, a subscript judged
on its full source text rather than the parser's
truncated index node so a nested subscript assignment
refuses in every subscript position, a comment, heredoc,
or case construct inside a command substitution in
judged arithmetic or pattern text refusing while a
herestring there (a `#` word directly against the
operator included) stays modelled, an escaped bracket
in judged arithmetic text normalised to the bracket
bash arithmetic-evaluates before judgement in every
judged position, pattern literal text excepted, a
continuation in judged arithmetic text removed
entirely joining the surrounding text as bash joins
it, an ANSI-C quoted part there decoded to the
characters bash word-expands, an array element
subscript judged from the array literal's source text
so a backquote or whitespace inside it does not
fragment the element and an element after a
continuation judged as the element bash evaluates,
words a redirect interleaves into a command judged as
that command's words in source order, an assignment
word after the `time` keyword, redirect-interleaved
or with a quoted value or subscript part, judged on
its subscript the same way a declaration assignment
word is unless a command follows it and it is only
that command's environment prefix, a wholly quoted or
escaped assignment-shaped word there staying modelled
as a command name, and a valid indirect read in a
pattern part staying modelled while an indirect form
bash rejects outright there refuses; and no
continuation splits a word anywhere.
A glob spelling inside a subscript is not expanded there and assigns
nothing, but an unquoted glob pattern in a name position is pathname-
expanded before the builtin sees it: a dynamic target, unset name, or
declaration name word whose pattern can match `pkgrel` or a judged
special name (`printf -v pkgre[l] 2` with a `pkgrel` file present,
attached-option and char-class spellings included — equivalence,
collating, and POSIX classes among them, an unrecognized POSIX
class name matching nothing so its negation matches, and a
multi-character or empty equivalence or collating class, a
non-ASCII equivalence class, and a range with a non-ASCII or
collating bound refusing fail-closed — judged as the union of exact matching
(`nocaseglob` off in the C locale, where a negated class naming
the other case matches and an equivalence class matches only its
own character) and case-insensitive matching (`nocaseglob` on,
an equivalence class matching its case equivalents in a non-C
locale), POSIX classes exact in both) refuses, while a quoted
or escaped bracket names the element, a pattern that cannot
match in either mode (`pkgre[x]`, `pkgre[!l]`, `pkgre[[.].]]`,
`other[0]`) stays modelled, a declaration name word the parser
cannot parse (`declare pkgre[[.].]]`) refusing under the parse
bound, and an assignment-like declaration or nameref value word
is not pathname-expanded. An option word in `printf`, `wait`, `jobs`, or `test` whose pattern can
match the assigning option form (`printf [-]vpkgrel 2`, `wait
[-]ppkgrel`, `jobs [-]x`, `test [-]v`) refuses the same way, because
bash pathname-expands it before the builtin parses its options. Bash
brace-expands a judged builtin's argument list before pathname expansion
and option parsing, so the argument sequence is judged after brace
expansion (`printf {-v,pkgrel} 2`, `read -p {prompt,pkgrel}`, `mapfile
-d {x,pkgrel}`, `wait {-p,pkgrel}`, `jobs {-x,printf,-v,pkgrel,2}`, and
`test {-v,a[pkgrel=2]}` refuse; a brace argument that cannot reach an
assigning form, `printf {%s,x} hi` or `read -p {prompt,x}`, stays
modelled). An ANSI-C, translated, or literal default, alternate, or
assign-default part merged into a brace or glob word is literal
deterministic text, not a carried value, so the merged word is
judged on its brace and pathname expansion the same way
(`read -p $''{prompt,pkgrel}`, `read -p ${z:-}{prompt,pkgrel}`,
`printf $''{-v,pkgrel} 2`, `test $''{-v,a[pkgrel=2]}`,
`test ${z:-}{-v,a[pkgrel=2]}`, `read -p $''[a-z]* x`,
`read -p ${z:-p}[a-z]* x`, and `printf $''[-]v pkgrel 2` refuse;
`echo $''{pkgrel=2,x}`, `echo ${z:-}{pkgrel=2,x}`, and a
`printf -- $''{-v,pkgrel} 2` format assign nothing and stay
modelled). Bash brace-expands before parameter expansion, but
then word-splits the concatenated result of every part of a
word on IFS and pathname-expands it, so a literal default,
alternate, or assign-default word in a consumed
option-argument, `getopts` optstring, or `test` position is
judged on one joined skeleton over all its literal fragments
plus the literal, quoted, ANSI-C, and translated parts
between and around them: unquoted IFS whitespace or a glob
metacharacter in a fragment value, a glob metacharacter in
literal text joined to a fragment value, or an assigning
shape a non-default IFS could isolate across a part boundary
(`pkgrel`, a judged special, or `-C` in a consumed position;
`-v`, `-a`, or `-o` in a `test` position) refuses fail-closed
(`read -p ${z:-*} x`, `read -p ${z:-prompt,}${w:-pkgrel}`,
`read -p ${z:-prompt,}pkgrel`,
`mapfile -c 1 -d ${z:-x,}${w:--C} typeset`,
`getopts ${z:-a,}${w:-pkgrel} x -a`,
`test x = ${z:-x,}${w:--a} -v a[pkgrel=2]`); a quoted
fragment, quoted, escaped, or ANSI-C text, a literal
separator outside a fragment value, and a plain
multi-fragment word (`read -p ${z:-pro}${w:-mpt} x`) stay
modelled, as do `echo` and `printf --` fragment values and
carried or computed values under the residual.
A brace expansion past the scan's word or depth bound
refuses fail-closed in every judged position, consumed
option-argument, `getopts` optstring, and `test` operator and
operand included, because the expanded sequence is literal text
the scan cannot judge whole; only a position whose expanded
words assign nothing, `echo` arguments or a `printf --` format,
models it. A glob pattern expands to one word per matching filename,
so a pattern in an option, operator, consumed option-argument, `getopts`
optstring, or shell-mode position that can match the assigning form and
shift a judged name into the following position or supply the following
words itself (`read -p [a-z]* x`, `mapfile -d [a-z]* x`, `test [-a]*`,
`printf *`, `jobs *`, `set *o posix`, `shopt *s lastpipe`) refuses, with
the `wait` cluster judged against its `-[nf]*p` grammar and the `jobs`
cluster against its known-option grammar with `x` anywhere in the
cluster. Supply and shift are judged by word
shape, not by a list of assigning names: a `jobs` pattern that can
match the `-x` cluster and a command word, a `mapfile` consumed
pattern that can match `-C` with any identifier callback word after
it or supplied by the same expansion, and a `read` consumed or
`printf` separate-option pattern that can match an assigning
element form refuse the same way. A pattern that cannot match the
assigning form or matches exactly one filename stays modelled, and a
pattern matching exactly one filename in a sequence position is judged as
the one word it expands to there: a `test` conjunction pattern
(`test x = x [-]a [-]v a[pkgrel=2]`, the operator in any spelling) puts
the next word in operator position, a pattern that can supply the
conjunction and `-v` judges the following operand
(`test x = x [-][av] a[pkgrel=2]`), and a modelled-cluster pattern in
`wait`, `jobs`, `set`, `shopt`, `read`, or `mapfile`, or a modelled prefix
pattern in `command`, `builtin`, or `time`, in any spelling including one
the parser splits into adjacent argument nodes (`wait [\-]n -p pkgrel`,
`jobs [\-]xl printf -v pkgrel 2`, `set [\+]e -o posix`, `shopt [\-]s extglob
lastpipe`, `read [\-]a pkgrel`, `command [\-]p set -o posix`) keeps option
parsing and its state alive for the following words, so the sequence refuses
where the expanded words assign and stays modelled where they assign nothing
(`test x = x [-]a [-]v pkgrel`, `wait [\-]n %1`, `set [\+]e`, `command [\-]p
set -o pipefail`).
`PS4` is prompt-expanded
for every modelled xtrace line, so a literal value assigned to it is
judged as prompt-expansion text and an expansion there assigning
`pkgrel` refuses; `PS0`, `PS1`, `PS2`, `PS3`, `PROMPT_COMMAND`,
`TIMEFORMAT`, `BASH_ENV`, `ENV`, and a `read -p` prompt assign nothing
in a non-interactive recipe and stay modelled. `RANDOM`, `SRANDOM`,
`HISTCMD`, and `OPTIND` carry an implicit integer attribute, so a
literal value assigned to one is judged as arithmetic text and an
assignment spelling there refuses, ordinary seeding (`RANDOM=1`,
`OPTIND=1`) staying modelled; the other special names (`SECONDS`,
`LINENO`, `COLUMNS`, `LINES`, `HISTSIZE`, `HISTFILESIZE`, `MAILCHECK`,
`TMOUT`, `OPTERR`, `SHLVL`, the `COMP_*`, array, and readonly specials)
assign nothing through that path. A dynamic target, nameref target, loop
variable, or fd allocation naming `PS4` or an integer special refuses
outright, because its value source is not a literal assignment word the
scan judges. The scan does not track whether xtrace is later enabled, a
promptvars or noglob mode, an `unset`, a `declare +i`, or a local shadow
of a judged special, so a direct literal assignment spelling there
refuses in those shapes too; a carried or computed value assigned to a
judged special stays under the named residual.
 A builtin outside the modelled
set (`eval`, a sourced file, `trap`, `alias`, `exec`,
`coproc`, `enable`, `history`, `fc`, `bind`, `compgen`,
`complete`, and the rest), an unmodelled mode or option,
an indirect, escape-quoted, glob, or other
expansion word form in a name, command, or option
position, a direct dynamic assignment to `pkgrel`
(`printf -v`, `read`, `mapfile`, `getopts`, `wait -p`, a
loop variable, a parameter or arithmetic assignment, an
array element, a declaration, a nameref, a file
descriptor allocation), a missing, repeated, indented,
conditional, joined, function-scoped, or non-literal
assignment, and `return`/`exit` in the header are
`Unsupported` naming the shape, never shell evaluation.
Inside the modelled shape, comments, quoted strings,
heredoc bodies, argument and value words (`echo
pkgrel=2`; ANSI-C, translated, and indirect forms
included, in the header as in a function body), brace
and glob arguments, ordinary arithmetic and test reads,
and a conditional block opened and closed on one line
carry no assignments and stay modelled. Arithmetic
value evaluation is the named residual outside that
judgement: a value carried in a variable and
arithmetic-evaluated (`x='pkgrel=2'; ((x))`, and the
same value reached through `$((x))`, `let x`,
`[[ x -eq 2 ]]`, an expansion offset, a subscript in an
assignment, declaration, `printf -v`, `unset`, or test
`-v` operand, or `OPTIND` before `getopts`) or computed
as command output encoding an assignment
(`a[$(printf 'pkgrel\x5b0\x5d=2')]=99`, where only
`printf` interprets the format escapes) can reassign
`pkgrel` when makepkg sources the recipe, and the scan
does not evaluate carried or computed values, because
refusing every arithmetic variable read or command
substitution would refuse ordinary recipes. A literal
default, alternate, or assign-default word in judged
arithmetic text is not that residual: it is judged as
the literal value it can carry concatenated with the
surrounding text (`${z:-pkg}rel[0]=2`), quoted,
ANSI-C, translated, escaped, and nested literal
fragments included, while a word carrying a carried
or computed part and the fragment an offset, pattern,
trim, case-modification, or error word produces from
a carried value stay under the residual. An escaped
name or operator fragment and a brace-expansion
spelling in judged text refuse the same way. The exact
stamped artifact names below are the backstop for that residual: collection
fails rather than shipping a wrong pkgrel.
A source tree already carrying the stamped name refuses
rather than being overwritten. A stamped plan declares the
exact artifact names makepkg produces for the declared
packages,
`<name>-[<epoch>:]<pkgver>-<stamped pkgrel>-<arch>.pkg.tar.zst`
beside the recipe, plus the debug package makepkg may
write (recipe `options=(debug)` or a root `makepkg.conf`
enabling it) as an exact optional spec,
`<pkgbase>-debug-[<epoch>:]<pkgver>-<stamped pkgrel>-<arch>.pkg.tar.zst`,
for each declared architecture and the target
architecture, so stamping never drops it from collection;
an unstamped plan keeps the `*.pkg.tar.zst` glob, which
collects the debug package with the rest. The makepkg step declares a login
shell once, so the root profile is sourced once before the
build.

The deb `.dsc` form covers `Format: 3.0 (native)`, one
tarball beside the `.dsc` named as
dpkg-source names it (`<source>_<version>.tar.*`, epoch
dropped), outputs from `Package-List`, dependencies from the
same build-dependency fields as `debian/control`. The tarball
is opaque to declaration; `dpkg-source --extract` verifies its
checksums and unpacks it into a fresh directory under the
layout build directory, and `dpkg-buildpackage` builds there.
The `3.0 (quilt)` form declares its orig (component orig
included) and debian tarballs beside the `.dsc` the same
way, exactly one tarball per orig/component/debian role,
the checksum lists agreeing as sets, in the unsigned or
PGP-clearsigned spelling (signature markers judged as
whole lines), and a quilt `DEBTRANSFORM-FILES` on the
stock listing adds `--source-option=--include-binaries` to
the source rebuild as stock does. The `1.0` form declares
its single tarball, or its orig tarball plus diff, and the
`3.0 (git)` form its bundle plus optional shallow file; a
detached orig signature declares beside the orig tarball
it signs in the quilt and `1.0` forms. Stock compressions
match dpkg-source per format: `3.0` native and quilt
debian/orig/component tarballs carry gz, bz2, lzma, or xz,
`1.0` tarball/orig/diff carry gz only, and zst or a bare
uncompressed tarball refuses at declaration naming the
compression (the debtransform `debian.tar.zst` archive is
a separate modelled shape). `3.0 (custom)` is
not a format a generated `.dsc` carries (the generated
file names the target format), so it refuses naming the
bound, as every unlisted format does. A sibling
`debian.obscpio` beside a stock `.dsc` is the overlay
archive: declaration judges its listing (newc/crc entries
under `debian/` only, regular files and directories with
usable modes, no traversal, link, device, duplicate, or
conflicting entries, bounded size, count, and total judged
name bytes, crc checksums verified, no content after the
trailer) and the plan unpacks it over the extracted
`debian/` tree with the root's `cpio` before the stamp and
the build, guarding each distinct ancestor and destination
once against a symlink or type conflict in the base tree
and verifying each judged entry afterwards.


Debtransform: a template `.dsc` (`1.0`, `3.0 (native)`, or
`3.0 (quilt)`), unsigned or PGP-clearsigned (stock strips
the armor and generates an unsigned `.dsc`), beside sibling
`debian.*` files and/or `DEBTRANSFORM-TAR`,
`DEBTRANSFORM-FILES-TAR`, `DEBTRANSFORM-FILES`,
`DEBTRANSFORM-SERIES`, or `DEBTRANSFORM-RELEASE` fields.
The named tarball, debian archives, extra files, and series
may carry a relative path under the sources, and series
patches resolve beside the series file, keeping their
series-relative path under `debian/patches` in the quilt
form; absolute, traversal, or dot-component paths refuse
naming the field. Declaration is typed: the
upstream tarball is the `DEBTRANSFORM-TAR`-named archive
(`.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tar.xz`,
`.tar.zst`, `.zip`) or the single discovered tar-family
archive beside the recipe (`.tar`, `.tar.gz`, `.tgz`,
`.tar.bz2`, `.tar.xz`, `.tar.zst`; a `.zip` is named
only, never discovered), debian archives are the
`DEBTRANSFORM-FILES-TAR` list, the single `debian.tar*` /
`debian.tgz` sibling (`.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`,
`.tar.xz`, or `.tar.zst`), or a judged `debian.obscpio` overlay
archive unpacked into the staging `debian/` tree under the
same conflict rules, `debian.*` siblings overlay `debian/`, series
patches carry only a `-p<level>` option (joined or as the
next token), and outputs come
from a sibling `debian.control`, else `Package-List`, else
`Binary` + `Architecture` with the `.deb` artifact spec a
glob where per-package architectures are unknown. The final
version gains `-1` when the template carries no Debian
revision and `+<release>` under a release tag
(`DEBTRANSFORM-RELEASE` or `OBS-DCH-RELEASE` with a
truthy value, as stock debtransform tests it: anything
but empty or `0`; an empty or `0` tag builds
unstamped), which refuses without a scheduler
release. An in-root transform step generates the stock source package — orig tarball
(converted to gzip), a `1.0` diff or quilt debian tarball,
and the rewritten `.dsc` with checksums — judging archive
contents there: traversal entries, links or special files
in a debian archive or in the upstream `debian/` tree, a
file present in both an archive and as a sibling, a
generated series colliding with a sibling or extra file,
a provided `debian/source/format` naming a format other
than the generated `3.0 (quilt)` in the quilt form, and
binary content, a space or tab in a file name, or a
newly created empty file in the diff form fail naming the
construct. A `debian/` tree already in the upstream
archive is the overlay base — seeded into the quilt
debian tarball, since quilt extraction removes the orig
tree, and the diff base in the `1.0` form, where created
files and truncations to empty are ordinary hunks and an
identical file emits none — and its changelog is patched
to the final version like an overlay changelog: a version
mismatch gains the stock fake entry, dated at the
changelog latest-entry epoch the profile derives (a
declared `SOURCE_DATE_EPOCH` disagreeing with it
refuses). A Debian-format `.changes` beside the recipe
generates `debian/changelog` when no overlay or extra
file carries one, the file chosen among several beside
the recipe by stock `changelog2spec` selection (recipe
stem, then its stripped forms, then the shortest name);
a SUSE-format `.changes` generates nothing, as stock's
converter refuses the debian target and the build proceeds
with the overlay or archive changelog. The generated
package is then extracted and built the native way, with
exact artifact names (the diff/debian-tarball spec globs
the compression suffix, so the generated gzip artifact
and the `debian/source/options`-compressed rebuild both
collect) and `--include-binaries` on the quilt source
rebuild. A non-UTF-8 sibling name in a discovery role
(tarball, `.changes`, `debian.*`) refuses naming it
instead of being filtered out of discovery. Other source formats, a stock `.dsc` without
`Package-List`, unknown `DEBTRANSFORM*` fields, a
`DEBTRANSFORM*` field other than `DEBTRANSFORM-FILES` on a
stock quilt listing, and an unlisted debian-archive
sibling are `Unsupported` naming the construct, never
approximated. Beside `debian/control`, a
sibling `debian.control` / `debian.changelog` is the stock
overlay: declaration reads the overlay control and the plan
moves both over `debian/` before building, refusing a
destination that is a symlink or an existing non-regular
file; every other `debian.*` sibling refuses except a
judged `debian.obscpio`, which stock unpacks over the
source root before recipe preparation: its `debian/`
entries merge over the staged tree file by file (creating
the tree where none is staged), declaration reads the
control that order leaves with the `debian.control`
overlay still winning over the merged copy, and the plan
unpacks it before the overlay move and the build, under
the same listing judgement and destination guards as the
`.dsc` overlay. The overlay is also a stock recipe name:
a `debian.control` recipe beside the `debian/` tree (or a
`debian.obscpio` creating it) builds the same control
form, and without either it refuses naming the missing
tree instead of building the flat files stock leaves
unbuilt. The `debian.obscpio` overlay in either form is
claimed on the Debian 13 tuple on the local dual-run
proof (`scripts/deb-obscpio-dualrun.sh`) against the
stock unpack-over-tree steps; provider-owns-root still
refuses it, as sbuild honours no overlay. The dual-run
covers the merge-over-tree control form and the
replace-install `.dsc` form; the creating-tree spelling
(a `debian.control` recipe with no staged `debian/`
tree, the archive creating it) and `debian.obscpio`
combined with the overlay, `build.origtar`, the release
stamp, or `build.script` rest on declare/validate/plan
unit assertions only, as the same unpack step runs in
the same order.
A recipe directory expands with stock precedence at the
dsc slot: a single `.dsc` wins over the overlay and the
tree, else the `debian.control` overlay (a lone
`_service:`-prefixed spelling counts, as the source view
strips it) wins over `debian/control`; several `.dsc`
files, both overlay spellings with no `.dsc`, or a
non-deb recipe beside them stays ambiguous and refuses.
A single `.dsc` beside both overlay spellings picks the
`.dsc`, and the source view then refuses the stripping
collision between the spellings. A raw leading-dot name
is never a directory candidate for any recipe type, as
in stock expansion (dotglob off); the raw name is
judged, so a `_service:`-prefixed hidden `.dsc` still
counts, and an explicit recipe path is unaffected.

The scheduler `release` field is a counter stamp with stock
opt-in semantics: only a `.dsc` carrying `OBS-DCH-RELEASE: 1`
stamps. The modelled stamp is digit segments joined by dots
(the concrete `<CI_CNT>.<B_CNT>` form); anything else refuses
at init naming the release. A tagged `.dsc` stamps the
extracted changelog's top version with `+<release>` — judged
before and after by `dpkg-parsechangelog` in the root, exact
string rewrite, no login shell — then rebuilds the source
package with `dpkg-buildpackage --unsigned-source
--unsigned-changes -sa`, so `.changes` lists the stamped
`.dsc` and source tarball even when the previous changelog
entry shares the upstream version. Declared artifact names
carry the stamped version exactly (epoch dropped, as dpkg
names files); a stamped quilt or `1.0` source keeps its
orig set by exact name and stamps the debian tarball or
diff, and a stamped git source stamps the bundle. A
tag without a release, a tag value other than `1`, and
the tag in `debian/control` refuse naming the
field; an untagged `.dsc` and the control form accept the
counter and build at their recipe version.

After a successful deb build, lintian runs over the
`.changes` file beside the source when the root carries
it, as stock does; a lintian failure fails the build, and
post-build checks off skips it. A root without lintian
notes the skip in the log. The stamped form lints its
exact `.changes` name; the other forms require exactly
one `.changes` beside the source. A `build.script` beside
a `.dsc` replaces the build command: the plan sources it
in the extracted tree under bash with no script argument,
as stock sources it in the login shell, with lintian
still after it. The control form builds source-inclusive,
and a control-form `build.origtar` directory exports
beside the source root before the build, each tarball
gzipped or recreated through its single pristine-tar
delta, the directory then leaving the tree. A
`baselibs-deb.conf` beside either form forces baselibs in
stock: where no named output has a target (the stock
global deb config plus local target declarations) it is
the no-op stock makes of it, and a named `32bit`/`64bit`
target generates the renamed package after the build and
lintian, repackaged as stock `mkbaselibs` does for debs
(payload and `md5sums` unchanged, relations reset with
the global `-devel` dependency kept, maintainer scripts
and conffiles dropped, the global postinst written for
non-`-devel` packages); reset relations are dropped, not
written empty as stock writes them (the empty fields in
hash order intermittently segfault `dpkg-deb` while
stock `mkbaselibs` still exits 0 with no generated
package, so the dual-run stock arm retries the stock
generation a bounded number of times), and a `-devel`
package's postinst is dropped where stock keeps it
through a `postins` typo in its cleanup list. An
`x86` target and a local generation-shaping directive
refuse naming the construct. A control-form
`build.script`, which stock misses after moving the
source tree, refuses naming the file instead of being
silently ignored.

Refused deb shapes are explicit bounds, not gaps to
approximate: `3.0 (custom)` and every
unlisted source format, unknown `DEBTRANSFORM*` fields
and a `DEBTRANSFORM*` field other than
`DEBTRANSFORM-FILES` on a stock quilt listing, an
unlisted `debian.tar.*` compression, a series option
other than `-p<level>`, a truthy release tag without a
scheduler release, `Build-Conflicts*`
(declaration carries no conflicts field), a binary
`Build-Profiles` or non-`deb` `Package-Type`, a
baselibs-deb `x86` target or local generation-shaping
directive, and a control-form `build.script` all refuse
naming the construct. Provider-owns-root refuses the
release stamp, `build.script`, the
`debian.control`/`debian.changelog` and `debian.obscpio`
overlays, a debtransform template, a control-form
`build.origtar` export, generating baselibs, and
`source_date_epoch`, as sbuild honours none of them.
The Debian 13 claim evidence names its proven corpus
packages: the full dual-run tier (quilt, component,
diff, clearsigned, `build.script`, baselibs no-op
config, and debtransform diff, quilt,
debian-in-archive, and zstd debian archive forms)
compared clean against stock obs-build on a local
stack, and those shapes are claim evidence. The
control-form overlay and the control-form
`build.origtar` export are claim evidence by the
local dual-run route (`scripts/deb-overlay-dualrun.sh`,
`scripts/deb-origtar-dualrun.sh`): OBS package sources
upload as flat files (a nested `debian/control` upload
has no route, and neither does a `build.origtar`
directory), so no control-form package dual-runs in
the corpus, and the stock arm instead runs the stock
control-form prepare and build over the same source
tree the engine arm builds on the claimed tuple,
comparing artifact names, `.deb` identity fields and
payload, `.dsc` identity, the source tarball payload
listing, and `.changes`/`.buildinfo` Source/Version
identity; build-date-bearing checksums and
Installed-Size are waived differences. The overlay
fixture is the `debian/control` spelling carrying both
overlays; the `debian.control` spelling and each
single-overlay subset are asserted directly at the
declare/validate/plan level in unit tests, not
dual-run. The origtar fixture mixes the gzip form and
the pristine-tar delta form in one directory, as stock
exports each tarball by its own form, and the comparison
also covers both exported tarballs' listings and
decompressed payload bytes, the delta form's recreated
bytes exactly (the gzip form's header timestamp is a
waived difference: stock stamps wall-clock time, the
engine exports with `gzip -n`). The `debian.obscpio`
overlay in either form is claim evidence by the same
local route (`scripts/deb-obscpio-dualrun.sh`): the
stock arm unpacks the archive over the staged tree
(control form, merging over `debian/`) or the extracted
tree (`.dsc` form, replacing the install file) and
builds source-inclusive, comparing the same artifact,
payload, identity, and source-tarball-listing surfaces,
so a carried `debian.obscpio` in the regenerated source
tarball fails the comparison. That dual-run covers the
merge-over-tree and replace-install shapes; the
creating-tree spelling and `debian.obscpio` combined
with the overlay, `build.origtar`, the release stamp, or
`build.script` are asserted directly at the
declare/validate/plan level in unit tests, not
dual-run. The stamped
include-binaries quilt rebuild and the `3.0 (git)`
bundle are claim evidence by the same local route
(`scripts/deb-dsc-shapes-dualrun.sh`): the stock arm
runs the build-recipe-dsc extract, changelog stamp, and
`dpkg-buildpackage --source-option=--include-binaries`
steps over the same fixture sources the engine arm
builds on the claimed tuple, comparing artifact names,
`.deb` identity and payload, `.dsc` identity, the
rebuilt debian tarball listing and binary bytes, and
the rebuilt bundle heads; the stampinc fixture's debian
tarball carries a binary file under `debian/` with no
include-binaries list, so the rebuild only succeeds
with the flag stock adds for a quilt
`DEBTRANSFORM-FILES`. Baselibs generation in either form
is claim evidence by the same local route
(`scripts/deb-baselibs-dualrun.sh`): the stock arm builds
the fixture and runs stock `mkbaselibs` with the global
deb config and the fixture `baselibs-deb.conf` over the
built package, as stock copies both into the root, and
the comparison covers the artifact names, the built and
generated `.deb` identity, payload, `DEBIAN` listing,
postinst and `md5sums` bytes, and the source surfaces
above; the generated control's field order and the empty
relation fields stock writes are waived differences,
reset relations comparing by value with empty as absent.
The dual-run fixtures carry a local `64bit` target in
each form; the `32bit`, `-devel`, and global-target
spellings are asserted at the declare/plan level in unit
tests, not dual-run. A root without
`pristine-tar` refuses the delta form naming the tool,
as stock recreation fails there too; more than one delta
per tarball refuses at declaration instead of stock's
first-glob pick.

Apk uses declaration-less mode, the obs-build shape: the
caller resolves the dependency closure (the OBS scheduler
parses `APKBUILD` server-side), the engine prepares the root
and installs the staged closure as root, and `abuild -m`
builds as the build user with dependency checking on.
`abuild -r` is never used: it installs through the setuid
`abuild-sudo` helper, which `no-new-privileges` and empty
supplementary groups block, and obs-build installs the
closure itself instead. `checks=false` refuses: abuild has
no disable-check flag (`-C` changes directory); a recipe
disables its check phase with `options="!check"`. The plan
generates the ephemeral signing key in the root before
`abuild`, sets `REPODEST` to the layout other directory
under the root and `APK` to a keys directory holding the
public key, and declares the packages, the index, and the
public key as required outputs. The OBS adapter derives the
Alpine distro identity from the buildconfig `Type: apk` or
`Binarytype: apk` proof (stock alpine.conf carries the
Binarytype and no Type); the alpine name alone proves
nothing, and a Type or Binarytype naming another format
refuses naming the mismatch. Apk on Alpine 3.20 x86_64
(declaration-less) is claimed on the dual-run corpus
against stock obs-build; the engine-only index and
ephemeral public key are named waived differences.

## Official clean-room wrappers

Debian `sbuild`, Arch devtools (`mkarchroot` +
`makechrootpkg`), Alpine `abuild rootbld`, and
`flatpak-builder` are the official ways to build in a clean
root. They own root preparation themselves, so they are the
provider-owns-root plans: the engine skips root preparation,
source and dependency staging, plan config files, and plan
directories, and the plan carries build steps and artifact
specs only, no install steps. The caller places the source
tree at the layout sources directory and any local package
files at component-clean root-relative locations under the
root layout; artifacts collect under the layout directories.
The plan creates its own layout artifact/build directories
with a `mkdir -p` build step, as the engine creates none in
this mode. A shape the wrapper cannot honour refuses naming
the field, flag, or shape: dependency flags selecting engine
install phases or staging (`preinstall`, `vminstall`,
`runscripts`, `noinstall`, `installonly`, `sysroot`), a
resolved dependency with no location or a location outside
the root layout, materialized inputs, a declared URL input,
sccache, and a root preparation other than init. No provider
entry is claimed for any backend; the claimed entries stay
engine-root (apk declaration-less), so provider requests
refuse at init as unclaimed until dual-run evidence covers
the wrapper plans.

- deb: `sbuild --chroot-mode=unshare` with `--dist` mapped
  from the request distro (a codename/suite id, `debian`
  11-14, or `ubuntu` 22.04/24.04/25.04; anything else
  refuses naming the dist), `--arch`, `--arch-any`,
  `--arch-all`, `--no-source`, and `--build-dir` at the
  layout other directory. The `debian/control` form passes
  the source directory with `--no-clean-source` (sbuild runs
  `dpkg-source` itself); the `.dsc` form passes the `.dsc`.
  Both forms build binary-only and unsigned
  (`--debbuildopt=--unsigned-source`,
  `--debbuildopt=--unsigned-changes`); `*.deb` and
  `*.changes` are required artifacts in the other directory,
  `*.buildinfo` optional, and no source artifact is
  collected. Resolved local packages install through
  `--extra-package`, jobs through `--jobs`, and checks off
  through `--no-run-lintian` with `--profiles=nocheck`
  (checks on runs lintian, as in the prepared-root plan).
  The `OBS-DCH-RELEASE: 1` release stamp refuses: the
  changelog rewrite is engine-side staging with no sbuild
  equivalent. A `build.script` beside a `.dsc`, a
  `debian.control` / `debian.changelog` overlay, a
  `debian.obscpio` overlay, a debtransform template, a
  control-form `build.origtar` export, and a
  `baselibs-deb.conf` that would generate refuse the same
  way: sbuild neither sources the script, applies the
  overlay over `debian/`, generates the source package,
  exports the origtar, nor generates baselibs. A
  `baselibs-deb.conf` with no target for any named output
  is the stock no-op in either root owner. A `source_date_epoch` refuses too:
  sbuild derives its own epoch from the changelog inside
  the chroot, so the requested epoch would be silently
  dropped.
- Arch: `mkarchroot` creates the pristine chroot at
  `arch-chroot/root` under the layout build directory with
  `base-devel`, then `makechrootpkg -c -r arch-chroot`
  builds in a clean copy, resolving dependencies with
  pacman from the host Arch repositories; both steps run as
  root, as devtools drives `systemd-nspawn`. Resolved local
  packages install through `-I`, makepkg arguments carry
  `--skippgpcheck` and `--nocheck` when checks are off,
  `PKGDEST` puts `*.pkg.tar.zst` in the layout other
  directory, and `PACKAGER`/`MAKEFLAGS` honour the packager
  setting and jobs. A non-Arch distro id or a distro release
  refuses (the host repositories are Arch rolling, with no
  release selection), the release stamp refuses (it stages a
  rewritten recipe copy engine-side), and a declared URL
  source refuses (makepkg never fetches inside the chroot).
- apk: `abuild -m rootbld` builds in its bubblewrap chroot,
  resolving dependencies from the host Alpine repositories.
  The ephemeral signing key is generated as in the
  declaration-less plan, in the layout home keys directory;
  `REPODEST` names the layout other directory, `APK` the
  keys directory, `APORTSDIR` the recipe directory, the
  rootbld package cache stands under the layout build
  directory, and `CBUILD` pins the architecture. Packages,
  index, and public key collect as in the declaration-less
  plan. Rootbld has no local-package flag, so a resolved
  dependency refuses naming it; a non-Alpine distro id or a
  distro release refuses (the host repositories decide the
  release, with no selection), and `checks=false` refuses as
  in the declaration-less plan.
- flatpak: `flatpak-builder` owns the bubblewrap sandbox
  and the same builder/bundle steps run with no engine root
  preparation. With no resolved dependencies the declared
  runtime and SDK refs come from the host flatpak
  installation, `--disable-download` keeping the build
  offline. The staged-bundle pair installs from bundle
  files under the root layout into the pinned installation
  directories, clean steps first, as build steps. The
  rpm-closure shape refuses: flatpak-builder cannot install
  an rpm closure or unpack the runtime/SDK tarballs. Jobs
  and the release suffix are honoured through the builder
  and bundle commands; the bundle collects in the layout
  other directory.

## Rejected

- obs-build: a whole alternative engine (Perl/shell, OBS
  metadata); reference only.
- nfpm/fpm/cargo-deb: staged-tree packagers, no source build,
  no build-dependency handling. Wrong layer.
- melange/apko: declarative YAML apk builds, Wolfi-first, no
  APKBUILD compatibility. A separate backend if melange
  recipes become a real input; never translate.
- pbuilder/cowbuilder: root-required, superseded by
  sbuild-unshare.
- debuild: wrapper layer; `dpkg-buildpackage` is the machine
  interface.

## Signing

Long-lived signing keys never enter the build root. Deb
builds unsigned in both modes (provider-owns-root through
the sbuild `--debbuildopt` unsigned options);
`.changes`/`.dsc` signing is the caller's step outside. Arch
signing is detached, post-build. `abuild` requires a key to
sign packages and index: both apk plans generate an ephemeral
per-build key, return its public key with the artifacts, and
re-signing with the real key is after return. A long-lived
packager key is never injected.

Dependency declarations carry the plain package name plus the
relation verbatim as constraint; the distro tool (apt,
pacman) resolves alternatives, restrictions, and versions.
Toolchain metapackages (`build-essential`, `base-devel`) are
declared dependencies, once: a recipe-declared unconditional
entry covers the synthetic one. Declaration names are unique
— a repeated deb822 field, package paragraph, `.SRCINFO`
pkgname, or source-input name with a different origin is
refused rather than resolved first-wins, and the target
architecture must be a concrete arch/distro token, not
`any`/`all`/`noarch`. Step cwd: a step with no workdir runs at
the root in every executor, and install argv is root-relative
(deb host `dpkg --root /` over `/deps/...` payloads, Arch
`deps/...`, rpm and apk `--root <root>` naming the prepared
root, since install steps run on the host, not chrooted); build cwd
is the source root for deb (the extracted tree for the
`.dsc` form; `.changes` lands in its parent) and
the recipe directory for Arch/apk. Step argv and environment
paths inside the root are root-relative (`StepText`): the
executor resolves them against the root as the step sees it —
container mount point or prepared root directory — never the
host layout root, so apk `--root` and `REPODEST`/`ABUILD_USERDIR`/`APK`,
rpm `_topdir`, and the flatpak installation directories
(`FLATPAK_SYSTEM_DIR`/`FLATPAK_USER_DIR`/`FLATPAK_CONFIG_DIR`
on the install and builder steps, when the declared
runtime/SDK pair is resolved) name the collected tree when
host root and mount point differ. A resolved root path must be expansion-safe: those
values are shell-split, sourced, globbed, or macro-expanded
downstream (rpm expands the `_topdir` macro body, so `%` syntax
in a mount point would name a different tree), so the executor
refuses an expansion-unsafe mount point, or an
expansion-unsafe or non-absolute prepared root directory,
before the step runs.
Arch steps carry no root-relative path (relative argv,
typed workdir) and run under any otherwise-valid mount
point, expansion-unsafe ones included; deb install steps
in both recipe forms carry root-relative `/deps/...`
payloads under host `dpkg --root /`, and the `.dsc`
extraction step carries root-relative paths, so deb
refuses an expansion-unsafe mount point like apk and rpm.
Flatpak steps run under any otherwise-valid mount point only
with no resolved runtime/SDK dependency, since a resolved
pair puts the flatpak installation directories on the install
and builder steps and an expansion-unsafe mount point then
refuses before those steps run.
The prepared root is
a target-architecture root; cross-building is unsupported.
Install steps run as root; builds run as a non-root builder
user (makepkg/abuild refuse root). Provider-owns-root steps
carry root-relative wrapper argv and environment paths the
same way, resolved against the root as the step sees it, and
the plan's `mkdir -p` step creates the layout directories
the wrapper writes under; the Arch devtools steps run as
root, as `systemd-nspawn` requires it.

Executor deployment is the binary running as root inside
the per-build container or Pod: `RootExecutor` runs install
steps as root against the prepared root and build steps
chrooted into it at the step identity, dropping through
the helper sequence `setgroups([])`, `setgid`, `setuid`
with empty supplementary groups and the target uid/gid
verified before exec; a denied sequence refuses
Unsupported naming the construct, never inheriting
groups. The per-step container executor is a library and
test shape only and carries no deployment claim. The live
e2e corpus proves install-then-build under this executor
per claimed backend; the dual-run corpus proves the
claimed entries on the OBS surface.

The parser crates pull a large transitive tree (alpm-srcinfo
includes its PKGBUILD bridge, unused here); that is the price
of the official Arch parser and is stated, not hidden.
